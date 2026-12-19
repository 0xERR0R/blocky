package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"

	"github.com/0xERR0R/blocky/metrics"
	"github.com/0xERR0R/blocky/resolver"

	"github.com/0xERR0R/blocky/api"
	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/docs"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/0xERR0R/blocky/web"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/miekg/dns"
)

const (
	dohMessageLimit    = 512
	contentTypeHeader  = "Content-Type"
	cacheControlHeader = "Cache-Control"
	dnsContentType     = "application/dns-message"
	htmlContentType    = "text/html; charset=UTF-8"
	yamlContentType    = "text/yaml"
	jsonContentType    = "application/json"
)

func (s *Server) createOpenAPIInterfaceImpl() (impl *api.OpenAPIInterfaceImpl, err error) {
	bControl, err := resolver.GetFromChainWithType[api.BlockingControl](s.queryResolver)
	if err != nil {
		return nil, fmt.Errorf("no blocking API implementation found %w", err)
	}

	refresher, err := resolver.GetFromChainWithType[api.ListRefresher](s.queryResolver)
	if err != nil {
		return nil, fmt.Errorf("no refresh API implementation found %w", err)
	}

	cacheControl, err := resolver.GetFromChainWithType[api.CacheControl](s.queryResolver)
	if err != nil {
		return nil, fmt.Errorf("no cache API implementation found %w", err)
	}

	// Statistics are optional: if no provider is in the chain, degrade to a nil
	// provider (the /api/stats endpoint returns 503) instead of failing
	// construction of the entire API.
	statsProvider, err := resolver.GetFromChainWithType[api.StatsProvider](s.queryResolver)
	if err != nil {
		log.Log().Warnf("no stats API implementation found, /api/stats will be unavailable: %v", err)

		statsProvider = nil
	}

	return api.NewOpenAPIInterfaceImpl(
		bControl, s, refresher, cacheControl, statsProvider, s.cfg.ParsedTrustedProxies()...,
	), nil
}

func (s *Server) registerDoHEndpoints(router *chi.Mux, cfg *config.Config) {
	pathDohQuery := cfg.Ports.DOHPath

	router.Get(pathDohQuery, s.dohGetRequestHandler)
	router.Get(pathDohQuery+"/", s.dohGetRequestHandler)
	router.Get(pathDohQuery+"/{clientID}", s.dohGetRequestHandler)
	router.Post(pathDohQuery, s.dohPostRequestHandler)
	router.Post(pathDohQuery+"/", s.dohPostRequestHandler)
	router.Post(pathDohQuery+"/{clientID}", s.dohPostRequestHandler)
}

func (s *Server) dohGetRequestHandler(rw http.ResponseWriter, req *http.Request) {
	dnsParam, ok := req.URL.Query()["dns"]
	if !ok || len(dnsParam[0]) < 1 {
		s.refuseDoh(rw, req, http.StatusBadRequest, "dns param is missing")

		return
	}

	if len(dnsParam[0]) > base64.RawURLEncoding.EncodedLen(dohMessageLimit) {
		s.refuseDoh(rw, req, http.StatusRequestURITooLong, "URI Too Long")

		return
	}

	rawMsg, err := base64.RawURLEncoding.DecodeString(dnsParam[0])
	if err != nil {
		s.refuseDoh(rw, req, http.StatusBadRequest, "wrong message format")

		return
	}

	if len(rawMsg) > dohMessageLimit {
		http.Error(rw, "URI Too Long", http.StatusRequestURITooLong)

		return
	}

	s.processDohMessage(rawMsg, rw, req)
}

func (s *Server) dohPostRequestHandler(rw http.ResponseWriter, req *http.Request) {
	contentType := req.Header.Get(contentTypeHeader)
	if contentType != dnsContentType {
		s.refuseDoh(rw, req, http.StatusUnsupportedMediaType, "unsupported content type")

		return
	}

	rawMsg, err := io.ReadAll(io.LimitReader(req.Body, int64(dohMessageLimit)+1))
	if err != nil {
		s.refuseDoh(rw, req, http.StatusBadRequest, err.Error())

		return
	}

	if len(rawMsg) > dohMessageLimit {
		s.refuseDoh(rw, req, http.StatusRequestEntityTooLarge, "Payload Too Large")

		return
	}

	s.processDohMessage(rawMsg, rw, req)
}

func (s *Server) processDohMessage(rawMsg []byte, rw http.ResponseWriter, httpReq *http.Request) {
	badRequest := func(err error) {
		logger().Error("can't deserialize message: ", err)
		s.refuseDoh(rw, httpReq, http.StatusBadRequest, err.Error())
	}

	var header dns.Header
	if err := binary.Read(bytes.NewReader(rawMsg), binary.BigEndian, &header); err != nil {
		badRequest(err)

		return
	}

	// The header of msg is set before the rest is unpacked, so a refusal has it when that fails.
	msg := new(dns.Msg)
	unpackErr := unpackWhole(rawMsg, msg)

	switch action := dns.DefaultMsgAcceptFunc(header); {
	case action == dns.MsgIgnore:
		// the DNS listeners send no reply
		s.refuseDoh(rw, httpReq, http.StatusBadRequest, "message is not a query")

		return
	case unpackErr == nil:
		// goes on to the resolver chain
	default:
		// as on the DNS listeners (handOn): by its header alone, and with its OPT record
		opt := optRecord(rawMsg)

		// The status 400, as before, for a query that the DNS library does not unpack under a
		// header that it accepts. Not for one with an OPT record: its FORMERR has one (RFC 6891 §7).
		if opt == nil && action == dns.MsgAccept && msg.Opcode == dns.OpcodeQuery &&
			!errors.Is(unpackErr, errRecordsMissing) {
			badRequest(unpackErr)

			return
		}

		msg = &dns.Msg{MsgHdr: msg.MsgHdr}
		if opt != nil {
			msg.Extra = []dns.RR{opt}
		}
	}

	s.answerDoh(rw, httpReq, msg, httpMsgWriter{rw: rw, encrypted: httpReq.TLS != nil})
}

// answerDoh hands msg, the message of a DoH request, to the resolver chain, and has w write the
// reply. Every request goes this way, so that each takes a token of the rate limit.
func (s *Server) answerDoh(rw http.ResponseWriter, httpReq *http.Request, msg *dns.Msg, w msgWriter) {
	ctx, dnsReq := newRequestFromHTTP(httpReq.Context(), httpReq, msg, s.cfg.ParsedTrustedProxies()...)

	if s.handleReq(ctx, dnsReq, w) {
		// An HTTP request cannot be left without a response as a DNS query can: RFC 6585 §4.
		http.Error(rw, "rate limit exceeded", http.StatusTooManyRequests)
	}
}

// refuseDoh answers a DoH request that has no query to hand on with status and text. The
// request goes to the resolver chain as a message without a question, and the chain's refusal
// of that is replaced by the status: a client over its limit gets 429 for it like for a query.
func (s *Server) refuseDoh(rw http.ResponseWriter, httpReq *http.Request, status int, text string) {
	s.answerDoh(rw, httpReq, new(dns.Msg), httpStatusWriter{rw: rw, status: status, text: text})
}

// httpStatusWriter writes an HTTP status and its text in place of a DNS message.
type httpStatusWriter struct {
	rw     http.ResponseWriter
	status int
	text   string
}

func (w httpStatusWriter) WriteMsg(*dns.Msg) error {
	http.Error(w.rw, w.text, w.status)

	return nil
}

type httpMsgWriter struct {
	rw http.ResponseWriter
	// encrypted says that the request came over TLS that this server ends
	encrypted bool
}

func (r httpMsgWriter) WriteMsg(msg *dns.Msg) error {
	b, err := msg.Pack()
	if err != nil {
		return fmt.Errorf("failed to pack DNS message for DoH response: %w", err)
	}

	r.rw.Header().Set(contentTypeHeader, dnsContentType)

	// https://www.rfc-editor.org/rfc/rfc8484#section-5.1
	// get the smallest TTL from answer
	r.rw.Header().Set(cacheControlHeader, fmt.Sprintf("max-age=%d", getSmallestTTLFromAnswer(msg)))

	// https://www.rfc-editor.org/rfc/rfc8484#section-4.2.1
	r.rw.WriteHeader(http.StatusOK)

	_, err = r.rw.Write(b)
	if err != nil {
		return fmt.Errorf("failed to write DoH response: %w", err)
	}

	return nil
}

func getSmallestTTLFromAnswer(msg *dns.Msg) uint32 {
	if len(msg.Answer) == 0 {
		return 0
	}

	ttl := msg.Answer[0].Header().Ttl
	for _, a := range msg.Answer[1:] {
		ttl = min(ttl, a.Header().Ttl)
	}

	return ttl
}

func (s *Server) Query(
	ctx context.Context, serverHost string, clientIP net.IP, question string, qType dns.Type,
) (*model.Response, error) {
	msg := util.NewMsgWithQuestion(question, qType)
	clientID := extractClientIDFromHost(serverHost)

	ctx, req := newRequest(ctx, clientIP, clientID, model.RequestProtocolTCP, msg)

	return s.resolve(ctx, req)
}

// Refuse implements `api.Querier`: the request goes to the resolver chain as a message without
// a question, like a DoH request without a query (refuseDoh).
func (s *Server) Refuse(ctx context.Context, serverHost string, clientIP net.IP) error {
	clientID := extractClientIDFromHost(serverHost)

	ctx, req := newRequest(ctx, clientIP, clientID, model.RequestProtocolTCP, new(dns.Msg))

	_, err := s.resolve(ctx, req)

	return err
}

func createHTTPRouter(cfg *config.Config, openAPIImpl *api.OpenAPIInterfaceImpl) *chi.Mux {
	router := chi.NewRouter()

	api.RegisterOpenAPIEndpoints(router, openAPIImpl)

	if cfg.Pprof.Enable {
		configureDebugHandler(router)
	}

	configureDocsHandler(router)

	configureStaticAssetsHandler(router)

	configureRootHandler(cfg, router)

	configureRobotsHandler(router)

	metrics.Start(router, cfg.Prometheus)

	return router
}

func configureDocsHandler(router *chi.Mux) {
	router.Get("/docs/openapi.yaml", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set(contentTypeHeader, yamlContentType)
		_, err := writer.Write([]byte(docs.OpenAPI))
		logAndResponseWithError(err, "can't write OpenAPI definition file: ", writer)
	})

	router.Get("/docs/config.schema.json", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set(contentTypeHeader, jsonContentType)
		_, err := writer.Write(docs.ConfigSchema)
		logAndResponseWithError(err, "can't write config JSON schema file: ", writer)
	})
}

func configureStaticAssetsHandler(router *chi.Mux) {
	assets, err := web.Assets()
	util.FatalOnError("unable to load static asset files", err)

	fs := http.FileServer(http.FS(assets))
	router.Handle("/static/*", http.StripPrefix("/static/", fs))
}

func configureRobotsHandler(router *chi.Mux) {
	router.Handle("/robots.txt", http.FileServer(http.FS(web.WebFs)))
}

func configureRootHandler(cfg *config.Config, router *chi.Mux) {
	router.Get("/", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set(contentTypeHeader, htmlContentType)

		t := template.New("index")

		_, _ = t.Parse(web.IndexTmpl)

		type HandlerLink struct {
			URL   string
			Title string
		}

		type PageData struct {
			Links     []HandlerLink
			Version   string
			BuildTime string
		}

		pd := PageData{
			Links:     nil,
			Version:   util.Version,
			BuildTime: util.BuildTime,
		}

		pd.Links = []HandlerLink{
			{
				URL:   "/docs/openapi.yaml",
				Title: "Rest API Documentation (OpenAPI)",
			},
			{
				URL:   "/static/rapidoc.html",
				Title: "Interactive Rest API Documentation (RapiDoc)",
			},
			{
				URL:   "/docs/config.schema.json",
				Title: "Configuration JSON Schema",
			},
		}

		if cfg.Pprof.Enable {
			pd.Links = append(pd.Links, HandlerLink{
				URL:   "/debug/",
				Title: "Go Profiler",
			})
		}

		if cfg.Prometheus.Enable {
			pd.Links = append(pd.Links, HandlerLink{
				URL:   cfg.Prometheus.Path,
				Title: "Prometheus endpoint",
			})
		}

		err := t.Execute(writer, pd)
		logAndResponseWithError(err, "can't write index template: ", writer)
	})
}

func logAndResponseWithError(err error, message string, writer http.ResponseWriter) {
	if err != nil {
		log.Log().Error(message, log.EscapeInput(err.Error()))
		http.Error(writer, err.Error(), http.StatusInternalServerError)
	}
}

func configureDebugHandler(router *chi.Mux) {
	router.Mount("/debug", middleware.Profiler())
}
