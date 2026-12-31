package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html/template"
	"io"
	"mime"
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

func (s *Server) createOpenAPIInterfaceImpl() (impl api.StrictServerInterface, err error) {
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
	rw.Header().Add("Vary", "Accept")
	if prefersDNSJSON(req.Header.Values("Accept")) {
		s.processDohJSON(rw, req, nil)

		return
	}

	dnsParam, ok := req.URL.Query()["dns"]
	if !ok || len(dnsParam[0]) < 1 {
		http.Error(rw, "dns param is missing", http.StatusBadRequest)

		return
	}

	if len(dnsParam[0]) > base64.RawURLEncoding.EncodedLen(dohMessageLimit) {
		http.Error(rw, "URI Too Long", http.StatusRequestURITooLong)

		return
	}

	rawMsg, err := base64.RawURLEncoding.DecodeString(dnsParam[0])
	if err != nil {
		http.Error(rw, "wrong message format", http.StatusBadRequest)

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
	mediaType, _, err := mime.ParseMediaType(contentType)
	isJSON := err == nil && mediaType == dnsJSONContentType
	if contentType != dnsContentType && !isJSON {
		http.Error(rw, "unsupported content type", http.StatusUnsupportedMediaType)

		return
	}

	rawMsg, err := io.ReadAll(io.LimitReader(req.Body, int64(dohMessageLimit)+1))
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)

		return
	}

	if len(rawMsg) > dohMessageLimit {
		http.Error(rw, "Payload Too Large", http.StatusRequestEntityTooLarge)

		return
	}

	if isJSON {
		s.processDohJSON(rw, req, rawMsg)

		return
	}

	s.processDohMessage(rawMsg, rw, req)
}

func (s *Server) processDohMessage(rawMsg []byte, rw http.ResponseWriter, httpReq *http.Request) {
	badRequest := func(err error) {
		logger().Error("can't deserialize message: ", err)
		http.Error(rw, err.Error(), http.StatusBadRequest)
	}

	// The DNS listeners refuse a message by its header before they unpack the rest, and so does
	// DoH: a query with more than one question, for example, is a format error (RFC 9619 §4).
	var header dns.Header
	if err := binary.Read(bytes.NewReader(rawMsg), binary.BigEndian, &header); err != nil {
		badRequest(err)

		return
	}

	// Unpack sets the header of msg before the rest, so a refusal has it when the rest fails.
	msg := new(dns.Msg)
	unpackErr := msg.Unpack(rawMsg)

	// A message without a question, which the DNS listeners let through (acceptQuery), goes on
	// here too when it unpacks. One that does not is answered as the header says, as before.
	action := dns.DefaultMsgAcceptFunc(header)
	if unpackErr == nil {
		action = acceptQuery(header)
	}

	switch action {
	case dns.MsgAccept:
		if unpackErr != nil {
			badRequest(unpackErr)

			return
		}
	case dns.MsgIgnore:
		// the DNS listeners send no reply
		http.Error(rw, "message is not a query", http.StatusBadRequest)

		return
	case dns.MsgReject, dns.MsgRejectNotImplemented:
		// the reply of the DNS listeners: the header of the request with the RCODE, no sections
		m := &dns.Msg{MsgHdr: msg.MsgHdr}
		m.SetRcodeFormatError(msg)
		m.Zero = false

		if action == dns.MsgRejectNotImplemented {
			m.Opcode, m.Rcode = msg.Opcode, dns.RcodeNotImplemented
		}

		util.LogOnError(httpReq.Context(), "can't write message: ", httpMsgWriter{rw: rw}.WriteMsg(m))

		return
	}

	s.resolveDohMessage(rw, httpReq, msg, httpMsgWriter{rw: rw, encrypted: httpReq.TLS != nil})
}

func (s *Server) resolveDohMessage(rw http.ResponseWriter, req *http.Request, msg *dns.Msg, writer msgWriter) {
	ctx, dnsReq := newRequestFromHTTP(req.Context(), req, msg, s.cfg.ParsedTrustedProxies()...)

	if s.handleReq(ctx, dnsReq, writer) {
		// An HTTP request cannot be left without a response as a DNS query can: RFC 6585 §4.
		http.Error(rw, "rate limit exceeded", http.StatusTooManyRequests)
	}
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

	return writeDohResponse(r.rw, msg, dnsContentType, b)
}

func writeDohResponse(rw http.ResponseWriter, msg *dns.Msg, contentType string, body []byte) error {
	rw.Header().Set(contentTypeHeader, contentType)

	// https://www.rfc-editor.org/rfc/rfc8484#section-5.1
	// get the smallest TTL from answer
	rw.Header().Set(cacheControlHeader, fmt.Sprintf("max-age=%d", getSmallestTTLFromAnswer(msg)))

	// https://www.rfc-editor.org/rfc/rfc8484#section-4.2.1
	rw.WriteHeader(http.StatusOK)

	_, err := rw.Write(body)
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

	// The query is issued through the local API/UI, not received on a DNS transport. Log it as
	// its own protocol type
	ctx, req := newHTTPRequest(ctx, clientIP, clientID, model.RequestProtocolAPI, msg)

	return s.resolve(ctx, req)
}

func createHTTPRouter(cfg *config.Config, openAPIImpl api.StrictServerInterface) *chi.Mux {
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
