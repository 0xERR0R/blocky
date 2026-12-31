package resolver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/avast/retry-go/v5"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

const (
	dnsContentType       = "application/dns-message"
	upstreamResolverType = "upstream"
	retryAttempts        = 3
	sha256HashLength     = 32

	// connPoolMaxInFlight bounds the queries pipelined on one DoT connection; once
	// every connection to an address is this full, another one is opened. 200 is
	// Unbound's default for the same limit (max-reuse-tcp-queries).
	connPoolMaxInFlight = 200
	// connPoolIdleTimeout discards pooled connections idle longer than this,
	// before an upstream is likely to have closed them.
	connPoolIdleTimeout = 30 * time.Second

	// dohPingInterval and dohPingTimeout have HTTP/2 ping a connection that received
	// nothing for the interval, and close it when the ping gets no answer in time.
	// Without that, a connection whose path went away without a close, as after a
	// change of the WAN address, is used until TCP gives up on it, and every query
	// sent on it times out.
	dohPingInterval = 5 * time.Second
	dohPingTimeout  = 2 * time.Second

	// upstreamUDPBufferFloor is the minimum EDNS0 UDP buffer (bytes) blocky advertises to plain-DNS
	// upstreams, independent of what the client requested. 1232 is the DNS-flag-day-2020 value: big
	// enough to carry most answers without truncation, small enough to avoid IP fragmentation. A
	// shared-cache miss can then fetch the full answer over UDP instead of falling back to TCP.
	upstreamUDPBufferFloor = 1232

	// queryPaddingBlockSize is the block length of a query over an encrypted transport: "Clients
	// SHOULD pad queries to the closest multiple of 128 octets" (RFC 8467 §4.1).
	queryPaddingBlockSize = 128

	// transport names as understood by dns.Client.Net
	transportTCP = "tcp"
	transportUDP = "udp"
)

type upstreamConfig struct {
	config.Upstreams
	config.Upstream
}

func newUpstreamConfig(upstream config.Upstream, cfg config.Upstreams) upstreamConfig {
	return upstreamConfig{cfg, upstream}
}

func (c upstreamConfig) String() string {
	return c.Upstream.String()
}

// IsEnabled implements `config.Configurable`.
func (c upstreamConfig) IsEnabled() bool {
	return true
}

// LogConfig implements `config.Configurable`.
func (c upstreamConfig) LogConfig(logger *logrus.Entry) {
	switch {
	case len(c.CertificateFingerprints) > 0:
		logger.WithFields(logrus.Fields{
			"cert_pinning":  true,
			"pinned_hashes": len(c.CertificateFingerprints),
		}).Info(c.Upstream)
	case c.ProxyProtocol != "":
		logger.WithField("proxy_protocol", string(c.ProxyProtocol)).Info(c.Upstream)
	default:
		logger.Info(c.Upstream)
	}
}

// UpstreamResolver sends request to external DNS server
type UpstreamResolver struct {
	typed
	configurable[upstreamConfig]

	upstreamClient upstreamClient
	bootstrap      *Bootstrap

	// reason is the reason of every response, built once
	reason string
}

type upstreamClient interface {
	io.Closer

	fmtURL(ip net.IP, port uint16, path string) string
	callExternal(
		ctx context.Context, msg *dns.Msg, upstreamURL string, request *model.Request,
	) (response *dns.Msg, rtt time.Duration, err error)
}

type dnsUpstreamClient struct {
	tcpClient, udpClient *dns.Client
	// pool pipelines the DoT path's queries over persistent connections;
	// nil for the plain tcp+udp client, whose TCP leg is only a rare fallback
	// (truncation, question mismatch, UDP failure) and so does not benefit from
	// pooling.
	pool *connPool
	// proxy, set for an upstream configured with `?proxyProtocol=v2`, prepends
	// a PROXY protocol v2 header naming the requesting client to every
	// connection opened to the upstream; such an upstream is queried over
	// TCP only (see proxy_upstream.go).
	proxy *upstreamProxyHeader
}

type httpUpstreamClient struct {
	client    *http.Client
	host      string
	userAgent string
}

// createCertificatePinningVerifier creates a certificate verifier that validates
// against provided SHA256 hashes from DNS stamp
func createCertificatePinningVerifier(
	pinnedHashes []config.CertificateFingerprint,
) func([][]byte, [][]*x509.Certificate) error {
	// Pre-filter hashes to only include valid SHA-256 hashes (32 bytes)
	validHashes := make([][]byte, 0, len(pinnedHashes))
	for _, h := range pinnedHashes {
		if len(h) == sha256HashLength {
			validHashes = append(validHashes, []byte(h))
		}
	}

	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		// If no verified chains, fail
		if len(verifiedChains) == 0 {
			return errors.New("no verified certificate chains")
		}

		// Count total certificates for better error message
		certCount := 0

		// Check each certificate in the chain
		for _, chain := range verifiedChains {
			for _, cert := range chain {
				certCount++
				certHash := sha256.Sum256(cert.RawTBSCertificate)

				// Check if this certificate matches any pinned hash
				for _, pinnedHash := range validHashes {
					// Use constant-time comparison to prevent timing attacks
					if subtle.ConstantTimeCompare(certHash[:], pinnedHash) == 1 {
						// Match found! Certificate is pinned
						return nil
					}
				}
			}
		}

		// No matching certificate found in any chain
		return fmt.Errorf(
			"certificate pinning failed: checked %d certificates across %d chains, none matched %d pinned hashes "+
				"(server certificate may have rotated - try updating DNS stamp)",
			certCount, len(verifiedChains), len(validHashes),
		)
	}
}

// newUpstreamTLSConfig builds the client TLS config shared by the encrypted
// upstream transports: the name (or the DNS stamp's common name), optional
// certificate pinning, and session resumption — which Go skips the pin check
// on, so it stays off whenever a pin is configured.
func newUpstreamTLSConfig(cfg upstreamConfig) *tls.Config {
	tlsConfig := tls.Config{
		ServerName: cfg.Host,
		MinVersion: tls.VersionTLS12,
	}

	// Use ProviderName from DNS stamp if available (stored in CommonName)
	if cfg.CommonName != "" {
		tlsConfig.ServerName = cfg.CommonName
	}

	// Add certificate pinning if hashes are provided from DNS stamp
	certPinning := len(cfg.CertificateFingerprints) > 0
	if certPinning {
		tlsConfig.VerifyPeerCertificate = createCertificatePinningVerifier(cfg.CertificateFingerprints) //nolint:gosec
	}

	// Enable TLS session resumption for all TLS-based protocols (DoH, DoT, DoQ) so
	// reconnections skip the full handshake. Not when a certificate is pinned: Go
	// does not call VerifyPeerCertificate (our pinning check) on resumed sessions,
	// so resumption would bypass the pin. (The plain tcp+udp client ignores tlsConfig.)
	if !certPinning {
		tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0)
	}

	return &tlsConfig
}

func createUpstreamClient(cfg upstreamConfig) upstreamClient {
	tlsConfig := newUpstreamTLSConfig(cfg)

	switch cfg.Net {
	case config.NetProtocolHttps:
		transport := util.DefaultHTTPTransport()
		transport.TLSClientConfig = tlsConfig
		// set on http.DefaultTransport once that was used, and the copy of it would keep
		// this transport on HTTP/1.1
		transport.TLSNextProto = nil
		transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: dohPingInterval, PingTimeout: dohPingTimeout}

		return &httpUpstreamClient{
			userAgent: cfg.UserAgent,
			client: &http.Client{
				Transport: transport,
			},
			host: dohHost(cfg.Host),
		}

	case config.NetProtocolTcpTls:
		tcpClient := &dns.Client{
			TLSConfig: tlsConfig,
			Net:       cfg.Net.String(),
		}

		return &dnsUpstreamClient{
			tcpClient: tcpClient,
			pool:      newConnPool(tcpClient, connPoolMaxInFlight, connPoolIdleTimeout, cfg.Timeout.ToDuration()),
		}

	case config.NetProtocolQuic:
		return newQuicUpstreamClient(tlsConfig, cfg.QUIC)

	case config.NetProtocolTcpUdp:
		client := &dnsUpstreamClient{
			tcpClient: &dns.Client{
				Net: transportTCP,
			},
			udpClient: &dns.Client{
				Net: transportUDP,
			},
		}
		if cfg.ProxyProtocol != "" {
			client.proxy = &upstreamProxyHeader{}
		}

		return client

	default:
		log.Log().Fatalf("invalid protocol %s", cfg.Net)
		panic("unreachable")
	}
}

// dohHost returns the Host header for an upstream host: an IPv6 literal must be
// in brackets (RFC 9110 §7.2).
func dohHost(host string) string {
	if strings.ContainsRune(host, ':') {
		return "[" + host + "]"
	}

	return host
}

func (r *httpUpstreamClient) fmtURL(ip net.IP, port uint16, path string) string {
	return fmt.Sprintf("https://%s%s", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), path)
}

// Close releases idle keep-alive connections. Implements io.Closer.
func (r *httpUpstreamClient) Close() error {
	r.client.CloseIdleConnections()

	return nil
}

// dohMaxAttempts bounds how often a single DoH query is re-sent after failing on
// a reused keep-alive connection. Two attempts cover the common case — the pool
// held a dead connection, discard it and dial — and the third covers a stale
// connection that discarding the pool did not reach (see do).
const dohMaxAttempts = 3

// do sends the packed query to the upstream, retrying on a fresh connection when
// an attempt failed on a reused keep-alive connection.
//
// Public DoH resolvers close idle connections after a few seconds, and a
// connection closed while it sits in the client's keep-alive pool cannot be
// detected up front: the request is written into an already-closed socket and
// the read then fails without the query ever being served (`EOF` over HTTP/1.1,
// `unexpected EOF` over HTTP/2). net/http does not retry that itself — a POST
// with a body is not replayable, and http2 does not count an unexpected EOF as
// retryable — so without this the failure surfaces to the caller. This mirrors
// what connPool.exchange does for DoT: reuse never surfaces a spurious error.
//
// Discarding the idle connections usually leaves nothing stale for the retry to
// draw, but not always: a connection another in-flight query returns lands in
// the pool afterwards, and over HTTP/2 a stale connection still carrying streams
// is not idle, so it survives. A retry can therefore be stale in turn, which is
// why attempts are repeated up to dohMaxAttempts times rather than once.
//
// Only a failure on a reused connection is retried. A fresh connection that
// fails says the upstream itself is unhealthy, which is for the caller's retry
// and IP rotation to handle, as are timeouts and a cancelled context
// (see shouldRedial).
func (r *httpUpstreamClient) do(
	ctx context.Context, rawDNSMessage []byte, upstreamURL string,
) (*http.Response, error) {
	var (
		resp   *http.Response
		reused bool
		err    error
	)

	for attempt := range dohMaxAttempts {
		if attempt > 0 {
			// The upstream turned out to be closing pooled connections, so every
			// other idle connection to it is just as likely to be dead: discard them
			// all, or this attempt could draw a second stale connection.
			r.client.CloseIdleConnections()
		}

		resp, reused, err = r.attempt(ctx, rawDNSMessage, upstreamURL)
		if err == nil || !reused || !shouldRedial(ctx, err) {
			return resp, err
		}

		// Do only returns a response alongside an error when redirect handling
		// failed, but that response still holds a body we're about to drop.
		if resp != nil {
			_ = resp.Body.Close()
		}
	}

	return resp, err
}

// attempt performs a single DoH request, reporting whether it went out on a
// connection reused from the keep-alive pool.
func (r *httpUpstreamClient) attempt(
	ctx context.Context, rawDNSMessage []byte, upstreamURL string,
) (*http.Response, bool, error) {
	// atomic because httptrace makes no promise about which goroutine calls the hook.
	var reused atomic.Bool

	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
	})

	// The body is built per attempt: a retry cannot reuse the reader the failed
	// attempt already consumed.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(rawDNSMessage))
	if err != nil {
		return nil, false, fmt.Errorf("can't create the new request %w", err)
	}

	req.Header.Set("User-Agent", r.userAgent)
	req.Header.Set("Content-Type", dnsContentType)
	req.Host = r.host

	resp, err := r.client.Do(req)

	return resp, reused.Load(), err
}

func (r *httpUpstreamClient) callExternal(
	ctx context.Context, msg *dns.Msg, upstreamURL string, _ *model.Request,
) (*dns.Msg, time.Duration, error) {
	start := time.Now()

	rawDNSMessage, err := packWithID0(msg)
	if err != nil {
		return nil, 0, err
	}

	httpResponse, err := r.do(ctx, rawDNSMessage, upstreamURL)
	if err != nil {
		return nil, 0, fmt.Errorf("can't perform https request: %w", err)
	}

	defer func() {
		// Drain body before closing to allow connection reuse, but no further than a DNS
		// message could be: a larger body is not worth reading to keep the connection
		// See: https://pkg.go.dev/net/http#Response.Body
		_, _ = io.CopyN(io.Discard, httpResponse.Body, dns.MaxMsgSize)
		util.LogOnError(ctx, "can't close response body ", httpResponse.Body.Close())
	}()

	if httpResponse.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("http return code should be %d, but received %d", http.StatusOK, httpResponse.StatusCode)
	}

	contentType := httpResponse.Header.Get("Content-Type")
	if contentType != dnsContentType {
		return nil, 0, fmt.Errorf("http return content type should be '%s', but was '%s'",
			dnsContentType, contentType)
	}

	// A DNS message is at most dns.MaxMsgSize bytes; read one more to detect a larger body
	// instead of buffering whatever the upstream sends
	body, err := io.ReadAll(io.LimitReader(httpResponse.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, 0, fmt.Errorf("can't read response body:  %w", err)
	}

	if len(body) > dns.MaxMsgSize {
		return nil, 0, fmt.Errorf("response body is larger than %d bytes", dns.MaxMsgSize)
	}

	response, err := unpackReplyWithID0(body, msg)
	if err != nil {
		return nil, 0, err
	}

	return response, time.Since(start), nil
}

// packWithID0 packs msg with the message ID 0, as DNS over QUIC requires (RFC 9250 §4.2.1)
// and DNS over HTTPS recommends (RFC 8484 §4.1). The ID is set in the packed message and not
// in msg, which other upstream resolvers may be sending at the same time.
func packWithID0(msg *dns.Msg) ([]byte, error) {
	packed, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("can't pack message: %w", err)
	}

	// octets 0 and 1 are the ID in wire format
	packed[0], packed[1] = 0, 0

	return packed, nil
}

// unpackReplyWithID0 unpacks what came for query, which packWithID0 packed under the ID 0. Only
// a message under 0 can be the reply to it; it gets the ID of query here.
func unpackReplyWithID0(packed []byte, query *dns.Msg) (*dns.Msg, error) {
	reply := new(dns.Msg)
	if err := reply.Unpack(packed); err != nil {
		return nil, fmt.Errorf("can't unpack message: %w", err)
	}

	if reply.Id != 0 {
		return nil, fmt.Errorf("a message under the ID %d is not the reply to the query, which was sent under 0", reply.Id)
	}

	reply.Id = query.Id

	return reply, nil
}

// perClient is true exactly when the client is proxy-enabled: every exchange of such a client
// goes through r.proxy over TCP, each connection naming its client (see proxy_upstream.go), so
// every answer it gets is made for that client. Without the proxy, the upstream answers for
// blocky itself, and the answer is the same whoever asked.
func (r *dnsUpstreamClient) perClient() bool {
	return r.proxy != nil
}

func (r *dnsUpstreamClient) fmtURL(ip net.IP, port uint16, _ string) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// Close closes the connection pool's connections, if pooling is in use (the DoT
// path). Implements io.Closer.
func (r *dnsUpstreamClient) Close() error {
	if r.pool != nil {
		return r.pool.Close()
	}

	return nil
}

func (r *dnsUpstreamClient) callExternal(
	ctx context.Context, msg *dns.Msg, upstreamURL string, request *model.Request,
) (response *dns.Msg, rtt time.Duration, err error) {
	if r.udpClient == nil {
		// Single connection-oriented client (DoT): reuse pooled connections when a
		// pool is configured, otherwise fall back to a one-shot exchange rather than
		// dereferencing a nil pool.
		var (
			resp *dns.Msg
			rtt  time.Duration
			err  error
		)

		if r.pool != nil {
			resp, rtt, err = r.pool.exchange(ctx, msg, upstreamURL)
		} else {
			resp, rtt, err = r.tcpClient.ExchangeContext(ctx, msg, upstreamURL)
		}

		if err != nil {
			return nil, 0, fmt.Errorf("TCP DNS exchange failed to %s: %w", upstreamURL, err)
		}

		return resp, rtt, nil
	}

	// A proxy-enabled upstream is queried over TCP only: the v2 header is
	// framing the target parses at the start of a connection, and a server
	// that processes it does not parse it on UDP datagrams (measured on
	// BIND 9.20: PROXY-tagged UDP is silent in every header form), so a UDP
	// attempt could only burn the deadline and starve the fallback.
	if r.proxy != nil {
		return r.proxy.exchangeTCP(ctx, msg, upstreamURL, request)
	}

	return r.exchangeUDPWithTCPFallback(ctx, msg, upstreamURL)
}

// exchangeUDPWithTCPFallback queries the upstream over UDP first and only re-queries over TCP when
// the UDP exchange failed (timeout, network error, SERVFAIL — e.g. UDP/53 blocked while TCP still
// works) or its answer can't be used as-is: it is truncated (TC bit) or its question section doesn't
// match the request. UDP serves the vast majority of queries, so this avoids opening a TCP
// connection — and paying its dial/handshake/goroutine cost — on the common path. The UDP query
// advertises an EDNS0 buffer floor (see udpRequestWithBufferFloor) so larger answers arrive over UDP
// rather than forcing the TCP fallback.
//
// Note the UDP exchange shares the per-attempt context deadline with the fallback: if UDP fails by
// timing out, the TCP fallback inherits an (almost) expired context and fails immediately, and the
// retry in Resolve takes over. The fallback helps when UDP fails fast (e.g. ICMP port unreachable).
// Reached only by non-proxy upstreams: a proxy-enabled one goes straight to the TCP exchange above.
func (r *dnsUpstreamClient) exchangeUDPWithTCPFallback(
	ctx context.Context, msg *dns.Msg, upstreamURL string,
) (*dns.Msg, time.Duration, error) {
	resp, rtt, err := r.udpClient.ExchangeContext(ctx, udpRequestWithBufferFloor(msg), upstreamURL)

	switch {
	case err != nil:
		// Hard UDP failure (timeout, network error): re-ask over TCP, which may still work
		// on networks where UDP/53 is blocked or dropped. On TCP failure, return the UDP result —
		// it's the primary transport, so its error is the more representative one.
		tcpResp, tcpRTT, tcpErr := r.tcpClient.ExchangeContext(ctx, msg, upstreamURL)
		if tcpErr != nil {
			return resp, rtt, err
		}

		resp, rtt = tcpResp, tcpRTT

	case !isReplyTo(msg, resp):
		// This comes before the TC bit and the RCODE are read: a UDP message under another question
		// can't be trusted at all. It must not be returned: a TCP failure here fails the exchange.
		tcpResp, tcpRTT, tcpErr := r.tcpClient.ExchangeContext(ctx, msg, upstreamURL)
		if tcpErr != nil {
			return nil, 0, fmt.Errorf(
				"UDP response question section doesn't match the request and TCP fallback failed: %w", tcpErr,
			)
		}

		resp, rtt = tcpResp, tcpRTT

	case resp.Truncated:
		// Re-ask over TCP, which has no size limit, with the original request. If TCP gives no reply,
		// or a message that is not the reply to the request, the truncated UDP answer is kept: the
		// downstream `Server` sets the TC bit if it is too big for the client's transport.
		tcpResp, tcpRTT, tcpErr := r.tcpClient.ExchangeContext(ctx, msg, upstreamURL)
		if tcpErr == nil && isReplyTo(msg, tcpResp) {
			resp, rtt = tcpResp, tcpRTT
		}

	case resp.Rcode == dns.RcodeServerFailure:
		// The upstream failed over UDP: re-ask over TCP, as a server may fail over one transport
		// only. That is particular to SERVFAIL. If TCP gives no reply, the UDP SERVFAIL is returned.
		tcpResp, tcpRTT, tcpErr := r.tcpClient.ExchangeContext(ctx, msg, upstreamURL)
		if tcpErr == nil && isReplyTo(msg, tcpResp) {
			resp, rtt = tcpResp, tcpRTT
		}
	}

	return resp, rtt, nil
}

// udpRequestWithBufferFloor returns the message to send to an upstream over UDP, ensuring it
// advertises an EDNS0 UDP buffer of at least upstreamUDPBufferFloor. If msg already advertises
// enough it is returned unchanged; otherwise a copy with a raised (or newly added) OPT is returned,
// so the caller's shared request — which also drives per-client response truncation in the Server —
// is never mutated.
func udpRequestWithBufferFloor(msg *dns.Msg) *dns.Msg {
	if opt := msg.IsEdns0(); opt != nil && opt.UDPSize() >= upstreamUDPBufferFloor {
		return msg
	}

	clone := util.CopyMsg(msg)
	if opt := clone.IsEdns0(); opt != nil {
		// raise the existing OPT in place so its options and DO bit are kept
		opt.SetUDPSize(upstreamUDPBufferFloor)
	} else {
		clone.SetEdns0(upstreamUDPBufferFloor, false)
	}

	return clone
}

// paddedQuery returns the message to send to an upstream over an encrypted transport: a copy of
// msg with the EDNS Padding option, and with an OPT record for it if msg has none (RFC 7830 §3).
// Over DoT it stays within its own payload size; sizeIgnored is for DoH and DoQ (see
// util.Edns0PaddingLimit).
func paddedQuery(msg *dns.Msg, sizeIgnored bool) *dns.Msg {
	query := util.CopyMsg(msg)
	if query.IsEdns0() == nil {
		query.SetEdns0(upstreamUDPBufferFloor, false)
	}

	util.PadEdns0(query, queryPaddingBlockSize, util.Edns0PaddingLimit(query, sizeIgnored))

	return query
}

// hasStrayOptRecord reports whether msg has an OPT record outside its additional section, the
// one place where "The OPT RR MAY be placed" (RFC 6891 §6.1.1). No reader takes such a record
// for the OPT record of the message: it would be kept and passed on as a record of the answer.
func hasStrayOptRecord(msg *dns.Msg) bool {
	isOPT := func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT }

	return slices.ContainsFunc(msg.Answer, isOPT) || slices.ContainsFunc(msg.Ns, isOPT)
}

// isReplyTo reports whether reply is the reply of an upstream to query: a response with the ID
// and the opcode of the query (RFC 1035 §4.1.1), with its question (RFC 5452 §9.1), with no other
// client subnet than it (RFC 7871 §7.3) and with no OPT record but one in its additional section
// (RFC 6891 §6.1.1). Resolve asks it of what every transport returns.
func isReplyTo(query, reply *dns.Msg) bool {
	if !reply.Response || reply.Id != query.Id || reply.Opcode != query.Opcode ||
		util.HasMultipleOptRecords(reply) || hasStrayOptRecord(reply) || !answersSubnetOf(query, reply) {
		return false
	}

	// Servers commonly omit the question section when they report a failure, such as REFUSED.
	// An answer has to say what it answers, as in Unbound: without its question it is none.
	if len(reply.Question) == 0 {
		return util.IsFailureRcode(reply.Rcode)
	}

	return responseMatchesRequest(query, reply)
}

// responseMatchesRequest reports whether the question section of resp is that of req: it is
// empty, or has the same questions, each with a matching type, class, and (case-insensitive)
// name. Whether a message may come without a question section is for isReplyTo to say.
func responseMatchesRequest(req, resp *dns.Msg) bool {
	if len(resp.Question) == 0 {
		return true
	}

	if len(resp.Question) != len(req.Question) {
		return false
	}

	for i := range req.Question {
		q, rq := req.Question[i], resp.Question[i]
		if rq.Qtype != q.Qtype || rq.Qclass != q.Qclass || !strings.EqualFold(rq.Name, q.Name) {
			return false
		}
	}

	return true
}

// NewUpstreamResolver creates new resolver instance
func NewUpstreamResolver(
	ctx context.Context, cfg upstreamConfig, bootstrap *Bootstrap,
) (*UpstreamResolver, error) {
	r := newUpstreamResolverUnchecked(cfg, bootstrap)

	onErr := func(err error) {
		_, logger := r.log(ctx)

		logger.WithError(err).Warn("initial resolver test failed")
	}

	err := cfg.Init.Strategy.Do(ctx, r.testResolve, onErr)
	if err != nil {
		return nil, fmt.Errorf("upstream %s failed initialization test: %w", cfg.String(), err)
	}

	return r, nil
}

// newUpstreamResolverUnchecked creates new resolver instance without validating the upstream
func newUpstreamResolverUnchecked(cfg upstreamConfig, bootstrap *Bootstrap) *UpstreamResolver {
	upstreamClient := createUpstreamClient(cfg)

	r := &UpstreamResolver{
		typed:        withType(upstreamResolverType),
		configurable: withConfig(cfg),

		upstreamClient: upstreamClient,
		bootstrap:      bootstrap,

		reason: fmt.Sprintf("RESOLVED (%s)", cfg),
	}

	// the resolver's loggers name its upstream
	r.logFields[logFieldUpstream] = cfg.String()

	return r
}

func (r UpstreamResolver) String() string {
	return fmt.Sprintf("%s '%s'", r.Type(), r.cfg)
}

func (r UpstreamResolver) Upstream() config.Upstream {
	return r.cfg.Upstream
}

// testResolve sends a test query to verify the upstream is reachable and working
func (r *UpstreamResolver) testResolve(ctx context.Context) error {
	// example.com MUST always resolve. See SUDN resolver
	request := newRequest(exampleDomain, dns.Type(dns.TypeA))

	// Of the failure replies only SERVFAIL and an RCODE above 15 fail the test: a server for a
	// local zone answers REFUSED for the test's name, which says nothing of the server
	// (RFC 1035 §4.1.1).
	response, err := r.Resolve(ctx, request)
	if err == nil && (response.Res.Rcode == dns.RcodeServerFailure || response.Res.Rcode > maxHeaderRcode) {
		err = failureError(response.Res.Rcode)
	}

	if err != nil {
		return fmt.Errorf("test query to example.com failed: %w", err)
	}

	return nil
}

// Resolve calls external resolver
func (r *UpstreamResolver) Resolve(ctx context.Context, request *model.Request) (response *model.Response, err error) {
	ctx, logger := r.log(ctx)

	ips, err := r.bootstrap.UpstreamIPs(ctx, r)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve upstream IPs for %s: %w", r.cfg.String(), err)
	}

	resp, err := r.ask(ctx, logger, ips, request, request.Req)

	// RFC 7871 §7.1.3: "If the Forwarding Resolver receives a REFUSED response when it sends a
	// query that includes a non-zero ADDRESS, it MUST retry with no ADDRESS."
	if subnet := refusedSubnet(request.Req, resp); err == nil && subnet != nil {
		logger.WithField(logFieldUpstream, r.cfg.String()).Debug("client subnet refused, asking again with no address")

		// "no ADDRESS set, i.e., SOURCE PREFIX-LENGTH is set to 0" (§7.1.2): sentTo makes that option
		again := util.CopyMsg(request.Req)
		util.GetEdns0Option[*dns.EDNS0_SUBNET](again).SourceNetmask = 0

		resp, err = r.ask(ctx, logger, ips, request, again)
		if err == nil {
			forSubnetAlone(resp, subnet)
		}
	}

	if err != nil {
		return nil, fmt.Errorf("all %d attempts to resolve via upstream %s failed: %w", retryAttempts, r.cfg.String(), err)
	}

	// An upstream's failure reply is a response, on every transport: no error holds a reply. It
	// is built for the query that was asked (see failureFor).
	if util.IsFailureRcode(resp.Rcode) {
		resp = failureFor(request.Req, resp)
	}

	// An answer of a proxy-enabled upstream is made for the client named in the header of the
	// connection that carried its query, and for no other: say so, so no shared cache keeps it
	// (see model.Response.PerClient). Only the plain-DNS client can be proxy-enabled — the
	// config refuses the parameter on an encrypted upstream, where one connection carries many
	// clients and no single header can describe them.
	var perClient bool
	if c, ok := r.upstreamClient.(*dnsUpstreamClient); ok {
		perClient = c.perClient()
	}

	return &model.Response{Res: attributed(resp), Reason: r.reason, PerClient: perClient}, nil
}

// ask sends query, the query of request or one in its place, to the upstream, at the next of its
// addresses if one gives no reply in time, and returns the reply to it
func (r *UpstreamResolver) ask(
	ctx context.Context, logger *logrus.Entry, ips *IPSet, request *model.Request, query *dns.Msg,
) (resp *dns.Msg, err error) {
	var ip net.IP

	err = retry.New(
		retry.Context(ctx),
		retry.Attempts(retryAttempts),
		retry.DelayType(retry.FixedDelay),
		retry.Delay(1*time.Millisecond),
		retry.LastErrorOnly(true),
		retry.RetryIf(isTimeout),
		retry.OnRetry(func(n uint, err error) {
			r.logRetry(logger, request, ip, n, err)
			ips.Next()
		}),
	).Do(
		func() error {
			ip = ips.Current()
			upstreamURL := r.upstreamClient.fmtURL(ip, r.cfg.Port, r.cfg.Path)

			ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout.ToDuration())
			defer cancel()

			sent := sentTo(query, ip) // its ECS option may depend on the transport
			response, rtt, err := r.exchange(ctx, sent, upstreamURL, request)
			if err != nil {
				return fmt.Errorf("can't resolve request via upstream server %s (%s): %w", r.cfg, upstreamURL, err)
			}

			// Where a reply is compared with its query, whatever transport it came over. Over DoH
			// and DoQ its ID is compared before that, when it is unpacked (unpackReplyWithID0).
			// Asking again would not help, so neither is a timeout for the retry above.
			if !isReplyTo(sent, response) {
				return fmt.Errorf("upstream server %s (%s) sent a message that is not the reply to the query",
					r.cfg, upstreamURL)
			}

			resp = takenFor(sent, response)
			r.logResponse(logger, request, response, ip, rtt)

			return nil
		},
	)

	return resp, err
}

// exchange sends msg to the upstream at upstreamURL, padded if the transport is encrypted. What
// came for it is returned as it came: isReplyTo is asked of that, before takenFor takes a record out.
// The request travels along: a proxy-enabled upstream names its client in the header.
func (r *UpstreamResolver) exchange(
	ctx context.Context, msg *dns.Msg, upstreamURL string, request *model.Request,
) (*dns.Msg, time.Duration, error) {
	query := msg
	if r.cfg.Net != config.NetProtocolTcpUdp {
		query = paddedQuery(msg, r.cfg.Net != config.NetProtocolTcpTls)
	}

	return r.upstreamClient.callExternal(ctx, query, upstreamURL, request)
}

func (r *UpstreamResolver) logRetry(
	logger *logrus.Entry, request *model.Request, ip net.IP, n uint, err error,
) {
	logger.WithFields(logrus.Fields{
		logFieldUpstream: r.cfg.String(),
		"upstream_ip":    ip.String(),
		"question":       util.QuestionToString(request.Req.Question),
		"attempt":        fmt.Sprintf("%d/%d", n+1, retryAttempts),
	}).Debugf("%s, retrying...", err)
}

func (r *UpstreamResolver) logResponse(
	logger *logrus.Entry, request *model.Request, resp *dns.Msg, ip net.IP, rtt time.Duration,
) {
	// runs on every successful upstream response (every cache miss); skip building the
	// (expensive) answer string / field map entirely when Debug isn't enabled.
	if !isDebugEnabled(logger) {
		return
	}

	logger.WithFields(logrus.Fields{
		logFieldAnswer:     util.Obfuscate(util.AnswerToString(resp.Answer)),
		"return_code":      dns.RcodeToString[resp.Rcode],
		logFieldUpstream:   r.cfg.String(),
		"upstream_ip":      ip.String(),
		logFieldProtocol:   request.Protocol,
		"net":              r.cfg.Net,
		"response_time_ms": rtt.Milliseconds(),
	}).Debugf("received response from upstream")
}

func isTimeout(err error) bool {
	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}
