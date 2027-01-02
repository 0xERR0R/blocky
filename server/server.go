package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/metrics"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/redis"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/server/freebind"

	"github.com/0xERR0R/blocky/util"
	"github.com/google/uuid"
	"github.com/hashicorp/go-multierror"
	goredis "github.com/redis/go-redis/v9"

	"github.com/go-chi/chi/v5"
	"github.com/miekg/dns"
	"github.com/pires/go-proxyproto"
	"github.com/quic-go/quic-go"
	"github.com/sirupsen/logrus"
)

const (
	maxUDPBufferSize = 65535
	caExpiryYears    = 10
	certExpiryYears  = 5

	networkUDP    = "udp"
	networkTCP    = "tcp"
	networkTCPTLS = "tcp-tls"
)

// Server controls the endpoints for DNS and HTTP
type Server struct {
	dnsServers    []*dns.Server
	queryResolver resolver.ChainedResolver
	cfg           *config.Config

	servers          map[net.Listener]*httpServer
	http3Server      *http3Server     // nil when disabled
	http3PacketConns []net.PacketConn // one per address in ports.https
	closers          []io.Closer
	redisCancel      context.CancelFunc

	// shutdowners are the resolvers holding work in memory, like the query log;
	// Stop lets them finish it once the DNS listeners have stopped.
	shutdowners []resolver.Shutdowner

	// lifecycleMu serializes readiness with shutdown and protects dnsStartCancels.
	lifecycleMu    sync.Mutex
	startupPending int // DNS listeners plus completion of the first Start loop
	stopped        bool

	// dnsStartCancels holds the cancel funcs of every DNS startup context
	// created by Start; Stop cancels all of them to abort bind retries and
	// stop the serve loops. A slice (rather than a single func) is kept so a
	// second Start does not orphan the first one's context.
	dnsStartCancels []context.CancelFunc

	// Start must return before Stop waits for the DNS serve goroutines.
	dnsServeWG sync.WaitGroup
}

func logger() *logrus.Entry {
	return log.PrefixedLog("server")
}

func tlsCipherSuites() []uint16 {
	tlsCipherSuites := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	}

	return tlsCipherSuites
}

type NewServerFunc func(address string) (*dns.Server, error)

func retrieveCertificate(cfg *config.Config) (cert tls.Certificate, err error) {
	if cfg.CertFile == "" && cfg.KeyFile == "" {
		cert, err = util.TLSGenerateSelfSignedCert([]string{"blocky.invalid", "*"})
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("unable to generate self-signed certificate: %w", err)
		}

		log.Log().Info("using self-signed certificate")
	} else {
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("can't load certificate files: %w", err)
		}
	}

	return cert, nil
}

func newTLSConfig(cfg *config.Config) (*tls.Config, error) {
	var cert tls.Certificate

	cert, err := retrieveCertificate(cfg)
	if err != nil {
		return nil, fmt.Errorf("can't retrieve cert: %w", err)
	}

	// #nosec G402 // See TLSVersion.validate
	res := &tls.Config{
		MinVersion:   uint16(cfg.MinTLSServeVer), //nolint:gosec // TLS version constants fit safely in uint16
		CipherSuites: tlsCipherSuites(),
		Certificates: []tls.Certificate{cert},
	}

	return res, nil
}

// NewServer creates new server instance with passed config
//
//nolint:funlen
func NewServer(ctx context.Context, cfg *config.Config) (server *Server, err error) {
	var tlsCfg *tls.Config

	if len(cfg.Ports.HTTPS) > 0 || len(cfg.Ports.TLS) > 0 {
		tlsCfg, err = newTLSConfig(cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create TLS configuration: %w", err)
		}
	}

	if cfg.Ports.FreeBind && !freebind.Supported {
		logger().Warn("ports.freeBind: true is only supported on Linux; " +
			"ignoring on this platform (binding normally)")
	}

	dnsServers, err := createServers(ctx, cfg, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("server creation failed: %w", err)
	}

	httpListeners, httpsListeners, http3PacketConns, err := createHTTPListeners(ctx, cfg, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP/HTTPS listeners: %w", err)
	}

	metrics.RegisterEventListeners()

	bootstrap, err := resolver.NewBootstrap(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create bootstrap resolver: %w", err)
	}

	var (
		redisConn      *goredis.Client
		redisConnected bool
		redisCancel    context.CancelFunc
		redisClosers   []io.Closer
	)

	redisCtx := ctx
	if cfg.Redis.IsEnabled() {
		redisCtx, redisCancel = context.WithCancel(ctx)
		defer func() {
			if err != nil {
				redisCancel()
				closeAll(redisClosers)
			}
		}()

		redisConn, redisConnected, err = createRedisClient(redisCtx, &cfg.Redis)
		if err != nil {
			return nil, err
		}

		redisClosers = append(redisClosers, redisConn)
	}

	addRedisCloser := func(c io.Closer) { redisClosers = append([]io.Closer{c}, redisClosers...) }

	redisResult, err := createRedisCacheDecorator(redisCtx, redisConn, cfg.Redis.Required, redisConnected, addRedisCloser)
	if err != nil {
		return nil, err
	}

	if redisResult.bridge != nil {
		addRedisCloser(redisResult.bridge)
	}

	queryResolver, queryError := createQueryResolver(ctx, cfg, bootstrap, redisResult.decorator)
	if queryError != nil {
		return nil, queryError
	}

	var shutdowners []resolver.Shutdowner

	resolver.ForEach(queryResolver, func(res resolver.Resolver) {
		if sd, ok := res.(resolver.Shutdowner); ok {
			shutdowners = append(shutdowners, sd)
		}
	})

	server = &Server{
		dnsServers:       dnsServers,
		queryResolver:    queryResolver,
		cfg:              cfg,
		servers:          make(map[net.Listener]*httpServer),
		http3PacketConns: http3PacketConns,
		redisCancel:      redisCancel,
		closers:          redisClosers,
		shutdowners:      shutdowners,
	}

	server.printConfiguration()

	server.registerDNSHandlers(ctx)

	openAPIImpl, err := server.createOpenAPIInterfaceImpl()
	if err != nil {
		return nil, fmt.Errorf("failed to create OpenAPI interface implementation: %w", err)
	}

	httpRouter := createHTTPRouter(cfg, openAPIImpl)
	server.registerDoHEndpoints(httpRouter, cfg)

	if len(http3PacketConns) > 0 {
		server.http3Server = newHTTP3Server(httpRouter, newH3TLSConfig(tlsCfg))
	}

	if len(cfg.Ports.HTTP) != 0 {
		srv := newHTTPServer("http", httpRouter, cfg)

		for _, l := range httpListeners {
			server.servers[l] = srv
		}
	}

	if len(cfg.Ports.HTTPS) != 0 {
		var httpsHandler http.Handler = httpRouter
		if server.http3Server != nil {
			httpsHandler = newAltSvcMiddleware(server.http3Server)(httpRouter)
		}

		srv := newHTTPServer("https", httpsHandler, cfg)

		for _, l := range httpsListeners {
			server.servers[l] = srv
		}
	}

	return server, err
}

func createServers(ctx context.Context, cfg *config.Config, tlsCfg *tls.Config) ([]*dns.Server, error) {
	var dnsServers []*dns.Server

	var err *multierror.Error

	freeBind := cfg.Ports.FreeBind

	addServers := func(newServer NewServerFunc, addresses config.ListenConfig) error {
		for _, address := range addresses {
			server, err := newServer(address)
			if err != nil {
				return err
			}

			dnsServers = append(dnsServers, server)
		}

		return nil
	}

	err = multierror.Append(err,
		addServers(func(address string) (*dns.Server, error) {
			return createUDPServer(ctx, address, listenerOptions{freeBind: freeBind})
		}, cfg.Ports.DNS),
		addServers(func(address string) (*dns.Server, error) {
			return createTCPServer(ctx, address, listenerOptions{
				freeBind:      freeBind,
				proxyProtocol: cfg.Ports.ProxyProtocol.Has(config.ProxyProtocolTypeDns),
			})
		}, cfg.Ports.DNS),
		addServers(func(address string) (*dns.Server, error) {
			return createTLSServer(ctx, address, tlsCfg, listenerOptions{
				freeBind:      freeBind,
				proxyProtocol: cfg.Ports.ProxyProtocol.Has(config.ProxyProtocolTypeTls),
			})
		}, cfg.Ports.TLS))

	if multiErr := err.ErrorOrNil(); multiErr != nil {
		return nil, fmt.Errorf("failed to create DNS servers: %w", multiErr)
	}

	return dnsServers, nil
}

func createHTTPListeners(
	ctx context.Context, cfg *config.Config, tlsCfg *tls.Config,
) (httpListeners, httpsListeners []net.Listener, http3PacketConns []net.PacketConn, err error) {
	httpListeners, err = newTCPListeners(ctx, "http", cfg.Ports.HTTP,
		cfg.Ports.ProxyProtocol.Has(config.ProxyProtocolTypeHttp))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create HTTP listeners: %w", err)
	}

	httpsListeners, err = newTLSListeners(ctx, "https", cfg.Ports.HTTPS, tlsCfg,
		cfg.Ports.ProxyProtocol.Has(config.ProxyProtocolTypeHttps))
	if err != nil {
		closeAll(httpListeners)

		return nil, nil, nil, fmt.Errorf("failed to create HTTPS listeners: %w", err)
	}

	if cfg.HTTP3.IsEnabled() {
		switch {
		case len(cfg.Ports.HTTPS) == 0:
			logger().Warn("http3.enable is true but ports.https is empty; HTTP/3 disabled")
		case cfg.Ports.ProxyProtocol.Has(config.ProxyProtocolTypeHttps):
			logger().Warn("http3.enable is true but ports.proxyProtocol includes 'https'; " +
				"HTTP/3 cannot carry PROXY protocol headers and is disabled to keep the client IP consistent")
		default:
			http3PacketConns, err = newUDPPacketConns(ctx, cfg.Ports.HTTPS)
			if err != nil {
				closeAll(httpListeners)
				closeAll(httpsListeners)

				return nil, nil, nil, fmt.Errorf("failed to create HTTP/3 UDP listeners: %w", err)
			}
		}
	}

	return httpListeners, httpsListeners, http3PacketConns, nil
}

func closeAll[T io.Closer](closers []T) {
	for _, c := range closers {
		_ = c.Close()
	}
}

func newTCPListeners(
	ctx context.Context, proto string, addresses config.ListenConfig, proxyProtocol bool,
) ([]net.Listener, error) {
	listeners := make([]net.Listener, 0, len(addresses))

	for _, address := range addresses {
		listener, err := listenTCPRetry(ctx, address)
		if err != nil {
			return nil, fmt.Errorf("start %s listener on %s failed: %w", proto, address, err)
		}

		listener = newProxyProtocolListener(listener, proxyProtocol)

		listeners = append(listeners, listener)
	}

	return listeners, nil
}

func newTLSListeners(
	ctx context.Context, proto string, addresses config.ListenConfig, tlsCfg *tls.Config, proxyProtocol bool,
) ([]net.Listener, error) {
	listeners, err := newTCPListeners(ctx, proto, addresses, proxyProtocol)
	if err != nil {
		return nil, fmt.Errorf("failed to create TCP listeners for TLS: %w", err)
	}

	for i, inner := range listeners {
		listeners[i] = tls.NewListener(inner, tlsCfg)
	}

	return listeners, nil
}

func newProxyProtocolListener(listener net.Listener, enabled bool) net.Listener {
	if !enabled {
		return listener
	}

	return &proxyproto.Listener{
		Listener: listener,
		ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			return proxyproto.REQUIRE, nil
		},
	}
}

// listenerOptions bundles the socket-level options applied when a DNS listener is pre-created
// before miekg/dns starts serving (freebind socket option, PROXY protocol wrapping).
type listenerOptions struct {
	freeBind      bool
	proxyProtocol bool
}

func createDNSServer(ctx context.Context, network, address string, tlsCfg *tls.Config, opts listenerOptions,
) (*dns.Server, error) {
	srv := &dns.Server{
		Addr:          address,
		Net:           network,
		MsgAcceptFunc: acceptQuery,
		NotifyStartedFunc: func() {
			logger().Infof("%s server is up and running on address %s", strings.ToUpper(network), address)
		},
	}

	if network == networkUDP {
		srv.UDPSize = maxUDPBufferSize
		srv.MsgAcceptFunc = acceptUDPQuery
	}

	if tlsCfg != nil {
		srv.TLSConfig = tlsCfg
	}

	// When freeBind is enabled (and supported), pre-create the listener with the IP_FREEBIND socket
	// option and hand it to the server, which is then started via ActivateAndServe (see Server.Start).
	if (opts.freeBind && freebind.Supported) || (opts.proxyProtocol && network != networkUDP) {
		if err := attachListener(ctx, srv, network, address, tlsCfg, listenerOptions{
			freeBind:      opts.freeBind && freebind.Supported,
			proxyProtocol: opts.proxyProtocol,
		}); err != nil {
			return nil, err
		}
	}

	return srv, nil
}

// attachListener creates a listener/packet connection for DNS servers that need custom socket handling
// before miekg/dns starts serving, such as freebind or PROXY protocol wrapping.
func attachListener(ctx context.Context, srv *dns.Server, network, address string,
	tlsCfg *tls.Config, opts listenerOptions,
) error {
	lc := net.ListenConfig{}
	if opts.freeBind {
		lc.Control = freebind.Control
	}

	switch network {
	case networkUDP:
		pc, err := lc.ListenPacket(ctx, networkUDP, address)
		if err != nil {
			return fmt.Errorf("freebind udp listener on %s failed: %w", address, err)
		}

		srv.PacketConn = pc
	case networkTCP:
		l, err := lc.Listen(ctx, networkTCP, address)
		if err != nil {
			return fmt.Errorf("tcp listener on %s failed: %w", address, err)
		}

		l = newProxyProtocolListener(l, opts.proxyProtocol)
		srv.Listener = l
	case networkTCPTLS:
		l, err := lc.Listen(ctx, networkTCP, address)
		if err != nil {
			return fmt.Errorf("tcp-tls listener on %s failed: %w", address, err)
		}

		l = newProxyProtocolListener(l, opts.proxyProtocol)
		srv.Listener = tls.NewListener(l, tlsCfg)
	default:
		return fmt.Errorf("unsupported DNS listener network %q", network)
	}

	return nil
}

// queryStackSize is the call frame the goroutine of a UDP query makes room for, see
// util.GrowStack. The runtime doubles the 2 KiB stack the goroutine starts with until
// the frame fits, which gives it 16 KiB: enough to answer a query without growing the
// stack again.
const queryStackSize = 8 << 10

// acceptUDPQuery is the first code that runs on the goroutine of a UDP query, before the
// query is unpacked.
//
// Each UDP query gets a new goroutine. Without growing its stack here, the runtime
// doubles it up to three times per query: to unpack the query, inside the resolver
// chain, and when the query is sent to an upstream. The goroutine of a packet the
// server ignores or rejects keeps its stack.
func acceptUDPQuery(dh dns.Header) dns.MsgAcceptAction {
	action := acceptQuery(dh)
	if action == dns.MsgAccept {
		util.GrowStack[[queryStackSize]byte]()
	}

	return action
}

// acceptQuery is what a DNS listener lets through: what the DNS library's default does, and a
// message without a question, which the resolver chain refuses below the rate limiter. No more:
// the library's FORMERR for what it cannot unpack has every question that it read, at any length.
func acceptQuery(dh dns.Header) dns.MsgAcceptAction {
	if dh.Qdcount == 0 {
		// judged by the rest of its header, as the default judges a message with its question
		dh.Qdcount = 1
	}

	return dns.DefaultMsgAcceptFunc(dh)
}

func createTLSServer(ctx context.Context, address string, tlsCfg *tls.Config, opts listenerOptions,
) (*dns.Server, error) {
	return createDNSServer(ctx, networkTCPTLS, address, tlsCfg, opts)
}

func createTCPServer(ctx context.Context, address string, opts listenerOptions) (*dns.Server, error) {
	return createDNSServer(ctx, networkTCP, address, nil, opts)
}

func createUDPServer(ctx context.Context, address string, opts listenerOptions) (*dns.Server, error) {
	return createDNSServer(ctx, networkUDP, address, nil, opts)
}

// createRedisClient keeps an optional client whose startup Ping failed so it can reconnect.
func createRedisClient(ctx context.Context, cfg *config.Redis) (client *goredis.Client, connected bool, err error) {
	client, err = redis.New(ctx, cfg)
	if err == nil {
		return client, true, nil
	}

	if cfg.Required {
		if client != nil {
			_ = client.Close()
		}

		return nil, false, fmt.Errorf("failed to create required Redis client: %w", err)
	}

	logger().WithError(err).Warn("Redis is optional and unavailable; continuing with reconnection enabled")

	return client, false, nil
}

type redisBridgeResult struct {
	decorator resolver.CacheDecorator
	bridge    *redis.EventBusBridge
}

func createRedisCacheDecorator(
	ctx context.Context, redisConn *goredis.Client, required, connected bool, addCloser func(io.Closer),
) (*redisBridgeResult, error) {
	if redisConn == nil {
		return &redisBridgeResult{}, nil
	}

	bridge, err := redis.NewEventBusBridgeWithOptions(ctx, redisConn, redis.EventBusBridgeOptions{
		BackgroundConnect: !required,
	})
	if err != nil {
		if required {
			return nil, fmt.Errorf("failed to create required Redis event bridge: %w", err)
		}

		logger().Warn("failed to create Redis event bridge: ", err)
	}

	decorator := func(inner cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
		redisCache, err := cache.NewRedisExpiringByteCache(ctx, inner, redisConn, cache.RedisOptions[[]byte]{
			Prefix:          "blocky:cache:",
			Channel:         "blocky_cache_sync",
			SkipInitialLoad: !connected,
		})
		if err != nil {
			return nil, err
		}

		addCloser(redisCache)

		return redisCache, nil
	}

	return &redisBridgeResult{decorator: decorator, bridge: bridge}, nil
}

//nolint:funlen // one resolver after the other, and their chain
func createQueryResolver(
	ctx context.Context,
	cfg *config.Config,
	bootstrap *resolver.Bootstrap,
	cacheDecorator resolver.CacheDecorator,
) (resolver.ChainedResolver, error) {
	upstreamTree, utErr := resolver.NewUpstreamTreeResolver(ctx, cfg.Upstreams, bootstrap)
	blocking, blErr := resolver.NewBlockingResolver(ctx, cfg.Blocking, bootstrap)
	queryLogging, qlErr := resolver.NewQueryLoggingResolver(ctx, cfg.QueryLog)
	condUpstream, cuErr := resolver.NewConditionalUpstreamResolver(ctx, cfg.Conditional, cfg.Upstreams, bootstrap)
	customDNS := resolver.NewCustomDNSResolver(cfg.CustomDNS)
	hostsFile, hfErr := resolver.NewHostsFileResolver(ctx, cfg.HostsFile, bootstrap)
	// client name resolution consults local reverse sources (custom DNS, hosts file) before the rDNS upstream
	clientNames, cnErr := resolver.NewClientNamesResolver(
		ctx, cfg.ClientLookup, cfg.Upstreams, bootstrap, customDNS, hostsFile,
	)
	decorator := cacheDecorator
	if !cfg.Caching.IsEnabled() {
		decorator = nil
	}

	// One cache of resolution failures: the DNSSEC resolver keeps validation failures in it, the
	// resolver above the upstreams their failures, and the cache of answers empties it with itself.
	failures := resolver.NewFailureCache(cfg.Caching, cfg.ECS)

	// cfg.DNSSEC gates the DO bit on prefetch reloads (they bypass the DNSSEC
	// resolver above the cache).
	cachingResolver, crErr := resolver.NewCachingResolver(
		ctx, cfg.Caching, cfg.DNSSEC, cfg.ECS, cfg.Upstreams, upstreamTree, failures, decorator,
	)
	// Pass upstreamTree to DNSSEC resolver so it can query for DNSKEY/DS records
	dnssecResolver, dsErr := resolver.NewDNSSECResolver(ctx, cfg.DNSSEC, failures, upstreamTree)

	multiErr := multierror.Append(
		multierror.Prefix(utErr, "upstream tree resolver: "),
		multierror.Prefix(blErr, "blocking resolver: "),
		multierror.Prefix(qlErr, "query logging resolver: "),
		multierror.Prefix(cnErr, "client names resolver: "),
		multierror.Prefix(cuErr, "conditional upstream resolver: "),
		multierror.Prefix(hfErr, "hosts file resolver: "),
		multierror.Prefix(crErr, "caching resolver: "),
		multierror.Prefix(dsErr, "dnssec resolver: "),
	).ErrorOrNil()
	if multiErr != nil {
		return nil, fmt.Errorf("failed to create query resolver components: %w", multiErr)
	}

	r := resolver.Chain(
		// The health check name: without a rate limit for every query, with one for a probe alone,
		// a query to a DNS listener from this host or the allowlist. Unreal source addresses can
		// fill the limiter's bucket store, and a Blocky that serves must not fail its probe then.
		resolver.NewProbeResolver(cfg.RateLimit),
		resolver.NewStatsResolver(ctx, cfg.Statistics),
		// stays above the ECS and client-name lookups: its bucket key must remain the
		// connection's source IP. Keyed on the ECS address instead (ecs.useAsClient), the
		// key would be attacker-controlled, letting a client both evade its own bucket and
		// fill the bounded bucket store, which drops queries of every new client once full.
		// Dropped queries therefore carry no client name and are attributed to the client
		// IP in the statistics.
		resolver.NewRateLimitingResolver(ctx, cfg.RateLimit),
		// adopts the ECS subnet as the internal client IP (ecs.useAsClient) before the
		// client-name lookup, blocking and the cache consume the client identity, so the
		// ECS client is used for those features and is preserved across cache hits
		resolver.NewECSClientResolver(cfg.ECS),
		// above filtering and fqdnOnly, which answer a query on their own: a lookup below
		// them would leave request.ClientNames empty for every query they short-circuit,
		// and the statistics would attribute those to the raw client IP while the same
		// client's other queries are attributed to its name
		clientNames,
		// with filtering and fqdnOnly, which answer on their own as it does: a refusal takes a
		// token of the rate limit and is recorded under the client's name. No resolver below
		// it gets a query without its one question.
		resolver.NewQueryCheckResolver(),
		// with a rate limit, the health check name for every query that is no probe: counted and
		// limited like any query
		resolver.NewHealthCheckResolver(),
		resolver.NewFilteringResolver(cfg.Filtering),
		resolver.NewFQDNOnlyResolver(cfg.FQDNOnly),
		resolver.NewEDEResolver(cfg.EDE),
		queryLogging,
		resolver.NewMetricsResolver(cfg.Prometheus),
		customDNS,
		hostsFile,
		// above blocking and the cache: it inspects only RESOLVED/CACHED answers
		// (conditional/custom DNS/hosts file/SUDN/blocked answers are recognized
		// by response type and pass through; the cache stores only
		// upstream-derived answers, so CACHED implies upstream origin), cached
		// answers — incl. entries synced via redis — are re-inspected on every
		// hit, and blocking's internal FQDN client-identifier lookups enter the
		// chain below it
		resolver.NewRebindingProtectionResolver(cfg.RebindingProtection),
		blocking,
		// right above DNS64, which decides by the RCODE that the upstream answered with
		// (RFC 6147 §5.1.2): no resolver above gets one that is of the upstream's hop
		resolver.NewExtendedRcodeResolver(),
		// Validate the upstream AAAA and A inputs, including on cache hits, before synthesis.
		resolver.NewDNS64Resolver(cfg.DNS64),
		dnssecResolver,
		cachingResolver,
		resolver.NewECSResolver(cfg.ECS),
		// below the cache and the ECS resolver, above every resolver that asks an upstream: a kept
		// failure stands in for the query that would go out
		resolver.NewFailureCacheResolver(failures, upstreamTree),
		condUpstream,
		resolver.NewSpecialUseDomainNamesResolver(cfg.SUDN),
		upstreamTree,
	)

	condUpstream.ShareClientMapping(r)

	return r, nil
}

func (s *Server) registerDNSHandlers(ctx context.Context) {
	// No mux in between: it refuses a query without a question itself.
	for _, server := range s.dnsServers {
		// The transport is a static property of the listener: a server on "tcp-tls" only ever
		// sees DNS over TLS, one on "udp" only DNS over UDP. It is known here, at wiring time,
		// and passed to every request the server receives.
		protocol := requestProtocolFromNetwork(server.Net)

		server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
			s.OnRequest(ctx, w, m, protocol)
		})
	}
}

// requestProtocolFromNetwork maps the network of a dns.Server to the transport protocol of the
// queries it receives. The network is set when the server is constructed and is one of the
// networkUDP, networkTCP and networkTCPTLS constants; anything else falls back to UDP, the
// protocol a bare address resolves to.
func requestProtocolFromNetwork(network string) model.RequestProtocol {
	switch network {
	case networkTCP:
		return model.RequestProtocolTCP
	case networkTCPTLS:
		return model.RequestProtocolTLS
	default:
		return model.RequestProtocolUDP
	}
}

func (s *Server) printConfiguration() {
	logger().Info("current configuration:")

	if s.cfg.Redis.IsEnabled() {
		logger().Info("Redis:")
		log.WithIndent(logger(), "  ", s.cfg.Redis.LogConfig)
	}

	resolver.ForEach(s.queryResolver, func(res resolver.Resolver) {
		resolver.LogResolverConfig(res, logger())
	})

	logger().Info("listeners:")
	log.WithIndent(logger(), "  ", s.cfg.Ports.LogConfig)

	if s.cfg.EDNS.IsEnabled() {
		logger().Info("EDNS:")
		log.WithIndent(logger(), "  ", s.cfg.EDNS.LogConfig)
	}

	if len(s.http3PacketConns) > 0 {
		logger().Info("HTTP/3:")
		log.WithIndent(logger(), "  ", s.cfg.HTTP3.LogConfig)
	}

	logger().Info("runtime information:")

	// force garbage collector
	runtime.GC()
	debug.FreeOSMemory()

	logger().Infof("  numCPU =       %d", runtime.NumCPU())
	logger().Infof("  numGoroutine = %d", runtime.NumGoroutine())

	// gather memory stats
	var m runtime.MemStats

	runtime.ReadMemStats(&m)

	logger().Infof("  memory:")
	logger().Infof("    heap =     %10v MB", toMB(m.HeapAlloc))
	logger().Infof("    sys =      %10v MB", toMB(m.Sys))
	logger().Infof("    numGC =    %10v", m.NumGC)
}

func toMB(b uint64) uint64 {
	const bytesInKB = 1024

	return b / bytesInKB / bytesInKB
}

// trackStartup wraps each DNS callback before serving. A second Start must
// neither replace callbacks on running listeners nor count them again.
func (s *Server) trackStartup(ctx context.Context) {
	s.startupPending = len(s.dnsServers) + 1
	for _, srv := range s.dnsServers {
		notify := srv.NotifyStartedFunc
		srv.NotifyStartedFunc = sync.OnceFunc(func() {
			if notify != nil {
				notify()
			}

			s.startupStepDone(ctx)
		})
	}
}

func (s *Server) startupStepDone(ctx context.Context) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()

	s.startupPending--
	if s.startupPending == 0 && !s.stopped && ctx.Err() == nil {
		log.ServerStarted(ctx)
	}
}

// Start starts the server
func (s *Server) Start(ctx context.Context, errCh chan<- error) {
	// dnsCtx is cancelled by Stop to abort in-progress bind retries and stop
	// the DNS serve loops (see retryServe).
	dnsCtx, cancel := context.WithCancel(ctx)
	s.lifecycleMu.Lock()
	firstStart := len(s.dnsStartCancels) == 0 && !s.stopped
	if firstStart {
		s.trackStartup(dnsCtx)
	}

	s.dnsStartCancels = append(s.dnsStartCancels, cancel)
	s.lifecycleMu.Unlock()

	for _, srv := range s.dnsServers {
		s.dnsServeWG.Go(func() {
			if err := retryServe(dnsCtx, srv); err != nil && dnsCtx.Err() == nil {
				// The error send is cancellation-aware: if the channel has no
				// reader (or is full) while Stop cancels dnsCtx, we must not
				// block, otherwise the serve goroutine never finishes and
				// dnsServeWG.Wait() in Stop hangs past its deadline.
				select {
				case errCh <- fmt.Errorf("start %s listener failed: %w", srv.Net, err):
				case <-dnsCtx.Done():
				}
			}
		})
	}

	for listener, srv := range s.servers {
		go func() {
			logger().Infof("%s server is up and running on addr/port %s", srv, listener.Addr())

			err := srv.Serve(ctx, listener)
			if err != nil {
				errCh <- fmt.Errorf("%s on %s: %w", srv, listener.Addr(), err)
			}
		}()
	}

	if s.http3Server != nil {
		for _, pc := range s.http3PacketConns {
			go func() {
				logger().Infof("%s server is up and running on addr/port %s",
					s.http3Server, pc.LocalAddr())

				err := s.http3Server.inner.Serve(pc)
				if err != nil &&
					!errors.Is(err, quic.ErrServerClosed) &&
					!errors.Is(err, http.ErrServerClosed) &&
					!errors.Is(err, net.ErrClosed) {
					errCh <- fmt.Errorf("%s on %s: %w", s.http3Server, pc.LocalAddr(), err)
				}
			}()
		}
	}

	registerPrintConfigurationTrigger(ctx, s)

	// NewServer already bound the HTTP(S) and HTTP/3 sockets. Finishing
	// the launch loop is the only prerequisite for an HTTP-only server.
	if firstStart {
		s.startupStepDone(dnsCtx)
	}
}

// Stop stops the server
func (s *Server) Stop(ctx context.Context) error {
	s.lifecycleMu.Lock()
	if s.stopped {
		s.lifecycleMu.Unlock()

		// A repeated Stop is only an error when DNS servers were configured;
		// without them there is nothing left to double-stop (and the previous
		// implementation returned nil), so keep that behaviour for callers that
		// stop a server defensively.
		if len(s.dnsServers) > 0 {
			return errors.New("server already stopped")
		}

		return nil
	}

	s.stopped = true
	log.StoppingServer(ctx)

	// Cancel every DNS startup context first: a listener whose bind is still
	// being retried has no socket to close, and cancelling the context makes
	// the retry loop and the serve loop (see retryServe) stop promptly.
	for _, cancel := range s.dnsStartCancels {
		cancel()
	}
	s.dnsStartCancels = nil
	s.lifecycleMu.Unlock()

	// Shut down HTTP/3 in order: server first (drains in-flight
	// requests and unblocks the Serve goroutines), then UDP packet
	// conns. Closing the packet conns first would cause Serve to
	// return a non-sentinel error that would land in errCh as a
	// spurious "server start failed".
	if s.http3Server != nil {
		if err := s.http3Server.Close(); err != nil {
			logger().Warn("failed to close http3 server: ", err)
		}
	}

	for _, pc := range s.http3PacketConns {
		if err := pc.Close(); err != nil {
			logger().Warn("failed to close http3 packet conn: ", err)
		}
	}

	if s.redisCancel != nil {
		s.redisCancel()
	}

	for _, c := range s.closers {
		if err := c.Close(); err != nil {
			logger().Warn("failed to close resource: ", err)
		}
	}

	errs := []error{s.waitForDNSServe(ctx)}

	// After the DNS listeners, so the query log can write what they handed it.
	for _, sd := range s.shutdowners {
		errs = append(errs, sd.Shutdown(ctx))
	}

	return errors.Join(errs...)
}

// waitForDNSServe waits for the DNS serve goroutines to finish, bounded by the
// shutdown timeout carried by ctx. When the caller's context is already done there
// is no deadline left to enforce; the serve goroutines were already told
// to stop and are shutdown-safe, so wait for them to finish rather
// than failing immediately.
func (s *Server) waitForDNSServe(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.dnsServeWG.Wait()
		close(done)
	}()

	if ctx.Err() == nil {
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("stopping DNS listeners timed out: %w", ctx.Err())
		}
	}

	// The context is already done: there is no deadline left to enforce.
	<-done

	return nil
}

func extractClientIDFromHost(hostName string) string {
	const clientIDPrefix = "id-"
	if strings.HasPrefix(hostName, clientIDPrefix) && strings.Contains(hostName, ".") {
		return hostName[len(clientIDPrefix):strings.Index(hostName, ".")]
	}

	return ""
}

func newRequest(
	ctx context.Context,
	clientIP net.IP, clientID string,
	protocol model.RequestProtocol, request *dns.Msg,
) (context.Context, *model.Request) {
	// The chain may rename the question in place (see ConditionalUpstreamResolver),
	// the log entries of the request name what the client asked.
	questions := slices.Clone(request.Question)

	// Most requests log nothing, so the fields of their log entries are built when the
	// first one is logged.
	ctx = log.CtxWithLazyFields(ctx, func() logrus.Fields {
		return logrus.Fields{
			"req_id":    uuid.New().String(),
			"question":  util.QuestionToString(questions),
			"client_ip": clientIP,
		}
	})

	if log.IsLevelEnabled(ctx, logrus.TraceLevel) {
		log.FromCtx(ctx).WithFields(logrus.Fields{
			"client_request_id": request.Id,
			"client_id":         clientID,
			"protocol":          protocol,
		}).Trace("new incoming request")
	}

	req := model.Request{
		ClientIP:        clientIP,
		RequestClientID: clientID,
		Protocol:        protocol,
		Req:             request,
		RequestTS:       time.Now(),
	}

	return ctx, &req
}

func newRequestFromDNS(ctx context.Context, rw dns.ResponseWriter, msg *dns.Msg,
	protocol model.RequestProtocol,
) (context.Context, *model.Request) {
	var clientIP net.IP

	if rw != nil {
		clientIP = clientIPFromAddr(rw.RemoteAddr())
	}

	var clientID string
	if con, ok := rw.(dns.ConnectionStater); ok && con.ConnectionState() != nil {
		clientID = extractClientIDFromHost(con.ConnectionState().ServerName)
	}

	return newRequest(ctx, clientIP, clientID, protocol, msg)
}

func newRequestFromHTTP(
	ctx context.Context, req *http.Request, msg *dns.Msg, trusted ...*net.IPNet,
) (context.Context, *model.Request) {
	clientIP := util.HTTPClientIP(req, trusted...)
	protocol := httpProtocol(req)

	clientID := strings.ToValidUTF8(chi.URLParam(req, "clientID"), "")
	if clientID == "" {
		clientID = extractClientIDFromHost(req.Host)
	}

	return newHTTPRequest(ctx, clientIP, clientID, protocol, msg)
}

// newHTTPRequest returns the request of a query that came over HTTP: by DoH or the API.
func newHTTPRequest(
	ctx context.Context, clientIP net.IP, clientID string, protocol model.RequestProtocol, msg *dns.Msg,
) (context.Context, *model.Request) {
	ctx, request := newRequest(ctx, clientIP, clientID, protocol, msg)
	request.FromHTTP = true

	return ctx, request
}

// http3ProtoMajor is the ProtoMajor of requests served over HTTP/3 (RFC 9114).
const http3ProtoMajor = 3

// httpProtocol determines the transport a DoH request arrived on from the request itself.
// HTTP/3 connections are always TLS, so it is checked before req.TLS. A request that reaches
// blocky through a TLS-terminating reverse proxy reports HTTP: plaintext is what arrived.
func httpProtocol(req *http.Request) model.RequestProtocol {
	switch {
	case req.ProtoMajor == http3ProtoMajor:
		return model.RequestProtocolHTTP3
	case req.TLS != nil:
		return model.RequestProtocolHTTPS
	default:
		return model.RequestProtocolHTTP
	}
}

// OnRequest will be executed if a new DNS request is received. protocol is the transport the
// request arrived on, a static property of the listener that received it.
func (s *Server) OnRequest(ctx context.Context, w dns.ResponseWriter, msg *dns.Msg,
	protocol model.RequestProtocol,
) {
	ctx, request := newRequestFromDNS(ctx, w, msg, protocol)

	s.handleReq(ctx, request, w)
}

type msgWriter interface {
	WriteMsg(msg *dns.Msg) error
}

// handleReq writes the reply to request to w. It reports whether the rate limiter dropped the
// query: there is no reply then, which a transport that owes its client a response says itself.
func (s *Server) handleReq(ctx context.Context, request *model.Request, w msgWriter) (dropped bool) {
	// The resolver chain mutates request.Req in place, so capture what the client itself asked for
	// up front: every reply is formed for that, not for the mutated request.
	query := newClientQuery(request)

	// A client that pads its query gets a padded reply, over an encrypted transport only: an
	// implementation "MUST NOT use this option if the DNS transport is not encrypted" (RFC 7830 §6).
	if util.GetEdns0Option[*dns.EDNS0_PADDING](request.Req) != nil {
		query.padTo = paddedSize(w, request.Req)
	}

	response, err := s.resolveQuery(ctx, request, query)
	switch {
	case errors.Is(err, model.ErrRateLimited):
		return true
	case err != nil:
		log.FromCtx(ctx).Error("error on processing request:", err)

		err := w.WriteMsg(query.failureReply())
		util.LogOnError(ctx, "can't write message: ", err)
	default:
		err := w.WriteMsg(response.Res)
		if err != nil {
			// A writer packs the reply before it writes any of it. A reply that does not pack,
			// whatever error says so, was not written, and the client gets the server's SERVFAIL.
			// If it packs, the error is the transport's, and nothing more is sent.
			if _, packErr := response.Res.Pack(); packErr != nil {
				log.FromCtx(ctx).Error("can't pack the reply: ", packErr)

				err = w.WriteMsg(query.failureReply())
			}
		}

		util.LogOnError(ctx, "can't write message: ", err)
	}

	return false
}

// paddedSize returns the most that the padded reply to query may be long over w (see
// util.Edns0PaddingLimit): over DNS over TLS, and over DNS over HTTPS whose TLS this server ends.
// It is 0 where the server does not know the transport to be encrypted.
func paddedSize(w msgWriter, query *dns.Msg) int {
	switch w := w.(type) {
	case httpMsgWriter:
		// what a proxy in front does with a request that came over plain HTTP is not known here
		if w.encrypted {
			return util.Edns0PaddingLimit(query, true)
		}
	case dns.ConnectionStater:
		if w.ConnectionState() != nil {
			return util.Edns0PaddingLimit(query, false)
		}
	}

	return 0
}

// resolve returns the response to request, formed for the query as the client sent it.
func (s *Server) resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	return s.resolveQuery(ctx, request, newClientQuery(request))
}

// resolveQuery returns the response to request, formed for query: request as it was before the
// resolver chain got it.
func (s *Server) resolveQuery(
	ctx context.Context, request *model.Request, query clientQuery,
) (response *model.Response, rerr error) {
	defer func() {
		if val := recover(); val != nil {
			rerr = fmt.Errorf("panic occurred: %v", val)
		}
	}()

	contextUpstreamTimeoutMultiplier := 100
	timeoutDuration := time.Duration(contextUpstreamTimeoutMultiplier) * s.cfg.Upstreams.Timeout.ToDuration()

	// most queries are answered before anything waits on their context
	ctx, cancel := util.WithLazyTimeout(ctx, timeoutDuration)

	defer cancel()

	// An OPT record is not forwarded (RFC 6891 §6.1.1): an option of the client's query goes on
	// to an upstream only if its RFC sends it on or edns.forwardOptions names it. Every query
	// that a resolver makes for the client is made from this one.
	util.KeepEdns0Options(request.Req, func(code uint16) bool {
		return s.leavesEdns0Option(code) || util.ForwardsEdns0QueryOption(code, query.qType)
	})

	// Every query goes to the resolver chain: the server answers none before it. An error means
	// that there is no reply: an upstream's failure reply is a response
	response, err := s.queryResolver.Resolve(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("query resolution failed: %w", err)
	}

	// a reply to another question is not passed on under the client's
	if !query.asked(response.Res) {
		return nil, fmt.Errorf("query resolution ended with a reply to another question: %s",
			util.QuestionToString(response.Res.Question))
	}

	// the client as the resolver chain took it, which the scope of a subnet option depends on
	query.client = resolver.ClientAddress(&s.cfg.ECS, query.subnet, request.ClientIP)

	// the same for an option of an upstream's reply on its way to the client
	util.KeepEdns0Options(response.Res, func(code uint16) bool {
		return s.leavesEdns0Option(code) || util.ForwardsEdns0ReplyOption(code)
	})

	query.normalizeResponse(response.Res)

	return response, nil
}

// leavesEdns0Option reports whether the option with the given code is not for the server to take
// off a message: one that edns.forwardOptions names, and the client subnet, which the ecs settings
// decide about in the resolver chain and which the reply gets anew (see clientQuery.setSubnet).
func (s *Server) leavesEdns0Option(code uint16) bool {
	return code == dns.EDNS0SUBNET || s.cfg.EDNS.Forwards(code)
}

// clientIPFromAddr extracts the client IP from the address a DNS request arrived on.
func clientIPFromAddr(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP
	case *net.TCPAddr:
		return a.IP
	}

	return nil
}
