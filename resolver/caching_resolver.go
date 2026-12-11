package resolver

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/evt"
	"github.com/0xERR0R/blocky/metrics"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	expirationcache "github.com/0xERR0R/expiration-cache"

	"github.com/0xERR0R/blocky/cache/prefetching"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/sirupsen/logrus"
)

const (
	defaultCachingCleanUpInterval = 5 * time.Second

	// cachedReason is the response reason used for cache hits.
	cachedReason = "CACHED"
)

// CacheDecorator optionally wraps the result cache (e.g., with Redis sync).
type CacheDecorator func(cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error)

//nolint:gochecknoglobals
var (
	cacheHits = promauto.With(metrics.Reg).NewCounter(
		prometheus.CounterOpts{
			Name: "blocky_cache_hits_total",
			Help: "Cache hit counter",
		},
	)
	cacheMisses = promauto.With(metrics.Reg).NewCounter(
		prometheus.CounterOpts{
			Name: "blocky_cache_misses_total",
			Help: "Cache miss counter",
		},
	)
)

// CachingResolver caches answers from dns queries with their TTL time,
// to avoid external resolver calls for recurrent queries
type CachingResolver struct {
	configurable[*config.Caching]
	NextResolver
	typed

	emitMetricEvents bool // disabled by Bootstrap

	// prefetchDO makes prefetch reloads request DNSSEC records (DO bit) so a
	// reload can't replace a signed entry with an unsigned one. Set from
	// dnssec.validate — unsigned caches shouldn't grow with RRSIGs.
	prefetchDO bool

	resultCache cache.ExpiringCache[[]byte]

	compiledExclusions []*regexp.Regexp
}

// NewCachingResolver creates a new resolver instance
func NewCachingResolver(ctx context.Context,
	cfg config.Caching,
	dnssecCfg config.DNSSEC,
	decorator CacheDecorator,
) (*CachingResolver, error) {
	return newCachingResolver(ctx, cfg, dnssecCfg, decorator, true)
}

func newCachingResolver(ctx context.Context,
	cfg config.Caching,
	dnssecCfg config.DNSSEC,
	decorator CacheDecorator,
	emitMetricEvents bool,
) (*CachingResolver, error) {
	c := &CachingResolver{
		configurable:     withConfig(&cfg),
		typed:            withType("caching"),
		emitMetricEvents: emitMetricEvents,
		prefetchDO:       dnssecCfg.Validate,
	}

	configureCaches(ctx, c, &cfg)
	err := configureExclusions(c, &cfg)

	if decorator != nil {
		decorated, err := decorator(c.resultCache)
		if err != nil {
			return nil, fmt.Errorf("failed to apply cache decorator: %w", err)
		}

		c.resultCache = decorated
	}

	return c, err
}

func configureCaches(ctx context.Context, c *CachingResolver, cfg *config.Caching) {
	options := expirationcache.Options{
		CleanupInterval: defaultCachingCleanUpInterval,
		MaxSize:         uint(cfg.MaxItemsCount),
		Shards:          cache.ShardCount(),
		OnCacheHitFn: func(key string) {
			cacheHits.Inc()
		},
		OnCacheMissFn: func(key string) {
			cacheMisses.Inc()
		},
		OnAfterPutFn: func(newSize int) {
			c.publishMetricsIfEnabled(evt.CachingResultCacheChanged, newSize)
		},
	}

	if cfg.Prefetching {
		prefetchingOptions := prefetching.PrefetchingOptions[[]byte]{
			Options:               options,
			PrefetchExpires:       time.Duration(cfg.PrefetchExpires),
			PrefetchThreshold:     cfg.PrefetchThreshold,
			PrefetchMaxItemsCount: cfg.PrefetchMaxItemsCount,
			ReloadFn:              c.reloadCacheEntry,
			OnPrefetchAfterPut: func(newSize int) {
				c.publishMetricsIfEnabled(evt.CachingDomainsToPrefetchCountChanged, newSize)
			},
			OnPrefetchEntryReloaded: func(key string) {
				c.publishMetricsIfEnabled(evt.CachingDomainPrefetched, key)
			},
			OnPrefetchCacheHit: func(key string) {
				c.publishMetricsIfEnabled(evt.CachingPrefetchCacheHit, key)
			},
		}

		c.resultCache = prefetching.NewPrefetchingCache(ctx, prefetchingOptions)
	} else {
		c.resultCache = expirationcache.NewCache[[]byte](ctx, options)
	}
}

func configureExclusions(c *CachingResolver, cfg *config.Caching) error {
	compiled := []*regexp.Regexp{}
	for _, expStr := range cfg.Exclude {
		if !strings.HasPrefix(expStr, "/") || !strings.HasSuffix(expStr, "/") {
			return fmt.Errorf("cache exclusion configuration '%s' fail because of missing slashes", expStr)
		}
		re, err := regexp.Compile(strings.TrimSpace(expStr[1 : len(expStr)-1]))
		if err != nil {
			return fmt.Errorf("cache exclusion configuration '%s' fail because '%s'", expStr, err.Error())
		}
		compiled = append(compiled, re)
	}
	c.compiledExclusions = compiled

	return nil
}

func (r *CachingResolver) reloadCacheEntry(ctx context.Context, cacheKey string) (*[]byte, time.Duration) {
	qType, domainName := util.ExtractCacheKey(cacheKey)
	ctx, logger := r.log(ctx)

	logger.Debugf("prefetching '%s' (%s)", util.Obfuscate(domainName), qType)

	req := newRequest(dns.Fqdn(domainName), qType)

	// Prefetch reloads bypass the resolvers above the cache, including the DNSSEC
	// resolver that sets DO on normal queries. When validation is enabled, request
	// DNSSEC records so a reload can't replace a signed entry with an unsigned one
	// (which would then fail re-validation as bogus on the next hit).
	if r.prefetchDO {
		req.Req.SetEdns0(ednsUDPSize, true)
	}

	response, err := r.next.Resolve(ctx, req)
	if err != nil {
		util.LogOnError(ctx, fmt.Sprintf("can't prefetch '%s' ", domainName), err)

		return nil, 0
	}

	// only refresh entries the normal put path would cache: upstream-derived,
	// successful, not truncated, without the CD flag and not for another question
	// (mirrors putInCache).
	if !isCacheableResponseType(response.RType) ||
		response.Res.Rcode != dns.RcodeSuccess || !isResponseCacheable(req.Req, response.Res) {
		return nil, 0
	}

	// clamp the record TTLs before packing so the stored (and Redis-synced) bytes
	// carry the same TTLs the normal put path produces.
	msg := response.Res.Copy()
	ttl := r.prepareCacheTTLs(msg)
	if ttl <= 0 && hasCacheSignatures(msg) {
		return nil, 0
	}

	packed, err := packForCache(ctx, msg)
	if err != nil {
		return nil, 0
	}

	return &packed, ttl
}

// LogConfig implements `config.Configurable`.
func (r *CachingResolver) LogConfig(logger *logrus.Entry) {
	r.cfg.LogConfig(logger)

	logger.Infof("cache entries = %d", r.resultCache.TotalCount())
}

// Resolve checks if the current query should use the cache and if the result is already in
// the cache and returns it or delegates to the next resolver
func (r *CachingResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	ctx, logger := r.log(ctx)
	if len(request.Req.Question) != 1 {
		msg := new(dns.Msg).SetRcode(request.Req, dns.RcodeFormatError)

		return &model.Response{Res: msg, RType: model.ResponseTypeCUSTOMDNS, Reason: "invalid question count"}, nil
	}

	if !r.IsEnabled() || !r.isRequestCacheable(request) {
		logger.Debug("skip cache")

		return r.next.Resolve(ctx, request)
	}

	question := request.Req.Question[0]
	domain := util.ExtractDomain(question)
	cacheKey := util.GenerateCacheKey(dns.Type(question.Qtype), domain)

	// only debug lines are logged with the domain, which is not free to obfuscate
	if isDebugEnabled(logger) {
		logger = logger.WithField(logFieldDomain, util.Obfuscate(domain))
	}

	var (
		val *dns.Msg
		ttl time.Duration
	)

	// A request that is asked again is not answered with the response that is held for it,
	// which is the one that failed: that of the next resolver takes its place if it can be held
	if !request.AskedAgain {
		val, ttl = r.getFromCache(logger, domain, cacheKey)
	}

	if val != nil {
		logger.Debug("domain is cached")

		val.SetRcode(request.Req, val.Rcode)

		// Adjust TTL
		r.setTTLInCachedResponse(val, ttl)

		if val.Rcode == dns.RcodeSuccess {
			return &model.Response{Res: val, RType: model.ResponseTypeCACHED, Reason: cachedReason}, nil
		}

		return &model.Response{Res: val, RType: model.ResponseTypeCACHED, Reason: "CACHED NEGATIVE"}, nil
	}

	if isTraceEnabled(logger) {
		logger.WithField("next_resolver", Name(r.next)).Trace("not in cache: go to next resolver")
	}

	response, err := r.next.Resolve(ctx, request)
	if err != nil {
		return nil, err
	}
	// The next resolver may return the same response to concurrent callers.
	owned := *response
	owned.Res = response.Res.Copy()
	response = &owned
	cacheTTL := r.prepareCacheTTLs(response.Res)
	r.putInCache(ctx, cacheKey, request, response, cacheTTL)

	return response, nil
}

func (r *CachingResolver) getFromCache(logger *logrus.Entry, domain, key string) (*dns.Msg, time.Duration) {
	val, ttl := r.resultCache.Get(key)
	if val == nil || ttl <= 0 {
		return nil, 0
	}

	res := new(dns.Msg)

	err := res.Unpack(*val)
	if err != nil {
		logger.WithField(logFieldDomain, util.Obfuscate(domain)).
			Error("can't unpack cached entry. Cache malformed?", err)

		return nil, 0
	}

	return res, ttl
}

// setTTLInCachedResponse ages all records of a cached message by the time the entry has
// already spent in the cache, so that every section counts down instead of repeating the
// TTLs the upstream sent. `ttl` is the entry's remaining lifetime.
func (r *CachingResolver) setTTLInCachedResponse(resp *dns.Msg, ttl time.Duration) {
	baseTTL := boundedTTL(int64(r.cacheLifetime(resp, hasCacheSignatures(resp)) / time.Second))

	var elapsed uint32
	if remaining := boundedTTL(int64(ttl / time.Second)); baseTTL > remaining {
		elapsed = baseTTL - remaining
	}

	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			// An OPT record's TTL field carries flags and the extended rcode, not a lifetime.
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}

			rr.Header().Ttl = max(rr.Header().Ttl, elapsed) - elapsed
		}
	}
}

// isRequestCacheable returns true if the request should be cached
func (r *CachingResolver) isRequestCacheable(request *model.Request) bool {
	// An entry is keyed by name and type only, so it holds the response to a recursive query (RD)
	// in class IN: a request with another opcode or class, or without RD, is passed on.
	otherClass := func(q dns.Question) bool { return q.Qclass != dns.ClassINET }
	if request.Req.Opcode != dns.OpcodeQuery || !request.Req.RecursionDesired ||
		slices.ContainsFunc(request.Req.Question, otherClass) {
		return false
	}
	// don't cache response if name ends with any exclution
	if questionsMatchAnyExcludedElement(request.Req.Question, r.compiledExclusions) {
		return false
	}
	// don't cache responses with EDNS Client Subnet option with masks that include more than one client
	if so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req); so != nil {
		if (so.Family == ecsFamilyIPv4 && so.SourceNetmask != ecsMaskIPv4) ||
			(so.Family == ecsFamilyIPv6 && so.SourceNetmask != ecsMaskIPv6) {
			return false
		}
	}

	return true
}

func questionsMatchAnyExcludedElement(questions []dns.Question, exclutions []*regexp.Regexp) bool {
	for _, q := range questions {
		if matchAnyElementOfArray(q.Name[:len(q.Name)-1], exclutions) {
			return true
		}
	}

	return false
}

func matchAnyElementOfArray(givingText string, arr []*regexp.Regexp) bool {
	loweredGivingText := strings.ToLower(givingText)
	for _, s := range arr {
		if s.MatchString(loweredGivingText) {
			return true
		}
	}

	return false
}

// isResponseCacheable returns true if the response is not truncated, its CD flag isn't set and
// its question section is that of the request or empty (see responseMatchesRequest).
func isResponseCacheable(request, msg *dns.Msg) bool {
	// we don't cache truncated responses and responses with CD flag,
	// nor a response whose question section names another question
	return !msg.Truncated && !msg.CheckingDisabled && responseMatchesRequest(request, msg)
}

// packForCache copies the message, strips EDNS0 OPT records (which must never be
// cached) and returns the packed wire bytes. Both the normal put path and the
// prefetch reload path use it so cached and prefetched entries are byte-identical.
func packForCache(ctx context.Context, msg *dns.Msg) ([]byte, error) {
	msgCopy := msg.Copy()
	util.RemoveEdns0Record(msgCopy)

	packed, err := msgCopy.Pack()
	util.LogOnError(ctx, "error on packing", err)

	return packed, err
}

// isCacheableResponseType reports whether the response originates from the general
// upstreams, directly (RESOLVED) or via DNS64 synthesis (SYNTHESIZED, which no resolver
// below the cache returns: DNS64 sits above it). Only such answers may be cached: the
// rebinding protection resolver sits above the cache and inspects CACHED responses, so
// caching answers from trusted local sources (conditional upstream, special-use domains)
// would re-label them as CACHED on hits and subject them to inspection.
func isCacheableResponseType(rType model.ResponseType) bool {
	return rType == model.ResponseTypeRESOLVED || rType == model.ResponseTypeSYNTHESIZED
}

func (r *CachingResolver) putInCache(
	ctx context.Context, cacheKey string, request *model.Request, response *model.Response, ttl time.Duration,
) {
	// The response to a request with CD may hold data that failed validation (RFC 4035 §3.2.2),
	// whether or not the upstream copied the flag into it. A failure reply is not kept, and one
	// with an RCODE above 15 could not even be packed without its OPT record.
	if !isCacheableResponseType(response.RType) || request.Req.CheckingDisabled || isFailure(response) ||
		!isResponseCacheable(request.Req, response.Res) || (ttl <= 0 && hasCacheSignatures(response.Res)) {
		return
	}

	packed, err := packForCache(ctx, response.Res)
	if err != nil {
		return
	}

	switch response.Res.Rcode {
	case dns.RcodeSuccess:
		// put value into cache
		r.resultCache.Put(cacheKey, &packed, ttl)
	case dns.RcodeNameError:
		if r.cfg.CacheTimeNegative.IsAboveZero() {
			// put negative cache if result code is NXDOMAIN
			r.resultCache.Put(cacheKey, &packed, ttl)
		}
	}
}

// boundedTTL clamps a lifetime in seconds to the range of a DNS TTL field.
func boundedTTL(seconds int64) uint32 {
	if seconds < 0 {
		return 0
	}
	if seconds > math.MaxUint32 {
		return math.MaxUint32
	}

	return uint32(seconds)
}

func hasCacheSignatures(msg *dns.Msg) bool {
	isSig := func(rr dns.RR) bool {
		_, ok := rr.(*dns.RRSIG)

		return ok
	}

	return slices.ContainsFunc(msg.Answer, isSig) || slices.ContainsFunc(msg.Ns, isSig)
}

func (r *CachingResolver) prepareCacheTTLs(msg *dns.Msg) time.Duration {
	signed := hasCacheSignatures(msg)
	for _, rr := range msg.Answer {
		h := rr.Header()
		if !signed && r.cfg.MinCachingTime.IsAboveZero() {
			h.Ttl = max(h.Ttl, r.cfg.MinCachingTime.SecondsU32())
		}
		if r.cfg.MaxCachingTime.IsAboveZero() {
			h.Ttl = min(h.Ttl, r.cfg.MaxCachingTime.SecondsU32())
		}
	}
	if signed {
		// Validation happens above the cache. Preserve the lifetime bounds for
		// every candidate proof so the validator sees their aged TTLs on hits.
		now := time.Now().Unix()
		for _, section := range [][]dns.RR{msg.Answer, msg.Ns} {
			for _, rr := range section {
				if sig, ok := rr.(*dns.RRSIG); ok {
					remaining := boundedTTL(int64(sig.Expiration) - now)
					sig.Hdr.Ttl = min(sig.Hdr.Ttl, sig.OrigTtl, remaining)
				}
			}
		}
	}

	return r.cacheLifetime(msg, signed)
}

// Derive the insertion and aging baseline from the same packed record TTLs.
func (r *CachingResolver) cacheLifetime(msg *dns.Msg, signed bool) time.Duration {
	ttl := time.Duration(math.MaxInt32) * time.Second
	if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) == 0 {
		ttl = r.cfg.CacheTimeNegative.ToDuration()
		if !signed {
			return ttl
		}
	}
	for _, rr := range msg.Answer {
		ttl = min(ttl, time.Duration(rr.Header().Ttl)*time.Second)
	}
	if signed {
		for _, rr := range msg.Ns {
			ttl = min(ttl, time.Duration(rr.Header().Ttl)*time.Second)
		}
	}

	return ttl
}

func (r *CachingResolver) publishMetricsIfEnabled(event string, val any) {
	if r.emitMetricEvents {
		evt.Bus().Publish(event, val)
	}
}

func (r *CachingResolver) FlushCaches(ctx context.Context) {
	_, logger := r.log(ctx)

	logger.Debug("flush caches")
	r.resultCache.Clear()
}
