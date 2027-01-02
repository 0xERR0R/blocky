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

	// ecs says with which ECS option a query goes to the upstream (see upstreamOption), and with
	// that for which queries its answer is kept. subnets is resultCache without what a decorator
	// puts above it: the cache of this instance, with the index of each name (see subnetCache).
	ecs     config.ECS
	subnets *subnetCache

	resultCache cache.ExpiringCache[[]byte]

	// upstreams chooses the upstream group of a request, and is nil where there is one group.
	// views has the view of every group, under which its answers are kept (see newUpstreamViews).
	upstreams *UpstreamTreeResolver
	views     map[string]string

	// conditional says which requests go to an upstream of their client alone: they pass the cache
	conditional *ConditionalUpstreamResolver

	compiledExclusions []*regexp.Regexp
}

// NewCachingResolver creates a new resolver instance. upstream is the resolver of the upstream
// groups of upstreamsCfg (see NewUpstreamTreeResolver). failures, if it is not nil, is the cache
// of resolution failures: it is emptied wherever the cache of answers is, by FlushCaches and when
// another instance that shares the cache through decorator has flushed its own.
func NewCachingResolver(ctx context.Context,
	cfg config.Caching,
	dnssecCfg config.DNSSEC,
	ecsCfg config.ECS,
	upstreamsCfg config.Upstreams,
	upstream Resolver,
	failures *FailureCache,
	decorator CacheDecorator,
) (*CachingResolver, error) {
	return newCachingResolver(ctx, cfg, dnssecCfg, ecsCfg, upstreamsCfg, upstream, failures, decorator, true)
}

func newCachingResolver(ctx context.Context,
	cfg config.Caching,
	dnssecCfg config.DNSSEC,
	ecsCfg config.ECS,
	upstreamsCfg config.Upstreams,
	upstream Resolver,
	failures *FailureCache,
	decorator CacheDecorator,
	emitMetricEvents bool,
) (*CachingResolver, error) {
	views, err := newUpstreamViews(upstreamsCfg)
	if err != nil {
		return nil, err
	}

	c := &CachingResolver{
		configurable:     withConfig(&cfg),
		typed:            withType("caching"),
		emitMetricEvents: emitMetricEvents,
		prefetchDO:       dnssecCfg.Validate,
		ecs:              ecsCfg,
		views:            views,
	}
	// NewUpstreamTreeResolver returns the group resolver itself when only one group exists
	c.upstreams, _ = upstream.(*UpstreamTreeResolver)

	configureCaches(ctx, c, &cfg)
	c.subnets = &subnetCache{
		ExpiringCache: c.resultCache,
		onClear: func(newSize int) {
			c.publishMetricsIfEnabled(evt.CachingResultCacheChanged, newSize)

			// one flush is for everything that is kept: the failures go with the answers
			if failures != nil {
				failures.Clear()
			}
		},
	}
	c.resultCache = c.subnets

	compiledExclusions, err := cfg.CompileExclude()
	c.compiledExclusions = compiledExclusions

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

// viewOf returns the view of the upstream group that answers request
func (r *CachingResolver) viewOf(logger *logrus.Entry, request *model.Request) string {
	group := upstreamDefaultCfgName
	if r.upstreams != nil {
		group = r.upstreams.upstreamGroupByClient(logger, request)
	}

	return r.views[group]
}

// groupOf returns the upstream group that has view, the first by name of several, or "" if this
// instance has none
func (r *CachingResolver) groupOf(view string) (group string) {
	for candidate, of := range r.views {
		if of == view && (group == "" || candidate < group) {
			group = candidate
		}
	}

	return group
}

func (r *CachingResolver) reloadCacheEntry(ctx context.Context, key string) (*[]byte, time.Duration) {
	view, question, kind, ok := splitKey(key)
	ctx, logger := r.log(ctx)

	// A reload has no client: it asks a group that has the view of the answer. An answer of a
	// view that no group has is from other upstreams, those of another instance or of this one
	// before a restart, and is not reloaded: the answer of a group here is not theirs.
	group := r.groupOf(view)
	if !ok || group == "" {
		return nil, 0
	}

	// The kind of an answer to a query with a client subnet names the subnet. The index of a name
	// has no name of one: it is not reloaded, as every answer that is kept writes it anew.
	var subnet *dns.EDNS0_SUBNET

	if kind != answerKind {
		if subnet = subnetOf(kind); subnet == nil {
			return nil, 0
		}
	}

	domainName, qType := util.ExtractDomain(question), dns.Type(question.Qtype)

	logger.Debugf("prefetching '%s' (%s)", util.Obfuscate(domainName), qType)

	req := newRequest(question.Name, qType)
	req.UpstreamGroup = group

	// Prefetch reloads bypass the resolvers above the cache, including the DNSSEC
	// resolver that sets DO on normal queries. When validation is enabled, request
	// DNSSEC records so a reload can't replace a signed entry with an unsigned one
	// (which would then fail re-validation as bogus on the next hit).
	if r.prefetchDO {
		req.Req.SetEdns0(ednsUDPSize, true)
	}

	// A reload asks as a client of the subnet that the answer was asked for with. A mask alone
	// reads the address of that client: the upstream group is not chosen by it (see above).
	if subnet != nil && !asClientOf(&r.ecs, req, subnet) {
		return nil, 0
	}

	// The address of the subnet may have a mapping of its own in conditional.clientMapping, unlike
	// the client that the answer was kept for: a reload would go to the upstream of that mapping
	if r.conditional.mapsForClient(req) {
		return nil, 0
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
	msg := util.CopyMsg(response.Res)
	ttl := r.prepareCacheTTLs(msg)
	if ttl <= 0 && hasCacheSignatures(msg) {
		return nil, 0
	}

	// The cache below keeps what a reload returns itself, so the subnet of the answer is put into
	// the index of its name here
	packed, err := packForCache(ctx, msg, replyOption(subnet, msg))
	if err != nil || !r.subnets.note(key, &packed, ttl) {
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

	if !r.IsEnabled() || !r.isRequestCacheable(request) || r.conditional.mapsForClient(request) {
		logger.Debug("skip cache")

		return r.next.Resolve(ctx, request)
	}

	question := request.Req.Question[0]
	subnet := upstreamOption(&r.ecs, request)
	view := r.viewOf(logger, request)

	// only debug lines are logged with the domain, which is not free to obfuscate
	if isDebugEnabled(logger) {
		logger = logger.WithField(logFieldDomain, util.Obfuscate(util.ExtractDomain(question)))
	}

	var (
		val *dns.Msg
		ttl time.Duration
	)

	// A request that is asked again is not answered with the response that is held for it,
	// which is the one that failed: that of the next resolver takes its place if it can be held
	if !request.AskedAgain {
		val, ttl = r.getFromCache(logger, view, question, subnet)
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
	owned.Res = util.CopyMsg(response.Res)
	response = &owned
	cacheTTL := r.prepareCacheTTLs(response.Res)
	withoutScope(subnet, response.Res)
	r.putInCache(ctx, view, subnet, request, response, cacheTTL)

	return response, nil
}

// getFromCache returns the answer that is kept for a query for question that goes to the
// upstreams of view with the ECS option subnet (see keptFor), or without one: its own, or else a
// reply without the option to a query with a subnet (RFC 7871 §7.3). It counts a hit or a miss.
func (r *CachingResolver) getFromCache(
	logger *logrus.Entry, view string, question dns.Question, subnet *dns.EDNS0_SUBNET,
) (res *dns.Msg, ttl time.Duration) {
	if subnet != nil {
		res, ttl = r.keptFor(logger, view, question, subnet)
	} else {
		res, ttl = r.kept(logger, question, cacheKey(view, question, answerKind))
		if res == nil {
			res, ttl = r.keptFor(logger, view, question, nil)
		}
	}

	if res == nil {
		cacheMisses.Inc()

		return nil, 0
	}

	cacheHits.Inc()

	return res, ttl
}

// kept returns the response that the cache holds under key, with the time that it has left
func (r *CachingResolver) kept(logger *logrus.Entry, question dns.Question, key string) (*dns.Msg, time.Duration) {
	val, ttl := r.resultCache.Get(key)
	if val == nil || ttl <= 0 {
		return nil, 0
	}

	res := new(dns.Msg)

	err := res.Unpack(*val)
	if err != nil {
		logger.WithField(logFieldDomain, util.Obfuscate(util.ExtractDomain(question))).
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
	// A query has an option without an RFC only where edns.forwardOptions names it, for an upstream
	// that may answer by its value, which no entry is kept by: such a query is passed on as well.
	withoutRFC := func(option dns.EDNS0) bool { return !util.HasEdns0OptionRFC(option.Option()) }
	if opt := request.Req.IsEdns0(); opt != nil && slices.ContainsFunc(opt.Option, withoutRFC) {
		return false
	}
	// don't cache response if name ends with any exclution
	return !questionsMatchAnyExcludedElement(request.Req.Question, r.compiledExclusions)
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
func packForCache(ctx context.Context, msg *dns.Msg, answered *dns.EDNS0_SUBNET) ([]byte, error) {
	msgCopy := util.CopyMsg(msg)
	util.RemoveEdns0Record(msgCopy)

	// The answer to a query with a client subnet keeps the ECS option of its reply as its only
	// option: it says what network the answer is for (see subnetCache).
	if answered != nil {
		util.SetEdns0Option(msgCopy, answered)
	}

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

func (r *CachingResolver) putInCache(ctx context.Context, view string, subnet *dns.EDNS0_SUBNET,
	request *model.Request, response *model.Response, ttl time.Duration,
) {
	// The response to a request with CD may hold data that failed validation (RFC 4035 §3.2.2),
	// whether or not the upstream copied the flag into it. A failure reply is not kept, and one
	// with an RCODE above 15 could not even be packed without its OPT record.
	if !isCacheableResponseType(response.RType) || request.Req.CheckingDisabled || isFailure(response) ||
		!isResponseCacheable(request.Req, response.Res) || (ttl <= 0 && hasCacheSignatures(response.Res)) {
		return
	}

	if response.Res.Rcode != dns.RcodeSuccess &&
		(response.Res.Rcode != dns.RcodeNameError || !r.cfg.CacheTimeNegative.IsAboveZero()) {
		return
	}

	// The answer to a query with a client subnet has a key of its own
	kind := answerKind
	if subnet != nil {
		kind = subnetName(subnet)
	}

	key := cacheKey(view, request.Req.Question[0], kind)

	// An answer that the index does not take (see note) is not put into the cache above the index
	// either: the Redis cache sends on what it is given
	packed, err := packForCache(ctx, response.Res, replyOption(subnet, response.Res))
	if err == nil && r.subnets.note(key, &packed, ttl) {
		r.resultCache.Put(key, &packed, ttl)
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
