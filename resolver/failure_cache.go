package resolver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver/dnssec"
	"github.com/0xERR0R/blocky/util"
	expirationcache "github.com/0xERR0R/expiration-cache"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

const (
	// failureCacheSize is the number of queries that the cache holds of each kind of failure
	// (RFC 9520 §3.2 has a resolver limit its memory). The least recently asked one goes first.
	failureCacheSize = 1000

	// keptReplySize is the most that a kept failure reply is long, which is what every client
	// takes. A reply is longer only for its extended DNS errors, and is then kept without them,
	// as a reply that is too long for its client goes on without them (RFC 8914 §3).
	keptReplySize = dns.MinMsgSize

	// failureMemory is the time for which a failure stays in the cache after the refusal of its
	// query has ended, so that the next failure of the query counts as one that follows it
	failureMemory = dnssec.BogusTTL

	// keptFailureReason is the reason of a failure reply that is given again from the cache
	keptFailureReason = "CACHED FAILURE"
)

// failureKind is what a resolution failure is a failure of
type failureKind byte

const (
	// failureOfUpstreams: the upstreams sent no reply, or a failure reply. It stands in for the
	// query that would go out, so it is looked up where a query goes out (FailureCacheResolver).
	failureOfUpstreams failureKind = 'u'
	// failureOfValidation: the answer failed validation. It stands above the cache of answers,
	// which may hold the answer that failed (DNSSECResolver).
	failureOfValidation failureKind = 'v'
)

// FailureCache is the cache of resolution failures (RFC 9520 §3.2): no reply, a failure reply
// and a validation failure. A query that matches an entry is answered with the failure again,
// and nothing is sent for it, for the time of refusalAfter; the entry stays for failureMemory
// after that. It is not the cache of answers, and none of that cache's settings is about it.
type FailureCache struct {
	// entries has a cache of failureCacheSize for each kind: failures of the upstreams, which a
	// client can cause in any number, do not push out validation failures (RFC 4035 §4.7)
	entries map[failureKind]*failureEntries
	// first is the time for which a first failure is kept (caching.cacheTimeFailure), and
	// longest the most that this time grows to for a failure that follows others
	first, longest time.Duration
	// ecs says with which client subnet a query goes to the upstream (see upstreamOption): the
	// answer is then one for that subnet, and so is a validation failure
	ecs config.ECS
}

type failureEntries = expirationcache.ExpirationLRUCache[resolutionFailure]

// NewFailureCache creates the cache of resolution failures. Of cfg it takes the time for which
// a first failure is kept, which the configuration holds within the bounds of RFC 9520 §3.2.
func NewFailureCache(ctx context.Context, cfg config.Caching, ecsCfg config.ECS) *FailureCache {
	first := cfg.CacheTimeFailure.ToDuration()

	entries := func() *failureEntries {
		return expirationcache.NewCache[resolutionFailure](ctx, expirationcache.Options{
			CleanupInterval: failureMemory,
			MaxSize:         failureCacheSize,
		})
	}

	return &FailureCache{
		entries: map[failureKind]*failureEntries{failureOfUpstreams: entries(), failureOfValidation: entries()},
		first:   first,
		longest: max(first, failureMemory),
		ecs:     ecsCfg,
	}
}

// holdsNone says that no failure of kind is kept: no query needs its key then
func (c *FailureCache) holdsNone(kind failureKind) bool {
	return c.entries[kind].TotalCount() == 0
}

// of returns the entries of the kind of failure that key names, which is its first octet
func (c *FailureCache) of(key string) *failureEntries {
	return c.entries[failureKind(key[0])]
}

// lookup returns what the cache holds for the query that key names: refused is the failure that
// the query is refused for, or nil if it is asked, and last the failure that the cache remembers
// for it, refused or not, by which its next failure is one that follows (see keep).
func (c *FailureCache) lookup(key string) (refused, last *resolutionFailure) {
	last, left := c.of(key).Get(key)

	switch {
	case left <= 0:
		return nil, nil
	case left <= failureMemory:
		return nil, last
	}

	return last, last
}

// keep puts failure into the cache for the query that key names, for the time that refusalAfter
// gives and failureMemory beyond that. last is what lookup returned when the query was asked.
func (c *FailureCache) keep(key string, last, failure *resolutionFailure) {
	failure.refused = c.refusalAfter(last)

	c.of(key).Put(key, failure, failure.refused+failureMemory)
}

// refusalAfter returns for how long a query is refused whose failure goes to the cache: the
// time of caching.cacheTimeFailure for a first failure, and twice the time of last, the
// failure before it, up to a minute or the first time if that is longer (RFC 9520 §3.2).
func (c *FailureCache) refusalAfter(last *resolutionFailure) time.Duration {
	if last == nil {
		return c.first
	}

	return min(2*last.refused, c.longest)
}

// resolved ends the row of failures of the query that key names: it has an answer. Its next
// failure is a first one (see refusalAfter).
func (c *FailureCache) resolved(key string) {
	c.of(key).Remove(key)
}

// resolutionFailure is a failure as the cache keeps it: reply is what the client of its query
// got, with its response type and reason, or err the error that the query ended with.
// refused says for how long the query is refused (see refusalAfter).
type resolutionFailure struct {
	reply   *model.Response
	err     error
	refused time.Duration
}

// newResolutionFailure returns the failure that request ended with, to keep: reply, or err if no
// reply came. The cache keeps the RCODE and the extended DNS errors of reply in a message of
// its own, as the one of reply goes on to the client and is changed on its way. That message
// is no longer than keptReplySize: the header, the question and the errors if they fit.
func newResolutionFailure(request *model.Request, reply *model.Response, err error) *resolutionFailure {
	failure := &resolutionFailure{err: err}

	if reply != nil {
		told := *reply
		told.Res = failureFor(request.Req, reply.Res)

		if told.Res.Len() > keptReplySize {
			util.RemoveEdns0Record(told.Res)
		}

		failure.reply = &told
	}

	return failure
}

// answer returns what the client of request gets while its query is refused: the failure
// reply built anew for request (see failureFor), or the error again.
func (f *resolutionFailure) answer(request *model.Request) (*model.Response, error) {
	if f.reply == nil {
		return nil, fmt.Errorf("resolution failed, and is not tried again yet: %w", f.err)
	}

	told := *f.reply
	told.Res = failureFor(request.Req, f.reply.Res)

	return &told, nil
}

// failureKey names what a failure of kind belongs to: the upstream group, the name in lower
// case, the type and the class (RFC 9520 §3.2), the RD, CD and DO flags, and subnet, the client
// subnet that goes to the upstream. The AD flag and the payload size are no part of it. A
// query in a form that no client sends has a digest of that form in its key too (see appendForm).
func failureKey(kind failureKind, group string, query *dns.Msg, subnet *dns.EDNS0_SUBNET) string {
	const (
		typicalLength = 96
		flagRD        = 1
		flagCD        = 2
		flagDO        = 4
	)

	opt := query.IsEdns0()

	var flags byte
	if query.RecursionDesired {
		flags |= flagRD
	}

	if query.CheckingDisabled {
		flags |= flagCD
	}

	if opt != nil && opt.Do() {
		flags |= flagDO
	}

	key := make([]byte, 0, typicalLength)
	key = append(key, byte(kind))
	key = append(key, group...)
	key = append(key, 0, flags)

	for _, question := range query.Question {
		key = appendCanonicalName(key, question.Name)
		key = binary.BigEndian.AppendUint16(key, question.Qtype)
		key = binary.BigEndian.AppendUint16(key, question.Qclass)
	}

	// no name begins with a zero octet: the questions end here
	key = append(key, 0)

	if subnet != nil {
		var address [net.IPv6len]byte

		copy(address[:], subnet.Address.To16())

		key = append(key, 's')
		key = binary.BigEndian.AppendUint16(key, subnet.Family)
		key = append(key, subnet.SourceNetmask, subnet.SourceScope)
		key = append(key, address[:]...)
	} else {
		key = append(key, '-')
	}

	// as a digest: the records of a query have no bound, and an entry of the cache has one
	if !plainQuery(query, opt) {
		form := sha256.Sum256(appendForm(nil, query))
		key = append(key, form[:]...)
	}

	return string(key)
}

// appendCanonicalName appends name, the name of a question, to key in the form in which two
// spellings of one name are the same (RFC 4343): in lower case, and ended by a zero octet.
func appendCanonicalName(key []byte, name string) []byte {
	for i := range len(name) {
		c := name[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}

		key = append(key, c)
	}

	return append(key, 0)
}

// plainQuery reports whether query has the form in which a client of a resolver sends one: a
// query with one question, with no flag but RD, AD and CD, with no record but an OPT record of
// EDNS version 0, and with no option in it but the client subnet. opt is its OPT record.
func plainQuery(query *dns.Msg, opt *dns.OPT) bool {
	if len(query.Question) != 1 || query.Opcode != dns.OpcodeQuery || query.Rcode != dns.RcodeSuccess ||
		query.Response || query.Authoritative || query.Truncated || query.RecursionAvailable || query.Zero ||
		len(query.Answer) != 0 || len(query.Ns) != 0 {
		return false
	}

	if opt == nil {
		return len(query.Extra) == 0
	}

	if len(query.Extra) != 1 || opt.Version() != 0 || opt.ExtendedRcode() != dns.RcodeSuccess {
		return false
	}

	for _, option := range opt.Option {
		if option.Option() != dns.EDNS0SUBNET {
			return false
		}
	}

	return true
}

// appendForm appends to key what a query that is no plain one has besides what failureKey names
// of every query: its opcode and header flags, and its records as text, the OPT record with its
// version and its options among them.
func appendForm(key []byte, query *dns.Msg) []byte {
	key = fmt.Appendf(key, "%d %d %t %t %t %t %t", query.Opcode, query.Rcode, query.Response,
		query.Authoritative, query.Truncated, query.RecursionAvailable, query.Zero)

	for _, section := range [][]dns.RR{query.Answer, query.Ns, query.Extra} {
		for _, rr := range section {
			key = append(key, 0)
			key = append(key, rr.String()...)
		}
	}

	return key
}

// FailureCacheResolver keeps the failures of the upstreams in the cache of resolution
// failures: a query that got no reply, or a failure reply, gets that failure again for a
// while. It is below the cache of answers and the ECS resolver, and above every resolver
// that asks an upstream, so a kept failure stands in for the query that would go out.
type FailureCacheResolver struct {
	NextResolver
	typed

	failures *FailureCache
	// upstreams picks the upstream group of a client when there are several
	upstreams *UpstreamTreeResolver
}

// NewFailureCacheResolver creates the resolver that keeps the failures of the upstreams in
// failures. upstream is the resolver of the default upstreams.
func NewFailureCacheResolver(failures *FailureCache, upstream Resolver) ChainedResolver {
	r := &FailureCacheResolver{
		typed:    withType("failure_cache"),
		failures: failures,
	}
	// NewUpstreamTreeResolver returns the group resolver itself when only one group exists, so
	// any other upstream means a single group
	r.upstreams, _ = upstream.(*UpstreamTreeResolver)

	return r
}

// IsEnabled implements `config.Configurable`.
func (r *FailureCacheResolver) IsEnabled() bool {
	return true
}

// LogConfig implements `config.Configurable`.
func (r *FailureCacheResolver) LogConfig(logger *logrus.Entry) {
	logger.Infof("a failed query is not asked again for %s, and for up to %s when it fails again",
		r.failures.first, r.failures.longest)
}

// Resolve answers request with the failure that the cache keeps for its query, and otherwise
// with what the next resolver returns, which it keeps if it is a failure (RFC 9520 §2). Not
// kept: a query that was given up before it was resolved.
func (r *FailureCacheResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	var (
		key  string
		last *resolutionFailure
	)

	if !r.failures.holdsNone(failureOfUpstreams) {
		var refused *resolutionFailure

		key = r.key(ctx, request)
		if refused, last = r.failures.lookup(key); refused != nil {
			return r.again(ctx, request, refused)
		}
	}

	response, err := r.next.Resolve(ctx, request)

	switch {
	case err == nil && !isFailure(response):
		if last != nil {
			r.failures.resolved(key)
		}
	case errors.Is(err, context.Canceled):
		// not kept
	default:
		if key == "" {
			key = r.key(ctx, request)
		}

		r.failures.keep(key, last, newResolutionFailure(request, response, err))
	}

	return response, err
}

// again returns what the client of request gets for refused, the failure that its query is
// refused for. A kept failure reply is no reply of an upstream: it has the response type of
// an answer from the cache and a reason of its own, with the RCODE and errors of the failure.
func (r *FailureCacheResolver) again(
	ctx context.Context, request *model.Request, refused *resolutionFailure,
) (*model.Response, error) {
	_, logger := r.log(ctx)
	logger.Debugf("resolution failure cached for %s - returning it without asking",
		util.QuestionToString(request.Req.Question))

	response, err := refused.answer(request)
	if err != nil {
		return nil, err
	}

	response.RType = model.ResponseTypeCACHED
	response.Reason = keptFailureReason

	return response, nil
}

// key returns what names the query of request, as it goes out, in the cache of resolution
// failures (see failureKey): for the upstream group of its client, with the client subnet that
// the query has here.
func (r *FailureCacheResolver) key(ctx context.Context, request *model.Request) string {
	group := ""

	if r.upstreams != nil {
		_, logger := r.log(ctx)
		group = r.upstreams.upstreamGroupByClient(logger, request)
	}

	return failureKey(failureOfUpstreams, group, request.Req, util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req))
}
