package resolver

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver/dnssec"
	"github.com/0xERR0R/blocky/util"
	"github.com/hashicorp/golang-lru/v2/simplelru"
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

	// keptErrorSize is the most that the text of a kept error is long: what the errors of a
	// query's upstreams say takes less
	keptErrorSize = 4 * keptReplySize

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
	// failureOfLookups: a DS or DNSKEY lookup of the validator got no reply, or a failure reply.
	// It goes to the upstream group itself, and a client's query for the same may not (a
	// conditional upstream), so neither stands in for the other.
	failureOfLookups failureKind = 'l'
)

// FailureCache is the cache of resolution failures (RFC 9520 §3.2): no reply, a failure reply
// and a validation failure. A query that matches an entry is answered with the failure again,
// and nothing is sent for it, for the time of refusalAfter, or of the kept failure that its own
// rests on (see keep); the entry stays for failureMemory after that. It is not the cache of
// answers, and none of that cache's settings is about it. A query that was asked before the
// cache was emptied leaves nothing in it (see asking).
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
	// validator is the validator of the DNSSEC resolver, if that validates: what it knows of the
	// zones is what validation failures came of, and is emptied with them (see Clear)
	validator atomic.Pointer[dnssec.Validator]
	// flushing is held by Clear, and shared by what changes an entry for a query (see keep,
	// resolved). flushes counts the calls of Clear that have ended, from one on.
	flushing sync.RWMutex
	flushes  atomic.Uint64
}

// asked says when a query was asked, as the cache counts: after how many flushes (see
// FailureCache.asking). The zero value is of no time: nothing is kept for it.
type asked struct {
	flushes uint64
}

// failureEntries holds the failures of one kind, failureCacheSize of them at most: of more, the
// one that was asked for longest ago goes. An entry whose time is over stays until it is asked
// for, or until it goes that way. An entry is found by a key that is compared as it is (see
// failureID): a query that is looked up builds no string for it and allocates nothing.
type failureEntries struct {
	lock sync.Mutex
	held *simplelru.LRU[failureID, heldFailure]
	// since is the time at which the list was made, and last the time after it, in nanoseconds,
	// at which the entry that stays longest is over: both by the clock that does not step
	since time.Time
	last  atomic.Int64
}

// heldFailure is a failure with the time until which its entry holds it
type heldFailure struct {
	failure *resolutionFailure
	until   time.Time
}

func newFailureEntries() *failureEntries {
	// NewLRU refuses a size that is not above zero, and no other
	held, _ := simplelru.NewLRU[failureID, heldFailure](failureCacheSize, nil)

	return &failureEntries{held: held, since: time.Now()}
}

// Get returns the failure that is held for key and the time that is left of its entry: nil and
// no time if nothing is held for key, or if the time of its entry is over.
func (e *failureEntries) Get(key failureID) (failure *resolutionFailure, left time.Duration) {
	e.lock.Lock()
	defer e.lock.Unlock()

	entry, found := e.held.Get(key)
	if !found {
		return nil, 0
	}

	if left = time.Until(entry.until); left <= 0 {
		// or it stays, as one that was asked for last, while those that hold a failure go
		e.held.Remove(key)

		return nil, 0
	}

	return entry.failure, left
}

// Put holds failure for key until ttl is over
func (e *failureEntries) Put(key failureID, failure *resolutionFailure, ttl time.Duration) {
	e.lock.Lock()
	defer e.lock.Unlock()

	e.put(key, failure, time.Now().Add(ttl))
}

// put holds failure for key until the time that is given, for a caller that holds the lock
func (e *failureEntries) put(key failureID, failure *resolutionFailure, until time.Time) {
	e.held.Add(key, heldFailure{failure: failure, until: until})

	if last := int64(until.Sub(e.since)); last > e.last.Load() {
		e.last.Store(last)
	}
}

// Remove ends the entry of key
func (e *failureEntries) Remove(key failureID) {
	e.lock.Lock()
	defer e.lock.Unlock()

	e.held.Remove(key)
}

// Clear ends every entry
func (e *failureEntries) Clear() {
	e.lock.Lock()
	defer e.lock.Unlock()

	e.held.Purge()
	e.last.Store(0)
}

// peek is Get for a caller that holds the lock, and leaves the entry as it is: it counts as
// asked for no later, and stays when its time is over
func (e *failureEntries) peek(key failureID) *resolutionFailure {
	entry, found := e.held.Peek(key)
	if !found || time.Until(entry.until) <= 0 {
		return nil
	}

	return entry.failure
}

// over says that the time of every entry is over, without the lock: every query asks
func (e *failureEntries) over() bool {
	return int64(time.Since(e.since)) > e.last.Load()
}

// NewFailureCache creates the cache of resolution failures. Of cfg it takes the time for which
// a first failure is kept, which the configuration holds within the bounds of RFC 9520 §3.2.
func NewFailureCache(cfg config.Caching, ecsCfg config.ECS) *FailureCache {
	first := cfg.CacheTimeFailure.ToDuration()

	c := &FailureCache{
		entries: map[failureKind]*failureEntries{
			failureOfUpstreams:  newFailureEntries(),
			failureOfValidation: newFailureEntries(),
			failureOfLookups:    newFailureEntries(),
		},
		first:   first,
		longest: max(first, failureMemory),
		ecs:     ecsCfg,
	}
	c.flushes.Store(1)

	return c
}

// asking returns what a query takes of the cache before it is asked, and hands back with what
// it ends with (see keep, resolved). A query that was asked before the end of a flush leaves
// nothing in the cache after it, of whatever kind its failure is: a failure says how things
// were when its query was asked, and a flush is the order to ask again.
func (c *FailureCache) asking() asked {
	return asked{flushes: c.flushes.Load()}
}

// holdsNone says that no failure of kind is kept: no query needs its key then
func (c *FailureCache) holdsNone(kind failureKind) bool {
	return c.entries[kind].over()
}

// lookup returns what the cache holds for the query that key names: refused is the failure that
// the query is refused for, or nil if it is asked, and last the failure that the cache remembers
// for it, refused or not, by which its next failure is one that follows (see keep).
func (c *FailureCache) lookup(key failureID) (refused, last *resolutionFailure) {
	if key.none() {
		return nil, nil
	}

	last, left := c.entries[key.kind].Get(key)

	switch {
	case left <= 0:
		return nil, nil
	case left <= failureMemory:
		return nil, last
	}

	return last, last
}

// keep puts failure into the cache for the query that key names, for the time that refusalAfter
// gives and failureMemory beyond that. when is what the query took before it was asked (see
// asking): nothing is kept for a query from before the last flush. last is what lookup returned
// when the query was asked. The name of the entry is a copy: that of a query may be a part of a
// longer text.
//
// What the cache holds for the query now says which failure this one is: the one after last if
// that is still held, and a first one if nothing is, as an answer (see resolved), a flush or the
// bound of the cache has ended the row. Another failure that came meanwhile is one with it.
//
// A failure that rests on another one that is kept has no time of its own: until is the time at
// which the refusal of that one ends (see refusedUntil), and this query is refused until then.
// It is the zero time for any other failure.
func (c *FailureCache) keep(key failureID, when asked, last, failure *resolutionFailure, until time.Time) {
	if key.none() {
		return
	}

	c.flushing.RLock()
	defer c.flushing.RUnlock()

	if when.flushes != c.flushes.Load() {
		return
	}

	key.name = strings.Clone(key.name)
	entries := c.entries[key.kind]

	entries.lock.Lock()
	defer entries.lock.Unlock()

	if held := entries.peek(key); held == nil || held == last {
		failure.refused = c.refusalAfter(held)
	} else {
		failure.refused = held.refused
	}

	if until.IsZero() {
		until = time.Now().Add(failure.refused)
	}

	entries.put(key, failure, until.Add(failureMemory))
}

// refusedUntil returns the time at which the refusal of the query that key names ends, and the
// zero time if the query is asked (see lookup). It leaves the entry as it is.
func (c *FailureCache) refusedUntil(key failureID) time.Time {
	if key.none() {
		return time.Time{}
	}

	entries := c.entries[key.kind]

	entries.lock.Lock()
	defer entries.lock.Unlock()

	entry, found := entries.held.Peek(key)
	if until := entry.until.Add(-failureMemory); found && time.Until(until) > 0 {
		return until
	}

	return time.Time{}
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

// resolved ends the row of failures of the query that key names: it has an answer. What is kept
// for it goes, also a failure that came while this query was asked: with a useful response it
// "is not considered a resolution failure" (RFC 9520 §2). Its next failure is a first one. when
// is what the query took before it was asked (see asking): one from before the last flush ends
// nothing.
func (c *FailureCache) resolved(key failureID, when asked) {
	c.flushing.RLock()
	defer c.flushing.RUnlock()

	if !key.none() && when.flushes == c.flushes.Load() {
		c.entries[key.kind].Remove(key)
	}
}

// Clear empties the cache, of every kind of failure, and with it what the validator knows of
// the zones, which validation failures came of: a flush of the cache of answers is one of
// everything that is kept, so that the next query for a name is asked, and the next lookup for
// a zone made (see NewCachingResolver). Nothing is kept or ended meanwhile, and the count moves
// last: what a query that was asked before the end of it ends with leaves nothing (see asking).
// So no failure that is kept after a flush rests on what was kept, known or asked before it.
func (c *FailureCache) Clear() {
	c.flushing.Lock()
	defer c.flushing.Unlock()

	c.entries[failureOfLookups].Clear()

	if validator := c.validator.Load(); validator != nil {
		validator.Clear()
	}

	c.entries[failureOfValidation].Clear()
	c.entries[failureOfUpstreams].Clear()

	c.flushes.Add(1)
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
// reply came. What it holds is its own and has a bound (see keptReply, keptError): a reply and
// an error hold what an upstream sent, which has none.
func newResolutionFailure(request *model.Request, reply *model.Response, err error) *resolutionFailure {
	if reply == nil {
		return &resolutionFailure{err: newKeptError(err)}
	}

	told := *reply
	told.Res = keptReply(request.Req, reply.Res)

	return &resolutionFailure{reply: &told}
}

// keptReply returns what the cache keeps of reply, the failure reply to query: its RCODE, and
// its extended DNS errors if the reply to query has no more than keptReplySize with them. Each
// error is a copy: its text may be the start of a longer one, which would stay with the entry.
func keptReply(query, reply *dns.Msg) *dns.Msg {
	kept := failureFor(query, reply)
	fits := kept.Len() <= keptReplySize
	kept.Question = nil // the key has it

	opt := kept.IsEdns0()

	switch {
	case opt == nil:
	case !fits:
		kept.Extra = nil
	default:
		errs := make([]dns.EDNS0, 0, len(opt.Option))

		for _, option := range opt.Option {
			if ede, ok := option.(*dns.EDNS0_EDE); ok {
				errs = append(errs, &dns.EDNS0_EDE{InfoCode: ede.InfoCode, ExtraText: strings.Clone(ede.ExtraText)})
			}
		}

		opt.Option = errs
	}

	return kept
}

// keptError is what the cache keeps of the error that a query ended with: its text, of
// keptErrorSize at most, and whether a deadline ended the query (see shouldFallbackUpstream).
// The error itself holds what its upstreams sent, such as the certificates of one of them.
type keptError struct {
	text     string
	deadline bool
}

func newKeptError(err error) *keptError {
	return &keptError{
		text:     strings.Clone(truncateText(err.Error(), keptErrorSize)),
		deadline: errors.Is(err, context.DeadlineExceeded),
	}
}

func (e *keptError) Error() string {
	return e.text
}

// Is reports whether target is the deadline that ended the query of e
func (e *keptError) Is(target error) bool {
	return e.deadline && target == context.DeadlineExceeded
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

// failureID names what a failure belongs to, as a value: two queries have one failure if every
// field of it is the same for both, and that is so only for queries that are the same to an
// upstream. See failureKey for what the fields are.
type failureID struct {
	kind  failureKind
	group string
	// flags has the RD, CD and DO flags, and whether the query has an OPT record
	flags  byte
	name   string
	qtype  uint16
	qclass uint16
	// size is the EDNS payload size that the query goes to an upstream over UDP with
	size   uint16
	subnet subnetID
	// other says that the query has another form than a client's query, and form is the digest
	// of that query (see formOf): the records of a query have no bound, and an entry has one
	other bool
	form  [sha256.Size]byte
}

// none reports whether id is the zero value, the key of a query that the cache neither answers
// nor keeps (see failureKey)
func (id failureID) none() bool {
	return id.kind == 0
}

// subnetID is the client subnet of a failureID. The zero value is no subnet.
type subnetID struct {
	sent    bool
	family  uint16
	netmask uint8
	scope   uint8
	address netip.Addr
}

// failureKey names what a failure of kind belongs to: the upstream group, the name in lower
// case, the type and the class (RFC 9520 §3.2), and what else of the query a reply of an
// upstream can depend on: the RD, CD and DO flags, whether the query has an OPT record, the
// payload size that it goes out with over UDP (see udpPayloadSize), and subnet, the client
// subnet that goes to the upstream. The AD flag is no part of it. A plain query has nothing else
// (see plainQuery). A query in another form has the digest of all of it as it goes out in its
// key too (see formOf), and no key, the zero value, if it cannot be packed: it goes to no
// upstream.
func failureKey(kind failureKind, group string, query *dns.Msg, subnet *dns.EDNS0_SUBNET) failureID {
	const (
		flagRD = 1
		flagCD = 2
		flagDO = 4
		// an upstream sends no extended error to a query without an OPT record, so the failure
		// of such a query is not the one that a client with EDNS gets
		flagOPT = 8
	)

	opt := query.IsEdns0()
	key := failureID{kind: kind, group: group, size: udpPayloadSize(opt)}

	if query.RecursionDesired {
		key.flags |= flagRD
	}

	if query.CheckingDisabled {
		key.flags |= flagCD
	}

	if opt != nil {
		key.flags |= flagOPT
	}

	if opt != nil && opt.Do() {
		key.flags |= flagDO
	}

	if len(query.Question) > 0 {
		question := query.Question[0]
		key.name, key.qtype, key.qclass = canonicalName(question.Name), question.Qtype, question.Qclass
	}

	if subnet != nil {
		// one address for the two forms in which a slice holds an IPv4 address
		address, _ := netip.AddrFromSlice(subnet.Address)

		key.subnet = subnetID{
			sent: true, family: subnet.Family, netmask: subnet.SourceNetmask, scope: subnet.SourceScope,
			address: address.Unmap(),
		}
	}

	if !plainQuery(query, opt) {
		form, packed := formOf(query, subnet)
		if !packed {
			return failureID{}
		}

		key.other, key.form = true, form
	}

	return key
}

// canonicalName returns name in the form in which two spellings of one name are the same
// (RFC 4343): in lower case. That is name itself, and nothing new, if it has no capital letter.
func canonicalName(name string) string {
	for i := range len(name) {
		if c := name[i]; 'A' <= c && c <= 'Z' {
			return string(appendCanonicalName(make([]byte, 0, len(name)), name))
		}
	}

	return name
}

// appendCanonicalName appends name, the name of a question, to key in lower case
func appendCanonicalName(key []byte, name string) []byte {
	for i := range len(name) {
		c := name[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}

		key = append(key, c)
	}

	return key
}

// plainQuery reports whether query has the form in which a client of a resolver sends one, and
// nothing that failureKey does not name: a query with one question, with no flag but RD, AD and
// CD, and with no record but an OPT record that has no flag but DO, EDNS version 0 and no option
// but one client subnet. opt is its OPT record.
func plainQuery(query *dns.Msg, opt *dns.OPT) bool {
	// the DO flag in the TTL field of an OPT record, which holds the version and the upper bits
	// of the RCODE too (RFC 6891 section 6.1.3)
	const optDO = 1 << 15

	if len(query.Question) != 1 || query.Opcode != dns.OpcodeQuery || query.Rcode != dns.RcodeSuccess ||
		query.Response || query.Authoritative || query.Truncated || query.RecursionAvailable || query.Zero ||
		len(query.Answer) != 0 || len(query.Ns) != 0 {
		return false
	}

	if opt == nil {
		return len(query.Extra) == 0
	}

	if len(query.Extra) != 1 || opt.Hdr.Name != "." || opt.Hdr.Ttl&^optDO != 0 || len(opt.Option) > 1 {
		return false
	}

	if len(opt.Option) == 1 {
		_, subnet := opt.Option[0].(*dns.EDNS0_SUBNET)

		return subnet
	}

	return true
}

// formOf returns the digest of query, a query that is no plain one, as it goes to an upstream
// with subnet (see withSubnet) and is packed there: two such queries have one digest if and only
// if they are one message to the upstream, but for the ID and the case of the name of a
// question. packed is false for a message that cannot be packed.
func formOf(query *dns.Msg, subnet *dns.EDNS0_SUBNET) (form [sha256.Size]byte, packed bool) {
	sent := withSubnet(query, subnet)
	if sent == query {
		sent = util.CopyMsg(query)
	}

	sent.Id = 0
	sent.Compress = false

	for i := range sent.Question {
		sent.Question[i].Name = canonicalName(sent.Question[i].Name)
	}

	wire, err := sent.Pack()
	if err != nil {
		return form, false
	}

	return sha256.Sum256(wire), true
}

// FailureCacheResolver keeps the failures of the upstreams in the cache of resolution
// failures: a query that got no reply, or a failure reply, gets that failure again for a
// while. It is below the cache of answers and the ECS resolver, and above every resolver
// that asks an upstream, so a kept failure stands in for the query that would go out. The
// lookups of the validator go to the upstreams beside it, through one of their own (see
// NewDNSSECResolver).
type FailureCacheResolver struct {
	NextResolver
	typed

	failures *FailureCache
	// kind is the kind of failure that it keeps: of the upstreams, or of the validator's lookups
	kind failureKind
	// upstreams picks the upstream group of a client when there are several
	upstreams *UpstreamTreeResolver
	// conditional says which requests go to an upstream of their client alone: they pass the
	// cache of failures as they pass the cache of answers
	conditional *ConditionalUpstreamResolver
}

// NewFailureCacheResolver creates the resolver that keeps the failures of the upstreams in
// failures. upstream is the resolver of the default upstreams.
func NewFailureCacheResolver(failures *FailureCache, upstream Resolver) ChainedResolver {
	return newFailureCacheResolver(failureOfUpstreams, failures, upstream)
}

// newFailureCacheResolver creates the resolver that keeps the failures of kind in failures
func newFailureCacheResolver(kind failureKind, failures *FailureCache, upstream Resolver) *FailureCacheResolver {
	r := &FailureCacheResolver{
		typed:    withType("failure_cache"),
		failures: failures,
		kind:     kind,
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
// kept: a query that was given up before it was resolved, and one that was asked before the
// cache was emptied (see FailureCache.asking).
func (r *FailureCacheResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if r.conditional.mapsForClient(request) {
		return r.next.Resolve(ctx, request)
	}

	var (
		key   failureID
		keyed bool
		last  *resolutionFailure
	)

	when := r.failures.asking()

	if !r.failures.holdsNone(r.kind) {
		var refused *resolutionFailure

		key, keyed = r.key(ctx, request), true
		if refused, last = r.failures.lookup(key); refused != nil {
			return r.again(ctx, request, refused)
		}
	}

	response, err := r.next.Resolve(ctx, request)

	switch {
	case err == nil && !isFailure(response):
		// not only if a failure was kept when the query was asked: one may have come since
		if !r.failures.holdsNone(r.kind) {
			if !keyed {
				key = r.key(ctx, request)
			}

			r.failures.resolved(key, when)
		}
	case errors.Is(err, context.Canceled):
		// not kept
	default:
		if !keyed {
			key = r.key(ctx, request)
		}

		r.failures.keep(key, when, last, newResolutionFailure(request, response, err), time.Time{})
	}

	return response, err
}

// KeptUntil returns the time until which the query of request is refused for the failure that
// the cache keeps of it, and the zero time if it is asked. The validator asks it of the
// resolver of its lookups (see dnssec.Resolver).
func (r *FailureCacheResolver) KeptUntil(ctx context.Context, request *model.Request) time.Time {
	return r.failures.refusedUntil(r.key(ctx, request))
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
func (r *FailureCacheResolver) key(ctx context.Context, request *model.Request) failureID {
	group := ""

	if r.upstreams != nil {
		_, logger := r.log(ctx)
		group = r.upstreams.upstreamGroupByClient(logger, request)
	}

	return failureKey(r.kind, group, request.Req, util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req))
}
