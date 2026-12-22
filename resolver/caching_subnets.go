package resolver

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

const (
	// forSubnets begins the name in the key of what is kept for the queries that go to the
	// upstream with an ECS option, and ends the name of a subnet in it. No name has a zero octet.
	forSubnets = "\x00"

	// subnetsKept is the number of client subnets of one address family whose answers are kept
	// for a name and a type (RFC 7871 §11.3, which gives no number). A further one is not kept.
	subnetsKept = 100

	// noScope is the scope of a reply that is tied to no network, and so one for all clients: a
	// reply without an ECS option (RFC 7871 §7.3), or without an answer (see scopeOf)
	noScope = -1
)

// keptSubnet is what the index of a name and type has of one kept answer: the subnet whose
// query it answers, the scope of its reply, which says what network it is for, and its end in
// milliseconds, as exact as the cache below has it
type keptSubnet struct {
	subnet  string
	scope   int
	expires int64
}

// subnetCache is the cache of answers with the index of each name and type. It makes the index
// from the answers that are put into it, by this resolver or from another instance: the Redis
// cache is above it. The index is an entry of the cache below, so it is not sent on.
type subnetCache struct {
	cache.ExpiringCache[[]byte]

	// onClear gets the size of the cache after it was cleared
	onClear func(newSize int)

	index sync.Mutex
}

var _ cache.ReloadPublishable[[]byte] = (*subnetCache)(nil)

// Put keeps val, and the subnet of key in the index if key is that of an answer to a query with
// one. It keeps neither when the index is full (see note).
func (c *subnetCache) Put(key string, val *[]byte, ttl time.Duration) {
	if c.note(key, val, ttl) {
		c.ExpiringCache.Put(key, val, ttl)
	}
}

// Clear empties the cache and reports its new size. When another instance flushes its cache, the
// Redis cache above calls this without FlushCaches.
func (c *subnetCache) Clear() {
	c.ExpiringCache.Clear()
	c.onClear(c.TotalCount())
}

// SetReloadPublisher passes the publisher of reloaded entries on to the cache below, if that
// reloads entries
func (c *subnetCache) SetReloadPublisher(publish func(key string, val *[]byte, ttl time.Duration)) {
	if below, ok := c.ExpiringCache.(cache.ReloadPublishable[[]byte]); ok {
		below.SetReloadPublisher(publish)
	}
}

// subnetName names the client subnet of option: its address family, its source prefix and the
// address bits within that. Two options name one subnet if they have one name.
func subnetName(option *dns.EDNS0_SUBNET) string {
	name := strconv.Itoa(int(option.Family)) + "/" + strconv.Itoa(int(option.SourceNetmask)) + "/"
	if option.SourceNetmask > 0 {
		name += ClientSubnet(option).Addr().String()
	}

	return name
}

// subnetOf returns the ECS option of the client subnet that name names, or nil if it names none
func subnetOf(name string) *dns.EDNS0_SUBNET {
	var address string

	option := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET}
	if n, _ := fmt.Sscanf(name, "%d/%d/%s", &option.Family, &option.SourceNetmask, &address); n < 2 {
		return nil
	}

	switch {
	case option.SourceNetmask > 0:
		option.Address = net.ParseIP(address)
	case option.Family == ecsFamilyIPv4:
		option.Address = net.IPv4zero
	case option.Family == ecsFamilyIPv6:
		option.Address = net.IPv6zero
	}

	if subnetName(option) != name {
		return nil
	}

	return option
}

// subnetKey returns the key of the answer to a query for question that went to the upstream
// with the client subnet of that name, or of the index of the name and type without one
func subnetKey(question dns.Question, subnet string) string {
	return util.GenerateCacheKey(dns.Type(question.Qtype), forSubnets+subnet+forSubnets+util.ExtractDomain(question))
}

// holds reports whether the answer to a query with the option from, whose reply had scope, is
// one for a query with the option asked too, or without one if asked is nil: for all clients
// without an ECS option in the reply (RFC 7871 §7.3), else for the network at the scope (§7.3.1).
func holds(from *dns.EDNS0_SUBNET, scope int, asked *dns.EDNS0_SUBNET) bool {
	switch {
	case asked != nil && subnetName(from) == subnetName(asked):
		return true
	case from.SourceNetmask == 0:
		// the answer to a query with a prefix of no bits is one for such queries only
		return false
	case scope == noScope:
		return true
	case asked != nil && scope > 0 &&
		ClientSubnet(from).Addr().IsUnspecified() != ClientSubnet(asked).Addr().IsUnspecified():
		// A prefix without address bits names no network: the upstream answers it for one of its
		// choice (RFC 7871 §7.3). An answer for a network is for the queries of its kind only, with
		// address bits or without; one for every address, with a scope of 0, is for both.
		return false
	case asked == nil || from.Family != asked.Family ||
		scope > int(from.SourceNetmask) || scope > int(asked.SourceNetmask):
		// the network at the scope is no longer than either prefix
		return false
	}

	at, err := ClientSubnet(from).Addr().Prefix(scope)

	return err == nil && at.Contains(ClientSubnet(asked).Addr())
}

// subnetsOf returns the index under key, that of a name and type: the subnets whose answers are
// kept and have not expired
func (c *subnetCache) subnetsOf(key string) (kept []keptSubnet) {
	val, _ := c.Get(key)
	if val == nil {
		return nil
	}

	now := time.Now().UnixMilli()

	for line := range strings.SplitSeq(string(*val), "\n") {
		var entry keptSubnet

		_, err := fmt.Sscanf(line, "%s %d %d", &entry.subnet, &entry.scope, &entry.expires)
		if err == nil && entry.expires > now {
			kept = append(kept, entry)
		}
	}

	return kept
}

// keptFor returns the answer that is kept for a query for question with the option asked: the
// one to a query with that very subnet, or else the one for the longest network that holds the
// subnet (RFC 7871 §7.3.2), with the option of its reply (see told). See holds for asked nil.
func (r *CachingResolver) keptFor(logger *logrus.Entry, question dns.Question, asked *dns.EDNS0_SUBNET,
) (*dns.Msg, time.Duration) {
	type candidate struct {
		from *dns.EDNS0_SUBNET
		rank int
	}

	var (
		candidates []candidate
		own        string
	)

	// The answer to a query with this very subnet is the longest match for it (RFC 7871 §7.3.2).
	// It is looked up first and without the index, which a full cache may have dropped.
	if asked != nil {
		own = subnetName(asked)

		if res, ttl := r.keptUnder(logger, question, asked, asked); res != nil {
			return res, ttl
		}
	}

	for _, entry := range r.subnets.subnetsOf(subnetKey(question, "")) {
		from := subnetOf(entry.subnet)
		if from == nil || entry.subnet == own || !holds(from, entry.scope, asked) {
			continue
		}

		candidates = append(candidates, candidate{from: from, rank: entry.scope})
	}

	slices.SortStableFunc(candidates, func(a, b candidate) int { return cmp.Compare(b.rank, a.rank) })

	for _, c := range candidates {
		if res, ttl := r.keptUnder(logger, question, c.from, asked); res != nil {
			return res, ttl
		}
	}

	return nil, 0
}

// keptUnder returns the answer that is kept for the queries with the option from, as the reply
// to a query with the option asked: with asked and its scope as the option. It returns none if
// that answer is not one for such a query (see holds).
func (r *CachingResolver) keptUnder(logger *logrus.Entry, question dns.Question, from, asked *dns.EDNS0_SUBNET,
) (*dns.Msg, time.Duration) {
	res, ttl := r.kept(logger, question, subnetKey(question, subnetName(from)))

	// the answer says itself what it is for: the index may be that of another answer
	if res == nil || !holds(from, scopeOf(res), asked) {
		return nil, 0
	}

	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](res)

	switch {
	case answered == nil || asked == nil:
		util.RemoveEdns0Record(res)
	case subnetName(from) == subnetName(asked) || ClientSubnet(from).Addr().IsUnspecified():
		// An address is told with the answer to this very subnet's query, or to one that named
		// none either: with another subnet's answer it would be that of another client
		util.SetEdns0Option(res, told(asked, answered))
	default:
		util.SetEdns0Option(res, withScope(asked, answered.SourceScope))
	}

	return res, ttl
}

// withScope returns the ECS option of the reply to a query with the option asked: that option,
// with scope (RFC 7871 §7.2.2)
func withScope(asked *dns.EDNS0_SUBNET, scope uint8) *dns.EDNS0_SUBNET {
	option := *asked
	option.SourceScope = scope

	return &option
}

// scopeOf returns the scope that the reply res has for the cache: that of its ECS option, or
// noScope without one. A reply with no record in its Answer section has noScope too: what its
// other sections hold "MUST NOT be tied to a network" (RFC 7871 §7.3.1, and §7.4).
func scopeOf(res *dns.Msg) int {
	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](res)
	if answered == nil || len(res.Answer) == 0 {
		return noScope
	}

	return int(answered.SourceScope)
}

// told returns the ECS option of the reply to a query with the option asked that was answered
// with answered: asked with that scope, and where asked names a prefix and no address, with the
// address that answered tells (see ToldAddress)
func told(asked, answered *dns.EDNS0_SUBNET) *dns.EDNS0_SUBNET {
	scope := answered.SourceScope
	if scope > 0 && answered.Family != asked.Family {
		// The scope counts bits of an address of the other family, in which a prefix of 0 goes to
		// an upstream over that transport (sentTo). Of such an answer the reply says the option's
		// own prefix, from the cache as the first time. A scope of 0 is 0 in either family.
		scope = asked.SourceNetmask
	}

	option := withScope(asked, scope)

	if address := ToldAddress(asked, answered); address != nil {
		option.Address = address
	}

	return option
}

// ToldAddress returns the address that answered, the ECS option of a reply, tells a query whose
// option asked names a prefix and no address: the one "used to generate the answer" (RFC 7871
// §7.3), within the prefix of asked. It returns nil where asked names an address, or answered none.
func ToldAddress(asked, answered *dns.EDNS0_SUBNET) net.IP {
	if asked.SourceNetmask == 0 || !ClientSubnet(asked).Addr().IsUnspecified() ||
		answered.Family != asked.Family || answered.SourceNetmask == 0 {
		return nil
	}

	within := *answered
	within.SourceNetmask = asked.SourceNetmask

	return ClientSubnet(&within).Addr().AsSlice()
}

// replyOption returns the ECS option that the answer res to a query with the option asked is
// kept with (see told), or none if res has none or the query had no subnet. The scope of a
// reply without an answer is taken "as though it were zero" (RFC 7871 §7.4): its address stays.
func replyOption(asked *dns.EDNS0_SUBNET, res *dns.Msg) *dns.EDNS0_SUBNET {
	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](res)
	if asked == nil || answered == nil {
		return nil
	}

	if len(res.Answer) == 0 {
		return withScope(told(asked, answered), 0)
	}

	return told(asked, answered)
}

// withoutScope gives res, if it is a reply without an answer to a query with the option asked,
// the ECS option that it is kept with (see replyOption): it is passed on as it is kept
func withoutScope(asked *dns.EDNS0_SUBNET, res *dns.Msg) {
	if option := replyOption(asked, res); option != nil && len(res.Answer) == 0 {
		util.SetEdns0Option(res, option)
	}
}

// note puts the subnet of key into the index of its name and type, if key is that of an answer
// to a query with one: val, which is kept for ttl. It reports false if val is not to be kept:
// the index has subnetsKept other subnets of the address family (RFC 7871 §11.3).
func (c *subnetCache) note(key string, val *[]byte, ttl time.Duration) bool {
	qType, name := util.ExtractCacheKey(key)

	subnet, domain, found := strings.Cut(strings.TrimPrefix(name, forSubnets), forSubnets)
	if !strings.HasPrefix(name, forSubnets) || !found || subnet == "" {
		return true
	}

	res := new(dns.Msg)
	if ttl <= 0 || res.Unpack(*val) != nil {
		return false
	}

	// the answer says itself what it is for
	entry := keptSubnet{subnet: subnet, scope: scopeOf(res), expires: time.Now().Add(ttl).UnixMilli()}

	indexKey := util.GenerateCacheKey(qType, forSubnets+forSubnets+domain)

	c.index.Lock()
	defer c.index.Unlock()

	family, _, _ := strings.Cut(entry.subnet, "/")
	others, last := 0, entry.expires

	var index strings.Builder

	for _, kept := range c.subnetsOf(indexKey) {
		if kept.subnet == entry.subnet {
			continue
		}

		if strings.HasPrefix(kept.subnet, family+"/") {
			others++
		}

		last = max(last, kept.expires)

		fmt.Fprintf(&index, "%s %d %d\n", kept.subnet, kept.scope, kept.expires)
	}

	if others >= subnetsKept {
		return false
	}

	fmt.Fprintf(&index, "%s %d %d\n", entry.subnet, entry.scope, entry.expires)

	value := []byte(index.String())
	c.ExpiringCache.Put(indexKey, &value, time.Until(time.UnixMilli(last))+time.Second)

	return true
}
