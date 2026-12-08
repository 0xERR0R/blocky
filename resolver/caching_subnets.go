package resolver

import (
	"cmp"
	"fmt"
	"math"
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
	// for a name and a type (RFC 7871 §11.3; Unbound keeps 100). A further one is not kept.
	subnetsKept = 100

	// noScope is the scope of a reply without an ECS option: one for all clients (RFC 7871 §7.3)
	noScope = -1
)

// keptSubnet is what the index of a name and type has of one kept answer: the subnet whose
// query it answers, the scope of its reply, which says what network it is for, and its end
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
		name += network(option).Addr().String()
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
	case asked == nil || from.Family != asked.Family ||
		scope > int(from.SourceNetmask) || scope > int(asked.SourceNetmask):
		// the network at the scope is no longer than either prefix
		return false
	}

	at, err := network(from).Addr().Prefix(scope)

	return err == nil && at.Contains(network(asked).Addr())
}

// subnetsOf returns the index under key, that of a name and type: the subnets whose answers are
// kept and have not expired
func (c *subnetCache) subnetsOf(key string) (kept []keptSubnet) {
	val, _ := c.Get(key)
	if val == nil {
		return nil
	}

	now := time.Now().Unix()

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
// subnet (RFC 7871 §7.3.2), with asked and its scope as the option. See holds for asked nil.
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

	if asked != nil {
		own = subnetName(asked)
	}

	for _, entry := range r.subnets.subnetsOf(subnetKey(question, "")) {
		from := subnetOf(entry.subnet)
		if from == nil || !holds(from, entry.scope, asked) {
			continue
		}

		rank := entry.scope
		if entry.subnet == own {
			rank = math.MaxInt
		}

		candidates = append(candidates, candidate{from: from, rank: rank})
	}

	slices.SortStableFunc(candidates, func(a, b candidate) int { return cmp.Compare(b.rank, a.rank) })

	for _, c := range candidates {
		res, ttl := r.kept(logger, question, subnetKey(question, subnetName(c.from)))
		if res == nil {
			continue
		}

		// the answer says itself what it is for: the index may be that of another answer
		scope, answered := noScope, util.GetEdns0Option[*dns.EDNS0_SUBNET](res)
		if answered != nil {
			scope = int(answered.SourceScope)
		}

		if !holds(c.from, scope, asked) {
			continue
		}

		if answered != nil {
			util.SetEdns0Option(res, withScope(asked, answered.SourceScope))
		}

		return res, ttl
	}

	return nil, 0
}

// withScope returns the ECS option of the reply to a query with the option asked: that option,
// with scope (RFC 7871 §7.2.2)
func withScope(asked *dns.EDNS0_SUBNET, scope uint8) *dns.EDNS0_SUBNET {
	option := *asked
	option.SourceScope = scope

	return &option
}

// replyOption returns the ECS option that the answer res to a query with the option asked is
// kept with: asked, with the scope of res, or none if res has none or the query had no subnet
func replyOption(asked *dns.EDNS0_SUBNET, res *dns.Msg) *dns.EDNS0_SUBNET {
	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](res)
	if asked == nil || answered == nil {
		return nil
	}

	return withScope(asked, answered.SourceScope)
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
	entry := keptSubnet{subnet: subnet, scope: noScope, expires: time.Now().Add(ttl).Unix()}
	if answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](res); answered != nil {
		entry.scope = int(answered.SourceScope)
	}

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
	c.ExpiringCache.Put(indexKey, &value, time.Until(time.Unix(last, 0))+time.Second)

	return true
}
