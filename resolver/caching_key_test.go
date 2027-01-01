package resolver

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("The key of a cache entry", func() {
	type parts struct {
		view, kind, name string
		qType            uint16
	}

	keyOf := func(p parts) string {
		return cacheKey(p.view, dns.Question{Name: p.name, Qtype: p.qType, Qclass: dns.ClassINET}, p.kind)
	}

	// kept returns the parts as a key keeps them: the name without the case of its ASCII letters
	kept := func(p parts) parts {
		name := []byte(p.name)
		for i, octet := range name {
			if 'A' <= octet && octet <= 'Z' {
				name[i] = octet + 'a' - 'A'
			}
		}

		p.name = string(name)

		return p
	}

	views, _ := newUpstreamViews(config.Upstreams{Groups: config.UpstreamGroups{
		upstreamDefaultCfgName: {{Host: "192.0.2.1"}},
		"other":                {{Host: "192.0.2.2"}},
	}})

	It("is another for any two entries that differ, and is read back as the parts of its entry", func() {
		var (
			random = rand.New(rand.NewPCG(7, 32))
			kinds  = []string{answerKind, indexKind, "1/24/192.0.2.0", "1/0/", "2/56/2001:db8::"}
			types  = []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeANY, 0, 0x6130, 0xffff}

			// what a key is made of, and letters in both cases
			pieces = append([]string{views["other"], views[upstreamDefaultCfgName], ".", "a", "A", "k"}, kinds...)
			seen   = make(map[string]parts)
		)

		// random names, and names made of few pieces, so that they recur and are parts of each other
		name := func() string {
			var name strings.Builder

			if random.IntN(2) == 0 {
				for range random.IntN(4) {
					name.WriteString(pieces[random.IntN(len(pieces))])
				}
			} else {
				for range random.IntN(40) {
					name.WriteByte(byte(random.IntN(256)))
				}
			}

			return name.String() + "."
		}

		for range 300_000 {
			entry := parts{
				view:  views[[]string{upstreamDefaultCfgName, "other"}[random.IntN(2)]],
				kind:  kinds[random.IntN(len(kinds))],
				name:  name(),
				qType: types[random.IntN(len(types))],
			}
			key := keyOf(entry)

			if other, taken := seen[key]; taken && other != kept(entry) {
				Fail(fmt.Sprintf("one key for %#v and %#v", other, entry))
			}

			seen[key] = kept(entry)

			view, question, kind, ok := splitKey(key)
			if read := (parts{view, kind, question.Name, question.Qtype}); !ok || read != kept(entry) {
				Fail(fmt.Sprintf("%#v is read back as %#v", entry, read))
			}
		}

		Expect(len(seen)).Should(BeNumerically(">", 150_000))
	})

	DescribeTable("is one for two names that differ in the case of ASCII letters alone",
		func(name, other string, one bool) {
			key := func(name string) string {
				return keyOf(parts{view: views[upstreamDefaultCfgName], name: name, qType: dns.TypeA})
			}

			if one {
				Expect(key(other)).Should(Equal(key(name)))
			} else {
				Expect(key(other)).ShouldNot(Equal(key(name)))
			}
		},
		Entry("ASCII letters of another case", "Example.COM.", "eXAMPLE.com.", true),
		Entry("another letter", "example.com.", "exemple.com.", false),
		Entry("a letter outside ASCII in another case", "\u00c4.example.", "\u00e4.example.", false),
	)

	// upstreamOption gives no option for a query that goes to the upstream without a client subnet
	It("has the kind of an answer without a subnet for a query that goes without one", func() {
		Expect(subnetName(nil)).Should(Equal(answerKind))
		Expect(subnetOf(subnetName(nil))).Should(BeNil())
		Expect(ClientSubnet(nil).IsValid()).Should(BeFalse())
	})

	DescribeTable("is not read back from a key of another form",
		func(key string) {
			_, _, _, ok := splitKey(key)
			Expect(ok).Should(BeFalse())
		},
		Entry("too short for a view and a type", "\x00\x01example.com"),
		Entry("without the end of its kind", views[upstreamDefaultCfgName]+"\x01\x01example.com"),
	)

	Describe("The view of an upstream group", func() {
		upstream := config.Upstream{
			Net: config.NetProtocolTcpTls, Host: "dns.example", Port: 853, Path: "/dns-query", CommonName: "dns.example",
			CertificateFingerprints: []config.CertificateFingerprint{{1}}, IPs: []net.IP{net.ParseIP("192.0.2.1")},
		}

		viewOf := func(strategy config.UpstreamStrategy, upstreams ...config.Upstream) string {
			views, err := newUpstreamViews(config.Upstreams{
				Strategy: strategy,
				Groups:   config.UpstreamGroups{upstreamDefaultCfgName: upstreams},
			})
			Expect(err).Should(Succeed())

			return views[upstreamDefaultCfgName]
		}

		It("is as long as a key has it", func() {
			Expect(viewOf(config.UpstreamStrategyStrict, upstream)).Should(HaveLen(viewLength))
		})

		DescribeTable("is another when a field of an upstream is",
			func(change func(*config.Upstream)) {
				changed := upstream
				change(&changed)

				Expect(viewOf(config.UpstreamStrategyStrict, changed)).
					ShouldNot(Equal(viewOf(config.UpstreamStrategyStrict, upstream)))
			},
			Entry("the protocol", func(u *config.Upstream) { u.Net = config.NetProtocolHttps }),
			Entry("the host", func(u *config.Upstream) { u.Host = "dns.example.net" }),
			Entry("the port", func(u *config.Upstream) { u.Port = 8853 }),
			Entry("the path", func(u *config.Upstream) { u.Path = "/" }),
			Entry("the name of its certificate", func(u *config.Upstream) { u.CommonName = "dns.example.net" }),
			Entry("the pinned certificate", func(u *config.Upstream) {
				u.CertificateFingerprints = []config.CertificateFingerprint{{2}}
			}),
			Entry("the address of a DNS stamp", func(u *config.Upstream) { u.IPs = []net.IP{net.ParseIP("192.0.2.2")} }),
		)

		It("is another for other upstreams, another order of them and another strategy", func() {
			other := upstream
			other.Host = "dns.example.net"

			views := map[string]bool{
				viewOf(config.UpstreamStrategyStrict, upstream):           true,
				viewOf(config.UpstreamStrategyStrict, upstream, upstream): true,
				viewOf(config.UpstreamStrategyStrict, upstream, other):    true,
				viewOf(config.UpstreamStrategyStrict, other, upstream):    true,
				viewOf(config.UpstreamStrategyParallelBest, upstream):     true,
				viewOf(config.UpstreamStrategyStrict):                     true,
			}
			Expect(views).Should(HaveLen(6))
		})

		It("is one for the groups of the same upstreams, whatever their names", func() {
			views, err := newUpstreamViews(config.Upstreams{Groups: config.UpstreamGroups{
				upstreamDefaultCfgName: {upstream},
				"laptop":               {upstream},
				"192.0.2.0/24":         {upstream, upstream},
			}})
			Expect(err).Should(Succeed())
			Expect(views["laptop"]).Should(Equal(views[upstreamDefaultCfgName]))
			Expect(views["192.0.2.0/24"]).ShouldNot(Equal(views[upstreamDefaultCfgName]))
		})

		It("fails for a group with an upstream that cannot be written", func(ctx context.Context) {
			_, err := NewCachingResolver(ctx, config.Caching{}, config.DNSSEC{}, config.ECS{},
				config.Upstreams{Groups: config.UpstreamGroups{"laptop": {{IPs: []net.IP{{1}}}}}}, nil, nil)
			Expect(err).Should(MatchError(ContainSubstring("upstream group 'laptop'")))
		})
	})
})
