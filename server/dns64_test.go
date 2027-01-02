package server

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/creasty/defaults"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Validating DNS64 chain", func() {
	It("finishes validation retries before synthesis and synthesizes from cached inputs", func(ctx context.Context) {
		const allowed = "outside.example.com."
		const anchored = "signed.example.com."
		var allowedA, anchoredAAAA, anchoredA atomic.Int32
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg).SetReply(q)
			question := q.Question[0]
			switch question.Qtype {
			case dns.TypeAAAA:
				if question.Name == anchored {
					anchoredAAAA.Add(1)
				}
			case dns.TypeA:
				switch question.Name {
				case allowed:
					allowedA.Add(1)
				case anchored:
					anchoredA.Add(1)
				}
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, 1)}}
			}

			return m
		})
		var cfg config.Config
		Expect(defaults.Set(&cfg)).Should(Succeed())
		cfg.Ports.DNS = nil
		cfg.DNS64.Enable = true
		cfg.DNSSEC.Validate = true
		cfg.DNSSEC.TrustAnchors = []string{anchored + " 300 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3"}
		cfg.Upstreams.Groups = map[string][]config.Upstream{"default": {upstream.Start()}}
		cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{"private.signed.example.com": cfg.Upstreams.Groups["default"]}
		DeferCleanup(upstream.Close)
		srv, err := NewServer(ctx, &cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })
		query := func(name string, do, cd bool) *model.Response {
			q := new(dns.Msg).SetQuestion(name, dns.TypeAAAA)
			q.SetEdns0(1232, do)
			q.CheckingDisabled = cd
			r, err := srv.queryResolver.Resolve(ctx, &model.Request{Req: q, Protocol: model.RequestProtocolUDP})
			Expect(err).Should(Succeed())

			return r
		}
		Expect(query(anchored, false, false).Res.Rcode).Should(Equal(dns.RcodeServerFailure))
		Expect(anchoredAAAA.Load()).Should(BeEquivalentTo(2))
		Expect(anchoredA.Load()).Should(BeZero())
		unchecked := query(anchored, true, true)
		Expect(unchecked.Res.Rcode).Should(Equal(dns.RcodeSuccess))
		Expect(unchecked.Res.Answer).Should(BeEmpty())
		Expect(anchoredA.Load()).Should(BeZero())
		cd := query(anchored, false, true)
		Expect(cd.RType).Should(Equal(model.ResponseTypeSYNTHESIZED))
		Expect(cd.Res.CheckingDisabled).Should(BeTrue())
		Expect(cd.Res.AuthenticatedData).Should(BeFalse())
		Expect(query("private.signed.example.com.", false, false).RType).Should(Equal(model.ResponseTypeSYNTHESIZED))
		for _, do := range []bool{false, true} {
			r := query(allowed, do, false)
			Expect(r.RType).Should(Equal(model.ResponseTypeSYNTHESIZED))
			Expect(r.Res.AuthenticatedData).Should(BeFalse())
			Expect(r.Res.Answer).Should(HaveLen(1))
			Expect(r.Res.Answer[0].(*dns.AAAA).AAAA.String()).Should(Equal("64:ff9b::c000:201"))
		}
		Expect(allowedA.Load()).Should(BeEquivalentTo(1))
	})
})

var _ = Describe("DNS64 chain with an upstream that is given by name", func() {
	const (
		upstreamFails  = "upstream-fails.example.org."
		bootstrapFails = "bootstrap-fails.example.org."
		// both fail, in this order
		bootstrapThenUpstream = "bootstrap-then-upstream.example.org."
		upstreamThenBootstrap = "upstream-then-bootstrap.example.org."
		later                 = 150 * time.Millisecond
	)

	ede := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError}
	// what the client is told of it: the error, with its source in the text (RFC 8914 section 3)
	told := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "upstream"}

	// resolve returns an AAAA query for name and the response of a server to it. The upstream
	// of the server refuses AAAA queries and answers the A query for a name that says so with
	// SERVFAIL. The bootstrap server, which is asked for the upstream's IPv6 address before
	// each query, answers with SERVFAIL once the upstream has had the AAAA query for a name
	// that says so. Of two that fail, the second does so later. With raced, the server has
	// the upstream by its address as well and asks both at once.
	resolve := func(ctx context.Context, name string, raced bool) (*dns.Msg, *dns.Msg) {
		var bootstrapFailing, bootstrapLater atomic.Bool

		bootstrap := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			question := q.Question[0]

			switch {
			case question.Qtype == dns.TypeA:
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(127, 0, 0, 1)}}
			case bootstrapFailing.Load():
				if bootstrapLater.Load() {
					time.Sleep(later)
				}

				m.Rcode = dns.RcodeServerFailure
				m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300}, AAAA: net.ParseIP("2001:db8::53")}}
			default:
				// no IPv6 address, in a reply that the bootstrap resolver does not cache
				m.Rcode = dns.RcodeRefused
			}

			return m
		})
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			question := q.Question[0]

			switch {
			case question.Qtype == dns.TypeAAAA:
				m.Rcode = dns.RcodeRefused
				bootstrapFailing.Store(question.Name != upstreamFails)
				bootstrapLater.Store(question.Name == upstreamThenBootstrap)
			case question.Name == upstreamFails, question.Name == bootstrapThenUpstream, question.Name == upstreamThenBootstrap:
				if question.Name == bootstrapThenUpstream {
					time.Sleep(later)
				}

				m.Rcode = dns.RcodeServerFailure
				m.SetEdns0(1232, false)
				m.IsEdns0().Option = []dns.EDNS0{ede}
			default:
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, 1)}}
			}

			return m
		})
		byAddress := upstream.Start()
		byName := byAddress
		byName.Host = "dns.example.net"

		var cfg config.Config
		Expect(defaults.Set(&cfg)).Should(Succeed())
		cfg.Ports.DNS = nil
		cfg.DNS64.Enable = true
		cfg.BootstrapDNS = config.BootstrapDNS{{Upstream: bootstrap.Start()}}
		cfg.Upstreams.Groups = map[string][]config.Upstream{"default": {byName}}
		if raced {
			cfg.Upstreams.Groups["default"] = []config.Upstream{byAddress, byName}
		}
		srv, err := NewServer(ctx, &cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		q := new(dns.Msg).SetQuestion(name, dns.TypeAAAA)
		q.SetEdns0(1232, false)
		r, err := srv.queryResolver.Resolve(ctx, &model.Request{Req: q, Protocol: model.RequestProtocolUDP})
		Expect(err).Should(Succeed())

		return q, r.Res
	}

	It("returns the SERVFAIL that the upstream answers the A query with", func(ctx context.Context) {
		q, r := resolve(ctx, upstreamFails, false)
		Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
		Expect(r.Question).Should(Equal(q.Question))
		Expect(r.Id).Should(Equal(q.Id))
		Expect(r.IsEdns0().Option).Should(ContainElement(told))
	})

	// The bootstrap server has the IPv4 address of the upstream, and a SERVFAIL for its IPv6
	// address is no address of that family: the A query reaches the upstream
	It("synthesizes when the bootstrap lookup for the A query gets SERVFAIL for one address family", func(ctx context.Context) {
		q, r := resolve(ctx, bootstrapFails, false)
		Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
		Expect(r.Question).Should(Equal(q.Question))
		Expect(r.Id).Should(Equal(q.Id))
		Expect(r.Answer).Should(HaveLen(1))
		Expect(r.Answer[0].(*dns.AAAA).AAAA.String()).Should(Equal("64:ff9b::c000:201"))
	})

	DescribeTable("returns the SERVFAIL of one raced upstream when the bootstrap lookup of the other gets SERVFAIL",
		func(ctx context.Context, name string) {
			q, r := resolve(ctx, name, true)
			Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Answer).Should(BeEmpty())
			Expect(r.IsEdns0().Option).Should(ContainElement(told))
		},
		Entry("before the upstream answers", bootstrapThenUpstream),
		Entry("after the upstream answered", upstreamThenBootstrap),
	)
})

// An A lookup that fails is no empty answer: its failure is the reply (RFC 6147 §5.1.6).
var _ = Describe("DNS64 chain with an upstream that fails the A query", func() {
	DescribeTable("answers the AAAA query with that failure",
		func(ctx context.Context, rcode int) {
			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				if q.Question[0].Qtype == dns.TypeA {
					m.Rcode = rcode
				}

				return m
			}).Start()

			cfg := testConfig(upstream)
			cfg.DNS64.Enable = true

			q := util.NewMsgWithQuestion("www.example.org.", dns.Type(dns.TypeAAAA))
			r := serveUDP(ctx, cfg)(q)

			Expect(r.Rcode).Should(Equal(rcode))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.Answer).Should(BeEmpty())
		},
		Entry("REFUSED", dns.RcodeRefused),
		Entry("FORMERR", dns.RcodeFormatError),
		Entry("NOTIMP", dns.RcodeNotImplemented),
	)

	// No reply is a server failure (RFC 6147 §5.1.3), and no empty answer either.
	It("answers the AAAA query with SERVFAIL when the A query gets no reply", func(ctx context.Context) {
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
			if q.Question[0].Qtype == dns.TypeA {
				return nil
			}

			return new(dns.Msg)
		}).Start()

		cfg := testConfig(upstream)
		cfg.DNS64.Enable = true
		cfg.Upstreams.Timeout = config.Duration(100 * time.Millisecond)

		q := util.NewMsgWithQuestion("www.example.org.", dns.Type(dns.TypeAAAA))
		r := serveUDP(ctx, cfg)(q)

		Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
		Expect(r.Question).Should(Equal(q.Question))
		Expect(r.Answer).Should(BeEmpty())
	})
})

// The A query of DNS64 is the client's AAAA query with the other type, so the two lookups of one
// client go to the upstream with one client subnet, and the cache keeps both answers for it.
var _ = Describe("DNS64 chain with a client subnet", func() {
	const name = "ipv4only.example.net."

	subnet := func(address string, prefix uint8) *dns.EDNS0_SUBNET {
		return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: prefix, Address: net.ParseIP(address).To4()}
	}

	DescribeTable("asks for the A records with the subnet that the AAAA query goes with",
		func(ctx context.Context, ecs config.ECS, own *dns.EDNS0_SUBNET, sent string,
			other *dns.EDNS0_SUBNET, otherAsked []string,
		) {
			var (
				lock  sync.Mutex
				asked []string
			)

			// asks returns what the upstream was asked for the name since the last call: the type of
			// each query and its client subnet
			asks := func() []string {
				lock.Lock()
				defer lock.Unlock()

				defer func() { asked = nil }()

				return asked
			}

			// the upstream has an A record for the name, and answers for the subnet of a query
			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				question := q.Question[0]
				m := new(dns.Msg).SetReply(q)

				if question.Qtype == dns.TypeA {
					m.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   net.IPv4(192, 0, 2, 1),
					}}
				}

				with := "no subnet"

				if option := util.GetEdns0Option[*dns.EDNS0_SUBNET](q); option != nil {
					with = fmt.Sprintf("%s/%d", option.Address, option.SourceNetmask)

					echo := *option
					echo.SourceScope = option.SourceNetmask
					m.SetEdns0(1232, false)
					util.SetEdns0Option(m, &echo)
				}

				if question.Name == name {
					lock.Lock()
					asked = append(asked, dns.TypeToString[question.Qtype]+" "+with)
					lock.Unlock()
				}

				return m
			})

			var cfg config.Config
			Expect(defaults.Set(&cfg)).Should(Succeed())
			cfg.Ports.DNS = nil
			cfg.DNS64.Enable = true
			cfg.ECS = ecs
			// these specs have addresses of the documentation blocks, which go upstream only with this
			cfg.ECS.SendUnroutable = true
			cfg.Upstreams.Groups = map[string][]config.Upstream{"default": {upstream.Start()}}

			srv, err := NewServer(ctx, &cfg)
			Expect(err).Should(Succeed())
			DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

			// synthesized asks for the AAAA records of the name as the client 192.0.2.77, with option
			// if it is not nil, and expects the address that is made from the A record
			synthesized := func(option *dns.EDNS0_SUBNET) {
				GinkgoHelper()

				q := new(dns.Msg).SetQuestion(name, dns.TypeAAAA)
				q.SetEdns0(1232, false)

				if option != nil {
					util.SetEdns0Option(q, option)
				}

				_, request := newRequest(ctx, net.IPv4(192, 0, 2, 77), "", model.RequestProtocolUDP, q)

				r, err := srv.resolve(ctx, request)
				Expect(err).Should(Succeed())
				Expect(r.RType).Should(Equal(model.ResponseTypeSYNTHESIZED))
				Expect(r.Res.Answer).Should(HaveLen(1))
				Expect(r.Res.Answer[0].(*dns.AAAA).AAAA.String()).Should(Equal("64:ff9b::c000:201"))
			}

			synthesized(own)
			Expect(asks()).Should(Equal([]string{"AAAA " + sent, "A " + sent}))

			// both answers are kept for that subnet
			synthesized(own)
			Expect(asks()).Should(BeEmpty())

			// A query with another subnet gets neither A answer. That there are no AAAA records
			// is no answer for a network, and is kept for all but the queries with a prefix of 0.
			synthesized(other)
			Expect(asks()).Should(Equal(otherAsked))

			synthesized(own)
			Expect(asks()).Should(BeEmpty())
		},
		Entry("the prefix of the client's option, which ecs.forward sends on",
			config.ECS{Forward: true}, subnet("198.51.100.0", 24), "198.51.100.0/24",
			subnet("203.0.113.0", 24), []string{"A 203.0.113.0/24"}),
		Entry("no address of the client for an option with a prefix of 0, also where a mask is set",
			config.ECS{IPv4Mask: 24}, subnet("0.0.0.0", 0), "0.0.0.0/0",
			nil, []string{"AAAA 192.0.2.0/24", "A 192.0.2.0/24"}),
		// RFC 7871 §7.1.1: "the shorter of the incoming query's SOURCE PREFIX-LENGTH or the server's
		// maximum". The client's /24 is within the network of that answer, and gets it.
		Entry("no more of the client's address than its option has, where a mask is longer",
			config.ECS{IPv4Mask: 24}, subnet("192.0.0.0", 16), "192.0.0.0/16",
			nil, nil),
	)
})
