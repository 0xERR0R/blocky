package server

import (
	"context"
	"net"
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
		Expect(r.IsEdns0().Option).Should(ContainElement(ede))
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
			Expect(r.IsEdns0().Option).Should(ContainElement(ede))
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
