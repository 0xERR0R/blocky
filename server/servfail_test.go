package server

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Server with an upstream that answers SERVFAIL", func() {
	const later = 150 * time.Millisecond

	ede := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError}
	// what the client is told of it: the error, with its source in the text (RFC 8914 section 3)
	told := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "upstream"}

	// failing returns an upstream that answers every query with SERVFAIL and an extended DNS
	// error, after the time that delay holds
	failing := func(delay *atomic.Int64) config.Upstream {
		return resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(*dns.Msg) *dns.Msg {
			time.Sleep(time.Duration(delay.Load()))

			m := new(dns.Msg)
			m.Rcode = dns.RcodeServerFailure
			m.SetEdns0(1232, false)
			m.IsEdns0().Option = []dns.EDNS0{ede}

			return m
		}).Start()
	}

	// answering returns an upstream that answers every query with an address
	answering := func() config.Upstream {
		return resolver.NewMockUDPUpstreamServer().WithAnswerRR("example.org. 300 IN A 192.0.2.1").Start()
	}

	// byName returns upstream as it is configured by a hostname, which a bootstrap lookup resolves
	byName := func(upstream config.Upstream) config.Upstream {
		upstream.Host = "dns.example.net"

		return upstream
	}

	// newConfig returns the configuration of a server with the upstreams group
	newConfig := testConfig

	// serve starts a server with cfg. What it returns sends an A query for name, with EDNS, to
	// the UDP listener of the server and returns the query with what comes back for it
	serve := func(ctx context.Context, cfg *config.Config) func(name string) (*dns.Msg, *dns.Msg) {
		send := serveUDP(ctx, cfg)

		return func(name string) (*dns.Msg, *dns.Msg) {
			q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
			q.SetEdns0(1232, false)

			return q, send(q)
		}
	}

	// expectOwnFailure expects r to be the SERVFAIL for the query q that the server makes itself
	// when resolution ends without a reply: it has no extended DNS error, as no upstream told why
	expectOwnFailure := func(q, r *dns.Msg) {
		GinkgoHelper()
		Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
		Expect(r.Id).Should(Equal(q.Id))
		Expect(r.Question).Should(Equal(q.Question))
		Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(BeNil())
	}

	// expectAliasFailure expects r to be the SERVFAIL that customDNS answers the query q for an
	// alias with when the target of the alias gets SERVFAIL: a response of the resolver chain,
	// without the CNAME record. It has the extended DNS error of the upstream's SERVFAIL for the
	// target if the query for the target has an OPT record, which validation gives it.
	expectAliasFailure := func(withError bool) func(q, r *dns.Msg) {
		return func(q, r *dns.Msg) {
			GinkgoHelper()
			Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.Answer).Should(BeEmpty())

			if withError {
				Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(Equal(told))
			} else {
				Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(BeNil())
			}
		}
	}

	// expectUpstreamFailure expects r to be the SERVFAIL that the upstream answered the query q with
	expectUpstreamFailure := func(q, r *dns.Msg) {
		GinkgoHelper()
		Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
		Expect(r.Id).Should(Equal(q.Id))
		Expect(r.Question).Should(Equal(q.Question))
		Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(Equal(told))
	}

	It("passes on the SERVFAIL that the upstream answers the client's query with", func(ctx context.Context) {
		query := serve(ctx, newConfig(failing(new(atomic.Int64))))

		expectUpstreamFailure(query("www.example.org."))
	})

	It("answers the client's query with its own SERVFAIL when the bootstrap lookup for the upstream gets SERVFAIL", func(ctx context.Context) {
		cfg := newConfig(byName(answering()))
		cfg.BootstrapDNS = config.BootstrapDNS{{Upstream: failing(new(atomic.Int64))}}

		expectOwnFailure(serve(ctx, cfg)("www.example.org."))
	})

	DescribeTable("ends a customDNS alias in SERVFAIL for the client's query when its target gets SERVFAIL",
		func(ctx context.Context, conditional, validate bool) {
			cfg := newConfig(failing(new(atomic.Int64)))
			if conditional {
				cfg = newConfig(answering())
				cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{"example.net": {failing(new(atomic.Int64))}}
			}

			cfg.CustomDNS.Mapping = config.CustomDNSMapping{"alias.example.org": {&dns.CNAME{Target: "target.example.net."}}}
			cfg.DNSSEC.Validate = validate

			expectAliasFailure(validate)(serve(ctx, cfg)("alias.example.org."))
		},
		Entry("from a default upstream", false, false),
		Entry("from a conditional upstream", true, false),
		Entry("from a default upstream with validation", false, true),
	)

	DescribeTable("passes on the SERVFAIL of one raced upstream when the bootstrap lookup for the other gets SERVFAIL",
		func(ctx context.Context, upstreamLater, bootstrapLater time.Duration) {
			var upstreamDelay, bootstrapDelay atomic.Int64

			upstream := failing(&upstreamDelay)
			cfg := newConfig(upstream, byName(upstream))
			cfg.BootstrapDNS = config.BootstrapDNS{{Upstream: failing(&bootstrapDelay)}}

			query := serve(ctx, cfg)

			upstreamDelay.Store(int64(upstreamLater))
			bootstrapDelay.Store(int64(bootstrapLater))

			expectUpstreamFailure(query("www.example.org."))
		},
		Entry("before the upstream answers", later, time.Duration(0)),
		Entry("after the upstream answered", time.Duration(0), later),
	)

	DescribeTable("passes on the SERVFAIL of a conditional upstream under the name that the client asked for",
		func(ctx context.Context, raced bool, upstreamLater, bootstrapLater time.Duration) {
			var upstreamDelay, bootstrapDelay atomic.Int64

			upstream := failing(&upstreamDelay)
			cfg := newConfig(answering())
			cfg.BootstrapDNS = config.BootstrapDNS{{Upstream: failing(&bootstrapDelay)}}
			cfg.Conditional.Rewrite = map[string]string{"example.org": "example.net"}
			cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{"example.net": {upstream}}
			if raced {
				cfg.Conditional.Mapping.Upstreams["example.net"] = []config.Upstream{upstream, byName(upstream)}
			}

			query := serve(ctx, cfg)

			upstreamDelay.Store(int64(upstreamLater))
			bootstrapDelay.Store(int64(bootstrapLater))

			expectUpstreamFailure(query("www.example.org."))
		},
		Entry("which is the only one", false, time.Duration(0), time.Duration(0)),
		Entry("when the bootstrap lookup for another one, raced with it, gets SERVFAIL before it answers",
			true, later, time.Duration(0)),
		Entry("when the bootstrap lookup for another one, raced with it, gets SERVFAIL after it answered",
			true, time.Duration(0), later),
	)
})

// An RCODE above 15 has its upper bits in the OPT record of the upstream's reply (RFC 6891
// §6.1.3), which is of that hop (§6.1.1), and a client that sent no OPT record gets none (§7).
var _ = Describe("Server with an upstream that answers with an RCODE above 15", func() {
	DescribeTable("answers the client's query with SERVFAIL",
		func(ctx context.Context, rcode int, edns bool) {
			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(*dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.Rcode = rcode
				m.SetEdns0(1232, false)

				return m
			}).Start()

			q := util.NewMsgWithQuestion("www.example.org.", dns.Type(dns.TypeA))
			if edns {
				q.SetEdns0(1232, false)
			}

			r := serveUDP(ctx, testConfig(upstream))(q)
			Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.IsEdns0() != nil).Should(Equal(edns))
		},
		Entry("BADVERS, for a query with EDNS", dns.RcodeBadVers, true),
		Entry("BADVERS, for a query without EDNS", dns.RcodeBadVers, false),
		Entry("BADCOOKIE, for a query without EDNS", dns.RcodeBadCookie, false),
	)

	// DNS64 decides by the RCODE as the upstream gave it: for the AAAA query it is no answer
	// like any other but NXDOMAIN and SERVFAIL (RFC 6147 §5.1.2), and for the A query it is
	// the basis of the reply (§5.1.6).
	DescribeTable("with DNS64,",
		func(ctx context.Context, aaaaFails, aFails bool, rcode, answers int) {
			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				question := q.Question[0]

				switch {
				case question.Qtype == dns.TypeAAAA && aaaaFails, question.Qtype == dns.TypeA && aFails:
					m.Rcode = dns.RcodeBadCookie
					m.SetEdns0(1232, false)
				case question.Qtype == dns.TypeA:
					m.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   net.IPv4(192, 0, 2, 1),
					}}
				}

				return m
			}).Start()

			cfg := testConfig(upstream)
			cfg.DNS64.Enable = true

			q := util.NewMsgWithQuestion("www.example.org.", dns.Type(dns.TypeAAAA))
			r := serveUDP(ctx, cfg)(q)

			Expect(r.Rcode).Should(Equal(rcode))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.Answer).Should(HaveLen(answers))
		},
		Entry("still synthesizes when the AAAA query gets it and the A query an address",
			true, false, dns.RcodeSuccess, 1),
		Entry("answers SERVFAIL when the A query gets it", false, true, dns.RcodeServerFailure, 0),
		Entry("answers SERVFAIL when both queries get it", true, true, dns.RcodeServerFailure, 0),
	)
})
