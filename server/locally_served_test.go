package server

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Server answering a locally-served zone", func() {
	// answering returns an upstream that answers every query with an address
	answering := func() config.Upstream {
		return resolver.NewMockUDPUpstreamServer().WithAnswerRR("example.org. 300 IN A 192.0.2.1").Start()
	}

	// withRcode returns what an upstream answers every query with: a reply with rcode and nothing else
	withRcode := func(rcode int) func(*dns.Msg) *dns.Msg {
		return func(*dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			m.Rcode = rcode

			return m
		}
	}

	// soaOwners returns the owners of the SOA records in the authority section of r
	soaOwners := func(r *dns.Msg) []string {
		var owners []string

		for _, rr := range r.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				owners = append(owners, soa.Hdr.Name)
			}
		}

		return owners
	}

	DescribeTable("answers a name above one that a rewrite makes visible with NODATA, and then that name",
		func(ctx context.Context, resolverName, key, mapped string) {
			cfg := testConfig(answering())
			rewrite := map[string]string{key: "internal.example"}

			switch resolverName {
			case "custom DNS":
				cfg.CustomDNS.Rewrite = rewrite
				cfg.CustomDNS.Mapping = config.CustomDNSMapping{mapped: {&dns.A{A: net.ParseIP("192.168.178.5")}}}
			case "conditional":
				upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
					r, _ := util.NewMsgWithAnswer(q.Question[0].Name, 300, A, "192.168.178.5")

					return r
				}).Start()

				cfg.Conditional.Rewrite = rewrite
				cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{mapped: {upstream}}
			}

			send := serveUDP(ctx, cfg)

			parent := send(util.NewMsgWithQuestion("floor.lab.home.arpa.", A))
			Expect(parent.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(parent.Answer).Should(BeEmpty())
			Expect(soaOwners(parent)).Should(Equal([]string{"home.arpa."}))

			child := send(util.NewMsgWithQuestion("nas.floor.lab.home.arpa.", A))
			Expect(child.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(child.Answer).Should(HaveExactElements(BeDNSRecord("nas.floor.lab.home.arpa.", A, "192.168.178.5")))
		},
		Entry("custom DNS, rewriting a name in arpa", "custom DNS", "lab.home.arpa", "nas.floor.internal.example"),
		Entry("custom DNS, rewriting arpa", "custom DNS", "arpa", "nas.floor.lab.home.internal.example"),
		Entry("conditional, rewriting a name in arpa", "conditional", "lab.home.arpa", "nas.floor.internal.example"),
		Entry("conditional, rewriting arpa", "conditional", "arpa", "nas.floor.lab.home.internal.example"),
	)

	It("answers an alias to a name that a custom DNS rewrite answers without the type with its CNAME, "+
		"and the SOA of its target", func(ctx context.Context) {
		cfg := testConfig(answering())
		cfg.CustomDNS.Rewrite = map[string]string{"lab.home.arpa": "internal.example"}
		cfg.CustomDNS.Mapping = config.CustomDNSMapping{
			"nas.internal.example": {&dns.A{A: net.ParseIP("192.168.178.5")}},
			"alias.example":        {&dns.CNAME{Target: "nas.lab.home.arpa."}},
		}

		send := serveUDP(ctx, cfg)

		reply := send(util.NewMsgWithQuestion("alias.example.", AAAA))
		Expect(reply.Rcode).Should(Equal(dns.RcodeSuccess))
		Expect(reply.Answer).Should(HaveExactElements(BeDNSRecord("alias.example.", CNAME, "nas.lab.home.arpa.")))
		Expect(soaOwners(reply)).Should(Equal([]string{"nas.lab.home.arpa."}))
		Expect(reply.Ns).Should(HaveLen(1))
	})

	It("passes on the failure of a custom DNS alias with fallbackUpstream, and its answer once the target recovers",
		func(ctx context.Context) {
			var recovered atomic.Bool

			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				if !recovered.Load() {
					return withRcode(dns.RcodeServerFailure)(q)
				}

				r, _ := util.NewMsgWithAnswer(q.Question[0].Name, 300, A, "192.0.2.7")

				return r
			}).Start()

			cfg := testConfig(upstream)
			cfg.CustomDNS.Rewrite = map[string]string{"lab.home.arpa": "internal.example"}
			cfg.CustomDNS.FallbackUpstream = true
			cfg.CustomDNS.Mapping = config.CustomDNSMapping{
				"alias.home.arpa": {&dns.CNAME{Target: "target.example.org."}},
			}
			untilAskedAgain := briefFailures(cfg)

			send := serveUDP(ctx, cfg)

			failed := send(util.NewMsgWithQuestion("alias.home.arpa.", A))
			Expect(failed.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(failed.Answer).Should(BeEmpty())
			// nothing a downstream cache would keep after the target has recovered
			Expect(failed.Ns).Should(BeEmpty())

			recovered.Store(true)
			untilAskedAgain()

			answered := send(util.NewMsgWithQuestion("alias.home.arpa.", A))
			Expect(answered.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(answered.Answer).Should(HaveExactElements(
				BeDNSRecord("alias.home.arpa.", CNAME, "target.example.org."),
				BeDNSRecord("target.example.org.", A, "192.0.2.7"),
			))
		})

	DescribeTable("passes on a failure of a conditional upstream with fallbackUpstream, and its answer once it recovers",
		func(ctx context.Context, failure func(*dns.Msg) *dns.Msg, rcode int) {
			var recovered atomic.Bool

			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				if !recovered.Load() {
					return failure(q)
				}

				r, _ := util.NewMsgWithAnswer(q.Question[0].Name, 300, A, "192.168.178.5")

				return r
			}).Start()

			cfg := testConfig(answering())
			cfg.Conditional.Rewrite = map[string]string{"home.arpa": "lan"}
			cfg.Conditional.FallbackUpstream = true
			cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{"lan": {upstream}}
			untilAskedAgain := briefFailures(cfg)

			send := serveUDP(ctx, cfg)

			failed := send(util.NewMsgWithQuestion("nas.home.arpa.", A))
			Expect(failed.Rcode).Should(Equal(rcode))
			Expect(failed.Answer).Should(BeEmpty())
			// nothing a downstream cache would keep after the upstream has recovered
			Expect(failed.Ns).Should(BeEmpty())

			recovered.Store(true)
			untilAskedAgain()

			answered := send(util.NewMsgWithQuestion("nas.home.arpa.", A))
			Expect(answered.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(answered.Answer).Should(HaveExactElements(BeDNSRecord("nas.home.arpa.", A, "192.168.178.5")))
		},
		Entry("SERVFAIL", withRcode(dns.RcodeServerFailure), dns.RcodeServerFailure),
		Entry("REFUSED", withRcode(dns.RcodeRefused), dns.RcodeRefused),
		Entry("no reply", func(*dns.Msg) *dns.Msg { return nil }, dns.RcodeServerFailure),
	)
})
