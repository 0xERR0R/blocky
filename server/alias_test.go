package server

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("A customDNS alias whose target an upstream resolves, with ecs.forward and the cache on", func() {
	const target = "target.example.net."

	// forTarget is the last query for the target that the upstream got
	var forTarget atomic.Pointer[dns.Msg]

	// newConfig returns the configuration of a server with two aliases, one for the target and
	// one for that alias, and an upstream that answers a query with the address of its client
	// subnet, for a scope of 24 bits, and without one with 203.0.113.1
	newConfig := func() *config.Config {
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			if request.Question[0].Name == target {
				forTarget.Store(util.CopyMsg(request))
			}

			address := "203.0.113.1"

			subnet := util.GetEdns0Option[*dns.EDNS0_SUBNET](request)
			if subnet != nil {
				address = subnet.Address.String()
			}

			response, err := util.NewMsgWithAnswer(request.Question[0].Name, 300, dns.Type(dns.TypeA), address)
			Expect(err).Should(Succeed())

			if subnet != nil {
				scope := *subnet
				scope.SourceScope = 24

				response.SetEdns0(1232, false)
				response.IsEdns0().Option = []dns.EDNS0{&scope}
			}

			return response
		}).Start()

		cfg := testConfig(upstream)
		// a client's option is sent on, and whole: the mask is the most bits of it that go out
		cfg.ECS.Forward = true
		cfg.ECS.IPv4Mask = 32
		// these specs have addresses of the documentation blocks, which go upstream only with this
		cfg.ECS.SendUnroutable = true
		cfg.CustomDNS.Mapping = config.CustomDNSMapping{
			"alias.example.org":  {&dns.CNAME{Target: target}},
			"alias2.example.org": {&dns.CNAME{Target: "alias.example.org."}},
		}

		return cfg
	}

	// queryFrom returns an A query for name that has the client subnet address/32
	queryFrom := func(name, address string) *dns.Msg {
		q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP(address).To4(),
		}}

		return q
	}

	// addressIn returns the address of the A record that ends the answer of r
	addressIn := func(r *dns.Msg) string {
		GinkgoHelper()
		Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
		Expect(r.Answer).ShouldNot(BeEmpty())

		a, ok := r.Answer[len(r.Answer)-1].(*dns.A)
		Expect(ok).Should(BeTrue())

		return a.A.String()
	}

	BeforeEach(func() {
		forTarget.Store(nil)
	})

	It("sends the client's subnet with the query for the target, and not what is about the client's connection",
		func(ctx context.Context) {
			q := queryFrom("alias.example.org.", "192.0.2.1")
			q.IsEdns0().Option = append(q.IsEdns0().Option,
				&dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE, Timeout: 100})

			Expect(addressIn(serveUDP(ctx, newConfig())(q))).Should(Equal("192.0.2.1"))

			sent := util.GetEdns0Option[*dns.EDNS0_SUBNET](forTarget.Load())
			Expect(sent).ShouldNot(BeNil())
			Expect(sent.Address.String()).Should(Equal("192.0.2.1"))
			Expect(sent.SourceNetmask).Should(BeNumerically("==", 32))

			Expect(forTarget.Load().IsEdns0().Option).Should(HaveLen(1), "the subnet is the only option")
		})

	DescribeTable("gives each of two clients the address for its own subnet, and the scope of that answer",
		func(ctx context.Context, alias string, cnames int) {
			query := serveUDP(ctx, newConfig())

			for range 2 {
				for _, client := range []string{"192.0.2.1", "198.51.100.1"} {
					r := query(queryFrom(alias, client))

					Expect(addressIn(r)).Should(Equal(client))
					Expect(r.Answer).Should(HaveLen(cnames + 1))

					scope := util.GetEdns0Option[*dns.EDNS0_SUBNET](r)
					Expect(scope).ShouldNot(BeNil())
					Expect(scope.Address.String()).Should(Equal(client))
					Expect(scope.SourceScope).Should(BeNumerically("==", 24))
				}
			}
		},
		Entry("for an alias", "alias.example.org.", 1),
		Entry("for an alias of an alias", "alias2.example.org.", 2),
	)
})
