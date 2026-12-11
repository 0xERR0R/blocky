package server

import (
	"context"
	"net"
	"slices"
	"sync/atomic"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// RFC 7871 §7.5: an ECS option that is not used is refused. The clients of these specs ask from
// 127.0.0.1.
var _ = Describe("A query with an ECS option that is not used", func() {
	// asked counts the queries for a name of these specs that the upstream got
	var asked atomic.Int32

	// newConfig returns the configuration of a server with a customDNS name and an upstream
	// that answers every other name
	newConfig := func() *config.Config {
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			if dns.IsSubDomain("example.", request.Question[0].Name) {
				asked.Add(1)
			}

			response, err := util.NewMsgWithAnswer(request.Question[0].Name, 300, dns.Type(dns.TypeA), "203.0.113.1")
			Expect(err).Should(Succeed())

			return response
		}).Start()

		cfg := testConfig(upstream)
		cfg.CustomDNS.Mapping = config.CustomDNSMapping{
			"local.example": {&dns.A{A: net.ParseIP("192.0.2.53")}},
		}

		return cfg
	}

	// queryWith returns an A query for name with the client subnet option that names subnet
	queryWith := func(name, subnet string) *dns.Msg {
		ip, network, err := net.ParseCIDR(subnet)
		Expect(err).Should(Succeed())

		ones, _ := network.Mask.Size()

		q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: uint8(ones), Address: ip.To4(),
		}}

		return q
	}

	BeforeEach(func() {
		asked.Store(0)
	})

	DescribeTable("is refused with a mask and without ecs.forward, with its own option and a scope of 0",
		func(ctx context.Context, name string) {
			cfg := newConfig()
			cfg.ECS.IPv4Mask = 24

			r := serveUDP(ctx, cfg)(queryWith(name, "198.51.100.0/24"))

			Expect(r.Rcode).Should(Equal(dns.RcodeRefused))
			Expect(r.Answer).Should(BeEmpty())
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(HaveValue(SatisfyAll(
				HaveField("Address", WithTransform(net.IP.String, Equal("198.51.100.0"))),
				HaveField("SourceNetmask", uint8(24)),
				HaveField("SourceScope", uint8(0)),
			)))
			Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(BeNil())
			Expect(asked.Load()).Should(BeZero())
		},
		Entry("a name that the upstream answers", "www.example."),
		Entry("a name that blocky answers itself", "local.example."),
	)

	// RFC 8914 §4.19, Prohibited: a resolver "can annotate its REFUSED message with this code" for
	// a client that it does not serve, and "local policy" is one of the examples
	It("says why with the extended error Prohibited when ede.enable is on", func(ctx context.Context) {
		cfg := newConfig()
		cfg.ECS.IPv4Mask = 24
		cfg.EDE.Enable = true

		r := serveUDP(ctx, cfg)(queryWith("www.example.", "198.51.100.0/24"))

		Expect(r.Rcode).Should(Equal(dns.RcodeRefused))
		Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(HaveValue(SatisfyAll(
			HaveField("InfoCode", dns.ExtendedErrorCodeProhibited),
			HaveField("ExtraText", "ECS option not used"),
		)))
		Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(HaveValue(HaveField("SourceScope", uint8(0))))
	})

	// the query log and the metrics are above it and show a refusal as any other reply
	It("is refused right below the metrics and right above the resolvers that answer a name", func(ctx context.Context) {
		cfg := newConfig()

		bootstrap, err := resolver.NewBootstrap(ctx, cfg)
		Expect(err).Should(Succeed())

		chain, err := createQueryResolver(ctx, cfg, bootstrap, nil)
		Expect(err).Should(Succeed())

		var order []string

		resolver.ForEach(chain, func(r resolver.Resolver) { order = append(order, r.Type()) })

		at := slices.Index(order, "ecs_refusal")
		Expect(at).Should(BeNumerically(">", 0))
		Expect(order[at-1]).Should(Equal("metrics"))
		Expect(order[at+1]).Should(Equal("custom_dns"))
		Expect(slices.Index(order, "rate-limiting")).Should(BeNumerically("<", at))
	})

	DescribeTable("is answered",
		func(ctx context.Context, ecs config.ECS, subnet string) {
			cfg := newConfig()
			cfg.ECS = ecs

			r := serveUDP(ctx, cfg)(queryWith("www.example.", subnet))

			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(HaveLen(1))
			Expect(asked.Load()).Should(BeNumerically("==", 1))
		},
		Entry("with ecs.forward, which sends the option on", config.ECS{Forward: true, IPv4Mask: 24}, "198.51.100.0/24"),
		Entry("with no ECS setting, which ignores the option", config.ECS{}, "198.51.100.0/24"),
		Entry("when the option names the network of the client's address", config.ECS{IPv4Mask: 24}, "127.0.0.0/8"),
		Entry("when the option has a prefix of no bits", config.ECS{IPv4Mask: 24}, "0.0.0.0/0"),
		Entry("when ecs.useAsClient takes its address for the client", config.ECS{UseAsClient: true}, "198.51.100.7/32"),
	)
})
