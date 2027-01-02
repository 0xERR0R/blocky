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

	var (
		thisHost  = net.IPv4(127, 0, 0, 1)
		otherHost = net.IPv4(198, 51, 100, 7)
	)

	// many queries a second for each address: what is refused takes a token like any query
	limited := func(cfg *config.Config) {
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 100
		cfg.RateLimit.Burst = 100
		Expect(cfg.RateLimit.ValidateForTest()).Should(Succeed())
	}

	// newServer returns a server with a mask and what adapt sets, for overDNS and overDoH
	newServer := func(ctx context.Context, adapt func(cfg *config.Config)) *Server {
		cfg := newConfig()
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
		cfg.ECS.IPv4Mask = 24
		adapt(cfg)

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	// RFC 7871 §7.5 has the query dropped for its option, whatever it asks for. With a rate
	// limit the health check name from this host is a probe on a DNS listener, and no probe
	// over DoH or from another address.
	DescribeTable("is refused before a resolver replies to it on its own, on a DNS listener and over DoH",
		func(ctx context.Context, from net.IP, name string, qType uint16, adapt func(cfg *config.Config)) {
			srv := newServer(ctx, adapt)

			for _, ask := range []asker{overDNS, overDoH} {
				q := queryWith(name, "203.0.113.0/24")
				q.Question[0].Qtype = qType

				r := ask(ctx, srv, from, q)

				Expect(r).ShouldNot(BeNil())
				Expect(r.Rcode).Should(Equal(dns.RcodeRefused))
				Expect(r.Answer).Should(BeEmpty())
				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(
					HaveValue(HaveField("SourceScope", uint8(0))),
				)
			}

			Expect(asked.Load()).Should(BeZero())
		},
		Entry("the health check name", otherHost, "healthcheck.blocky.", dns.TypeA, func(*config.Config) {}),
		Entry("a name below the health check name",
			otherHost, "probe.healthcheck.blocky.", dns.TypeA, func(*config.Config) {}),
		Entry("the health check name from this host, with a rate limit",
			thisHost, "healthcheck.blocky.", dns.TypeA, limited),
		Entry("the health check name from another address, with a rate limit",
			otherHost, "healthcheck.blocky.", dns.TypeA, limited),
		Entry("a type that filtering drops", otherHost, "www.example.", dns.TypeMX, func(cfg *config.Config) {
			cfg.Filtering.QueryTypes = config.NewQTypeSet(dns.Type(dns.TypeMX))
		}),
		Entry("a name of one label, with fqdnOnly", otherHost, "printer.", dns.TypeA, func(cfg *config.Config) {
			cfg.FQDNOnly.Enable = true
		}),
	)

	// RFC 6891 §6.1.2: the order of options has no meaning, so a record with two of them names no
	// subnet that could be used or not
	It("is left to the query check when it has more than one option: FORMERR", func(ctx context.Context) {
		srv := newServer(ctx, func(*config.Config) {})

		for _, name := range []string{"www.example.", "healthcheck.blocky."} {
			q := queryWith(name, "203.0.113.0/24")
			second := queryWith(name, "192.0.2.0/24").IsEdns0().Option
			q.IsEdns0().Option = append(q.IsEdns0().Option, second...)

			r := overDNS(ctx, srv, otherHost, q)

			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(BeNil())
		}
	})

	// The reply is given above the resolver that adds an extended error, as that of the query
	// check, of filtering and of fqdnOnly is.
	It("has no extended error, also when ede.enable is on", func(ctx context.Context) {
		srv := newServer(ctx, func(cfg *config.Config) { cfg.EDE.Enable = true })

		r := overDNS(ctx, srv, otherHost, queryWith("www.example.", "203.0.113.0/24"))

		Expect(r.Rcode).Should(Equal(dns.RcodeRefused))
		Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(BeNil())
	})

	// the rate limit and the lookup of the client's name are above it, as for the query check
	It("is refused right below the query check, above every resolver that replies", func(ctx context.Context) {
		cfg := newConfig()

		bootstrap, err := resolver.NewBootstrap(ctx, cfg)
		Expect(err).Should(Succeed())

		chain, err := createQueryResolver(ctx, cfg, bootstrap, nil)
		Expect(err).Should(Succeed())

		var order []string

		resolver.ForEach(chain, func(r resolver.Resolver) { order = append(order, r.Type()) })

		at := slices.Index(order, "ecs_refusal")
		Expect(at).Should(BeNumerically(">", 0))
		Expect(order[at-1]).Should(Equal("query_check"))
		Expect(order[at+1]).Should(Equal("health_check"))
		Expect(slices.Index(order, "rate-limiting")).Should(BeNumerically("<", at))
	})

	// ecs.useAsClient tells clients apart by an address, and a subnet is "too little address
	// information" for that (RFC 7871 §7.5). Answered for the address that the query came from,
	// it would go back as an answer for the subnet, and a cache in front would give it to every
	// client of the subnet.
	DescribeTable("is refused with ecs.useAsClient when it names a subnet and not one address",
		func(ctx context.Context, ecs config.ECS, subnet string) {
			cfg := newConfig()
			cfg.ECS = ecs

			r := serveUDP(ctx, cfg)(queryWith("www.example.", subnet))

			Expect(r.Rcode).Should(Equal(dns.RcodeRefused))
			Expect(r.Answer).Should(BeEmpty())
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(HaveValue(HaveField("SourceScope", uint8(0))))
			Expect(asked.Load()).Should(BeZero())
		},
		Entry("with ecs.forward, which would send it on", config.ECS{UseAsClient: true, Forward: true}, "198.51.100.0/24"),
		Entry("when it holds the address that the query came from", config.ECS{UseAsClient: true}, "127.0.0.0/8"),
		Entry("when it holds that address, with ecs.forward", config.ECS{UseAsClient: true, Forward: true}, "127.0.0.0/24"),
	)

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
		Entry("when ecs.useAsClient takes its address, with ecs.forward",
			config.ECS{UseAsClient: true, Forward: true}, "198.51.100.7/32"),
	)
})
