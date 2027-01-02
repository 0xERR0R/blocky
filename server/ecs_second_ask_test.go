package server

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/alicebob/miniredis/v2"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// RFC 7871 §7.1.3: an upstream that refuses a query for its client subnet is asked again with no
// address. What it answers then is one for a query with no address, which "MUST be distinguished"
// from an answer with a scope of 0 (§7.3.1): the subnet that was refused gets it, and no other.
var _ = Describe("The answer to a query that was asked again with no address", func() {
	const (
		name = "www.example."
		// the subnet that the upstream refuses, and one that it answers
		refused, other = "192.0.2.0/24", "198.51.100.0/24"
	)

	// asked has the client subnet of each query for name that the upstream got since it was read
	var (
		lock  sync.Mutex
		asked []string
	)

	subnets := func() []string {
		lock.Lock()
		defer lock.Unlock()

		got := asked
		asked = nil

		return got
	}

	// refusing returns an upstream that refuses a query with a subnet of 192.0.2.0/24, answers a
	// query with no address with rcode and no record, and every other query with an address
	refusing := func(rcode int) config.Upstream {
		_, network, err := net.ParseCIDR(refused)
		Expect(err).Should(Succeed())

		return resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			option := util.GetEdns0Option[*dns.EDNS0_SUBNET](request)

			if request.Question[0].Name == name {
				lock.Lock()
				if asked = append(asked, "none"); option != nil {
					asked[len(asked)-1] = fmt.Sprintf("%s/%d", option.Address, option.SourceNetmask)
				}
				lock.Unlock()
			}

			response, err := util.NewMsgWithAnswer(request.Question[0].Name, 300, dns.Type(dns.TypeA), "203.0.113.1")
			Expect(err).Should(Succeed())

			switch {
			case option == nil:
				return response
			case option.SourceNetmask == 0:
				soa, err := dns.NewRR("example. 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300")
				Expect(err).Should(Succeed())

				response.Answer, response.Ns, response.Rcode = nil, []dns.RR{soa}, rcode
			case network.Contains(option.Address):
				response.Answer, response.Rcode = nil, dns.RcodeRefused
			}

			echo := *option
			echo.SourceScope = option.SourceNetmask
			util.SetEdns0Option(response, &echo)

			return response
		}).Start()
	}

	// newConfig returns the configuration of a server that sends a client's subnet on to upstream
	newConfig := func(upstream config.Upstream) *config.Config {
		cfg := testConfig(upstream)
		// these specs have addresses of the documentation blocks, which go upstream only with this
		cfg.ECS = config.ECS{Forward: true, SendUnroutable: true}

		return cfg
	}

	// queryWith returns an A query for name with the client subnet option that names subnet
	queryWith := func(subnet string) *dns.Msg {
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

	BeforeEach(func() { subnets() })

	DescribeTable("is kept for the subnet that was refused alone when it has no answer",
		func(ctx context.Context, rcode int) {
			ask := serveUDP(ctx, newConfig(refusing(rcode)))

			By("the subnet is refused and asked for again with no address")
			r := ask(queryWith(refused))
			Expect(r.Rcode).Should(Equal(rcode))
			Expect(r.Answer).Should(BeEmpty())
			Expect(subnets()).Should(Equal([]string{refused, "0.0.0.0/0"}))

			By("the reply says that it is for that subnet alone: with a scope above its prefix")
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(HaveValue(SatisfyAll(
				HaveField("Address", WithTransform(net.IP.String, Equal("192.0.2.0"))),
				HaveField("SourceNetmask", uint8(24)),
				HaveField("SourceScope", uint8(25)),
			)))

			By("another subnet gets the upstream's answer to its own query")
			r = ask(queryWith(other))
			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(HaveLen(1))
			Expect(subnets()).Should(Equal([]string{other}))

			By("and so does a query without a subnet")
			r = ask(util.NewMsgWithQuestion(name, dns.Type(dns.TypeA)))
			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(HaveLen(1))
			Expect(subnets()).Should(Equal([]string{"none"}))

			By("the subnet that was refused is answered from the cache, with the same scope")
			r = ask(queryWith(refused))
			Expect(r.Rcode).Should(Equal(rcode))
			Expect(r.Answer).Should(BeEmpty())
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(HaveValue(HaveField("SourceScope", uint8(25))))
			Expect(subnets()).Should(BeEmpty())

			By("and so is an address of it, which is told that the reply is for its own option alone")
			r = ask(queryWith("192.0.2.7/32"))
			Expect(r.Rcode).Should(Equal(rcode))
			Expect(r.Answer).Should(BeEmpty())
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](r)).Should(HaveValue(HaveField("SourceScope", uint8(32))))
			Expect(subnets()).Should(BeEmpty())
		},
		Entry("NODATA", dns.RcodeSuccess),
		Entry("NXDOMAIN", dns.RcodeNameError),
	)

	DescribeTable("is kept so by an instance that has it from another one over Redis",
		func(ctx context.Context, rcode int) {
			redisServer, err := miniredis.Run()
			Expect(err).Should(Succeed())
			DeferCleanup(redisServer.Close)

			upstream := refusing(rcode)

			instance := func() func(*dns.Msg) *dns.Msg {
				cfg := newConfig(upstream)
				cfg.Redis.Address = redisServer.Addr()

				return serveUDP(ctx, cfg)
			}

			Expect(instance()(queryWith(refused)).Rcode).Should(Equal(rcode))
			Expect(subnets()).Should(Equal([]string{refused, "0.0.0.0/0"}))

			// an instance loads what Redis has when it starts
			Eventually(redisServer.Keys, "5s").Should(ContainElement(HaveSuffix(strings.TrimSuffix(name, "."))))

			ask := instance()

			By("another subnet reaches the upstream")
			r := ask(queryWith(other))
			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(HaveLen(1))
			Expect(subnets()).Should(Equal([]string{other}))

			By("the subnet that was refused is answered with what the first instance kept")
			r = ask(queryWith(refused))
			Expect(r.Rcode).Should(Equal(rcode))
			Expect(r.Answer).Should(BeEmpty())
			Expect(subnets()).Should(BeEmpty())
		},
		Entry("NODATA", dns.RcodeSuccess),
		Entry("NXDOMAIN", dns.RcodeNameError),
	)

	// inFront returns a server whose one upstream is the server of behind, which it starts, and
	// which tells that upstream the full address of each of its clients
	inFront := func(ctx context.Context, behind *config.Config) *Server {
		serveUDP(ctx, behind)

		_, port, err := net.SplitHostPort(behind.Ports.DNS[0])
		Expect(err).Should(Succeed())

		number, err := strconv.ParseUint(port, 10, 16)
		Expect(err).Should(Succeed())

		front := testConfig(config.Upstream{Net: config.NetProtocolTcpUdp, Host: "127.0.0.1", Port: uint16(number)})
		front.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
		front.ECS = config.ECS{IPv4Mask: 32, SendUnroutable: true}

		srv, err := NewServer(ctx, front)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	// The one behind sends a /24 of the address that it is told, and tells the one in front that
	// its reply is for the queries with that address alone: the one in front keeps it for that client
	It("stays with a client of a blocky in front that sends a longer prefix", func(ctx context.Context) {
		srv := inFront(ctx, newConfig(refusing(dns.RcodeNameError)))

		for range 2 {
			r := overDNS(ctx, srv, net.ParseIP("192.0.2.7"), util.NewMsgWithQuestion(name, dns.Type(dns.TypeA)))
			Expect(r.Rcode).Should(Equal(dns.RcodeNameError))

			r = overDNS(ctx, srv, net.ParseIP("198.51.100.7"), util.NewMsgWithQuestion(name, dns.Type(dns.TypeA)))
			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(HaveLen(1))
		}
	})

	// The one behind takes the client from the option (ecs.useAsClient) and blocks the name for
	// one client with NXDOMAIN: its reply says that it is for that very address, which is no
	// network, so the one in front keeps it for that client and asks for the other.
	It("is also what a blocky behind gives one client alone: a block by NXDOMAIN stays that client's", func(ctx context.Context) {
		const blocked, free = "198.51.100.8", "198.51.100.7"

		behind := testConfig(resolver.NewMockUDPUpstreamServer().WithAnswerRR(name + " 300 IN A 203.0.113.1").Start())
		behind.ECS = config.ECS{UseAsClient: true, IPv4Mask: 32}
		behind.Blocking.BlockType = "nxDomain"
		behind.Blocking.Denylists = map[string][]config.BytesSource{"kids": {config.TextBytesSource("www.example")}}
		behind.Blocking.ClientGroupsBlock = map[string][]string{blocked: {"kids"}}

		srv := inFront(ctx, behind)

		for range 2 {
			r := overDNS(ctx, srv, net.ParseIP(blocked), util.NewMsgWithQuestion(name, dns.Type(dns.TypeA)))
			Expect(r.Rcode).Should(Equal(dns.RcodeNameError))

			r = overDNS(ctx, srv, net.ParseIP(free), util.NewMsgWithQuestion(name, dns.Type(dns.TypeA)))
			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(HaveLen(1))
		}
	})
})
