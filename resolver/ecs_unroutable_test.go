package resolver

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/util"

	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

// sentUpstream returns the ECS option with which the query of the client at address goes to the upstream
// with the settings ecs, or nil for none; own is the option of the query, if any
func sentUpstream(ctx context.Context, ecs config.ECS, address string, own *dns.EDNS0_SUBNET) *dns.EDNS0_SUBNET {
	GinkgoHelper()

	var got *dns.EDNS0_SUBNET

	m := &mockResolver{ResolveFn: func(_ context.Context, req *Request) (*Response, error) {
		got = util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)

		return respondWith(new(dns.Msg)), nil
	}}
	m.On("Resolve", mock.Anything)

	request := newRequest("example.com.", A)
	request.ClientIP = net.ParseIP(address)

	if own != nil {
		util.SetEdns0Option(request.Req, own)
	}

	_, err := Chain(NewECSClientResolver(ecs), NewECSResolver(ecs), m).Resolve(ctx, request)
	Expect(err).Should(Succeed())

	return got
}

// optionNaming returns the ECS option that names subnet, or nil for ""
func optionNaming(subnet string) *dns.EDNS0_SUBNET {
	GinkgoHelper()

	if subnet == "" {
		return nil
	}

	return subnetOption(subnet)
}

// RFC 7871 §11.3: resolvers "SHOULD at least treat unroutable addresses, such as some of the
// address blocks defined in [RFC6890], as equivalent to the Recursive Resolver's own identity"
var _ = Describe("An unroutable address", func() {
	DescribeTable("is asked for as blocky itself: no subnet of it goes to the upstream",
		func(ctx context.Context, ecs config.ECS, address, subnet string) {
			Expect(sentUpstream(ctx, ecs, address, optionNaming(subnet))).Should(BeNil())
		},
		Entry("a private address that a mask would make a subnet of", config.ECS{IPv4Mask: 24}, "192.168.1.7", ""),
		Entry("an address of the shared address space", config.ECS{IPv4Mask: 24}, "100.64.1.7", ""),
		Entry("a unique local IPv6 address", config.ECS{IPv6Mask: 56}, "fd00:1:2:3::7", ""),
		Entry("a link-local address, under full masks", config.ECS{IPv4Mask: 32, IPv6Mask: 128}, "fe80::7", ""),
		Entry("the loopback address", config.ECS{IPv4Mask: 32}, "127.0.0.1", ""),
		Entry("the address of an option that ecs.useAsClient took",
			config.ECS{UseAsClient: true, IPv4Mask: 32}, "1.2.3.4", "10.1.2.3/32"),
		Entry("a client's option that ecs.forward would send on", config.ECS{Forward: true}, "1.2.3.4", "10.1.2.0/24"),
		Entry("such an option of a client whose own address a mask would send",
			config.ECS{Forward: true, IPv4Mask: 24}, "1.2.3.4", "192.168.1.7/32"),
		Entry("an IPv4-mapped address in an option of the IPv6 family",
			config.ECS{Forward: true}, "1.2.3.4", "::ffff:4.3.2.1/128"),
	)

	DescribeTable("goes to the upstream with ecs.sendUnroutable, as every address did",
		func(ctx context.Context, ecs config.ECS, address, subnet, want string) {
			ecs.SendUnroutable = true

			Expect(sentUpstream(ctx, ecs, address, optionNaming(subnet))).Should(HaveValue(Equal(*subnetOption(want))))
		},
		Entry("under the full masks of a blocky that tells another one its clients",
			config.ECS{IPv4Mask: 32, IPv6Mask: 128}, "192.168.1.7", "", "192.168.1.7/32"),
		Entry("as a client's option that is sent on", config.ECS{Forward: true}, "1.2.3.4", "10.1.2.0/24", "10.1.2.0/24"),
	)

	DescribeTable("leaves what names no unroutable address as it was",
		func(ctx context.Context, ecs config.ECS, address, subnet, want string) {
			Expect(sentUpstream(ctx, ecs, address, optionNaming(subnet))).Should(HaveValue(Equal(*subnetOption(want))))
		},
		Entry("a routable address under a mask", config.ECS{IPv4Mask: 24}, "1.2.3.4", "", "1.2.3.0/24"),
		Entry("an option with a prefix and no address bits, which names no address",
			config.ECS{Forward: true}, "1.2.3.4", "0.0.0.0/24", "0.0.0.0/24"),
		Entry("an option with a prefix of 0 from a client with a private address",
			config.ECS{IPv4Mask: 24}, "192.168.1.7", "0.0.0.0/0", "0.0.0.0/0"),
		Entry("an address of a reachable allocation within a block that is not",
			config.ECS{IPv4Mask: 32}, "192.0.0.9", "", "192.0.0.9/32"),
		Entry("a network that is wider than the block around its address",
			config.ECS{Forward: true}, "1.2.3.4", "192.0.0.0/16", "192.0.0.0/16"),
		Entry("a network within such a block that holds a reachable allocation",
			config.ECS{Forward: true, IPv4Mask: 32}, "1.2.3.4", "192.0.0.0/28", "192.0.0.0/28"),
	)

	// RFC 7871 §10: such an answer is to "cover all of the relevant private space"
	DescribeTable("OwnIdentityBlock gives the block of a query that is asked for as blocky itself, as an answer for it",
		func(ecs config.ECS, address, subnet string, family uint16, block string) {
			var own *dns.EDNS0_SUBNET
			if subnet != "" {
				own = subnetOption(subnet)
			}

			answered := OwnIdentityBlock(&ecs, own, net.ParseIP(address))
			if block == "" {
				Expect(answered).Should(BeNil())

				return
			}

			Expect(answered.Family).Should(Equal(family))
			Expect(ClientSubnet(answered).String()).Should(Equal(block))
			Expect(answered.SourceScope).Should(Equal(answered.SourceNetmask))
		},
		Entry("that of a client's address under a mask",
			config.ECS{IPv4Mask: 24}, "192.168.1.7", "192.168.1.0/24", uint16(1), "192.168.0.0/16"),
		Entry("that of an option that would be sent on",
			config.ECS{Forward: true}, "1.2.3.4", "10.1.2.0/24", uint16(1), "10.0.0.0/8"),
		Entry("that of a unique local address",
			config.ECS{IPv6Mask: 56}, "fd00:1:2:3::7", "fd00:1:2::/56", uint16(2), "fc00::/7"),
		Entry("none for a query without the option, whose reply names no network",
			config.ECS{IPv4Mask: 24}, "192.168.1.7", "", uint16(0), ""),
		Entry("that of the IPv4-mapped addresses, in the IPv6 family",
			config.ECS{Forward: true}, "1.2.3.4", "::ffff:10.1.2.3/128", uint16(2), "::ffff:0.0.0.0/96"),
		Entry("none where no subnet of the address would go",
			config.ECS{UseAsClient: true}, "192.168.1.7", "192.168.1.7/32", uint16(0), ""),
		Entry("none for a routable address", config.ECS{IPv4Mask: 24}, "1.2.3.4", "1.2.3.0/24", uint16(0), ""),
		Entry("none with ecs.sendUnroutable",
			config.ECS{IPv4Mask: 24, SendUnroutable: true}, "192.168.1.7", "192.168.1.0/24", uint16(0), ""),
	)

	// https://www.iana.org/assignments/iana-ipv4-special-registry and iana-ipv6-special-registry,
	// as of 2026-12-08: every block, and whether its "Globally Reachable" is False. The last
	// address of a block is in no more specific allocation of the registries.
	DescribeTable("is one of a block that the IANA special-purpose address registries have as not globally reachable",
		func(block string, unroutable bool) {
			last := netip.MustParsePrefix(block).Addr().AsSlice()
			for bit := netip.MustParsePrefix(block).Bits(); bit < len(last)*8; bit++ {
				last[bit/8] |= 0x80 >> (bit % 8)
			}

			address, _ := netip.AddrFromSlice(last)

			Expect(unroutableBlock(netip.PrefixFrom(address, address.BitLen())).IsValid()).Should(Equal(unroutable))
		},
		Entry("This network", "0.0.0.0/8", true),
		Entry("This host on this network", "0.0.0.0/32", true),
		Entry("Private-Use", "10.0.0.0/8", true),
		Entry("Shared Address Space", "100.64.0.0/10", true),
		Entry("Loopback", "127.0.0.0/8", true),
		Entry("Link Local", "169.254.0.0/16", true),
		Entry("Private-Use", "172.16.0.0/12", true),
		Entry("IETF Protocol Assignments", "192.0.0.0/24", true),
		Entry("IPv4 Service Continuity Prefix", "192.0.0.0/29", true),
		Entry("IPv4 dummy address", "192.0.0.8/32", true),
		Entry("Port Control Protocol Anycast", "192.0.0.9/32", false),
		Entry("Traversal Using Relays around NAT Anycast", "192.0.0.10/32", false),
		Entry("NAT64/DNS64 Discovery", "192.0.0.170/32", true),
		Entry("NAT64/DNS64 Discovery", "192.0.0.171/32", true),
		Entry("Documentation (TEST-NET-1)", "192.0.2.0/24", true),
		Entry("AS112-v4", "192.31.196.0/24", false),
		Entry("AMT", "192.52.193.0/24", false),
		Entry("6to4 Relay Anycast, which has ended: no block holds it", "192.88.99.0/24", false),
		Entry("6a44-relay anycast address", "192.88.99.2/32", true),
		Entry("Private-Use", "192.168.0.0/16", true),
		Entry("Direct Delegation AS112 Service", "192.175.48.0/24", false),
		Entry("Benchmarking", "198.18.0.0/15", true),
		Entry("Documentation (TEST-NET-2)", "198.51.100.0/24", true),
		Entry("Documentation (TEST-NET-3)", "203.0.113.0/24", true),
		Entry("Reserved", "240.0.0.0/4", true),
		Entry("Limited Broadcast", "255.255.255.255/32", true),
		Entry("Loopback Address", "::1/128", true),
		Entry("Unspecified Address", "::/128", true),
		Entry("IPv4-mapped Address", "::ffff:0:0/96", true),
		Entry("IPv4-IPv6 Translat.", "64:ff9b::/96", false),
		Entry("IPv4-IPv6 Translat.", "64:ff9b:1::/48", true),
		Entry("Discard-Only Address Block", "100::/64", true),
		Entry("Dummy IPv6 Prefix", "100:0:0:1::/64", true),
		Entry("IETF Protocol Assignments", "2001::/23", true),
		Entry("TEREDO", "2001::/32", false),
		Entry("Port Control Protocol Anycast", "2001:1::1/128", false),
		Entry("Traversal Using Relays around NAT Anycast", "2001:1::2/128", false),
		Entry("DNS-SD Service Registration Protocol Anycast", "2001:1::3/128", false),
		Entry("Benchmarking", "2001:2::/48", true),
		Entry("AMT", "2001:3::/32", false),
		Entry("AS112-v6", "2001:4:112::/48", false),
		Entry("ORCHID, which has ended: the block of the IETF protocol assignments holds it", "2001:10::/28", true),
		Entry("ORCHIDv2", "2001:20::/28", false),
		Entry("Drone Remote ID Protocol Entity Tags (DETs) Prefix", "2001:30::/28", false),
		Entry("Documentation", "2001:db8::/32", true),
		Entry("6to4", "2002::/16", false),
		Entry("Direct Delegation AS112 Service", "2620:4f:8000::/48", false),
		Entry("Documentation", "3fff::/20", true),
		Entry("Segment Routing (SRv6) SIDs", "5f00::/16", true),
		Entry("Unique-Local", "fc00::/7", true),
		Entry("Link-Local Unicast", "fe80::/10", true),
	)

	DescribeTable("has the block that holds it, and no more than itself where that has a reachable allocation",
		func(subnet, block string) {
			Expect(unroutableBlock(netip.MustParsePrefix(subnet)).String()).Should(Equal(block))
		},
		Entry("a private IPv4 subnet", "10.1.2.0/24", "10.0.0.0/8"),
		Entry("a unique local IPv6 subnet", "fd00:1:2::/48", "fc00::/7"),
		Entry("an IPv4-mapped address, which is an IPv6 address", "::ffff:10.1.2.3/128", "::ffff:0.0.0.0/96"),
		Entry("an address beside the anycast addresses of 192.0.0.0/24", "192.0.0.8/32", "192.0.0.8/32"),
		Entry("the IPv6 benchmarking block, beside the reachable allocations of 2001::/23", "2001:2::/48", "2001:2::/48"),
		Entry("a routable address", "1.2.3.4/32", "invalid Prefix"),
		// a subnet is unroutable if every address of it is
		Entry("none for a subnet that holds a reachable address of 192.0.0.0/24", "192.0.0.0/28", "invalid Prefix"),
		Entry("none for 192.0.0.0/24 itself, which holds them", "192.0.0.0/24", "invalid Prefix"),
		Entry("none for a subnet of 2001::/23 that holds Teredo's", "2001::/30", "invalid Prefix"),
	)
})

// The specs of the rules of an ECS option have addresses of the documentation blocks, and so
// ecs.sendUnroutable. These have routable addresses and the default: the rules hold without it.
var _ = Describe("A routable address, with the default that sends no unroutable one", func() {
	DescribeTable("goes to the upstream by the rules of a client subnet",
		func(ctx context.Context, ecs config.ECS, address, subnet, want string) {
			if want == "" {
				Expect(sentUpstream(ctx, ecs, address, optionNaming(subnet))).Should(BeNil())

				return
			}

			Expect(sentUpstream(ctx, ecs, address, optionNaming(subnet))).Should(HaveValue(Equal(*subnetOption(want))))
		},
		Entry("as the subnet that a mask makes of the client's address", config.ECS{IPv4Mask: 24}, "1.2.3.4", "", "1.2.3.0/24"),
		Entry("as the subnet that a mask makes of an IPv6 address",
			config.ECS{IPv6Mask: 56}, "2a00:1450:4001:8ab::5", "", "2a00:1450:4001:800::/56"),
		Entry("not at all in an address family without a mask", config.ECS{IPv4Mask: 24}, "2a00:1450:4001:8ab::5", "", ""),
		Entry("as the mask's subnet in the place of a client's option, without ecs.forward",
			config.ECS{IPv4Mask: 24}, "1.2.3.4", "4.3.2.0/24", "1.2.3.0/24"),
		Entry("not at all for a client's option without an ecs setting", config.ECS{}, "1.2.3.4", "4.3.2.0/24", ""),
		Entry("as the mask's subnet of an option's address that ecs.useAsClient took",
			config.ECS{UseAsClient: true, IPv4Mask: 24}, "1.2.3.4", "4.3.2.1/32", "4.3.2.0/24"),
		Entry("with no more of the client's address than its own option allows",
			config.ECS{IPv4Mask: 24}, "1.2.3.4", "1.2.0.0/16", "1.2.0.0/16"),
		Entry("with no more of an IPv6 address than its own option allows",
			config.ECS{IPv6Mask: 56}, "2a00:1450:4001:8ab::5", "2a00:1450:4000::/40", "2a00:1450:4000::/40"),
		Entry("as a client's option, with ecs.forward", config.ECS{Forward: true}, "1.2.3.4", "4.3.2.0/24", "4.3.2.0/24"),
		Entry("with 24 bits of a client's IPv4 option that is sent on",
			config.ECS{Forward: true}, "1.2.3.4", "4.3.2.1/32", "4.3.2.0/24"),
		Entry("with 56 bits of a client's IPv6 option that is sent on",
			config.ECS{Forward: true}, "1.2.3.4", "2a00:1450:4001:8ab::5/128", "2a00:1450:4001:800::/56"),
		Entry("with the whole prefix of such an option under a mask of 32 bits",
			config.ECS{Forward: true, IPv4Mask: 32}, "1.2.3.4", "4.3.2.1/32", "4.3.2.1/32"),
		Entry("with a shorter prefix of such an option as it is",
			config.ECS{Forward: true}, "1.2.3.4", "4.3.0.0/16", "4.3.0.0/16"),
		Entry("as the IPv6 option that it is, under a mask for IPv4 alone",
			config.ECS{Forward: true, IPv4Mask: 24}, "1.2.3.4", "2a00:1450:4001:8ab::5/128", "2a00:1450:4001:800::/56"),
	)

	// RFC 7871 §6: SCOPE PREFIX-LENGTH, "In queries, it MUST be set to 0"
	It("goes to the upstream with a scope of 0, whatever scope its option came with", func(ctx context.Context) {
		own := subnetOption("0.0.0.0/0")
		own.SourceScope = 24

		Expect(sentUpstream(ctx, config.ECS{IPv4Mask: 24}, "1.2.3.4", own)).Should(HaveValue(Equal(*subnetOption("0.0.0.0/0"))))
	})

	// RFC 7871 §7.1.3: "If the Forwarding Resolver receives a REFUSED response when it sends a
	// query that includes a non-zero ADDRESS, it MUST retry with no ADDRESS."
	DescribeTable("is asked for again with no address when the upstream refuses its subnet",
		func(ctx context.Context, address string, asked ...string) {
			var (
				got  []string
				lock sync.Mutex
			)

			upstream := newUpstreamResolverUnchecked(newUpstreamConfig(newTestDOHUpstreamReplying(func(q *dns.Msg) *dns.Msg {
				own := util.GetEdns0Option[*dns.EDNS0_SUBNET](q)

				lock.Lock()
				defer lock.Unlock()

				if got = append(got, "none"); own != nil {
					got[len(got)-1] = ClientSubnet(own).String()
				}

				if own != nil && own.SourceNetmask > 0 {
					return new(dns.Msg).SetRcode(q, dns.RcodeRefused)
				}

				return replyWithRR(q, "example.com. 300 IN A 203.0.113.1")
			}), defaultUpstreamsConfig), nil)
			upstream.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
				TLSClientConfig.InsecureSkipVerify = true

			request := newRequestWithClient("example.com.", A, address)

			Expect(Chain(NewECSResolver(config.ECS{IPv4Mask: 24}), upstream).Resolve(ctx, request)).
				Should(BeDNSRecord("example.com.", A, "203.0.113.1"))
			Expect(got).Should(Equal(asked))
		},
		Entry("under a mask", "1.2.3.4", "1.2.3.0/24", "0.0.0.0/0"),
		Entry("and an unroutable one is asked for once, without a subnet", "192.168.1.7", "none"),
	)
})
