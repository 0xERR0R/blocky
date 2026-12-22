package resolver

import (
	"context"
	"net"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/util"

	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

// RFC 7871 §7.5: "it SHOULD drop the query and return a REFUSED response. Note again that a
// query MUST NOT be refused solely because it provides 0 address bits." §7.3.2: for an option
// "covering the client's address, the client address is used".
var _ = Describe("ECSRefusalResolver", func() {
	var m *mockResolver

	// resolve returns the response to the query of request from the resolver that takes the
	// client of ecs.useAsClient and, behind it, the one that refuses, with the settings ecs
	resolve := func(ctx context.Context, ecs config.ECS, request *Request) (*Response, error) {
		m = &mockResolver{}
		m.On("Resolve", mock.Anything).Return(respondWith(new(dns.Msg)), nil)

		return Chain(NewECSClientResolver(ecs), NewECSRefusalResolver(ecs), m).Resolve(ctx, request)
	}

	// from192 returns a query of the client 192.0.2.1 with the option that names subnet, or
	// without one
	from192 := func(subnet string) *Request {
		request := newRequest("example.com.", A)
		request.ClientIP = net.ParseIP("192.0.2.1")

		if subnet != "" {
			util.SetEdns0Option(request.Req, subnetOption(subnet))
		}

		return request
	}

	DescribeTable("is enabled when an ECS setting is on with which an option is refused",
		func(ecs config.ECS, enabled bool) {
			Expect(NewECSRefusalResolver(ecs).IsEnabled()).Should(Equal(enabled))
		},
		Entry("no ECS setting", config.ECS{}, false),
		Entry("a mask", config.ECS{IPv4Mask: 24}, true),
		Entry("ecs.useAsClient", config.ECS{UseAsClient: true}, true),
		Entry("ecs.useAsClient and ecs.forward", config.ECS{UseAsClient: true, Forward: true}, true),
		Entry("a mask and ecs.forward", config.ECS{IPv4Mask: 24, Forward: true}, false),
	)

	It("says in the log of its configuration that it refuses", func() {
		logger, hook := log.NewMockEntry()

		NewECSRefusalResolver(config.ECS{IPv4Mask: 24}).LogConfig(logger)

		Expect(hook.Messages).Should(ContainElement("a query with an ECS option that is not used is refused"))
	})

	DescribeTable("refuses a query whose option names another network than the client's and is not sent on",
		func(ctx context.Context, ecs config.ECS, subnet string) {
			Expect(resolve(ctx, ecs, from192(subnet))).Should(SatisfyAll(
				HaveReturnCode(dns.RcodeRefused),
				HaveResponseType(ResponseTypeECSREFUSED),
				HaveReason("ECS option not used"),
			))
			Expect(m.Calls).Should(BeEmpty())
		},
		Entry("with a mask, another network", config.ECS{IPv4Mask: 24}, "198.51.100.0/24"),
		Entry("with a mask, another address", config.ECS{IPv4Mask: 24}, "198.51.100.7/32"),
		Entry("with a mask for the other address family only", config.ECS{IPv6Mask: 56}, "198.51.100.0/24"),
		Entry("with a mask, a network of the other address family", config.ECS{IPv4Mask: 24}, "2001:db8::/56"),
		Entry("with ecs.useAsClient, a network that is no single address", config.ECS{UseAsClient: true}, "198.51.100.0/24"),
		Entry("with a mask, another network as IPv4-mapped addresses", config.ECS{IPv4Mask: 24}, "::ffff:198.51.100.0/120"),
		// RFC 7871 §6: "FAMILY, 2 octets, indicates the family of the address contained in the option"
		Entry("with a mask, the network of the client's address as IPv4-mapped addresses, which are IPv6 ones",
			config.ECS{IPv4Mask: 24}, "::ffff:192.0.2.0/120"),
		Entry("with masks for both address families, the client's address as an IPv4-mapped one",
			config.ECS{IPv4Mask: 24, IPv6Mask: 56}, "::ffff:192.0.2.1/128"),
	)

	// RFC 7871 §7.5 names "too little address information". Answered for the address that the
	// query came from, the reply would be "tailored for one network [...] when actually it is for
	// another", and a cache in front would give it to every client of the subnet.
	DescribeTable("refuses a query whose option names a subnet and not one address, with ecs.useAsClient",
		func(ctx context.Context, ecs config.ECS, subnet string) {
			Expect(resolve(ctx, ecs, from192(subnet))).Should(SatisfyAll(
				HaveReturnCode(dns.RcodeRefused),
				HaveResponseType(ResponseTypeECSREFUSED),
			))
			Expect(m.Calls).Should(BeEmpty())
		},
		Entry("with ecs.forward, which would send it on", config.ECS{UseAsClient: true, Forward: true}, "198.51.100.0/24"),
		Entry("the network of the address that the query came from", config.ECS{UseAsClient: true}, "192.0.2.0/24"),
		Entry("that network, with ecs.forward", config.ECS{UseAsClient: true, Forward: true}, "192.0.2.0/24"),
		Entry("with ecs.forward and a mask, an IPv6 network",
			config.ECS{UseAsClient: true, Forward: true, IPv4Mask: 24}, "2001:db8::/56"),
	)

	DescribeTable("passes a query on",
		func(ctx context.Context, ecs config.ECS, subnet string) {
			Expect(resolve(ctx, ecs, from192(subnet))).Should(HaveResponseType(ResponseTypeRESOLVED))
			Expect(m.Calls).Should(HaveLen(1))
		},
		Entry("without an option", config.ECS{IPv4Mask: 24}, ""),
		Entry("with no ECS setting, which ignores the option", config.ECS{}, "198.51.100.0/24"),
		Entry("with ecs.forward, which sends the option on", config.ECS{Forward: true}, "198.51.100.0/24"),
		Entry("with ecs.forward and a mask", config.ECS{Forward: true, IPv4Mask: 24}, "198.51.100.7/32"),
		Entry("with a prefix of no bits", config.ECS{IPv4Mask: 24}, "0.0.0.0/0"),
		Entry("with a prefix of no bits of the other address family", config.ECS{IPv4Mask: 24}, "::/0"),
		Entry("with a prefix and no address bits", config.ECS{IPv4Mask: 24}, "0.0.0.0/24"),
		Entry("with the network of the client's address", config.ECS{IPv4Mask: 24}, "192.0.2.0/24"),
		Entry("with a wider network of the client's address", config.ECS{IPv4Mask: 24}, "192.0.0.0/16"),
		Entry("with the client's address", config.ECS{UseAsClient: true}, "192.0.2.1/32"),
		Entry("with ecs.useAsClient and ecs.forward, one address", config.ECS{UseAsClient: true, Forward: true}, "198.51.100.7/32"),
		Entry("with ecs.useAsClient and ecs.forward, one IPv6 address",
			config.ECS{UseAsClient: true, Forward: true}, "2001:db8::1/128"),
		Entry("with ecs.useAsClient and ecs.forward, a prefix of no bits", config.ECS{UseAsClient: true, Forward: true}, "0.0.0.0/0"),
		Entry("with ecs.useAsClient, a prefix and no address bits", config.ECS{UseAsClient: true}, "0.0.0.0/24"),
	)

	DescribeTable("passes on a query whose address ecs.useAsClient took for the client's, which is then that address",
		func(ctx context.Context, subnet, client string) {
			ecs := config.ECS{UseAsClient: true, IPv4Mask: 24}
			request := from192(subnet)

			Expect(resolve(ctx, ecs, request)).Should(HaveResponseType(ResponseTypeRESOLVED))
			Expect(ClientAddress(&ecs, subnetOption(subnet), request.ClientIP).String()).Should(Equal(client))
		},
		Entry("an IPv4 address", "198.51.100.7/32", "198.51.100.7"),
		Entry("an IPv4-mapped address of the IPv6 family, an IPv6 address", "::ffff:198.51.100.7/128", "::ffff:198.51.100.7"),
	)
})
