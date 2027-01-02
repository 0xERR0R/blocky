package resolver

import (
	"context"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("HealthCheckResolver", func() {
	var (
		sut *HealthCheckResolver
		m   *mockResolver

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		answer, err := dns.NewRR("example.com. 300 IN A 192.0.2.1")
		Expect(err).Should(Succeed())

		sut = NewHealthCheckResolver()
		m = &mockResolver{}
		m.On("Resolve", mock.Anything).
			Return(&Response{Res: &dns.Msg{Answer: []dns.RR{answer}}, RType: ResponseTypeRESOLVED}, nil)
		sut.Next(m)
	})

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	Describe("IsEnabled", func() {
		It("is true", func() {
			Expect(sut.IsEnabled()).Should(BeTrue())
		})
	})

	Describe("LogConfig", func() {
		It("should log something", func() {
			logger, hook := log.NewMockEntry()

			sut.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
		})
	})

	DescribeTable("answers the health check name itself, with NOERROR and no record",
		func(name string, qType dns.Type) {
			request := newRequest(name, qType)

			resp, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(resp).Should(
				SatisfyAll(
					HaveNoAnswer(),
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReturnCode(dns.RcodeSuccess),
				))
			Expect(resp.Res.Response).Should(BeTrue())
			Expect(resp.Res.Id).Should(Equal(request.Req.Id))
			Expect(resp.Res.Question).Should(Equal(request.Req.Question))

			// no call of next resolver
			Expect(m.Calls).Should(BeZero())
		},
		Entry("for the name", "healthcheck.blocky.", A),
		Entry("for another type", "healthcheck.blocky.", AAAA),
		Entry("in another letter case", "HealthCheck.Blocky.", A),
		Entry("for a name below it", "probe.healthcheck.blocky.", A),
	)

	DescribeTable("passes every other name on",
		func(name string) {
			Expect(sut.Resolve(ctx, newRequest(name, A))).Should(HaveReturnCode(dns.RcodeSuccess))
			Expect(m.Calls).Should(HaveLen(1))
		},
		Entry("a name that begins like it", "healthcheck.blocky.example.com."),
		Entry("the name above it", "blocky."),
		Entry("any name", "example.com."),
	)

	// There is no limit to keep, and the reply does not wait for what is below.
	Describe("at the head of the chain without a rate limit", func() {
		BeforeEach(func() {
			sut = NewProbeResolver(config.RateLimit{}, config.ECS{})
			sut.Next(m)
		})

		DescribeTable("answers the name itself for every client",
			func(client string) {
				Expect(sut.Resolve(ctx, newRequestWithClient("healthcheck.blocky.", A, client))).Should(
					SatisfyAll(
						HaveNoAnswer(),
						HaveResponseType(ResponseTypeSPECIAL),
						HaveReturnCode(dns.RcodeSuccess),
					),
				)
				Expect(m.Calls).Should(BeZero())
			},
			Entry("for another address", "198.51.100.7"),
			Entry("for another IPv6 address", "2001:db8::54"),
			Entry("for a client without an address", ""),
		)

		It("answers it over HTTP too", func() {
			request := newRequestWithClient("healthcheck.blocky.", A, "198.51.100.7")
			request.FromHTTP = true

			Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeSPECIAL))
			Expect(m.Calls).Should(BeZero())
		})
	})

	Describe("for a probe alone", func() {
		BeforeEach(func() {
			limit := config.RateLimit{Enable: true, Rate: 1, Allowlist: []string{"192.0.2.0/24", "2001:db8::53"}}
			Expect(limit.ValidateForTest()).Should(Succeed())

			sut = NewProbeResolver(limit, config.ECS{})
			sut.Next(m)
		})

		It("has a type that follows conventions, and logs whom it answers", func() {
			expectValidResolverType(sut)
			Expect(sut.Type()).ShouldNot(Equal(NewHealthCheckResolver().Type()))

			logger, hook := log.NewMockEntry()

			sut.LogConfig(logger)

			Expect(hook.Messages).Should(ContainElement(ContainSubstring("rateLimit.allowlist")))
		})

		DescribeTable("answers the name itself",
			func(client string) {
				Expect(sut.Resolve(ctx, newRequestWithClient("healthcheck.blocky.", A, client))).Should(
					SatisfyAll(
						HaveNoAnswer(),
						HaveResponseType(ResponseTypeSPECIAL),
						HaveReturnCode(dns.RcodeSuccess),
					))
				Expect(m.Calls).Should(BeZero())
			},
			Entry("for this host", "127.0.0.1"),
			Entry("for another loopback address", "127.8.9.10"),
			Entry("for this host over IPv6", "::1"),
			Entry("for an address in the allowlist of the rate limit", "192.0.2.53"),
			Entry("for an IPv6 address in the allowlist", "2001:db8::53"),
		)

		DescribeTable("passes the name on",
			func(client string) {
				Expect(sut.Resolve(ctx, newRequestWithClient("healthcheck.blocky.", A, client))).
					Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(m.Calls).Should(HaveLen(1))
			},
			Entry("for another address", "198.51.100.7"),
			Entry("for another IPv6 address", "2001:db8::54"),
			Entry("for a client without an address", ""),
		)

		// A reverse proxy on this host asks from a loopback address for callers that are not this
		// host.
		DescribeTable("passes the name on over HTTP, whatever the address",
			func(client string) {
				request := newRequestWithClient("healthcheck.blocky.", A, client)
				request.FromHTTP = true

				Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(m.Calls).Should(HaveLen(1))
			},
			Entry("for this host", "127.0.0.1"),
			Entry("for this host over IPv6", "::1"),
			Entry("for an address in the allowlist of the rate limit", "192.0.2.53"),
		)

		It("passes another name on, also for this host", func() {
			Expect(sut.Resolve(ctx, newRequestWithClient("example.com.", A, "127.0.0.1"))).
				Should(HaveResponseType(ResponseTypeRESOLVED))
			Expect(m.Calls).Should(HaveLen(1))
		})
	})

	DescribeTable("passes a query on that blocky does not serve, whatever it names",
		func(adapt func(query *dns.Msg)) {
			request := newRequest("healthcheck.blocky.", A)
			adapt(request.Req)

			Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeRESOLVED))
			Expect(m.Calls).Should(HaveLen(1))
		},
		Entry("an EDNS version above 0", func(query *dns.Msg) {
			query.SetEdns0(1232, false)
			query.IsEdns0().SetVersion(1)
		}),
		Entry("more than one OPT record", func(query *dns.Msg) {
			query.SetEdns0(1232, false)
			query.Extra = append(query.Extra, dns.Copy(query.IsEdns0()))
		}),
	)

	// RFC 7871 §7.5: a query whose client subnet option is not used is refused, by the resolver
	// below that asks the same rule
	Describe("at the head of the chain, with a mask and a query that has a client subnet option", func() {
		limited := config.RateLimit{Enable: true, Rate: 1}

		// resolve returns the response to a query for the name from client with the option of subnet
		resolve := func(limit config.RateLimit, client, subnet string) (*Response, error) {
			sut = NewProbeResolver(limit, config.ECS{IPv4Mask: 24})
			sut.Next(m)

			request := newRequestWithClient("healthcheck.blocky.", A, client)
			util.SetEdns0Option(request.Req, subnetOption(subnet))

			return sut.Resolve(ctx, request)
		}

		DescribeTable("passes the name on when the option is not used",
			func(limit config.RateLimit, client string) {
				Expect(resolve(limit, client, "198.51.100.0/24")).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(m.Calls).Should(HaveLen(1))
			},
			Entry("without a rate limit", config.RateLimit{}, "192.0.2.1"),
			Entry("with one, for a probe from this host", limited, "127.0.0.1"),
		)

		DescribeTable("answers the name itself when the option is used",
			func(limit config.RateLimit, client, subnet string) {
				Expect(resolve(limit, client, subnet)).Should(HaveResponseType(ResponseTypeSPECIAL))
				Expect(m.Calls).Should(BeZero())
			},
			Entry("the network of the client's address", config.RateLimit{}, "192.0.2.1", "192.0.2.0/24"),
			Entry("a prefix of no bits", config.RateLimit{}, "192.0.2.1", "0.0.0.0/0"),
			Entry("the network of this host, for a probe", limited, "127.0.0.1", "127.0.0.0/8"),
		)
	})
})
