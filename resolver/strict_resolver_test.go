package resolver

import (
	"context"
	"time"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("StrictResolver", Label("strictResolver"), func() {
	var (
		sut             *StrictResolver
		sutInitStrategy config.InitStrategy
		upstreams       []config.Upstream

		err error

		bootstrap *Bootstrap

		ctx      context.Context
		cancelFn context.CancelFunc
		timeout  = 200 * time.Millisecond

		testUpstream1 *MockUDPUpstreamServer
		testUpstream2 *MockUDPUpstreamServer
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		upstreams = []config.Upstream{
			{Host: "wrong"},
			{Host: "127.0.0.2"},
		}

		sutInitStrategy = config.InitStrategyBlocking

		bootstrap = systemResolverBootstrap
	})

	JustBeforeEach(func() {
		upstreamsCfg := defaultUpstreamsConfig
		upstreamsCfg.Init.Strategy = sutInitStrategy

		sutConfig := config.NewUpstreamGroup("test", upstreamsCfg, upstreams)
		sutConfig.Timeout = config.Duration(timeout)
		sut, err = NewStrictResolver(ctx, sutConfig, bootstrap)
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

	Describe("Type", func() {
		It("should be correct", func() {
			Expect(sut.Type()).ShouldNot(BeEmpty())
			Expect(sut.Type()).Should(Equal(strictResolverType))
		})
	})

	Describe("Name", func() {
		It("should contain correct resolver", func() {
			Expect(sut.Name()).ShouldNot(BeEmpty())
			Expect(sut.Name()).Should(ContainSubstring(strictResolverType))
		})
	})

	When("some default upstream resolvers cannot be reached", func() {
		BeforeEach(func() {
			mockUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
				response, _ = util.NewMsgWithAnswer(request.Question[0].Name, 123, A, "123.124.122.122")

				return response
			})

			upstreams = []config.Upstream{
				{Host: "wrong"},
				mockUpstream.Start(),
			}
		})

		It("should start normally", func() {
			Expect(err).Should(Succeed())
		})
	})

	When("no upstream resolvers can be reached", func() {
		BeforeEach(func() {
			upstreams = []config.Upstream{
				{Host: "wrong"},
				{Host: "127.0.0.2"},
			}
		})

		When("strict checking is enabled", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyFailOnError
			})
			It("should fail to start", func() {
				Expect(err).Should(HaveOccurred())
			})
		})

		When("strict checking is disabled", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyBlocking
			})
			It("should start", func() {
				Expect(err).Should(Succeed())
			})
		})
	})

	Describe("Resolving request in strict order", func() {
		When("2 Upstream resolvers are defined", func() {
			When("Both are responding", func() {
				When("they respond in time", func() {
					BeforeEach(func() {
						testUpstream1 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
						testUpstream2 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.123")

						upstreams = []config.Upstream{testUpstream1.Start(), testUpstream2.Start()}
					})
					It("Should use result from first one", func() {
						request := newRequest("example.com.", A)
						Expect(sut.Resolve(ctx, request)).
							Should(
								SatisfyAll(
									BeDNSRecord("example.com.", A, "123.124.122.122"),
									HaveTTL(BeNumerically("==", 123)),
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
								))
					})
				})
				When("first upstream times-out", func() {
					BeforeEach(func() {
						testUpstream1 = NewMockUDPUpstreamServer().
							WithAnswerRR("example.com 123 IN A 123.124.122.1").
							WithDelay(2 * timeout)

						testUpstream2 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.2")

						upstreams = []config.Upstream{testUpstream1.Start(), testUpstream2.Start()}
					})
					It("should return response from next upstream", func() {
						request := newRequest("example.com", A)
						Expect(sut.Resolve(ctx, request)).Should(
							SatisfyAll(
								BeDNSRecord("example.com.", A, "123.124.122.2"),
								HaveTTL(BeNumerically("==", 123)),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))
					})
				})
				When("all upstreams timeout", func() {
					JustBeforeEach(func() {
						testUpstream1 = NewMockUDPUpstreamServer().
							WithAnswerRR("example.com 123 IN A 123.124.122.1").
							WithDelay(2 * timeout)

						testUpstream2 = NewMockUDPUpstreamServer().
							WithAnswerRR("example.com 123 IN A 123.124.122.2").
							WithDelay(2 * timeout)

						upstreams = []config.Upstream{testUpstream1.Start(), testUpstream2.Start()}
					})
					It("should return error", func() {
						request := newRequest("example.com", A)
						_, err := sut.Resolve(ctx, request)
						Expect(err).To(HaveOccurred())
					})
				})
			})
			When("Only second is working", func() {
				BeforeEach(func() {
					testUpstream2 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.123")

					upstreams = []config.Upstream{{Host: "wrong"}, testUpstream2.Start()}
				})
				It("Should use result from second one", func() {
					request := newRequest("example.com.", A)
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								BeDNSRecord("example.com.", A, "123.124.122.123"),
								HaveTTL(BeNumerically("==", 123)),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))
				})
			})
			When("None are working", func() {
				BeforeEach(func() {
					upstreams = []config.Upstream{{Host: "wrong"}, {Host: "wrong"}}
					Expect(err).Should(Succeed())
				})
				It("Should return error", func() {
					request := newRequest("example.com.", A)
					_, err = sut.Resolve(ctx, request)
					Expect(err).Should(HaveOccurred())
				})
			})
		})
		When("an upstream answers SERVFAIL", func() {
			// servFail answers SERVFAIL with an extended DNS error, so a test can tell the
			// upstream's message from one blocky made itself.
			servFail := func() config.Upstream {
				return NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
					response := new(dns.Msg)
					response.SetRcode(request, dns.RcodeServerFailure)
					util.SetEdns0Option(response, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeDNSBogus})

					return response
				}).Start()
			}

			// request is a query with EDNS, whose reply can have an extended DNS error
			request := func() *Request {
				request := newRequest("example.com.", A)
				request.Req.SetEdns0(1232, false)

				return request
			}

			// Expect the response to be the SERVFAIL of servFail, with its extended DNS error
			expectUpstreamServFail := func(resp *Response, err error) {
				Expect(err).Should(Succeed())
				Expect(resp.Res.Rcode).Should(Equal(dns.RcodeServerFailure))
				Expect(util.GetEdns0Option[*dns.EDNS0_EDE](resp.Res)).Should(
					HaveField("InfoCode", dns.ExtendedErrorCodeDNSBogus))
			}

			When("it is the only upstream", func() {
				BeforeEach(func() {
					upstreams = []config.Upstream{servFail()}
				})
				It("returns its SERVFAIL", func() {
					expectUpstreamServFail(sut.Resolve(ctx, request()))
				})
			})
			When("the next upstream answers SERVFAIL too", func() {
				BeforeEach(func() {
					next := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeServerFailure)

					upstreams = []config.Upstream{servFail(), next.Start()}
				})
				It("returns the SERVFAIL of the first", func() {
					expectUpstreamServFail(sut.Resolve(ctx, request()))
				})
			})
			When("the next upstream times out", func() {
				BeforeEach(func() {
					slow := NewMockUDPUpstreamServer().
						WithAnswerRR("example.com 123 IN A 123.124.122.2").
						WithDelay(2 * timeout)

					upstreams = []config.Upstream{servFail(), slow.Start()}
				})
				It("returns the SERVFAIL of the first", func() {
					expectUpstreamServFail(sut.Resolve(ctx, request()))
				})
			})
			When("the next upstream answers", func() {
				BeforeEach(func() {
					next := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.2")

					upstreams = []config.Upstream{servFail(), next.Start()}
				})
				It("uses the answer of the next upstream", func() {
					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(SatisfyAll(
							BeDNSRecord("example.com.", A, "123.124.122.2"),
							HaveReturnCode(dns.RcodeSuccess),
						))
				})
			})
		})
		When("only 1 upstream resolvers is defined", func() {
			BeforeEach(func() {
				mockUpstream := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

				upstreams = []config.Upstream{mockUpstream.Start()}
			})
			It("Should use result from defined resolver", func() {
				request := newRequest("example.com.", A)

				Expect(sut.Resolve(ctx, request)).
					Should(
						SatisfyAll(
							BeDNSRecord("example.com.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("==", 123)),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
		})
	})
})
