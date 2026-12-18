package resolver

import (
	"context"
	"strings"
	"time"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("ParallelBestResolver", Label("parallelBestResolver"), func() {
	var (
		sut             *ParallelBestResolver
		sutStrategy     config.UpstreamStrategy
		sutInitStrategy config.InitStrategy
		upstreams       []config.Upstream

		ctx      context.Context
		cancelFn context.CancelFunc

		err error

		bootstrap *Bootstrap

		// tooLate is when an upstream that is to time out answers: after the last of the three
		// attempts for a query, which are one timeout and a millisecond apart, has given up. An
		// answer after twice the timeout would come a millisecond before the deadline of the next
		// attempt, which has the same message ID and takes it if its socket happens to get the
		// port that the socket of the attempt before had.
		tooLate = 4 * timeout
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		upstreams = []config.Upstream{{Host: "wrong"}, {Host: "127.0.0.2"}}

		sutInitStrategy = config.InitStrategyBlocking
		sutStrategy = config.UpstreamStrategyParallelBest

		bootstrap = systemResolverBootstrap
	})

	JustBeforeEach(func() {
		upstreamsCfg := config.Upstreams{
			Init: config.Init{
				Strategy: sutInitStrategy,
			},
			Strategy: sutStrategy,
			Timeout:  config.Duration(timeout),
		}

		sutConfig := config.NewUpstreamGroup("test", upstreamsCfg, upstreams)

		sut, err = NewParallelBestResolver(ctx, sutConfig, bootstrap)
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

	Describe("Name", func() {
		It("should contain correct resolver", func() {
			Expect(sut.Name()).ShouldNot(BeEmpty())
			Expect(sut.Name()).Should(ContainSubstring(parallelResolverType))
		})
	})

	When("default upstream resolvers are not defined", func() {
		BeforeEach(func() {
			upstreams = []config.Upstream{}
		})

		When("using InitStrategyFailOnError", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyFailOnError
			})
			It("should fail to start", func() {
				Expect(err).Should(HaveOccurred())
			})
		})

		When("using InitStrategyBlocking", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyBlocking
			})
			It("should start", func() {
				Expect(err).Should(Succeed())
			})
		})

		When("using InitStrategyFast", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyFast
			})
			It("should start", func() {
				Expect(err).Should(Succeed())
			})
		})
	})

	When("no upstream resolvers can be reached", func() {
		BeforeEach(func() {
			bootstrap = newTestBootstrap(ctx, &dns.Msg{Rcode: dns.RcodeServerFailure})

			upstreams = []config.Upstream{{Host: "wrong"}, {Host: "127.0.0.2"}}
		})

		When("using InitStrategyFailOnError", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyFailOnError
			})
			It("should fail to start", func() {
				Expect(err).Should(HaveOccurred())
			})
		})

		When("using InitStrategyBlocking", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyBlocking
			})
			It("should start", func() {
				Expect(err).Should(Succeed())
			})
		})

		When("using InitStrategyFast", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyFast
			})
			It("should start", func() {
				Expect(err).Should(Succeed())
			})
		})
	})

	When("upstream is too slow", func() {
		BeforeEach(func() {
			timeoutUpstream := NewMockUDPUpstreamServer().
				WithAnswerRR("example.com 123 IN A 123.124.122.1").
				WithDelay(tooLate)

			upstreams = []config.Upstream{timeoutUpstream.Start()}
		})

		When("using InitStrategyFailOnError", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyFailOnError
			})
			It("should fail to start", func() {
				Expect(err).Should(HaveOccurred())
			})
		})

		When("using InitStrategyBlocking", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyBlocking
			})
			It("should start", func() {
				Expect(err).Should(Succeed())
			})
			It("should not resolve", func() {
				Expect(err).Should(Succeed())

				request := newRequest("example.com.", A)
				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(HaveOccurred())
				Expect(isTimeout(err)).Should(BeTrue())
			})
		})

		When("using InitStrategyFast", func() {
			BeforeEach(func() {
				sutInitStrategy = config.InitStrategyFast
			})
			It("should start", func() {
				Expect(err).Should(Succeed())
			})
			It("should not resolve", func() {
				Expect(err).Should(Succeed())

				request := newRequest("example.com.", A)
				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(HaveOccurred())
				Expect(err).Should(SatisfyAny(
					// The actual error depends on if the init has completed or not
					MatchError(isTimeout, "isTimeout"),
					MatchError(errArbitrarySystemResolverRequest),
				))
			})
		})
	})

	Describe("Resolving result from fastest upstream resolver", func() {
		When("2 Upstream resolvers are defined", func() {
			When("one resolver is fast and another is slow", func() {
				BeforeEach(func() {
					fastTestUpstream := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

					slowTestUpstream := NewMockUDPUpstreamServer().
						WithAnswerRR("example.com 123 IN A 123.124.122.123").
						WithDelay(timeout / 2)

					upstreams = []config.Upstream{fastTestUpstream.Start(), slowTestUpstream.Start()}
				})
				It("keeps upstream packing from mutating the caller's EDNS record", func() {
					request := newRequest("example.com.", A)
					request.Req.SetEdns0(1232, true)
					opt := request.Req.IsEdns0()
					// Pack rewrites the extended RCODE from the message header.
					opt.SetExtendedRcode(dns.RcodeBadVers)

					_, err := sut.Resolve(ctx, request)
					Expect(err).NotTo(HaveOccurred())
					Expect(opt.ExtendedRcode()).To(Equal(dns.RcodeBadVers))
				})
				It("Should use result from fastest one", func() {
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
			When("one resolver is slow, but another returns an error", func() {
				var slowTestUpstream *MockUDPUpstreamServer
				BeforeEach(func() {
					slowTestUpstream = NewMockUDPUpstreamServer().
						WithAnswerRR("example.com 123 IN A 123.124.122.123").
						WithDelay(timeout / 2)
					upstreams = []config.Upstream{{Host: "wrong"}, slowTestUpstream.Start()}
				})
				It("Should use result from successful resolver", func() {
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
			When("all resolvers return errors", func() {
				BeforeEach(func() {
					withError1 := config.Upstream{Host: "wrong"}
					withError2 := config.Upstream{Host: "wrong"}

					upstreams = []config.Upstream{withError1, withError2}
				})
				It("Should return error", func() {
					Expect(err).Should(Succeed())
					request := newRequest("example.com.", A)

					_, err = sut.Resolve(ctx, request)
					Expect(err).Should(HaveOccurred())
				})
			})

			// A reply that reports a failure is no answer, whatever its RCODE: it does not win the race
			for _, rcode := range []int{dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError} {
				When("one resolver answers "+dns.RcodeToString[rcode]+" at once and the other answers later", func() {
					BeforeEach(func() {
						failing := NewMockUDPUpstreamServer().WithAnswerError(rcode)
						slow := NewMockUDPUpstreamServer().
							WithAnswerRR("example.com 123 IN A 123.124.122.123").
							WithDelay(timeout / 2)
						upstreams = []config.Upstream{failing.Start(), slow.Start()}
					})
					It("Should use the answer of the other, and choose the one that failed less often", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
							Should(
								SatisfyAll(
									BeDNSRecord("example.com.", A, "123.124.122.123"),
									HaveReturnCode(dns.RcodeSuccess),
								))

						for _, resolver := range *sut.resolvers.Load() {
							failed := resolver.resolver.(*UpstreamResolver).Upstream().String() == upstreams[0].String()
							lastError := resolver.lastErrorTime.Load().(time.Time)

							Expect(lastError.After(time.Unix(0, 0))).Should(Equal(failed))
						}
					})
				})
			}

			When("both resolvers answer with a failure, each with another one", func() {
				BeforeEach(func() {
					// the resolver that is configured first answers later than the other
					first := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeRefused).WithDelay(timeout / 2)
					second := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeNotImplemented)

					upstreams = []config.Upstream{first.Start(), second.Start()}
				})
				It("Should return the failure of the one that is configured first, although it comes last", func() {
					for range 4 {
						Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
							Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeRefused)))
					}
				})
			})

			When("one resolver answers SERVFAIL", func() {
				servFail := func() config.Upstream {
					return NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeServerFailure).Start()
				}

				When("the other gives no reply", func() {
					BeforeEach(func() {
						upstreams = []config.Upstream{servFail(), {Host: "wrong"}}
					})
					It("Should return the SERVFAIL as the response", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
							Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeServerFailure)))
					})
				})
				When("the other answers SERVFAIL too", func() {
					BeforeEach(func() {
						upstreams = []config.Upstream{servFail(), servFail()}
					})
					It("Should return a SERVFAIL as the response", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
							Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeServerFailure)))
					})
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

	Describe("Weighted random on resolver selection", func() {
		When("5 upstream resolvers are defined", func() {
			BeforeEach(func() {
				withError1 := config.Upstream{Host: "wrong1"}
				withError2 := config.Upstream{Host: "wrong2"}

				mockUpstream1 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
				mockUpstream2 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

				upstreams = []config.Upstream{withError1, mockUpstream1.Start(), mockUpstream2.Start(), withError2}
			})

			It("should use 2 random peeked resolvers, weighted with last error timestamp", func(ctx context.Context) {
				By("all resolvers have same weight for random -> equal distribution", func() {
					resolverCount := make(map[Resolver]int)

					for range 1000 {
						resolvers := pickRandom(*sut.resolvers.Load(), parallelBestResolverCount)
						res1 := resolvers[0].resolver
						res2 := resolvers[1].resolver
						Expect(res1).ShouldNot(Equal(res2))

						resolverCount[res1]++
						resolverCount[res2]++
					}
					for _, v := range resolverCount {
						// should be 500 ± 50
						Expect(v).Should(BeNumerically("~", 500, 100))
					}
				})
				By("perform 100 request, error upstream's weight will be reduced", func() {
					for range 100 {
						request := newRequest("example.com.", A)
						_, _ = sut.Resolve(ctx, request)
					}
				})

				By("Resolvers without errors should be selected often", func() {
					resolverCount := make(map[*UpstreamResolver]int)

					for range 1000 {
						resolvers := pickRandom(*sut.resolvers.Load(), parallelBestResolverCount)
						res1 := resolvers[0].resolver.(*UpstreamResolver)
						res2 := resolvers[1].resolver.(*UpstreamResolver)
						Expect(res1).ShouldNot(Equal(res2))

						resolverCount[res1]++
						resolverCount[res2]++
					}
					for k, v := range resolverCount {
						if strings.Contains(k.String(), "wrong") {
							// error resolvers: should be rare
							Expect(v).Should(BeNumerically("~", 0, 50))
						} else {
							// good resolvers get the vast majority of picks
							Expect(v).Should(BeNumerically("~", 950, 75))
						}
					}
				})
			})
		})
	})

	When("upstream is invalid", func() {
		It("errors during construction", func() {
			b := newTestBootstrap(ctx, &dns.Msg{Rcode: dns.RcodeServerFailure})

			upstreamsCfg := sut.cfg.Upstreams
			upstreamsCfg.Init.Strategy = config.InitStrategyFailOnError

			group := config.NewUpstreamGroup("test", upstreamsCfg, []config.Upstream{{Host: "example.com"}})

			r, err := NewParallelBestResolver(ctx, group, b)
			Expect(err).Should(HaveOccurred())
			Expect(r).Should(BeNil())
		})
	})

	Describe("random resolver strategy", func() {
		BeforeEach(func() {
			sutStrategy = config.UpstreamStrategyRandom
		})

		Describe("Name", func() {
			It("should contain correct resolver", func() {
				Expect(sut.Name()).ShouldNot(BeEmpty())
				Expect(sut.Name()).Should(ContainSubstring(randomResolverType))
			})
		})

		Describe("Resolving request in random order", func() {
			When("Multiple upstream resolvers are defined", func() {
				When("Both are responding", func() {
					When("Both respond in time", func() {
						BeforeEach(func() {
							testUpstream1 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
							testUpstream2 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.123")

							upstreams = []config.Upstream{testUpstream1.Start(), testUpstream2.Start()}
						})
						It("Should return result from either one", func() {
							request := newRequest("example.com.", A)
							Expect(sut.Resolve(ctx, request)).
								Should(SatisfyAll(
									HaveTTL(BeNumerically("==", 123)),
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
									Or(
										BeDNSRecord("example.com.", A, "123.124.122.122"),
										BeDNSRecord("example.com.", A, "123.124.122.123"),
									),
								))
						})
					})
					When("one upstream exceeds timeout", func() {
						BeforeEach(func() {
							timeoutUpstream := NewMockUDPUpstreamServer().
								WithAnswerRR("example.com 123 IN A 123.124.122.1").
								WithDelay(tooLate)

							testUpstream2 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.2")

							upstreams = []config.Upstream{timeoutUpstream.Start(), testUpstream2.Start()}
						})
						It("should ask another random upstream and return its response", func() {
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
					When("all upstreams exceed timeout", func() {
						BeforeEach(func() {
							testUpstream1 := NewMockUDPUpstreamServer().
								WithAnswerRR("example.com 123 IN A 123.124.122.1").
								WithDelay(tooLate)

							testUpstream2 := NewMockUDPUpstreamServer().
								WithAnswerRR("example.com 123 IN A 123.124.122.2").
								WithDelay(tooLate)

							upstreams = []config.Upstream{testUpstream1.Start(), testUpstream2.Start()}
						})
						It("Should return error", func() {
							request := newRequest("example.com.", A)
							_, err := sut.Resolve(ctx, request)
							Expect(err).Should(HaveOccurred())
							Expect(isTimeout(err)).Should(BeTrue())
						})
					})
				})
				When("None are working", func() {
					BeforeEach(func() {
						testUpstream1 := config.Upstream{Host: "wrong"}
						testUpstream2 := config.Upstream{Host: "wrong"}

						upstreams = []config.Upstream{testUpstream1, testUpstream2}
						Expect(err).Should(Succeed())
					})
					It("Should return error", func() {
						request := newRequest("example.com.", A)
						_, err := sut.Resolve(ctx, request)
						Expect(err).Should(HaveOccurred())
					})
				})
				When("neither of two upstreams gives a reply", func() {
					BeforeEach(func() {
						// nil makes the mock send what no client can read
						noReply := func(*dns.Msg) *dns.Msg { return nil }

						upstreams = []config.Upstream{
							NewMockUDPUpstreamServer().WithAnswerFn(noReply).Start(),
							NewMockUDPUpstreamServer().WithAnswerFn(noReply).Start(),
						}
					})
					It("should return the errors of both tries, whichever was asked first", func() {
						_, err := sut.Resolve(ctx, newRequest("example.com.", A))
						Expect(err).Should(MatchError(SatisfyAll(
							ContainSubstring(upstreams[0].String()),
							ContainSubstring(upstreams[1].String()),
						)))
					})
				})

				// A reply that reports a failure is no answer, whatever its RCODE: another upstream is asked
				for _, rcode := range []int{dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError} {
					When("one answers "+dns.RcodeToString[rcode]+" and the other answers", func() {
						BeforeEach(func() {
							failing := NewMockUDPUpstreamServer().WithAnswerError(rcode)
							answering := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.1")

							upstreams = []config.Upstream{failing.Start(), answering.Start()}
						})
						It("Should return the answer of the other, whichever is asked first", func() {
							for range 20 {
								Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
									Should(BeDNSRecord("example.com.", A, "123.124.122.1"))
							}
						})
					})
				}

				When("both answer with a failure, each with another one", func() {
					BeforeEach(func() {
						first := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeRefused)
						second := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeNotImplemented)

						upstreams = []config.Upstream{first.Start(), second.Start()}
					})
					It("Should return the failure of the one that is configured first, whichever is asked first", func() {
						for range 20 {
							Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
								Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeRefused)))
						}
					})
				})

				When("one answers SERVFAIL and the other gives no reply", func() {
					BeforeEach(func() {
						servFail := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeServerFailure)

						upstreams = []config.Upstream{servFail.Start(), {Host: "wrong"}}
					})
					It("Should return the SERVFAIL as the response, whichever is asked first", func() {
						for range 8 {
							Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
								Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeServerFailure)))
						}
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

		Describe("Weighted random on resolver selection", func() {
			When("4 upstream resolvers are defined", func() {
				BeforeEach(func() {
					withError1 := config.Upstream{Host: "wrong1"}
					withError2 := config.Upstream{Host: "wrong2"}

					mockUpstream1 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

					mockUpstream2 := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

					upstreams = []config.Upstream{withError1, mockUpstream1.Start(), mockUpstream2.Start(), withError2}
				})

				It("should use 2 random peeked resolvers, weighted with last error timestamp", func(ctx context.Context) {
					By("all resolvers have same weight for random -> equal distribution", func() {
						resolverCount := make(map[Resolver]int)

						for range 2000 {
							r := weightedRandom(*sut.resolvers.Load(), nil)
							resolverCount[r.resolver]++
						}
						for _, v := range resolverCount {
							// should be 500 ± 100
							Expect(v).Should(BeNumerically("~", 500, 100))
						}
					})
					By("perform 100 request, error upstream's weight will be reduced", func() {
						for range 100 {
							request := newRequest("example.com.", A)
							_, _ = sut.Resolve(ctx, request)
						}
					})

					By("Resolvers without errors should be selected often", func() {
						resolverCount := make(map[*UpstreamResolver]int)

						for range 1000 {
							r := weightedRandom(*sut.resolvers.Load(), nil)
							res := r.resolver.(*UpstreamResolver)

							resolverCount[res]++
						}
						for k, v := range resolverCount {
							if strings.Contains(k.String(), "wrong") {
								// error resolvers: should be rare
								Expect(v).Should(BeNumerically("~", 0, 25))
							} else {
								// good resolvers get the vast majority of picks
								Expect(v).Should(BeNumerically("~", 490, 50))
							}
						}
					})
				})
			})
		})
	})
})
