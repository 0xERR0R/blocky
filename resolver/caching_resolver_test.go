package resolver

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/evt"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/creasty/defaults"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("CachingResolver", func() {
	var (
		sut        *CachingResolver
		sutConfig  config.Caching
		sutDNSSEC  config.DNSSEC
		m          *mockResolver
		mockAnswer *dns.Msg
		ctx        context.Context
		cancelFn   context.CancelFunc
		cacheMock  *cache.MockExpiringCache[[]byte]
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		sutConfig = config.Caching{}
		sutDNSSEC = config.DNSSEC{}
		if err := defaults.Set(&sutConfig); err != nil {
			panic(err)
		}
		mockAnswer = new(dns.Msg)
	})

	JustBeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		sut, _ = NewCachingResolver(ctx, sutConfig, sutDNSSEC, nil)
		m = &mockResolver{}
		cacheMock = cache.NewMockExpiringCache[[]byte](GinkgoT())
		m.On("Resolve", mock.Anything).Return(&Response{Res: mockAnswer}, nil)
		sut.Next(m)
	})

	Describe("IsEnabled", func() {
		It("is true", func() {
			Expect(sut.IsEnabled()).Should(BeTrue())
		})

		When("max caching time is negative", func() {
			BeforeEach(func() {
				sutConfig = config.Caching{
					MaxCachingTime: config.Duration(time.Minute * -1),
				}
			})
			It("is false", func() {
				Expect(sut.IsEnabled()).Should(BeFalse())
			})
		})
	})

	Describe("LogConfig", func() {
		It("should log something", func() {
			logger, hook := log.NewMockEntry()

			sut.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
		})
	})

	Describe("Caching responses", func() {
		DescribeTable("rejects invalid question counts without accessing the cache or forwarding", func(count int) {
			req := newRequest("example.invalid.", A)
			q := req.Req.Question[0]
			req.Req.Question = make([]dns.Question, count)
			for i := range req.Req.Question {
				req.Req.Question[i] = q
			}
			sut.resultCache = cacheMock // No reads or writes expected.

			resp, err := sut.Resolve(ctx, req)
			Expect(err).Should(Succeed())
			Expect(resp).ShouldNot(BeNil())
			Expect(resp.Res.Rcode).Should(Equal(dns.RcodeFormatError))
			m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
		}, Entry("no questions", 0), Entry("two questions", 2))

		When("the authority section contains a signature", func() {
			var sig *dns.RRSIG
			BeforeEach(func() {
				sutConfig.MinCachingTime = config.Duration(time.Hour)
				sutConfig.CacheTimeNegative = config.Duration(time.Minute)
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 12, A, "192.0.2.1")
				sig = &dns.RRSIG{
					Hdr:     dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 90},
					OrigTtl: 10, Expiration: ^uint32(0), SignerName: "example.com.",
				}
				mockAnswer.Ns = []dns.RR{sig}
			})

			It("preserves short answer TTLs and prepares private copies on misses and prefetch", func() {
				res, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(Succeed())
				Expect(res.Res.Answer[0].Header().Ttl).To(Equal(uint32(12)))
				Expect(res.Res.Ns[0].Header().Ttl).To(Equal(uint32(10)))
				Expect(sig.Hdr.Ttl).To(Equal(uint32(90)))

				packed, ttl := sut.reloadCacheEntry(ctx, util.GenerateCacheKey(A, "example.com"))
				Expect(ttl).To(Equal(10 * time.Second))
				Expect(packed).NotTo(BeNil())
				var refreshed dns.Msg
				Expect(refreshed.Unpack(*packed)).To(Succeed())
				Expect(refreshed.Answer[0].Header().Ttl).To(Equal(uint32(12)))
				Expect(refreshed.Ns[0].Header().Ttl).To(Equal(uint32(10)))
				Expect(sig.Hdr.Ttl).To(Equal(uint32(90)))
			})

			DescribeTable("ages a negative entry from the proof-limited insertion TTL", func(rcode int) {
				mockAnswer.Rcode = rcode
				mockAnswer.Answer = nil
				sut.resultCache = cacheMock
				cacheMock.On("Get", mock.Anything).Return((*[]byte)(nil), time.Duration(0)).Once()
				var packed *[]byte
				cacheMock.On("Put", mock.Anything, mock.Anything, 10*time.Second).Run(func(args mock.Arguments) {
					packed = args.Get(1).(*[]byte)
				}).Once()
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).To(HaveResponseType(ResponseTypeRESOLVED))
				cacheMock.On("Get", mock.Anything).Return(packed, 4*time.Second).Once()
				hit, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).To(Succeed())
				Expect(hit.RType).To(Equal(ResponseTypeCACHED))
				aged := hit.Res.Ns[0].(*dns.RRSIG)
				Expect(aged.Hdr.Ttl).To(Equal(uint32(4)))
				Expect(aged.OrigTtl).To(Equal(uint32(10)))
			}, Entry("NXDOMAIN", dns.RcodeNameError), Entry("NODATA", dns.RcodeSuccess))

			It("does not store or prefetch an entry with an expired proof", func() {
				sig.Expiration = 1
				sut.resultCache = cacheMock
				cacheMock.On("Get", mock.Anything).Return((*[]byte)(nil), time.Duration(0)).Once()
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).To(HaveResponseType(ResponseTypeRESOLVED))
				packed, ttl := sut.reloadCacheEntry(ctx, util.GenerateCacheKey(A, "example.com"))
				Expect(packed).To(BeNil())
				Expect(ttl).To(BeZero())
			})

			DescribeTable("stores a negative entry no longer than the negative caching time", func(rcode int) {
				mockAnswer.Rcode = rcode
				mockAnswer.Answer = nil
				sig.Hdr.Ttl, sig.OrigTtl = 3600, 3600
				sut.resultCache = cacheMock
				cacheMock.On("Get", mock.Anything).Return((*[]byte)(nil), time.Duration(0)).Once()
				cacheMock.On("Put", mock.Anything, mock.Anything, time.Minute).Once()
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).To(HaveResponseType(ResponseTypeRESOLVED))
			}, Entry("NXDOMAIN", dns.RcodeNameError), Entry("NODATA", dns.RcodeSuccess))
		})

		When("the answer section contains a signature", func() {
			var sig *dns.RRSIG
			BeforeEach(func() {
				sutConfig.MaxCachingTime = config.Duration(time.Minute)
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 300, A, "192.0.2.1")
				sig = &dns.RRSIG{
					Hdr:         dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
					TypeCovered: dns.TypeA, OrigTtl: 300, Expiration: ^uint32(0), SignerName: "example.com.",
				}
				mockAnswer.Answer = append(mockAnswer.Answer, sig)
			})
			JustBeforeEach(func() {
				sut.resultCache = cacheMock
				cacheMock.On("Get", mock.Anything).Return((*[]byte)(nil), time.Duration(0)).Once()
			})

			It("stores the entry no longer than the maximum caching time", func() {
				cacheMock.On("Put", mock.Anything, mock.Anything, time.Minute).Once()
				res, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(Succeed())
				Expect(res.Res.Answer[0].Header().Ttl).To(Equal(uint32(60)))
			})

			It("stores the entry no longer than the original TTL of the signature", func() {
				sig.OrigTtl = 20
				cacheMock.On("Put", mock.Anything, mock.Anything, 20*time.Second).Once()
				res, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(Succeed())
				Expect(res.Res.Answer[1].Header().Ttl).To(Equal(uint32(20)))
			})

			It("does not store an entry whose signature has expired", func() {
				sig.Expiration = 1
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).To(HaveResponseType(ResponseTypeRESOLVED))
			})
		})

		When("prefetching is enabled", func() {
			BeforeEach(func() {
				sutConfig = config.Caching{
					Prefetching:       true,
					PrefetchExpires:   config.Duration(time.Minute * 120),
					PrefetchThreshold: 5,
				}
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 2, A, "123.122.121.120")
			})

			It("should prefetch domain if query count > threshold", func() {
				// prepare resolver, set smaller caching times for testing
				prefetchThreshold := 5
				configureCaches(ctx, sut, &sutConfig)

				domainPrefetched := make(chan bool, 1)
				prefetchHitDomain := make(chan bool, 1)
				prefetchedCnt := make(chan int, 1)
				Expect(Bus().SubscribeOnce(CachingPrefetchCacheHit, func(domain string) {
					prefetchHitDomain <- true
				})).Should(Succeed())
				Expect(Bus().SubscribeOnce(CachingDomainPrefetched, func(domain string) {
					domainPrefetched <- true
				})).Should(Succeed())

				Expect(Bus().SubscribeOnce(CachingDomainsToPrefetchCountChanged, func(cnt int) {
					prefetchedCnt <- cnt
				})).Should(Succeed())

				// first request
				_, _ = sut.Resolve(ctx, newRequest("example.com.", A))

				// Domain is not prefetched
				Expect(domainPrefetched).ShouldNot(Receive())

				// Domain is in prefetched domain cache
				Expect(prefetchedCnt).Should(Receive(Equal(1)))

				// now query again > threshold
				for range prefetchThreshold + 1 {
					_, err := sut.Resolve(ctx, newRequest("example.com.", A))
					Expect(err).Should(Succeed())
				}

				// now is this domain prefetched
				Eventually(domainPrefetched, "6s").Should(Receive(Equal(true)))

				// and it should hit from prefetch cache
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("example.com.", A, "123.122.121.120"),
							HaveTTL(BeNumerically("<=", 2)),
						),
					)
				Eventually(prefetchHitDomain, "6s").Should(Receive(Equal(true)))
			})

			When("dnssec validation is enabled", func() {
				BeforeEach(func() {
					sutDNSSEC = config.DNSSEC{Validate: true}
				})

				It("sets the DO bit on prefetch reloads so a signed entry isn't replaced by an unsigned one", func() {
					var reloadReqHadDO bool
					m.ResolveFn = func(_ context.Context, req *Request) (*Response, error) {
						opt := req.Req.IsEdns0()
						reloadReqHadDO = opt != nil && opt.Do()

						return &Response{Res: mockAnswer, RType: ResponseTypeRESOLVED}, nil
					}

					// reloadCacheEntry is the ReloadFn the prefetching cache invokes on expiry.
					_, ttl := sut.reloadCacheEntry(ctx, util.GenerateCacheKey(A, "example.com."))

					Expect(reloadReqHadDO).Should(BeTrue(), "prefetch reload must set the DO bit")
					Expect(ttl).Should(BeNumerically(">", 0))
				})
			})

			It("does not request DNSSEC records on prefetch reloads by default, keeping unsigned caches small", func() {
				var reloadReqHadEdns bool
				m.ResolveFn = func(_ context.Context, req *Request) (*Response, error) {
					reloadReqHadEdns = req.Req.IsEdns0() != nil

					return &Response{Res: mockAnswer, RType: ResponseTypeRESOLVED}, nil
				}

				_, ttl := sut.reloadCacheEntry(ctx, util.GenerateCacheKey(A, "example.com."))

				Expect(reloadReqHadEdns).Should(BeFalse(),
					"without dnssec.validate, prefetch reloads must stay EDNS-free as before")
				Expect(ttl).Should(BeNumerically(">", 0))
			})
		})
		When("caching with default values is enabled", func() {
			BeforeEach(func() {
				rr1, err := dns.NewRR(fmt.Sprintf("%s\t%d\tIN\t%s\t%s", "example.com.", 600, A, "1.2.3.4"))
				Expect(err).Should(Succeed())

				rr2, err := dns.NewRR(fmt.Sprintf("%s\t%d\tIN\t%s\t%s", "example.com.", 950, CNAME, "cname.example.com"))
				Expect(err).Should(Succeed())

				msg := new(dns.Msg)
				msg.Answer = []dns.RR{rr1, rr2}
				mockAnswer = msg
			})
			It("should cache response and use response's TTL for multiple records", func() {
				By("first request", func() {
					result, err := sut.Resolve(ctx, newRequest("example.com.", A))
					Expect(err).Should(Succeed())
					Expect(result).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
								)),
							))

					Expect(result.Res.Answer[0]).Should(HaveTTL(BeNumerically("==", 600)))
					Expect(result.Res.Answer[1]).Should(HaveTTL(BeNumerically("==", 950)))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Eventually(func(g Gomega) {
						result, err := sut.Resolve(ctx, newRequest("example.com.", A))
						g.Expect(err).Should(Succeed())
						g.Expect(result).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeCACHED),
									HaveReturnCode(dns.RcodeSuccess),
									WithTransform(ToAnswer, SatisfyAll(
										HaveLen(2),
									))))

						g.Expect(result.Res.Answer[0]).Should(HaveTTL(BeNumerically("<=", 599)))
						g.Expect(result.Res.Answer[1]).Should(HaveTTL(BeNumerically("<=", 949)))

						// still one call to upstream
						g.Expect(m.Calls).Should(HaveLen(1))
					}, "1s").Should(Succeed())
				})
			})
		})
		When("min caching time is defined", func() {
			BeforeEach(func() {
				sutConfig = config.Caching{
					MinCachingTime: config.Duration(time.Minute * 5),
				}
			})
			Context("response TTL is bigger than defined min caching time", func() {
				BeforeEach(func() {
					mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 600, A, "123.122.121.120")
				})

				It("should cache response and use response's TTL", func() {
					By("first request", func() {
						totalCacheCount := make(chan int, 1)
						_ = Bus().SubscribeOnce(CachingResultCacheChanged, func(d int) {
							totalCacheCount <- d
						})
						Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
									BeDNSRecord("example.com.", A, "123.122.121.120"),
									HaveTTL(BeNumerically("==", 600))))

						Expect(m.Calls).Should(HaveLen(1))

						Expect(totalCacheCount).Should(Receive(Equal(1)))
					})

					By("second request", func() {
						Eventually(func(g Gomega) {
							g.Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
								Should(
									SatisfyAll(
										HaveResponseType(ResponseTypeCACHED),
										HaveReturnCode(dns.RcodeSuccess),
										BeDNSRecord("example.com.", A, "123.122.121.120"),
										// ttl is smaller
										HaveTTL(BeNumerically("<=", 599))))

							// still one call to upstream
							g.Expect(m.Calls).Should(HaveLen(1))
						}, "1s").Should(Succeed())
					})
				})
			})
			Context("response TTL is smaller than defined min caching time", func() {
				Context("A query", func() {
					BeforeEach(func() {
						mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 123, A, "123.122.121.120")
					})

					It("should cache response and use min caching time as TTL", func() {
						By("first request", func() {
							Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
								Should(
									SatisfyAll(
										HaveResponseType(ResponseTypeRESOLVED),
										HaveReturnCode(dns.RcodeSuccess),
										BeDNSRecord("example.com.", A, "123.122.121.120"),
										HaveTTL(BeNumerically("==", 300))))

							Expect(m.Calls).Should(HaveLen(1))
						})

						By("second request", func() {
							Eventually(sut.Resolve).
								WithContext(ctx).
								WithArguments(newRequest("example.com.", A)).
								Should(
									SatisfyAll(
										HaveResponseType(ResponseTypeCACHED),
										HaveReturnCode(dns.RcodeSuccess),
										BeDNSRecord("example.com.", A, "123.122.121.120"),
										// ttl is smaller
										HaveTTL(BeNumerically("<=", 299))))

							// still one call to upstream
							Expect(m.Calls).Should(HaveLen(1))
						})
					})
				})

				Context("AAAA query", func() {
					BeforeEach(func() {
						mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 123,
							AAAA, "2001:0db8:85a3:08d3:1319:8a2e:0370:7344")
					})

					It("should cache response and use min caching time as TTL", func() {
						By("first request", func() {
							Expect(sut.Resolve(ctx, newRequest("example.com.", AAAA))).
								Should(
									SatisfyAll(
										HaveResponseType(ResponseTypeRESOLVED),
										HaveReturnCode(dns.RcodeSuccess),
										BeDNSRecord("example.com.", AAAA, "2001:db8:85a3:8d3:1319:8a2e:370:7344"),
										HaveTTL(BeNumerically("==", 300))))
							Expect(m.Calls).Should(HaveLen(1))
						})

						By("second request", func() {
							Eventually(sut.Resolve).
								WithContext(ctx).
								WithArguments(newRequest("example.com.", AAAA)).
								Should(
									SatisfyAll(
										HaveResponseType(ResponseTypeCACHED),
										HaveReturnCode(dns.RcodeSuccess),
										BeDNSRecord("example.com.", AAAA, "2001:db8:85a3:8d3:1319:8a2e:370:7344"),
										// ttl is smaller
										HaveTTL(BeNumerically("<=", 299))))

							// still one call to upstream
							Expect(m.Calls).Should(HaveLen(1))
						})
					})
				})
			})
		})
		When("max caching time is defined", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer(
					"example.com.",
					1230,
					AAAA,
					"2001:0db8:85a3:08d3:1319:8a2e:0370:7344",
				)
			})
			Context("max caching time is negative -> caching is disabled", func() {
				BeforeEach(func() {
					sutConfig = config.Caching{
						MaxCachingTime: config.Duration(time.Minute * -1),
					}
				})

				It("Shouldn't cache any responses", func() {
					By("first request", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", AAAA))).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
									BeDNSRecord("example.com.", AAAA, "2001:db8:85a3:8d3:1319:8a2e:370:7344"),
									HaveTTL(BeNumerically("==", 1230))))
						Expect(m.Calls).Should(HaveLen(1))
					})

					By("second request", func() {
						Eventually(sut.Resolve).
							WithContext(ctx).
							WithArguments(newRequest("example.com.", AAAA)).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
									BeDNSRecord("example.com.", AAAA, "2001:db8:85a3:8d3:1319:8a2e:370:7344"),
									// ttl is smaller
									HaveTTL(BeNumerically("==", 1230))))

						//  one more call to upstream
						Expect(m.Calls).Should(HaveLen(2))
					})
				})
			})

			Context("max caching time is positive", func() {
				BeforeEach(func() {
					sutConfig = config.Caching{
						MaxCachingTime: config.Duration(time.Minute * 4),
					}
				})
				It("should cache response and use max caching time as TTL if response TTL is bigger", func() {
					By("first request", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", AAAA))).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
									BeDNSRecord("example.com.",
										AAAA, "2001:db8:85a3:8d3:1319:8a2e:370:7344"),
									HaveTTL(BeNumerically("==", 240))))
					})

					By("second request", func() {
						Eventually(sut.Resolve).
							WithContext(ctx).
							WithArguments(newRequest("example.com.", AAAA)).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeCACHED),
									HaveReturnCode(dns.RcodeSuccess),
									BeDNSRecord("example.com.",
										AAAA, "2001:db8:85a3:8d3:1319:8a2e:370:7344"),
									// ttl is smaller
									HaveTTL(BeNumerically("<=", 239))))

						// still one call to upstream
						Expect(m.Calls).Should(HaveLen(1))
					})
				})
			})
		})
		When("Entry expires in cache", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 1, A, "1.1.1.1")
			})
			Context("max caching time is defined", func() {
				BeforeEach(func() {
					sutConfig = config.Caching{
						MaxCachingTime: config.Duration(time.Minute * 1),
					}
				})
				It("should resolve again when the cache still holds an expired entry", func() {
					By("first request", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
									BeDNSRecord("example.com.",
										A, "1.1.1.1"),
									HaveTTL(BeNumerically("==", 1))))

						Expect(m.Calls).Should(HaveLen(1))
					})

					By("second request", func() {
						packed, err := mockAnswer.Pack()
						Expect(err).Should(Succeed())
						sut.resultCache = cacheMock
						for _, remaining := range []time.Duration{0, -time.Second} {
							cacheMock.On("Get", mock.Anything).Return(&packed, remaining).Once()
							cacheMock.On("Put", mock.Anything, mock.Anything, time.Second).Once()
							Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(HaveResponseType(ResponseTypeRESOLVED))
						}
						Expect(m.Calls).Should(HaveLen(3))
					})
				})
			})
		})
	})

	Describe("Responses from trusted local sources", func() {
		BeforeEach(func() {
			mockAnswer, _ = util.NewMsgWithAnswer("router.home.lab.", 600, A, "192.168.2.1")
		})

		// the rebinding protection resolver sits above the cache and inspects
		// CACHED responses; storing answers from trusted local sources would
		// re-serve them re-labeled as CACHED and subject them to inspection
		DescribeTable("does not cache them, keeping their response type on repeat queries",
			func(rType ResponseType) {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(&Response{Res: mockAnswer, RType: rType}, nil)
				sut.Next(m)

				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("router.home.lab.", A))).
						Should(SatisfyAll(
							HaveResponseType(rType),
							BeDNSRecord("router.home.lab.", A, "192.168.2.1"),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Expect(sut.Resolve(ctx, newRequest("router.home.lab.", A))).
						Should(SatisfyAll(
							HaveResponseType(rType),
							BeDNSRecord("router.home.lab.", A, "192.168.2.1"),
						))

					// served fresh, not from the cache
					Expect(m.Calls).Should(HaveLen(2))
				})
			},
			Entry("conditional upstream", ResponseTypeCONDITIONAL),
			Entry("special-use domain", ResponseTypeSPECIAL),
		)

		It("still caches DNS64-synthesized answers (upstream-derived)", func() {
			m = &mockResolver{}
			m.On("Resolve", mock.Anything).Return(&Response{Res: mockAnswer, RType: ResponseTypeSYNTHESIZED}, nil)
			sut.Next(m)

			By("first request", func() {
				Expect(sut.Resolve(ctx, newRequest("router.home.lab.", A))).
					Should(HaveResponseType(ResponseTypeSYNTHESIZED))

				Expect(m.Calls).Should(HaveLen(1))
			})

			By("second request", func() {
				Expect(sut.Resolve(ctx, newRequest("router.home.lab.", A))).
					Should(HaveResponseType(ResponseTypeCACHED))

				// still one call to the next resolver
				Expect(m.Calls).Should(HaveLen(1))
			})
		})
	})

	Describe("Negative cache (caching if upstream resolver returns NXDOMAIN)", func() {
		Context("Caching if upstream resolver returns NXDOMAIN", func() {
			When("Upstream resolver returns NXDOMAIN with caching", func() {
				BeforeEach(func() {
					mockAnswer.Rcode = dns.RcodeNameError
				})

				It("response should be cached", func() {
					By("default config should enable negative caching", func() {
						Expect(sutConfig.CacheTimeNegative).Should(BeNumerically(">", 0))
					})

					By("first request", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", AAAA))).
							Should(SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeNameError),
								HaveNoAnswer(),
							))

						Expect(m.Calls).Should(HaveLen(1))
					})

					By("second request", func() {
						Eventually(sut.Resolve).
							WithContext(ctx).
							WithArguments(newRequest("example.com.", AAAA)).
							Should(SatisfyAll(
								HaveResponseType(ResponseTypeCACHED),
								HaveReason("CACHED NEGATIVE"),
								HaveReturnCode(dns.RcodeNameError),
								HaveNoAnswer(),
							))

						// still one call to resolver
						Expect(m.Calls).Should(HaveLen(1))
					})
				})
			})
			When("Upstream resolver returns NXDOMAIN without caching", func() {
				BeforeEach(func() {
					mockAnswer.Rcode = dns.RcodeNameError
					sutConfig = config.Caching{
						CacheTimeNegative: config.Duration(time.Minute * -1),
					}
				})

				It("response shouldn't be cached", func() {
					By("first request", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", AAAA))).
							Should(SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeNameError),
								HaveNoAnswer(),
							))

						Expect(m.Calls).Should(HaveLen(1))
					})

					By("second request", func() {
						Eventually(sut.Resolve).
							WithContext(ctx).
							WithArguments(newRequest("example.com.", AAAA)).
							Should(SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReason(""),
								HaveReturnCode(dns.RcodeNameError),
								HaveNoAnswer(),
							))

						// one more call to upstream
						Expect(m.Calls).Should(HaveLen(2))
					})
				})
			})
		})
		Context("Caching if upstream resolver returns empty result", func() {
			When("Upstream resolver returns empty result with caching", func() {
				BeforeEach(func() {
					mockAnswer.Rcode = dns.RcodeSuccess
					mockAnswer.Answer = make([]dns.RR, 0)
				})

				It("response should be cached", func() {
					By("first request", func() {
						Expect(sut.Resolve(ctx, newRequest("example.com.", AAAA))).
							Should(SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
								HaveNoAnswer(),
							))

						Expect(m.Calls).Should(HaveLen(1))
					})

					By("second request", func() {
						Eventually(sut.Resolve).
							WithContext(ctx).
							WithArguments(newRequest("example.com.", AAAA)).
							Should(SatisfyAll(
								HaveResponseType(ResponseTypeCACHED),
								HaveReason("CACHED"),
								HaveReturnCode(dns.RcodeSuccess),
								HaveNoAnswer(),
							))

						// still one call to resolver
						Expect(m.Calls).Should(HaveLen(1))
					})
				})
			})
		})
	})

	Describe("Not A / AAAA queries should also be cached", func() {
		When("MX query will be performed", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("google.de.", 180, MX, "10 alt1.aspmx.l.google.com.")
			})
			It("Should be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", MX))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", MX, "alt1.aspmx.l.google.com."),
							HaveTTL(BeNumerically("==", 180)),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Eventually(sut.Resolve).
						WithContext(ctx).
						WithArguments(newRequest("google.de.", MX)).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							HaveReason("CACHED"),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", MX, "alt1.aspmx.l.google.com."),
							HaveTTL(BeNumerically("<=", 179)),
						))

					// still one call to resolver
					Expect(m.Calls).Should(HaveLen(1))
				})
			})
		})
	})

	Describe("Truncated responses should not be cached", func() {
		When("Some query returns truncated response", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("google.de.", 180, A, "1.1.1.1")
				mockAnswer.Truncated = true
			})
			It("Should not be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", A, "1.1.1.1"),
							HaveTTL(BeNumerically("==", 180)),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", A, "1.1.1.1"),
							HaveTTL(BeNumerically("==", 180)),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})
			})
		})
		When("Some query returns truncated NXDOMAIN response", func() {
			BeforeEach(func() {
				mockAnswer.Rcode = dns.RcodeNameError
				mockAnswer.Truncated = true
			})
			It("Should not be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("nxdomain.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeNameError),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Expect(sut.Resolve(ctx, newRequest("nxdomain.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeNameError),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})
			})
		})
	})

	Describe("Failure responses should not be cached", func() {
		When("Some query returns a failure with an RCODE above 15", func() {
			BeforeEach(func() {
				mockAnswer.Rcode = dns.RcodeBadCookie
			})
			It("Should pass it on without an attempt to pack it", func() {
				logger, hook := log.NewMockEntry()
				logCtx, _ := log.NewCtx(ctx, logger)

				Expect(sut.Resolve(logCtx, newRequest("example.com.", A))).
					Should(SatisfyAll(
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeBadCookie),
					))
				Expect(hook.Messages).ShouldNot(ContainElement(ContainSubstring("error on packing")))
			})
		})
	})

	Describe("Responses with CD flag should not be cached", func() {
		When("Some query returns response with CD flag", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("google.de.", 180, A, "1.1.1.1")
				mockAnswer.CheckingDisabled = true
			})
			It("Should not be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", A, "1.1.1.1"),
							HaveTTL(BeNumerically("==", 180)),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", A, "1.1.1.1"),
							HaveTTL(BeNumerically("==", 180)),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})
			})
		})
		When("Some query returns NXDOMAIN response with CD flag", func() {
			BeforeEach(func() {
				mockAnswer.Rcode = dns.RcodeNameError
				mockAnswer.CheckingDisabled = true
			})
			It("Should not be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("nxdomain.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeNameError),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Expect(sut.Resolve(ctx, newRequest("nxdomain.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeNameError),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})
			})
		})
		When("Some query with CD flag returns response without it", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("unchecked.example.", 180, A, "192.0.2.1")
			})
			It("Should not be cached", func() {
				By("request with CD flag", func() {
					request := newRequest("unchecked.example.", A)
					request.Req.CheckingDisabled = true

					Expect(sut.Resolve(ctx, request)).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							BeDNSRecord("unchecked.example.", A, "192.0.2.1"),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("request without CD flag", func() {
					Expect(sut.Resolve(ctx, newRequest("unchecked.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							BeDNSRecord("unchecked.example.", A, "192.0.2.1"),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})
			})
		})
	})

	Describe("Responses to another question should not be cached", func() {
		When("Some query returns the response to another question", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("other.example.", 180, A, "192.0.2.7")
				mockAnswer.Question = []dns.Question{{Name: "other.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
			})
			It("Should not be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("asked.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							BeDNSRecord("other.example.", A, "192.0.2.7"),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Expect(sut.Resolve(ctx, newRequest("asked.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							BeDNSRecord("other.example.", A, "192.0.2.7"),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})
			})
		})
		When("Some query returns the response with its question in another case", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("asked.example.", 180, A, "192.0.2.7")
				mockAnswer.Question = []dns.Question{{Name: "ASKED.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
			})
			It("Should be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("asked.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							BeDNSRecord("asked.example.", A, "192.0.2.7"),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Expect(sut.Resolve(ctx, newRequest("asked.example.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							BeDNSRecord("asked.example.", A, "192.0.2.7"),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})
			})
		})
	})

	Describe("A request that is no recursive query in class IN should not use the cache", func() {
		DescribeTable("Should be passed on, and its response should not be cached",
			func(change func(req *dns.Msg)) {
				changed := func() *Request {
					request := newRequest("example.com.", A)
					change(request.Req)

					return request
				}

				By("request of that form", func() {
					Expect(sut.Resolve(ctx, changed())).
						Should(HaveResponseType(ResponseTypeRESOLVED))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("ordinary request", func() {
					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(HaveResponseType(ResponseTypeRESOLVED))

					Expect(m.Calls).Should(HaveLen(2))
				})

				By("request of that form again", func() {
					Expect(sut.Resolve(ctx, changed())).
						Should(HaveResponseType(ResponseTypeRESOLVED))

					Expect(m.Calls).Should(HaveLen(3))
				})
			},
			Entry("opcode NOTIFY", func(req *dns.Msg) { req.Opcode = dns.OpcodeNotify }),
			Entry("class CH", func(req *dns.Msg) { req.Question[0].Qclass = dns.ClassCHAOS }),
			Entry("RD flag clear", func(req *dns.Msg) { req.RecursionDesired = false }),
		)
	})

	Describe("A request that is asked again should not be answered from the cache", func() {
		When("The cached response of some query failed DNSSEC validation", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("google.de.", 180, A, "1.1.1.1")
			})
			It("Should ask the next resolver and cache its response instead", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							BeDNSRecord("google.de.", A, "1.1.1.1"),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("the request asked again", func() {
					answer, ok := mockAnswer.Answer[0].(*dns.A)
					Expect(ok).Should(BeTrue())

					answer.A = net.ParseIP("2.2.2.2")

					again := newRequest("google.de.", A)
					again.AskedAgain = true

					Expect(sut.Resolve(ctx, again)).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							BeDNSRecord("google.de.", A, "2.2.2.2"),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})

				By("next request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							BeDNSRecord("google.de.", A, "2.2.2.2"),
						))

					Expect(m.Calls).Should(HaveLen(2))
				})
			})
		})
	})

	Describe("EDNS pseudo records should not be cached", func() {
		When("Some query returns EDNS OPT RRs", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("google.de.", 180, A, "1.1.1.1")
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "someclientcookie"})
				mockAnswer.Extra = append(mockAnswer.Extra, opt)
			})
			It("Should not be cached", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("google.de.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", A, "1.1.1.1"),
							HaveTTL(BeNumerically("==", 180)),
							// original response has one ENDS0 Opt
							WithTransform(ToExtra,
								SatisfyAll(
									HaveLen(1),
								)),
						))

					Expect(m.Calls).Should(HaveLen(1))
				})

				By("second request", func() {
					Eventually(sut.Resolve).
						WithContext(ctx).
						WithArguments(newRequest("google.de.", A)).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							HaveReason("CACHED"),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("google.de.", A, "1.1.1.1"),
							HaveTTL(BeNumerically("<=", 179)),
							// cached response is without EDNS RRs
							WithTransform(ToExtra,
								SatisfyAll(
									BeEmpty(),
								)),
						))

					// still one call to resolver
					Expect(m.Calls).Should(HaveLen(1))
				})
			})
		})
	})

	Describe("reloadCacheEntry (prefetch reload)", func() {
		var cacheKey string

		BeforeEach(func() {
			cacheKey = util.GenerateCacheKey(dns.Type(dns.TypeA), "example.com")
		})

		When("the reloaded response contains EDNS0 OPT records", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 123, A, "1.2.3.4")
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})
				mockAnswer.Extra = append(mockAnswer.Extra, opt)
			})

			It("strips the OPT records from the stored value", func() {
				packed, ttl := sut.reloadCacheEntry(ctx, cacheKey)
				Expect(packed).ShouldNot(BeNil())
				Expect(ttl).Should(BeNumerically(">", 0))

				msg := new(dns.Msg)
				Expect(msg.Unpack(*packed)).Should(Succeed())
				Expect(msg.Answer).Should(HaveLen(1))
				Expect(msg.Extra).Should(BeEmpty())
			})
		})

		When("the response is successful", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 123, A, "1.2.3.4")
			})

			It("returns the packed value and TTL", func() {
				packed, ttl := sut.reloadCacheEntry(ctx, cacheKey)
				Expect(packed).ShouldNot(BeNil())
				Expect(ttl).Should(BeNumerically(">", 0))

				msg := new(dns.Msg)
				Expect(msg.Unpack(*packed)).Should(Succeed())
				Expect(msg.Answer).Should(HaveLen(1))
			})
		})

		When("the upstream answers the reload with SERVFAIL", func() {
			It("caches nothing and logs no error, as for a client's query that gets SERVFAIL", func() {
				upstream := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeServerFailure).Start()
				sut.Next(newUpstreamResolverUnchecked(
					newUpstreamConfig(upstream, defaultUpstreamsConfig), systemResolverBootstrap))

				logger, hook := log.NewMockEntry()
				logCtx, _ := log.NewCtx(ctx, logger)

				packed, ttl := sut.reloadCacheEntry(logCtx, cacheKey)
				Expect(packed).Should(BeNil())
				Expect(ttl).Should(BeZero())
				Expect(hook.Messages).ShouldNot(ContainElement(ContainSubstring("can't prefetch")))
			})
		})

		When("the reloaded response is truncated", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 123, A, "1.2.3.4")
				mockAnswer.Truncated = true
			})

			It("is not cached or published (matches putInCache's isResponseCacheable gate)", func() {
				packed, ttl := sut.reloadCacheEntry(ctx, cacheKey)
				Expect(packed).Should(BeNil())
				Expect(ttl).Should(BeZero())
			})
		})

		When("the reloaded response has the CD flag set", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 123, A, "1.2.3.4")
				mockAnswer.CheckingDisabled = true
			})

			It("is not cached or published (matches putInCache's isResponseCacheable gate)", func() {
				packed, ttl := sut.reloadCacheEntry(ctx, cacheKey)
				Expect(packed).Should(BeNil())
				Expect(ttl).Should(BeZero())
			})
		})

		When("the reloaded response is that to another question", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("other.example.", 123, A, "1.2.3.4")
				mockAnswer.Question = []dns.Question{{Name: "other.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
			})

			It("is not cached or published (matches putInCache's isResponseCacheable gate)", func() {
				packed, ttl := sut.reloadCacheEntry(ctx, cacheKey)
				Expect(packed).Should(BeNil())
				Expect(ttl).Should(BeZero())
			})
		})

		When("a maximum caching time is configured", func() {
			BeforeEach(func() {
				sutConfig.MaxCachingTime = config.Duration(time.Minute)
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 3600, A, "1.2.3.4")
			})

			It("clamps the TTL baked into the packed value, not just the returned TTL", func() {
				packed, ttl := sut.reloadCacheEntry(ctx, cacheKey)
				Expect(packed).ShouldNot(BeNil())
				Expect(ttl).Should(Equal(time.Minute))

				msg := new(dns.Msg)
				Expect(msg.Unpack(*packed)).Should(Succeed())
				Expect(msg.Answer).Should(HaveLen(1))
				// the clamped TTL must be packed, otherwise the stored/Redis-synced
				// bytes would carry the raw upstream TTL (3600).
				Expect(msg.Answer[0].Header().Ttl).Should(Equal(uint32(60)))
			})
		})
	})

	Context("isRequestCacheable", func() {
		var request *Request
		When("request is not cacheable", func() {
			BeforeEach(func() {
				request = newRequest("example.com.", A)
				e := new(dns.EDNS0_SUBNET)
				e.SourceScope = 0
				e.Address = net.ParseIP("192.168.0.0")
				e.Family = 1
				e.SourceNetmask = 24
				util.SetEdns0Option(request.Req, e)
			})

			It("should return false", func() {
				Expect(sut.isRequestCacheable(request)).
					Should(BeFalse())
			})
		})
		When("request is cacheable", func() {
			BeforeEach(func() {
				request = newRequest("example.com.", A)
				e := new(dns.EDNS0_SUBNET)
				e.SourceScope = 0
				e.Address = net.ParseIP("192.168.0.10")
				e.Family = 1
				e.SourceNetmask = 32
				util.SetEdns0Option(request.Req, e)
			})

			It("should return true", func() {
				Expect(sut.isRequestCacheable(request)).
					Should(BeTrue())
			})
		})
	})

	Describe("Request with excluded suffix should not be cached", func() {
		var domain string
		var request *Request
		var exclude []string

		JustBeforeEach(func() {
			sutConfig = config.Caching{Exclude: exclude}
			mockAnswer, _ = util.NewMsgWithAnswer(domain, 1000, A, "10.0.0.1")
			request = newRequest(domain, A)
			sut, _ = NewCachingResolver(ctx, sutConfig, config.DNSSEC{}, nil)
			m.On("Resolve", mock.Anything, mock.Anything).Return(&Response{Res: mockAnswer}, nil)
			cacheMock.On("Get", mock.Anything).Maybe().Return((*[]byte)(nil), 10*time.Second)
			cacheMock.On("Put", mock.Anything, mock.Anything, mock.Anything).Maybe().Return()
			sut.Next(m)
			sut.resultCache = cacheMock
		})

		When("Exclude settings are wrong", func() {
			It("should fail", func() {
				_, err := NewCachingResolver(ctx, config.Caching{Exclude: []string{"/[]/"}}, config.DNSSEC{}, nil)
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring("cache exclusion configuration '/[]/' fail because"))
			})
		})

		When("Exclude settings are wrong because of missing slashes", func() {
			It("should fail", func() {
				_, err := NewCachingResolver(ctx, config.Caching{Exclude: []string{"lan"}}, config.DNSSEC{}, nil)
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring("cache exclusion configuration 'lan' fail because of missing slashes"))
			})
		})

		When("Query name match any in Exclude setting", func() {
			BeforeEach(func() {
				domain = "internal.lan."
				exclude = []string{"/lan/"}
			})
			It("should not call cache", func() {
				Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(m.Calls).Should(HaveLen(1))
				Expect(cacheMock.Calls).Should(BeEmpty())
			})
		})

		When("Query match any regex Exclude setting", func() {
			BeforeEach(func() {
				domain = "api.company.com.jp."
				exclude = []string{"/^.*\\.company\\.(net|com)\\.(jp|es|fr)$/"}
			})
			It("should not call cache", func() {
				Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(m.Calls).Should(HaveLen(1))
				Expect(cacheMock.Calls).Should(BeEmpty())
			})
		})

		When("Query name doesn't match any in Exclude setting", func() {
			BeforeEach(func() {
				domain = "example.com."
				exclude = []string{"/lan/"}
			})
			It("should call cache", func() {
				Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(m.Calls).Should(HaveLen(1))
				Expect(cacheMock.Calls).Should(HaveLen(2))
			})
		})

		When("There is no expressions in Exclude setting", func() {
			BeforeEach(func() {
				domain = "internal.lan."
				exclude = []string{}
			})
			It("should call cache", func() {
				Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(m.Calls).Should(HaveLen(1))
				Expect(cacheMock.Calls).Should(HaveLen(2))
			})
		})
	})

	Describe("Flushing the cache", func() {
		BeforeEach(func() {
			mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 600, A, "123.122.121.120")
		})

		It("should publish the new cache size", func() {
			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveResponseType(ResponseTypeRESOLVED))

			totalCacheCount := make(chan int, 1)
			_ = Bus().SubscribeOnce(CachingResultCacheChanged, func(d int) {
				totalCacheCount <- d
			})

			sut.FlushCaches(ctx)

			Expect(totalCacheCount).Should(Receive(Equal(0)))
		})
	})

	Describe("TTLs of the authority and additional section", func() {
		authorityTTL := func(res *Response) uint32 { return res.Res.Ns[0].Header().Ttl }
		additionalTTL := func(res *Response) uint32 { return res.Res.Extra[0].Header().Ttl }

		When("a cached NXDOMAIN response is returned", func() {
			BeforeEach(func() {
				soa, err := dns.NewRR("example.com. 3600 IN SOA ns.example.com. mail.example.com. 1 2 3 4 5")
				Expect(err).Should(Succeed())

				mockAnswer = new(dns.Msg)
				mockAnswer.Rcode = dns.RcodeNameError
				mockAnswer.Ns = []dns.RR{soa}
			})

			It("should count the SOA TTL down", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeNameError),
							WithTransform(authorityTTL, BeNumerically("==", 3600))))
				})

				By("second request", func() {
					// A stub resolver derives its negative caching time from the SOA TTL
					// (RFC 2308), so repeating the upstream value keeps the answer alive
					// downstream long after this cache entry has expired.
					Eventually(sut.Resolve, "2s").
						WithContext(ctx).
						WithArguments(newRequest("example.com.", A)).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							HaveReturnCode(dns.RcodeNameError),
							WithTransform(authorityTTL, BeNumerically("<", 3600))))

					Expect(m.Calls).Should(HaveLen(1))
				})
			})
		})

		When("a cached NXDOMAIN response carries a CNAME chain", func() {
			BeforeEach(func() {
				cname, err := dns.NewRR("example.com. 60 IN CNAME gone.example.net.")
				Expect(err).Should(Succeed())
				soa, err := dns.NewRR("example.net. 3600 IN SOA ns.example.net. mail.example.net. 1 2 3 4 5")
				Expect(err).Should(Succeed())

				mockAnswer = new(dns.Msg)
				mockAnswer.Rcode = dns.RcodeNameError
				mockAnswer.Answer = []dns.RR{cname}
				mockAnswer.Ns = []dns.RR{soa}
			})

			It("should count the SOA TTL down", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeNameError),
							WithTransform(authorityTTL, BeNumerically("==", 3600))))
				})

				By("second request", func() {
					// A non-empty answer section does not make this a positive entry:
					// an NXDOMAIN without signatures is stored with the negative cache time
					// (cacheLifetime), so that -- not the CNAME's TTL -- is the baseline to age from.
					Eventually(sut.Resolve, "2s").
						WithContext(ctx).
						WithArguments(newRequest("example.com.", A)).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							HaveReturnCode(dns.RcodeNameError),
							HaveTTL(BeNumerically("<", 60)),
							WithTransform(authorityTTL, BeNumerically("<", 3600))))

					Expect(m.Calls).Should(HaveLen(1))
				})
			})
		})

		When("a cached response carries authority and additional records", func() {
			BeforeEach(func() {
				mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 3600, A, "123.122.121.120")

				ns, err := dns.NewRR("example.com. 3600 IN NS ns.example.com.")
				Expect(err).Should(Succeed())
				glue, err := dns.NewRR("ns.example.com. 3600 IN A 123.122.121.1")
				Expect(err).Should(Succeed())

				mockAnswer.Ns = []dns.RR{ns}
				mockAnswer.Extra = []dns.RR{glue}
			})

			It("should count their TTLs down together with the answer", func() {
				By("first request", func() {
					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveTTL(BeNumerically("==", 3600)),
							WithTransform(authorityTTL, BeNumerically("==", 3600)),
							WithTransform(additionalTTL, BeNumerically("==", 3600))))
				})

				By("second request", func() {
					Eventually(sut.Resolve, "2s").
						WithContext(ctx).
						WithArguments(newRequest("example.com.", A)).
						Should(SatisfyAll(
							HaveResponseType(ResponseTypeCACHED),
							HaveTTL(BeNumerically("<", 3600)),
							WithTransform(authorityTTL, BeNumerically("<", 3600)),
							WithTransform(additionalTTL, BeNumerically("<", 3600))))

					Expect(m.Calls).Should(HaveLen(1))
				})
			})
		})

		When("a message carries an OPT record", func() {
			It("should not touch its TTL field", func() {
				a, err := dns.NewRR("example.com. 3600 IN A 123.122.121.120")
				Expect(err).Should(Succeed())

				// An OPT record stores the extended rcode and flags in the TTL field,
				// so ageing it like a lifetime would corrupt them.
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.SetDo()
				optHeaderBefore := opt.Hdr.Ttl

				msg := new(dns.Msg)
				msg.Answer = []dns.RR{a}
				msg.Extra = []dns.RR{opt}

				sut.setTTLInCachedResponse(msg, 3000*time.Second)

				Expect(msg.Answer[0].Header().Ttl).Should(BeNumerically("==", 3000))
				Expect(opt.Hdr.Ttl).Should(Equal(optHeaderBefore))
				Expect(opt.Do()).Should(BeTrue())
			})
		})
	})
})
