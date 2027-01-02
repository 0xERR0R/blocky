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
	"github.com/alicebob/miniredis/v2"
	"github.com/creasty/defaults"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	"github.com/prometheus/client_golang/prometheus/testutil"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/mock"
)

// keyIn returns the key that a cache of the upstream groups of cfg has for what is of kind for a
// query for question that group answers
func keyIn(cfg config.Upstreams, group string, question dns.Question, kind string) string {
	views, _ := newUpstreamViews(cfg)

	return cacheKey(views[group], question, kind)
}

// ownKey returns that key in a cache without upstream groups, as most specs make theirs
func ownKey(question dns.Question, kind string) string {
	return keyIn(config.Upstreams{}, upstreamDefaultCfgName, question, kind)
}

var _ = Describe("CachingResolver", func() {
	var (
		sut        *CachingResolver
		sutConfig  config.Caching
		sutDNSSEC  config.DNSSEC
		sutECS     config.ECS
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
		sutECS = config.ECS{}
		if err := defaults.Set(&sutConfig); err != nil {
			panic(err)
		}
		mockAnswer = new(dns.Msg)
	})

	JustBeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		sut, _ = NewCachingResolver(ctx, sutConfig, sutDNSSEC, sutECS, config.Upstreams{}, nil, nil)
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

				packed, ttl := sut.reloadCacheEntry(ctx, ownKey(newRequest("example.com.", A).Req.Question[0], answerKind))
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
				packed, ttl := sut.reloadCacheEntry(ctx, ownKey(newRequest("example.com.", A).Req.Question[0], answerKind))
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
					_, ttl := sut.reloadCacheEntry(ctx, ownKey(newRequest("example.com.", A).Req.Question[0], answerKind))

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

				_, ttl := sut.reloadCacheEntry(ctx, ownKey(newRequest("example.com.", A).Req.Question[0], answerKind))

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

	Describe("A query with an EDNS option without an RFC should not use the cache", func() {
		BeforeEach(func() {
			mockAnswer, _ = util.NewMsgWithAnswer("example.com.", 300, A, "192.0.2.1")
		})

		// Such an option is on a query because edns.forwardOptions names it, and an upstream may
		// answer by its value, as a filter does that knows each device behind a router
		It("is passed on for every value of the option, and its response is not cached", func() {
			device := func(id byte) *Request {
				request := newRequest("example.com.", A)
				request.Req.SetEdns0(1232, false)
				request.Req.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: []byte{id}}}

				return request
			}

			By("two devices", func() {
				Expect(sut.Resolve(ctx, device(1))).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(sut.Resolve(ctx, device(2))).Should(HaveResponseType(ResponseTypeRESOLVED))

				Expect(m.Calls).Should(HaveLen(2))
			})

			By("a query without the option, whose response is cached", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(HaveResponseType(ResponseTypeRESOLVED))
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(HaveResponseType(ResponseTypeCACHED))

				Expect(m.Calls).Should(HaveLen(3))
			})

			By("the first device again", func() {
				Expect(sut.Resolve(ctx, device(1))).Should(HaveResponseType(ResponseTypeRESOLVED))

				Expect(m.Calls).Should(HaveLen(4))
			})
		})

		It("answers a query with an option that has an RFC from the cache", func() {
			withDAU := func() *Request {
				request := newRequest("example.com.", A)
				request.Req.SetEdns0(1232, false)
				request.Req.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_DAU{Code: dns.EDNS0DAU, AlgCode: []uint8{dns.ED25519}}}

				return request
			}

			Expect(sut.Resolve(ctx, withDAU())).Should(HaveResponseType(ResponseTypeRESOLVED))
			Expect(sut.Resolve(ctx, withDAU())).Should(HaveResponseType(ResponseTypeCACHED))
		})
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
		key := ownKey(newRequest("example.com.", A).Req.Question[0], answerKind)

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
				packed, ttl := sut.reloadCacheEntry(ctx, key)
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
				packed, ttl := sut.reloadCacheEntry(ctx, key)
				Expect(packed).ShouldNot(BeNil())
				Expect(ttl).Should(BeNumerically(">", 0))

				msg := new(dns.Msg)
				Expect(msg.Unpack(*packed)).Should(Succeed())
				Expect(msg.Answer).Should(HaveLen(1))
			})
		})

		others := config.Upstreams{Groups: config.UpstreamGroups{upstreamDefaultCfgName: {{Host: "192.0.2.1"}}}}

		DescribeTable("reloads nothing that its upstreams did not answer",
			func(key string) {
				packed, ttl := sut.reloadCacheEntry(ctx, key)
				Expect(packed).Should(BeNil())
				Expect(ttl).Should(BeZero())
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			},
			Entry("an answer of other upstreams",
				keyIn(others, upstreamDefaultCfgName, newRequest("example.com.", A).Req.Question[0], answerKind)),
			Entry("an entry of an older version", "\x00\x01example.com"),
			Entry("an entry that ends with its type", key[:viewLength+typeLength]),
		)

		When("the client of a query chooses its upstream group", func() {
			It("reloads an answer from the upstreams of a group that it is from", func() {
				byDefault := NewMockUDPUpstreamServer().WithAnswerRR("example.com. 123 IN A 192.0.2.1")
				ofClient := NewMockUDPUpstreamServer().WithAnswerRR("example.com. 123 IN A 192.0.2.2")

				upstreams := defaultUpstreamsConfig
				upstreams.Groups = config.UpstreamGroups{
					upstreamDefaultCfgName: {byDefault.Start()},
					"192.0.2.77":           {ofClient.Start()},
				}

				tree, err := NewUpstreamTreeResolver(ctx, upstreams, systemResolverBootstrap)
				Expect(err).Should(Succeed())

				sut, err = NewCachingResolver(ctx, sutConfig, sutDNSSEC, sutECS, upstreams, tree, nil)
				Expect(err).Should(Succeed())
				sut.Next(tree)

				request := newRequestWithClient("example.com.", A, "192.0.2.77")
				Expect(sut.Resolve(ctx, request)).Should(BeDNSRecord("example.com.", A, "192.0.2.2"))

				for group, address := range map[string]string{upstreamDefaultCfgName: "192.0.2.1", "192.0.2.77": "192.0.2.2"} {
					packed, ttl := sut.reloadCacheEntry(ctx, keyIn(upstreams, group, request.Req.Question[0], answerKind))
					Expect(packed).ShouldNot(BeNil())
					Expect(ttl).Should(BeNumerically(">", 0))

					msg := new(dns.Msg)
					Expect(msg.Unpack(*packed)).Should(Succeed())
					Expect(msg.Answer[0].(*dns.A).A.String()).Should(Equal(address), group)
				}
			})
		})

		When("the upstream answers the reload with SERVFAIL", func() {
			It("caches nothing and logs no error, as for a client's query that gets SERVFAIL", func() {
				upstream := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeServerFailure).Start()
				sut.Next(newUpstreamResolverUnchecked(
					newUpstreamConfig(upstream, defaultUpstreamsConfig), systemResolverBootstrap))

				logger, hook := log.NewMockEntry()
				logCtx, _ := log.NewCtx(ctx, logger)

				packed, ttl := sut.reloadCacheEntry(logCtx, key)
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
				packed, ttl := sut.reloadCacheEntry(ctx, key)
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
				packed, ttl := sut.reloadCacheEntry(ctx, key)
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
				packed, ttl := sut.reloadCacheEntry(ctx, key)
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
				packed, ttl := sut.reloadCacheEntry(ctx, key)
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

	Context("a query that goes to the upstream with a client subnet", func() {
		const (
			name = "example.com."
			// noOption is the scope of an upstream that puts no ECS option into its replies
			noOption = -1
		)

		// scopeOf says with which scope the upstream answers a query with subnet, if not with the
		// one that chain was given, and lifetime is the TTL of its answers
		var (
			scopeOf  func(subnet *dns.EDNS0_SUBNET) int
			lifetime uint
			// used is the address that the upstream tells a query whose option names none, if any
			used net.IP
			// over is the address of the upstream, if it is to get the option as it is sent there
			over net.IP
			// noData has the upstream answer NOERROR without an answer
			noData bool
			// asItself has unroutable addresses asked for as blocky itself, which is the default
			asItself bool
		)

		BeforeEach(func() { scopeOf, lifetime, noData, used, over, asItself = nil, 300, false, nil, nil, false })

		// withSubnet returns a request that has the client subnet address/prefix as its ECS option
		withSubnet := func(address string, prefix uint8) *Request {
			request := newRequest(name, A)
			e := new(dns.EDNS0_SUBNET)
			e.SourceScope = 0
			e.Address = net.ParseIP(address)
			e.Family = 1
			e.SourceNetmask = prefix

			if e.Address.To4() == nil {
				e.Family = 2
			}

			util.SetEdns0Option(request.Req, e)

			return request
		}

		// chain makes sut a cache with the ECS settings ecs, above the ECS resolver and an upstream
		// that answers with rcode and, for NOERROR, with the address of the client subnet of the
		// query if that is IPv4, 192.0.2.6 if it is IPv6 and 203.0.113.1 without one. Its reply to a
		// query with a subnet has the ECS option of the query with scope, or none for noOption.
		chain := func(ecs config.ECS, scope, rcode int) {
			// these specs have addresses of the documentation blocks, which go upstream only with this
			ecs.SendUnroutable = !asItself

			m = &mockResolver{ResolveFn: func(_ context.Context, req *Request) (*Response, error) {
				address := "203.0.113.1"

				query := req.Req
				if over != nil {
					query = sentTo(query, over)
				}

				subnet := util.GetEdns0Option[*dns.EDNS0_SUBNET](query)
				if subnet != nil {
					address = "192.0.2.6"
					if subnet.Family == 1 {
						address = subnet.Address.String()
					}
				}

				res, err := util.NewMsgWithAnswer(name, lifetime, A, address)
				res.SetReply(req.Req)

				if res.Rcode = rcode; rcode != dns.RcodeSuccess || noData {
					res.Answer = nil
				}

				told := scope
				if subnet != nil && scopeOf != nil {
					told = scopeOf(subnet)
				}

				if subnet != nil && told != noOption {
					echo := *subnet
					echo.SourceScope = uint8(told)

					if used != nil && subnet.Address.IsUnspecified() {
						echo.Address = used
					}

					util.SetEdns0Option(res, &echo)
				}

				return &Response{Res: res, RType: ResponseTypeRESOLVED, Reason: "Test"}, err
			}}
			m.On("Resolve", mock.Anything)

			below := NewECSResolver(ecs)
			below.Next(m)

			sut, _ = NewCachingResolver(ctx, sutConfig, sutDNSSEC, ecs, config.Upstreams{}, nil, nil)
			sut.Next(below)
		}

		// from returns the request of a client with address, without an ECS option
		from := func(address string) *Request { return newRequestWithClient(name, A, address) }

		// answered is what a client gets from the upstream for the subnet with address, and cached
		// what it gets from the cache of the answer for the subnet with address
		answered := func(address string) types.GomegaMatcher {
			return SatisfyAll(BeDNSRecord(name, A, address), HaveResponseType(ResponseTypeRESOLVED))
		}
		cached := func(address string) types.GomegaMatcher {
			return SatisfyAll(BeDNSRecord(name, A, address), HaveResponseType(ResponseTypeCACHED))
		}

		DescribeTable("keeps an answer that the upstream gave for a subnet, for the queries with that subnet",
			func(ecs config.ECS, first, second func() *Request, firstAddress, secondAddress string) {
				chain(ecs, 24, dns.RcodeSuccess)

				Expect(sut.Resolve(ctx, first())).Should(answered(firstAddress))
				Expect(sut.Resolve(ctx, second())).Should(answered(secondAddress))

				Expect(sut.Resolve(ctx, first())).Should(cached(firstAddress))
				Expect(sut.Resolve(ctx, second())).Should(cached(secondAddress))

				Expect(m.Calls).Should(HaveLen(2))
			},
			Entry("the subnet of the client's own option, with ecs.forward", config.ECS{Forward: true},
				func() *Request { return withSubnet("192.0.2.0", 24) },
				func() *Request { return withSubnet("198.51.100.0", 24) }, "192.0.2.0", "198.51.100.0"),
			Entry("the subnet that a mask sets from the client's address", config.ECS{IPv4Mask: 24},
				func() *Request { return from("192.0.2.1") },
				func() *Request { return from("198.51.100.1") }, "192.0.2.0", "198.51.100.0"),
			Entry("the subnet that a mask sets from the address of the client's own option",
				config.ECS{Forward: true, IPv4Mask: 24},
				func() *Request { return withSubnet("192.0.2.1", 32) },
				func() *Request { return withSubnet("198.51.100.1", 32) }, "192.0.2.0", "198.51.100.0"),
			Entry("the 24 bits that are sent on of the client's own option of 32, with ecs.forward and no mask",
				config.ECS{Forward: true},
				func() *Request { return withSubnet("192.0.2.1", 32) },
				func() *Request { return withSubnet("198.51.100.1", 32) }, "192.0.2.0", "198.51.100.0"),
		)

		// withSubnetFrom returns such a request of the client at the address client
		withSubnetFrom := func(client, address string, prefix uint8) *Request {
			request := withSubnet(address, prefix)
			request.ClientIP = net.ParseIP(client)

			return request
		}

		// The specs of this group have addresses of the documentation blocks, and so the setting.
		// These have routable addresses and the default: second is cached or asked for, as again says.
		DescribeTable("keeps an answer by its subnet for a routable address, with the default that sends no unroutable one",
			func(ecs config.ECS, scope int, first, second func() *Request, address string, again types.GomegaMatcher) {
				asItself = true

				chain(ecs, scope, dns.RcodeSuccess)

				Expect(sut.Resolve(ctx, first())).Should(answered(address))
				Expect(sut.Resolve(ctx, first())).Should(cached(address))
				Expect(sut.Resolve(ctx, second())).Should(again)
			},
			Entry("a mask's subnet, for another client of that subnet", config.ECS{IPv4Mask: 24}, 24,
				func() *Request { return from("1.2.3.4") }, func() *Request { return from("1.2.3.200") },
				"1.2.3.0", cached("1.2.3.0")),
			Entry("a mask's subnet, not for a client of another subnet", config.ECS{IPv4Mask: 24}, 24,
				func() *Request { return from("1.2.3.4") }, func() *Request { return from("4.3.2.1") },
				"1.2.3.0", answered("4.3.2.0")),
			Entry("with a shorter scope, for the network at that scope", config.ECS{IPv4Mask: 24}, 16,
				func() *Request { return from("1.2.3.4") }, func() *Request { return from("1.2.9.9") },
				"1.2.3.0", cached("1.2.3.0")),
			Entry("with a scope above its prefix, as after a REFUSED, for that subnet alone",
				config.ECS{Forward: true, IPv4Mask: 32}, 25,
				func() *Request { return withSubnet("1.2.3.0", 24) }, func() *Request { return withSubnet("1.2.3.4", 32) },
				"1.2.3.0", answered("1.2.3.4")),
			Entry("a client's option with ecs.forward, not for another subnet", config.ECS{Forward: true}, 24,
				func() *Request { return withSubnet("1.2.3.0", 24) }, func() *Request { return withSubnet("4.3.2.0", 24) },
				"1.2.3.0", answered("4.3.2.0")),
			Entry("the 24 bits that are sent on of a client's option of 32, for another address of them",
				config.ECS{Forward: true}, 24,
				func() *Request { return withSubnet("1.2.3.4", 32) }, func() *Request { return withSubnet("1.2.3.200", 32) },
				"1.2.3.0", cached("1.2.3.0")),
			Entry("no more of the client's address than its own option allows, for a client with that option",
				config.ECS{IPv4Mask: 24}, 16,
				func() *Request { return withSubnetFrom("1.2.3.4", "1.2.0.0", 16) },
				func() *Request { return withSubnetFrom("1.2.9.9", "1.2.0.0", 16) },
				"1.2.0.0", cached("1.2.0.0")),
		)

		// The kind in the key is the name of the subnet that the query goes upstream with, also when
		// it goes with none: a mask makes no subnet of an unroutable address
		It("keeps the answer of a client whose address gets no subnet as one to a query without one", func() {
			asItself = true

			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			request := from("192.0.2.1")
			Expect(sut.Resolve(ctx, request)).Should(answered("203.0.113.1"))

			key := ownKey(request.Req.Question[0], subnetName(upstreamOption(&sut.ecs, request)))
			Expect(key).Should(Equal(ownKey(request.Req.Question[0], answerKind)))

			kept, _ := sut.resultCache.Get(key)
			Expect(kept).ShouldNot(BeNil())
		})

		// RFC 7871 §7.3: to a query "that specified only SOURCE PREFIX-LENGTH" the upstream answers
		// for a network of its choice, which the zeros of the query do not name
		It("keeps the answer to a query that names a prefix and no address for such queries only", func() {
			chain(config.ECS{Forward: true}, 16, dns.RcodeSuccess)

			scopeOf = func(subnet *dns.EDNS0_SUBNET) int { return int(subnet.SourceNetmask) }

			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 16))).Should(answered("0.0.0.0"))
			Expect(sut.Resolve(ctx, withSubnet("0.0.5.0", 24))).Should(answered("0.0.5.0"))

			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 16))).Should(cached("0.0.0.0"))
			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 24))).Should(cached("0.0.0.0"))

			Expect(m.Calls).Should(HaveLen(2))
		})

		// Such a query asks for the network of its sender, which the zeros of its option do not name
		DescribeTable("gives a query that names a prefix and no address no answer that a subnet with address bits got "+
			"with a scope above 0",
			func(address string, family uint16, prefix uint8, scope int, zeros string, masked uint8) {
				chain(config.ECS{Forward: true}, scope, dns.RcodeSuccess)

				first := withSubnet(address, prefix)
				util.GetEdns0Option[*dns.EDNS0_SUBNET](first.Req).Family = family

				_, err := sut.Resolve(ctx, first)
				Expect(err).Should(Succeed())

				_, err = sut.Resolve(ctx, withSubnet(zeros, masked))
				Expect(err).Should(Succeed())

				// the answer that it got is the one to the last query that went to the upstream
				last := m.Calls[len(m.Calls)-1].Arguments.Get(0).(*Request)
				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](last.Req).Address.IsUnspecified()).Should(BeTrue())
			},
			Entry("a subnet whose network at the scope holds the zero address",
				"0.0.5.0", uint16(1), uint8(24), 16, "0.0.0.0", uint8(24)),
			Entry("an IPv4-mapped address in an option of the IPv6 family",
				"::ffff:198.51.100.8", uint16(2), uint8(128), 56, "::", uint8(56)),
		)

		// RFC 7871 §7.3.1: a scope of 0 is one for every address, whatever subnet the query named
		It("gives the answer for every address that such a query got to a subnet with address bits", func() {
			chain(config.ECS{Forward: true}, 0, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 24))).Should(answered("0.0.0.0"))
			Expect(sut.Resolve(ctx, withSubnet("198.51.100.0", 24))).Should(cached("0.0.0.0"))

			Expect(m.Calls).Should(HaveLen(1))
		})

		// RFC 7871 §7.3.2: the answer to a query's own subnet is the longest match for it
		It("finds the answer to a query's own subnet when the cache has dropped the list of the name's subnets", func() {
			sutConfig.MaxItemsCount = 1
			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))
			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(cached("192.0.2.0"))

			Expect(m.Calls).Should(HaveLen(1))
		})

		// RFC 7871 §7.3.1: "store SCOPE PREFIX-LENGTH bits of ADDRESS, and then mark the response
		// as valid for all addresses that fall within that range", and with a scope longer than
		// the source prefix "only to answer client queries that specify exactly the same" prefix
		DescribeTable("keeps it for the network at the scope of its reply, and at most for its subnet",
			func(scope int, others ...types.GomegaMatcher) {
				chain(config.ECS{IPv4Mask: 24}, scope, dns.RcodeSuccess)

				Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))

				// a client of the same /24, one of another /24 of the same /16, and one of another /16
				for i, address := range []string{"192.0.2.200", "192.0.3.1", "192.1.0.1"} {
					Expect(sut.Resolve(ctx, from(address))).Should(others[i], address)
				}
			},
			Entry("the source prefix", 24, cached("192.0.2.0"), answered("192.0.3.0"), answered("192.1.0.0")),
			Entry("a shorter one", 16, cached("192.0.2.0"), cached("192.0.2.0"), answered("192.1.0.0")),
			Entry("a longer one", 28, cached("192.0.2.0"), answered("192.0.3.0"), answered("192.1.0.0")),
			Entry("0: every subnet of the address family", 0,
				cached("192.0.2.0"), cached("192.0.2.0"), cached("192.0.2.0")),
		)

		// RFC 7871 §7.3: to a query "that specified only SOURCE PREFIX-LENGTH for privacy masking"
		// the reply tells the address "used to generate the answer"
		It("keeps the address that the upstream told a query with a prefix and no address, for that query", func() {
			chain(config.ECS{Forward: true}, 24, dns.RcodeSuccess)

			used = net.ParseIP("192.0.2.0").To4()

			for range 2 {
				response, err := sut.Resolve(ctx, withSubnet("0.0.0.0", 24))
				Expect(err).Should(Succeed())
				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(SatisfyAll(
					HaveField("Address", WithTransform(net.IP.String, Equal("192.0.2.0"))),
					HaveField("SourceNetmask", uint8(24)), HaveField("SourceScope", uint8(24)),
				))
			}

			Expect(m.Calls).Should(HaveLen(1))
		})

		// RFC 7871 §7.4: the scope of a reply without an answer is taken as 0; its address is told all the same
		It("keeps the address that the upstream told such a query in a reply without an answer, with the scope 0", func() {
			chain(config.ECS{Forward: true}, 24, dns.RcodeSuccess)

			used, noData = net.ParseIP("192.0.2.0").To4(), true

			for range 2 {
				response, err := sut.Resolve(ctx, withSubnet("0.0.0.0", 24))
				Expect(err).Should(Succeed())
				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(SatisfyAll(
					HaveField("Address", WithTransform(net.IP.String, Equal("192.0.2.0"))),
					HaveField("SourceNetmask", uint8(24)), HaveField("SourceScope", uint8(0)),
				))
			}
		})

		It("tells such a query the address of the answer that a shorter prefix without an address got", func() {
			chain(config.ECS{Forward: true}, 16, dns.RcodeSuccess)

			used = net.ParseIP("192.0.0.0").To4()

			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 16))).Should(answered("0.0.0.0"))

			response, err := sut.Resolve(ctx, withSubnet("0.0.0.0", 24))
			Expect(err).Should(Succeed())
			Expect(response).Should(cached("0.0.0.0"))
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(SatisfyAll(
				HaveField("Address", WithTransform(net.IP.String, Equal("192.0.0.0"))),
				HaveField("SourceNetmask", uint8(24)), HaveField("SourceScope", uint8(16)),
			))
		})

		It("tells such a query no address with the answer for every network that another subnet's query got", func() {
			chain(config.ECS{Forward: true}, 0, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, withSubnet("198.51.100.0", 24))).Should(answered("198.51.100.0"))

			response, err := sut.Resolve(ctx, withSubnet("0.0.0.0", 24))
			Expect(err).Should(Succeed())
			Expect(response).Should(cached("198.51.100.0"))
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(SatisfyAll(
				HaveField("Address", WithTransform(net.IP.String, Equal("0.0.0.0"))),
				HaveField("SourceNetmask", uint8(24)), HaveField("SourceScope", uint8(0)),
			))
		})

		// RFC 7871 §7.1.2: an option with a prefix of 0 goes to the upstream in the address family of
		// the transport, and the scope of the answer counts the bits of an address of that family
		DescribeTable("keeps the answer that a query with a prefix of 0 got in the other address family, with the scope 0",
			func(address string, family uint16, upstream string, scope int) {
				chain(config.ECS{Forward: true}, scope, dns.RcodeSuccess)

				over = net.ParseIP(upstream)

				Expect(sut.Resolve(ctx, withSubnet(address, 0))).Should(HaveResponseType(ResponseTypeRESOLVED))

				response, err := sut.Resolve(ctx, withSubnet(address, 0))
				Expect(err).Should(Succeed())
				Expect(response).Should(HaveResponseType(ResponseTypeCACHED))
				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(SatisfyAll(
					HaveField("Family", family), HaveField("SourceNetmask", uint8(0)), HaveField("SourceScope", uint8(0)),
				))

				Expect(m.Calls).Should(HaveLen(1))
			},
			Entry("an IPv6 option over IPv4", "::", uint16(2), "192.0.2.53", 24),
			Entry("an IPv4 option over IPv6, with a scope that IPv4 has not", "0.0.0.0", uint16(1), "2001:db8::53", 56),
		)

		// RFC 7871 §7.4: a reply without an answer is tied to no network, of either address family
		It("tells a query of the other address family the scope 0 with a reply without an answer", func() {
			chain(config.ECS{Forward: true}, 16, dns.RcodeSuccess)

			used, noData = net.ParseIP("192.0.0.0").To4(), true

			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 16))).Should(HaveResponseType(ResponseTypeRESOLVED))

			response, err := sut.Resolve(ctx, withSubnet("2001:db8::", 56))
			Expect(err).Should(Succeed())
			Expect(response).Should(HaveResponseType(ResponseTypeCACHED))
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(SatisfyAll(
				HaveField("Family", uint16(2)), HaveField("SourceNetmask", uint8(56)), HaveField("SourceScope", uint8(0)),
			))
		})

		// RFC 7871 §11.3: unroutable addresses are "equivalent to the Recursive Resolver's own identity"
		It("gives the clients with unroutable addresses the answer to a query without a subnet", func() {
			asItself = true

			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, from("192.168.1.7"))).Should(answered("203.0.113.1"))
			Expect(sut.Resolve(ctx, from("10.9.8.7"))).Should(cached("203.0.113.1"))
			Expect(sut.Resolve(ctx, from("100.64.3.9"))).Should(cached("203.0.113.1"))
			Expect(sut.Resolve(ctx, from("1.2.3.4"))).Should(answered("1.2.3.0"))

			Expect(m.Calls).Should(HaveLen(2))
		})

		// the index says when an answer ends as exactly as the cache below does
		It("answers from the answer for a network until that answer ends", func() {
			chain(config.ECS{IPv4Mask: 24}, 16, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))

			// the answer now ends 0.9 s after a full second
			key := ownKey(from("192.0.2.1").Req.Question[0], "1/24/192.0.2.0")
			val, _ := sut.resultCache.Get(key)
			Expect(val).ShouldNot(BeNil())

			end := time.Unix(time.Now().Unix()+1, 0).Add(900 * time.Millisecond)
			sut.resultCache.Put(key, val, time.Until(end))

			// within its last second a client of another /24 of the /16 is answered from it too
			time.Sleep(time.Until(end.Add(-800 * time.Millisecond)))
			Expect(sut.Resolve(ctx, from("192.0.3.1"))).Should(cached("192.0.2.0"))
		})

		// RFC 7871 §7.3.2: "the appropriate RRset MUST be chosen based on the longest prefix matching"
		It("gives a subnet its own answer, and not the one for every network that another subnet got", func() {
			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			scopeOf = func(subnet *dns.EDNS0_SUBNET) int {
				if subnet.Address.Equal(net.ParseIP("198.51.100.0")) {
					return 0
				}

				return 24
			}

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))
			Expect(sut.Resolve(ctx, from("198.51.100.1"))).Should(answered("198.51.100.0"))

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(cached("192.0.2.0"))
			Expect(sut.Resolve(ctx, from("203.0.113.1"))).Should(cached("198.51.100.0"))
		})

		// The index of a name and an answer are two entries of the cache: one can be without the other
		It("takes an answer for what its own option says, and asks if one that the index names is not kept", func() {
			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, from("198.51.100.1"))).Should(answered("198.51.100.0"))

			// the index now says that this answer, and one that is not kept, are for all clients
			forAll, err := new(dns.Msg).Pack()
			Expect(err).Should(Succeed())

			for _, address := range []string{"198.51.100.0", "203.0.113.0"} {
				request := withSubnet(address, 24)
				key := ownKey(request.Req.Question[0], subnetName(util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)))
				Expect(sut.subnets.note(key, &forAll, time.Minute)).Should(BeTrue())
			}

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))
		})

		// RFC 7871 §7.3: a reply without the option is "suitable for all client addresses", and
		// §7.2.1: a scope of 0 says "that the answer is suitable for all addresses in FAMILY"
		DescribeTable("keeps an answer for all clients without the option, and for its family with a scope of 0",
			func(scope, rcode, calls int) {
				chain(config.ECS{IPv4Mask: 24, IPv6Mask: 56}, scope, rcode)

				for _, address := range []string{"192.0.2.1", "198.51.100.1", "2001:db8::1", "2001:db8:0:100::1"} {
					Expect(sut.Resolve(ctx, from(address))).Should(HaveReturnCode(rcode), address)
				}

				Expect(m.Calls).Should(HaveLen(calls))
			},
			Entry("a reply without the ECS option", noOption, dns.RcodeSuccess, 1),
			Entry("a reply with a scope of 0", 0, dns.RcodeSuccess, 2),
		)

		// RFC 7871 §7.4: a reply without an answer is tied to no network. A scope above the prefix, or
		// the whole of one address, names none: §7.3.1, "valid only to answer client queries that
		// specify exactly the same SOURCE PREFIX-LENGTH". The answer to a query that was asked again
		// with no address has it (§7.1.3), and the upstream never gave that answer for another subnet.
		DescribeTable("keeps a reply without an answer for all clients, but one for its subnet alone for that subnet",
			func(rcode int, ecs config.ECS, scope int, first, other string, again ResponseType) {
				chain(ecs, scope, rcode)

				noData = true

				Expect(sut.Resolve(ctx, from(first))).
					Should(SatisfyAll(HaveReturnCode(rcode), HaveNoAnswer(), HaveResponseType(ResponseTypeRESOLVED)))
				Expect(sut.Resolve(ctx, from(first))).
					Should(SatisfyAll(HaveReturnCode(rcode), HaveNoAnswer(), HaveResponseType(ResponseTypeCACHED)))

				// another client, one whose option has a prefix of 0, and one with an IPv6 address
				for _, request := range []*Request{from(other), withSubnet("0.0.0.0", 0), from("2001:db8::1")} {
					Expect(sut.Resolve(ctx, request)).
						Should(SatisfyAll(HaveReturnCode(rcode), HaveNoAnswer(), HaveResponseType(again)))
				}
			},
			Entry("NODATA with the scope of the prefix, for all", dns.RcodeSuccess,
				config.ECS{IPv4Mask: 24, IPv6Mask: 56}, 24, "192.0.2.1", "198.51.100.1", ResponseTypeCACHED),
			Entry("NXDOMAIN with the scope of the prefix, for all", dns.RcodeNameError,
				config.ECS{IPv4Mask: 24, IPv6Mask: 56}, 24, "192.0.2.1", "198.51.100.1", ResponseTypeCACHED),
			Entry("NODATA with a shorter scope, for all", dns.RcodeSuccess,
				config.ECS{IPv4Mask: 24, IPv6Mask: 56}, 16, "192.0.2.1", "198.51.100.1", ResponseTypeCACHED),
			Entry("NODATA with a scope above the prefix, for that subnet", dns.RcodeSuccess,
				config.ECS{IPv4Mask: 24, IPv6Mask: 56}, 25, "192.0.2.1", "198.51.100.1", ResponseTypeRESOLVED),
			Entry("NXDOMAIN with a scope above the prefix, for that subnet", dns.RcodeNameError,
				config.ECS{IPv4Mask: 24, IPv6Mask: 56}, 25, "192.0.2.1", "198.51.100.1", ResponseTypeRESOLVED),
			Entry("NODATA with the whole of one address as its scope, for that address", dns.RcodeSuccess,
				config.ECS{IPv4Mask: 32, IPv6Mask: 56}, 32, "192.0.2.1", "192.0.2.2", ResponseTypeRESOLVED),
			Entry("NXDOMAIN with the whole of one address as its scope, for that address", dns.RcodeNameError,
				config.ECS{IPv4Mask: 32, IPv6Mask: 56}, 32, "192.0.2.1", "192.0.2.2", ResponseTypeRESOLVED),
		)

		// RFC 7871 §7.2.2: the reply to the client has the scope that the answer is kept with
		DescribeTable("tells the client the scope of a reply without an answer that is for its subnet alone",
			func(rcode, scope int, told uint8) {
				chain(config.ECS{Forward: true}, scope, rcode)

				noData = true

				for _, kept := range []ResponseType{ResponseTypeRESOLVED, ResponseTypeCACHED} {
					response, err := sut.Resolve(ctx, withSubnet("192.0.2.0", 24))
					Expect(err).Should(Succeed())
					Expect(response).Should(HaveResponseType(kept))
					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(HaveField("SourceScope", told))
				}
			},
			Entry("NODATA with a scope above the prefix", dns.RcodeSuccess, 25, uint8(25)),
			Entry("NXDOMAIN with a scope above the prefix", dns.RcodeNameError, 25, uint8(25)),
			Entry("NODATA with the scope of the prefix, which is taken as 0", dns.RcodeSuccess, 24, uint8(0)),
		)

		// RFC 7871 §7.3: a reply without the option is "suitable for all client addresses". A reply
		// to a query without a subnet is one for the address that the upstream saw.
		It("gives a reply without the option to a query without a subnet too, and not the other way round", func() {
			chain(config.ECS{IPv4Mask: 24}, noOption, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))
			Expect(sut.Resolve(ctx, from("2001:db8::1"))).Should(cached("192.0.2.0"))

			chain(config.ECS{IPv4Mask: 24}, noOption, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, from("2001:db8::1"))).Should(answered("203.0.113.1"))
			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))
		})

		// RFC 7871 §7.3.1: what a reply holds outside of its Answer section "MUST NOT be tied to a
		// network", and §7.4: its scope is taken "as though it were zero"
		DescribeTable("keeps a reply without an answer for all clients, whatever scope it has",
			func(rcode int, empty bool) {
				noData = empty

				chain(config.ECS{IPv4Mask: 24}, 24, rcode)

				// two subnets, and a client whose query goes without one
				for i, address := range []string{"192.0.2.1", "198.51.100.1", "2001:db8::1"} {
					kind := ResponseTypeRESOLVED
					if i > 0 {
						kind = ResponseTypeCACHED
					}

					response, err := sut.Resolve(ctx, from(address))
					Expect(err).Should(Succeed())
					Expect(response).Should(SatisfyAll(HaveReturnCode(rcode), HaveNoAnswer(), HaveResponseType(kind)), address)

					option := util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)
					if address == "2001:db8::1" {
						Expect(option).Should(BeNil())

						continue
					}

					Expect(option).Should(HaveValue(SatisfyAll(
						HaveField("SourceNetmask", uint8(24)), HaveField("SourceScope", uint8(0)),
					)), address)
				}

				Expect(m.Calls).Should(HaveLen(1))
			},
			Entry("NXDOMAIN", dns.RcodeNameError, false),
			Entry("NOERROR without an answer", dns.RcodeSuccess, true),
		)

		// RFC 7871 §7.3.1: what is kept "because of a query's SOURCE PREFIX-LENGTH of 0 [...] should
		// only be used for other /0 queries". A reply to a query without the option is not one of
		// this cache of networks at all.
		It("keeps such a reply to a query with a prefix of no bits, or without a subnet, for such queries", func() {
			chain(config.ECS{Forward: true}, 24, dns.RcodeNameError)

			negative := func(response ResponseType) types.GomegaMatcher {
				return SatisfyAll(HaveReturnCode(dns.RcodeNameError), HaveResponseType(response))
			}

			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 0))).Should(negative(ResponseTypeRESOLVED))
			Expect(sut.Resolve(ctx, newRequest(name, A))).Should(negative(ResponseTypeRESOLVED))
			Expect(sut.Resolve(ctx, withSubnet("192.0.2.0", 24))).Should(negative(ResponseTypeRESOLVED))

			for _, request := range []*Request{
				withSubnet("0.0.0.0", 0), newRequest(name, A), withSubnet("198.51.100.0", 24),
			} {
				Expect(sut.Resolve(ctx, request)).Should(negative(ResponseTypeCACHED))
			}

			Expect(m.Calls).Should(HaveLen(3))
		})

		It("gives an answer from the cache with the ECS option of this query and the scope of its reply", func() {
			// the mask has an option of 32 bits sent on whole
			chain(config.ECS{Forward: true, IPv4Mask: 32}, 24, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, withSubnet("192.0.2.1", 32))).Should(answered("192.0.2.1"))

			// the client of that address, and another one in the network of the scope
			for _, address := range []string{"192.0.2.1", "192.0.2.200"} {
				resp, err := sut.Resolve(ctx, withSubnet(address, 32))
				Expect(err).Should(Succeed())
				Expect(resp).Should(cached("192.0.2.1"))

				option := util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)
				Expect(option).ShouldNot(BeNil())
				Expect(option.Address.String()).Should(Equal(address))
				Expect(option.SourceNetmask).Should(BeNumerically("==", 32))
				Expect(option.SourceScope).Should(BeNumerically("==", 24))
				Expect(resp.Res.IsEdns0().Option).Should(HaveLen(1))
			}
		})

		// RFC 7871 §11.3: "Recursive Resolvers SHOULD limit the number of networks and answers they
		// keep in the cache for any given query"
		It("keeps the answers of 100 subnets of an address family for a name and a type, and not that of one more", func() {
			chain(config.ECS{IPv4Mask: 24, IPv6Mask: 56}, 24, dns.RcodeSuccess)

			subnet := func(i int) string { return fmt.Sprintf("10.0.%d.0", i) }

			for i := range subnetsKept + 1 {
				Expect(sut.Resolve(ctx, from(fmt.Sprintf("10.0.%d.1", i)))).Should(answered(subnet(i)))
			}

			for i := range subnetsKept {
				Expect(sut.Resolve(ctx, from(fmt.Sprintf("10.0.%d.1", i)))).Should(cached(subnet(i)))
			}

			// the one more is asked for again, and a subnet of the other address family is kept
			Expect(sut.Resolve(ctx, from(fmt.Sprintf("10.0.%d.1", subnetsKept)))).Should(answered(subnet(subnetsKept)))

			for _, response := range []ResponseType{ResponseTypeRESOLVED, ResponseTypeCACHED} {
				Expect(sut.Resolve(ctx, from("2001:db8::1"))).Should(HaveResponseType(response))
			}
		})

		It("counts a query as one hit or one miss, under however many keys it is looked up", func() {
			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			hits, misses := testutil.ToFloat64(cacheHits), testutil.ToFloat64(cacheMisses)

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))
			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(cached("192.0.2.0"))

			Expect(testutil.ToFloat64(cacheHits) - hits).Should(BeNumerically("==", 1))
			Expect(testutil.ToFloat64(cacheMisses) - misses).Should(BeNumerically("==", 1))
		})

		// RFC 7871 §7.3.1: records that are kept "because of a query's SOURCE PREFIX-LENGTH of 0
		// [...] should only be used for other /0 queries"
		It("keeps the answer to a query with a prefix of no bits for such queries only", func() {
			chain(config.ECS{Forward: true}, noOption, dns.RcodeSuccess)

			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 0))).Should(answered("0.0.0.0"))
			Expect(sut.Resolve(ctx, newRequest(name, A))).Should(answered("203.0.113.1"))
			Expect(sut.Resolve(ctx, withSubnet("192.0.2.0", 24))).Should(answered("192.0.2.0"))

			Expect(sut.Resolve(ctx, newRequest(name, A))).Should(cached("203.0.113.1"))
			Expect(sut.Resolve(ctx, withSubnet("0.0.0.0", 0))).Should(cached("0.0.0.0"))
			Expect(sut.Resolve(ctx, withSubnet("198.51.100.0", 24))).Should(cached("192.0.2.0"))
		})

		// The index of a name is made from the answers, so another instance's are in it (see subnetCache)
		It("answers from an answer that another instance kept, and sends on answers only", func() {
			var sent []string

			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			// another instance, with a cache above its own as the Redis cache is one
			other, err := NewCachingResolver(ctx, sutConfig, sutDNSSEC, config.ECS{IPv4Mask: 24, SendUnroutable: true}, config.Upstreams{}, nil,
				func(inner cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
					return &putRecorder{ExpiringCache: inner, keys: &sent}, nil
				})
			Expect(err).Should(Succeed())
			other.Next(sut.next)

			Expect(other.Resolve(ctx, from("192.0.2.1"))).Should(answered("192.0.2.0"))

			key := ownKey(from("192.0.2.1").Req.Question[0], "1/24/192.0.2.0")
			Expect(sent).Should(Equal([]string{key}))

			// what the Redis cache does with an entry that it receives
			val, ttl := other.resultCache.Get(key)
			Expect(val).ShouldNot(BeNil())
			sut.resultCache.Put(key, val, ttl)

			Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(cached("192.0.2.0"))
			Expect(m.Calls).Should(HaveLen(1))
		})

		// The Redis cache sends on what is put into it, so the bound holds for it only if what is
		// not kept is not put into it
		It("puts into a cache above it only what it keeps", func() {
			var sent []string

			chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

			other, err := NewCachingResolver(ctx, sutConfig, sutDNSSEC, config.ECS{IPv4Mask: 24, SendUnroutable: true}, config.Upstreams{}, nil,
				func(inner cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
					return &putRecorder{ExpiringCache: inner, keys: &sent}, nil
				})
			Expect(err).Should(Succeed())
			other.Next(sut.next)

			for i := range subnetsKept + 1 {
				Expect(other.Resolve(ctx, from(fmt.Sprintf("10.0.%d.1", i)))).Should(answered(fmt.Sprintf("10.0.%d.0", i)))
			}

			Expect(sent).Should(HaveLen(subnetsKept))
		})

		DescribeTable("answers a query whose option is not sent on from the cache, as one without the option",
			func(ecs config.ECS) {
				chain(ecs, 24, dns.RcodeSuccess)

				Expect(sut.Resolve(ctx, newRequest(name, A))).Should(answered("203.0.113.1"))
				Expect(sut.Resolve(ctx, withSubnet("192.0.2.1", 32))).Should(cached("203.0.113.1"))
				Expect(sut.Resolve(ctx, withSubnet("192.0.2.0", 24))).Should(cached("203.0.113.1"))
			},
			Entry("without any ECS setting", config.ECS{}),
			Entry("with ecs.useAsClient", config.ECS{UseAsClient: true}),
			Entry("with a mask for the other address family", config.ECS{IPv6Mask: 56}),
		)

		Describe("a reload", func() {
			question := dns.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			subnet := newEdnsSubnetOption(net.IPv4(192, 0, 2, 0), ecsFamilyIPv4, config.ECSv4Mask(24))

			DescribeTable("asks with the subnet that the answer was asked for with, and keeps the reply by its scope",
				func(ecs config.ECS, scope int) {
					chain(ecs, scope, dns.RcodeSuccess)

					val, ttl := sut.reloadCacheEntry(ctx, ownKey(question, subnetName(subnet)))
					Expect(val).ShouldNot(BeNil())
					Expect(ttl).Should(BeNumerically(">", 0))
					Expect(m.Calls).Should(HaveLen(1))

					// what the prefetching cache does with the answer of a reload
					sut.resultCache.Put(ownKey(question, subnetName(subnet)), val, ttl)

					Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(cached("192.0.2.0"))

					other := answered("198.51.100.0")
					if scope == 0 {
						other = cached("192.0.2.0")
					}

					Expect(sut.Resolve(ctx, from("198.51.100.1"))).Should(other)
				},
				Entry("the subnet that a mask sets", config.ECS{IPv4Mask: 24}, 24),
				Entry("with a reply for every subnet of the family now", config.ECS{IPv4Mask: 24}, 0),
				Entry("the subnet of a client's option that is sent on", config.ECS{Forward: true, IPv4Mask: 24}, 24),
			)

			// As after the second ask (see forSubnetAlone): without that scope the reload would give it to all
			It("keeps a reply without an answer that is for its subnet alone for that subnet", func() {
				chain(config.ECS{IPv4Mask: 24}, 25, dns.RcodeSuccess)

				noData = true

				key := ownKey(question, subnetName(subnet))

				val, ttl := sut.reloadCacheEntry(ctx, key)
				Expect(val).ShouldNot(BeNil())

				sut.resultCache.Put(key, val, ttl)

				Expect(sut.Resolve(ctx, from("192.0.2.1"))).Should(SatisfyAll(HaveNoAnswer(), HaveResponseType(ResponseTypeCACHED)))
				Expect(sut.Resolve(ctx, from("198.51.100.1"))).Should(HaveResponseType(ResponseTypeRESOLVED))
			})

			It("asks with a prefix of no bits for the answer to such a query, of either address family", func() {
				chain(config.ECS{Forward: true}, noOption, dns.RcodeSuccess)

				for _, c := range [][2]string{{"0.0.0.0", "0.0.0.0"}, {"::", "192.0.2.6"}} {
					key := ownKey(question, subnetName(util.GetEdns0Option[*dns.EDNS0_SUBNET](withSubnet(c[0], 0).Req)))

					val, ttl := sut.reloadCacheEntry(ctx, key)
					Expect(val).ShouldNot(BeNil(), c[0])

					sut.resultCache.Put(key, val, ttl)

					Expect(sut.Resolve(ctx, withSubnet(c[0], 0))).Should(cached(c[1]), c[0])
				}

				Expect(m.Calls).Should(HaveLen(2))
			})

			It("does not keep a reply that has no time to live", func() {
				chain(config.ECS{IPv4Mask: 24}, 24, dns.RcodeSuccess)

				lifetime = 0

				val, ttl := sut.reloadCacheEntry(ctx, ownKey(question, subnetName(subnet)))
				Expect(val).Should(BeNil())
				Expect(ttl).Should(BeZero())
				Expect(m.Calls).Should(HaveLen(1))
			})

			// With ecs.forward a client names any subnet, also one that an upstream group is for:
			// its address is not that of the client, whose group answered
			It("asks the upstream group that the answer is from, not that of the subnet's address", func() {
				group := func(address string) *MockUDPUpstreamServer {
					return NewMockUDPUpstreamServer().WithAnswerFn(func(query *dns.Msg) *dns.Msg {
						res, err := util.NewMsgWithAnswer(name, 300, A, address)
						Expect(err).Should(Succeed())

						if asked := util.GetEdns0Option[*dns.EDNS0_SUBNET](query); asked != nil {
							util.SetEdns0Option(res, withScope(asked, asked.SourceNetmask))
						}

						return res
					})
				}

				ofClient, ofSubnet := group("192.0.2.1"), group("192.0.2.2")

				upstreams := defaultUpstreamsConfig
				upstreams.Groups = config.UpstreamGroups{
					upstreamDefaultCfgName: {ofClient.Start()},
					"203.0.113.0/24":       {ofSubnet.Start()},
				}

				tree, err := NewUpstreamTreeResolver(ctx, upstreams, systemResolverBootstrap)
				Expect(err).Should(Succeed())

				ecs := config.ECS{Forward: true, SendUnroutable: true}
				below := NewECSResolver(ecs)
				below.Next(tree)

				sut, _ = NewCachingResolver(ctx, sutConfig, sutDNSSEC, ecs, upstreams, tree, nil)
				sut.Next(below)

				// a client of the default group, whose option names the network of the other group
				request := func() *Request {
					request := withSubnet("203.0.113.0", 24)
					request.ClientIP = net.ParseIP("198.51.100.1")

					return request
				}

				Expect(sut.Resolve(ctx, request())).Should(answered("192.0.2.1"))

				asked := ofSubnet.GetCallCount()
				forwarded := util.GetEdns0Option[*dns.EDNS0_SUBNET](request().Req)

				key := keyIn(upstreams, upstreamDefaultCfgName, question, subnetName(forwarded))

				val, ttl := sut.reloadCacheEntry(ctx, key)
				Expect(val).ShouldNot(BeNil())
				Expect(ttl).Should(BeNumerically(">", 0))
				Expect(ofSubnet.GetCallCount()).Should(Equal(asked))

				reloaded := new(dns.Msg)
				Expect(reloaded.Unpack(*val)).Should(Succeed())
				Expect(reloaded.Answer[0].(*dns.A).A.String()).Should(Equal("192.0.2.1"))

				Expect(sut.Resolve(ctx, request())).Should(cached("192.0.2.1"))
			})

			DescribeTable("does not ask for what no query of a client asks for",
				func(ecs config.ECS, key string) {
					chain(ecs, 24, dns.RcodeSuccess)

					val, ttl := sut.reloadCacheEntry(ctx, key)
					Expect(val).Should(BeNil())
					Expect(ttl).Should(BeZero())
					Expect(m.Calls).Should(BeEmpty())
				},
				Entry("the index of a name", config.ECS{IPv4Mask: 24}, ownKey(question, indexKind)),
				Entry("a subnet that the ECS settings send for no client",
					config.ECS{IPv4Mask: 16}, ownKey(question, subnetName(subnet))),
				Entry("something that names no subnet", config.ECS{IPv4Mask: 24}, ownKey(question, "1/24/")),
			)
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
			sut, _ = NewCachingResolver(ctx, sutConfig, config.DNSSEC{}, config.ECS{}, config.Upstreams{}, nil, nil)
			m.On("Resolve", mock.Anything, mock.Anything).Return(&Response{Res: mockAnswer}, nil)
			cacheMock.On("Get", mock.Anything).Maybe().Return((*[]byte)(nil), 10*time.Second)
			cacheMock.On("Put", mock.Anything, mock.Anything, mock.Anything).Maybe().Return()
			sut.Next(m)
			sut.resultCache = cacheMock
		})

		When("Exclude settings are wrong", func() {
			It("should fail", func() {
				_, err := NewCachingResolver(ctx, config.Caching{Exclude: []string{"/[]/"}}, config.DNSSEC{}, config.ECS{}, config.Upstreams{}, nil, nil)
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring("cache exclusion configuration '/[]/' fail because"))
			})
		})

		When("Exclude settings are wrong because of missing slashes", func() {
			It("should fail", func() {
				_, err := NewCachingResolver(ctx, config.Caching{Exclude: []string{"lan"}}, config.DNSSEC{}, config.ECS{}, config.Upstreams{}, nil, nil)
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

		It("should publish the new cache size when another instance flushes its cache", func() {
			const channel = "test_sync"

			srv, err := miniredis.Run()
			Expect(err).Should(Succeed())
			DeferCleanup(srv.Close)

			client := goredis.NewClient(&goredis.Options{Addr: srv.Addr()})
			DeferCleanup(client.Close)

			share := func(inner cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
				return cache.NewRedisExpiringByteCache(ctx, inner, client,
					cache.RedisOptions[[]byte]{Prefix: "test:", Channel: channel})
			}

			sut, err = NewCachingResolver(ctx, sutConfig, sutDNSSEC, sutECS, config.Upstreams{}, nil, share)
			Expect(err).Should(Succeed())
			sut.Next(m)

			// The other instance publishes no sizes, as both would publish on the bus of this process
			other, err := newCachingResolver(ctx, sutConfig, sutDNSSEC, sutECS, config.Upstreams{}, nil, share, false)
			Expect(err).Should(Succeed())
			other.Next(m)

			Eventually(func() int {
				return srv.PubSubNumSub(channel)[channel]
			}).WithTimeout(3 * time.Second).Should(Equal(2))

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveResponseType(ResponseTypeRESOLVED))

			totalCacheCount := make(chan int, 1)
			_ = Bus().SubscribeOnce(CachingResultCacheChanged, func(d int) {
				totalCacheCount <- d
			})

			other.FlushCaches(ctx)

			Eventually(totalCacheCount).WithTimeout(3 * time.Second).Should(Receive(Equal(0)))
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

// putRecorder is a cache above the cache of a resolver, as the Redis cache is one. It notes the
// keys that are put through it.
type putRecorder struct {
	cache.ExpiringCache[[]byte]

	keys *[]string
}

func (c *putRecorder) Put(key string, val *[]byte, ttl time.Duration) {
	*c.keys = append(*c.keys, key)
	c.ExpiringCache.Put(key, val, ttl)
}
