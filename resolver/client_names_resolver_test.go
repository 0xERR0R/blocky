package resolver

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"

	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

func TestClientNameFallbackExpiry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rcode int
		err   error
		ttl   time.Duration
	}{
		{"timeout", 0, context.DeadlineExceeded, time.Minute},
		{"SERVFAIL", dns.RcodeServerFailure, nil, time.Minute},
		{"NXDOMAIN", dns.RcodeNameError, nil, time.Hour},
		{"empty answer", dns.RcodeSuccess, nil, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := NewWithT(t)
				sut, err := NewClientNamesResolver(t.Context(), config.ClientLookup{}, defaultUpstreamsConfig, nil)
				g.Expect(err).To(Succeed())
				upstream := &mockResolver{}
				first := &Response{Res: &dns.Msg{Rcode: tc.rcode}}
				upstream.On("Resolve", mock.Anything).Return(first, tc.err).Once()
				recovered := &Response{Res: &dns.Msg{Answer: []dns.RR{&dns.PTR{Ptr: "laptop."}}}}
				upstream.On("Resolve", mock.Anything).Return(recovered, nil)
				sut.externalResolver = upstream

				const ip = "192.168.178.25"
				req := newRequestWithClient("example.org.", dns.Type(dns.TypeA), ip)
				g.Expect(sut.getClientNames(t.Context(), req)).To(Equal([]string{ip}))
				time.Sleep(tc.ttl - time.Second)
				g.Expect(sut.getClientNames(t.Context(), req)).To(Equal([]string{ip}))
				time.Sleep(2 * time.Second)
				g.Expect(sut.getClientNames(t.Context(), req)).To(Equal([]string{"laptop"}))
			})
		})
	}
}

var _ = Describe("ClientResolver", Label("clientNamesResolver"), func() {
	var (
		sut       *ClientNamesResolver
		sutConfig config.ClientLookup
		m         *mockResolver

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	JustBeforeEach(func() {
		var err error

		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		sut, err = NewClientNamesResolver(ctx, sutConfig, defaultUpstreamsConfig, nil)
		Expect(err).Should(Succeed())
		m = &mockResolver{}
		m.On("Resolve", mock.Anything).Return(&Response{Res: new(dns.Msg)}, nil)
		sut.Next(m)
	})

	Describe("IsEnabled", func() {
		It("is false", func() {
			Expect(sut.IsEnabled()).Should(BeFalse())
		})
	})

	Describe("LogConfig", func() {
		It("should log something", func() {
			logger, hook := log.NewMockEntry()

			sut.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
		})
	})

	Describe("Resolve client name from request clientID", func() {
		BeforeEach(func() {
			sutConfig = config.ClientLookup{}
		})
		AfterEach(func() {
			// next resolver will be called
			m.AssertExpectations(GinkgoT())
		})

		It("should use clientID if set", func() {
			request := newRequestWithClientID("google1.de.", dns.Type(dns.TypeA), "1.2.3.4", "client123")
			Expect(sut.Resolve(ctx, request)).
				Should(
					SatisfyAll(
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))

			Expect(request.ClientNames).Should(ConsistOf("client123"))
		})
		It("should use IP as fallback if clientID not set", func() {
			request := newRequestWithClientID("google2.de.", dns.Type(dns.TypeA), "1.2.3.4", "")
			Expect(sut.Resolve(ctx, request)).
				Should(
					SatisfyAll(
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))

			Expect(request.ClientNames).Should(ConsistOf("1.2.3.4"))
		})
	})
	Describe("Resolve client name with custom name mapping", Label("XXX"), func() {
		BeforeEach(func() {
			sutConfig = config.ClientLookup{
				ClientnameIPMapping: map[string][]net.IP{
					"client7": {
						net.ParseIP("1.2.3.4"), net.ParseIP("1.2.3.5"), net.ParseIP("2a02:590:505:4700:2e4f:1503:ce74:df78"),
					},
					"client8": {
						net.ParseIP("1.2.3.5"),
					},
				},
			}
		})
		AfterEach(func() {
			// next resolver will be called
			m.AssertExpectations(GinkgoT())
		})

		It("should resolve defined name with ipv4 address", func() {
			request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "1.2.3.4")
			Expect(sut.Resolve(ctx, request)).
				Should(
					SatisfyAll(
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))

			Expect(request.ClientNames).Should(ConsistOf("client7"))
		})

		It("should resolve defined name with ipv6 address", func() {
			request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "2a02:590:505:4700:2e4f:1503:ce74:df78")
			Expect(sut.Resolve(ctx, request)).
				Should(
					SatisfyAll(
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))

			Expect(request.ClientNames).Should(ConsistOf("client7"))
		})
		It("should resolve multiple names defined names", func() {
			request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "1.2.3.5")
			Expect(sut.Resolve(ctx, request)).
				Should(
					SatisfyAll(
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))

			Expect(request.ClientNames).Should(ConsistOf("client7", "client8"))
		})
	})

	Describe("Resolve client name from the hosts file", func() {
		BeforeEach(func() {
			sutConfig = config.ClientLookup{}
		})

		It("should use the names of all lines of the IP on each lookup", func() {
			tmpFile := NewTmpFolder("clientNames").CreateStringFile("hosts.txt",
				"192.168.178.25 nas.lan nas",
				"192.168.178.25 media.lan",
				"192.168.178.25 tv.lan",
				"192.168.178.26 tv.lan", // replaces the line above
			)

			hosts, err := NewHostsFileResolver(ctx, config.HostsFile{
				Sources: config.NewBytesSources(tmpFile.Path),
				Loading: config.SourceLoading{RefreshPeriod: -1},
			}, systemResolverBootstrap)
			Expect(err).Should(Succeed())

			sut, err = NewClientNamesResolver(ctx, sutConfig, defaultUpstreamsConfig, nil, hosts)
			Expect(err).Should(Succeed())
			sut.Next(m)

			for range 20 {
				sut.FlushCache()

				for ip, names := range map[string][]string{
					"192.168.178.25": {"nas.lan", "nas", "media.lan"},
					"192.168.178.26": {"tv.lan"},
				} {
					// the second lookup is answered from the cache
					for range 2 {
						request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), ip)
						Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
						Expect(request.ClientNames).Should(Equal(names))
					}
				}
			}
		})
	})

	Describe("Resolve client name via rDNS lookup", func() {
		var testUpstream *MockUDPUpstreamServer

		AfterEach(func() {
			// next resolver will be called
			m.AssertExpectations(GinkgoT())
		})

		Context("Without order", func() {
			When("Client has one name", func() {
				BeforeEach(func() {
					testUpstream = NewMockUDPUpstreamServer().
						WithAnswerRR("25.178.168.192.in-addr.arpa. 600 IN PTR host1")

					sutConfig = config.ClientLookup{
						Upstream: testUpstream.Start(),
					}
				})

				JustBeforeEach(func() {
					// Don't count the resolver test
					testUpstream.ResetCallCount()
				})

				It("should resolve client name", func() {
					By("first request", func() {
						request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
						Expect(sut.Resolve(ctx, request)).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
								))

						Expect(request.ClientNames).Should(ConsistOf("host1"))
					})

					By("second request", func() {
						request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
						Expect(sut.Resolve(ctx, request)).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
								))

						Expect(request.ClientNames).Should(ConsistOf("host1"))
						// use cache -> call count 1
						Expect(testUpstream.GetCallCount()).Should(Equal(1))
					})

					By("reset cache", func() {
						sut.FlushCache()
					})

					By("third request", func() {
						request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
						Expect(sut.Resolve(ctx, request)).
							Should(
								SatisfyAll(
									HaveResponseType(ResponseTypeRESOLVED),
									HaveReturnCode(dns.RcodeSuccess),
								))

						// no cache -> call count 2
						Expect(request.ClientNames).Should(ConsistOf("host1"))
						Expect(testUpstream.GetCallCount()).Should(Equal(2))
					})
				})
			})

			When("Client has multiple names", func() {
				BeforeEach(func() {
					testUpstream = NewMockUDPUpstreamServer().
						WithAnswerRR("25.178.168.192.in-addr.arpa. 600 IN PTR myhost1", "25.178.168.192.in-addr.arpa. 600 IN PTR myhost2")

					sutConfig = config.ClientLookup{
						Upstream: testUpstream.Start(),
					}
				})

				JustBeforeEach(func() {
					// Don't count the resolver test
					testUpstream.ResetCallCount()
				})

				It("should resolve all client names", func() {
					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					Expect(request.ClientNames).Should(ConsistOf("myhost1", "myhost2"))
					Expect(testUpstream.GetCallCount()).Should(Equal(1))
				})
			})
		})
		Context("with order", func() {
			BeforeEach(func() {
				sutConfig = config.ClientLookup{
					SingleNameOrder: []uint{2, 1},
				}
			})
			When("Client has one name", func() {
				BeforeEach(func() {
					testUpstream = NewMockUDPUpstreamServer().
						WithAnswerRR("25.178.168.192.in-addr.arpa. 600 IN PTR host1")

					sutConfig.Upstream = testUpstream.Start()
				})

				JustBeforeEach(func() {
					// Don't count the resolver test
					testUpstream.ResetCallCount()
				})

				It("should resolve client name", func() {
					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					Expect(request.ClientNames).Should(ConsistOf("host1"))
					Expect(testUpstream.GetCallCount()).Should(Equal(1))
				})
			})
			When("Client has multiple names", func() {
				BeforeEach(func() {
					testUpstream = NewMockUDPUpstreamServer().
						WithAnswerRR("25.178.168.192.in-addr.arpa. 600 IN PTR myhost1", "25.178.168.192.in-addr.arpa. 600 IN PTR myhost2")

					sutConfig.Upstream = testUpstream.Start()
				})

				JustBeforeEach(func() {
					// Don't count the resolver test
					testUpstream.ResetCallCount()
				})

				It("should resolve the client name depending to defined order", func() {
					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					Expect(request.ClientNames).Should(ConsistOf("myhost2"))
					Expect(testUpstream.GetCallCount()).Should(Equal(1))
				})
			})
		})

		Context("Error cases", func() {
			When("Upstream can't resolve client name via rDNS", func() {
				BeforeEach(func() {
					testUpstream = NewMockUDPUpstreamServer().
						WithAnswerError(dns.RcodeNameError)

					sutConfig = config.ClientLookup{
						Upstream: testUpstream.Start(),
					}
				})

				JustBeforeEach(func() {
					// Don't count the resolver test
					testUpstream.ResetCallCount()
				})

				It("should use fallback for client name", func() {
					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					Expect(request.ClientNames).Should(ConsistOf("192.168.178.25"))
					Expect(testUpstream.GetCallCount()).Should(Equal(1))
				})
			})
			When("Upstream produces error", func() {
				JustBeforeEach(func() {
					sutConfig = config.ClientLookup{}
					clientMockResolver := &mockResolver{}
					clientMockResolver.On("Resolve", mock.Anything).Return(nil, errors.New("error"))
					sut.externalResolver = clientMockResolver
				})
				It("should use fallback for client name", func() {
					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					Expect(request.ClientNames).Should(ConsistOf("192.168.178.25"))
				})
			})
			DescribeTable("should use fallback for client name, and log that the lookup failed, when the upstream answers it with a failure reply",
				func(rcode int, logged string) {
					failed := new(dns.Msg)
					failed.Rcode = rcode

					clientMockResolver := &mockResolver{}
					clientMockResolver.On("Resolve", mock.Anything).Return(&Response{Res: failed}, nil)
					sut.externalResolver = clientMockResolver

					logger, hook := log.NewMockEntry()
					ctx, _ = log.NewCtx(ctx, logger)

					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
					Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))

					Expect(request.ClientNames).Should(ConsistOf("192.168.178.25"))
					Expect(hook.Messages).Should(ContainElement(logged))
				},
				Entry("SERVFAIL", dns.RcodeServerFailure, "can't resolve client name: the upstream answered SERVFAIL"),
				Entry("REFUSED", dns.RcodeRefused, "can't resolve client name: the upstream answered REFUSED"),
				Entry("NOTIMP", dns.RcodeNotImplemented, "can't resolve client name: the upstream answered NOTIMP"),
			)

			When("Client has no IP", func() {
				BeforeEach(func() {
					sutConfig = config.ClientLookup{}
				})
				It("should resolve no names", func() {
					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "")
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))
					Expect(request.ClientNames).Should(BeEmpty())
				})
			})

			When("No upstream is defined", func() {
				BeforeEach(func() {
					sutConfig = config.ClientLookup{}
				})
				It("should use fallback for client name", func() {
					request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.178.25")
					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					Expect(request.ClientNames).Should(ConsistOf("192.168.178.25"))
				})
			})
		})
	})
	Describe("Resolve client name from local reverse lookup", func() {
		AfterEach(func() {
			// next resolver will be called
			m.AssertExpectations(GinkgoT())
		})

		When("a local lookuper has a name for the client IP", func() {
			BeforeEach(func() {
				sutConfig = config.ClientLookup{}
			})
			JustBeforeEach(func() {
				sut.reverseLookupers = []reverseLookuper{
					stubReverseLookuper{"192.168.1.11": {"unifi"}},
				}
			})

			It("uses the local name", func() {
				request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.1.11")
				Expect(sut.Resolve(ctx, request)).
					Should(SatisfyAll(HaveResponseType(ResponseTypeRESOLVED), HaveReturnCode(dns.RcodeSuccess)))

				Expect(request.ClientNames).Should(ConsistOf("unifi"))
			})

			It("does not query the external upstream when a local name is found", func() {
				external := &mockResolver{} // no expectation set: must not be called
				sut.externalResolver = external

				request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.1.11")
				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(Succeed())

				Expect(request.ClientNames).Should(ConsistOf("unifi"))
				external.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})
		})

		When("multiple lookupers are configured", func() {
			BeforeEach(func() {
				sutConfig = config.ClientLookup{}
			})
			JustBeforeEach(func() {
				sut.reverseLookupers = []reverseLookuper{
					stubReverseLookuper{},                          // no match
					stubReverseLookuper{"192.168.1.11": {"unifi"}}, // match
				}
			})

			It("uses the first lookuper that returns a name", func() {
				request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.1.11")
				Expect(sut.Resolve(ctx, request)).
					Should(SatisfyAll(HaveResponseType(ResponseTypeRESOLVED), HaveReturnCode(dns.RcodeSuccess)))

				Expect(request.ClientNames).Should(ConsistOf("unifi"))
			})
		})

		When("a static client mapping also matches", func() {
			BeforeEach(func() {
				sutConfig = config.ClientLookup{
					ClientnameIPMapping: map[string][]net.IP{
						"static-name": {net.ParseIP("192.168.1.11")},
					},
				}
			})
			JustBeforeEach(func() {
				sut.reverseLookupers = []reverseLookuper{
					stubReverseLookuper{"192.168.1.11": {"local-name"}},
				}
			})

			It("prefers the static mapping over the local lookup", func() {
				request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.1.11")
				Expect(sut.Resolve(ctx, request)).
					Should(SatisfyAll(HaveResponseType(ResponseTypeRESOLVED), HaveReturnCode(dns.RcodeSuccess)))

				Expect(request.ClientNames).Should(ConsistOf("static-name"))
			})
		})

		When("singleNameOrder is set", func() {
			BeforeEach(func() {
				sutConfig = config.ClientLookup{SingleNameOrder: []uint{2, 1}}
			})
			JustBeforeEach(func() {
				sut.reverseLookupers = []reverseLookuper{
					stubReverseLookuper{"192.168.1.11": {"name1", "name2"}},
				}
			})

			It("applies the order to the local result", func() {
				request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.1.11")
				Expect(sut.Resolve(ctx, request)).
					Should(SatisfyAll(HaveResponseType(ResponseTypeRESOLVED), HaveReturnCode(dns.RcodeSuccess)))

				Expect(request.ClientNames).Should(ConsistOf("name2"))
			})
		})

		When("no lookuper has a name and no upstream is defined", func() {
			BeforeEach(func() {
				sutConfig = config.ClientLookup{}
			})
			JustBeforeEach(func() {
				sut.reverseLookupers = []reverseLookuper{stubReverseLookuper{}}
			})

			It("falls back to the client IP", func() {
				request := newRequestWithClient("google.de.", dns.Type(dns.TypeA), "192.168.1.11")
				Expect(sut.Resolve(ctx, request)).
					Should(SatisfyAll(HaveResponseType(ResponseTypeRESOLVED), HaveReturnCode(dns.RcodeSuccess)))

				Expect(request.ClientNames).Should(ConsistOf("192.168.1.11"))
			})
		})
	})

	Describe("Connstruction", func() {
		When("upstream is invalid", func() {
			It("errors during construction", func() {
				b := newTestBootstrap(ctx, &dns.Msg{Rcode: dns.RcodeServerFailure})

				upstreamsCfg := defaultUpstreamsConfig
				upstreamsCfg.Init.Strategy = config.InitStrategyFailOnError

				r, err := NewClientNamesResolver(ctx, config.ClientLookup{
					Upstream: config.Upstream{Host: "example.com"},
				}, upstreamsCfg, b)

				Expect(err).Should(HaveOccurred())
				Expect(r).Should(BeNil())
			})
		})
	})
})

// stubReverseLookuper is an in-memory reverseLookuper for tests, mapping IP string to host names.
type stubReverseLookuper map[string][]string

func (s stubReverseLookuper) LookupReverse(ip net.IP) []string {
	return s[ip.String()]
}
