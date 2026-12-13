package resolver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sync/atomic"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/stretchr/testify/mock"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Bootstrap", Label("bootstrap"), func() {
	var (
		sut       *Bootstrap
		sutConfig config.Config
		ctx       context.Context
		cancelFn  context.CancelFunc

		err error
	)

	BeforeEach(func() {
		sutConfig = config.Config{
			BootstrapDNS: []config.BootstrappedUpstream{
				{
					Upstream: config.Upstream{
						Net:  config.NetProtocolTcpTls,
						Host: "bootstrapUpstream.invalid",
					},
					IPs: []net.IP{net.IPv4zero},
				},
			},
			Upstreams: defaultUpstreamsConfig,
		}

		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)
	})

	JustBeforeEach(func() {
		sut, err = NewBootstrap(ctx, &sutConfig)
		Expect(err).Should(Succeed())
	})

	Describe("configuration", func() {
		When("is not specified", func() {
			BeforeEach(func() {
				sutConfig.BootstrapDNS = config.BootstrapDNS{}
			})

			It("should use the system resolver", func() {
				var usedSystemResolver atomic.Bool

				sut.systemResolver = &net.Resolver{
					PreferGo: true,
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						usedSystemResolver.Store(true)

						return nil, errors.New("don't actually do anything")
					},
				}

				_, err := sut.resolveUpstream(ctx, nil, "example.com")
				Expect(err).Should(HaveOccurred())
				Expect(usedSystemResolver.Load()).Should(BeTrue())
			})

			Describe("HTTP transport", func() {
				It("should use Go default values", func() {
					transport := sut.NewHTTPTransport()
					Expect(transport).ShouldNot(BeNil())

					Expect(
						reflect.ValueOf(transport.Proxy).Pointer(),
					).Should(Equal(
						reflect.ValueOf(http.ProxyFromEnvironment).Pointer(),
					))
				})
			})

			When("one of multiple upstreams is invalid", func() {
				It("errors", func() {
					cfg := config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{
								Upstream: config.Upstream{ // valid
									Net:  config.NetProtocolTcpUdp,
									Host: "0.0.0.0",
								},
							},
							{
								Upstream: config.Upstream{ // invalid
									Net:  config.NetProtocolTcpUdp,
									Host: "hostname",
								},
							},
						},
					}

					_, err := NewBootstrap(ctx, &cfg)
					Expect(err).Should(HaveOccurred())
				})
			})
		})

		Context("using TCP UDP", func() {
			When("hostname is an IP", func() {
				BeforeEach(func() {
					sutConfig = config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{
								Upstream: config.Upstream{
									Net:  config.NetProtocolTcpUdp,
									Host: "0.0.0.0",
								},
							},
						},
					}
				})
				It("uses it", func() {
					Expect(sut).ShouldNot(BeNil())

					for _, ips := range sut.bootstraped {
						Expect(ips).Should(Equal([]net.IP{net.IPv4zero}))
					}
				})
			})

			When("using non IP hostname", func() {
				It("errors", func() {
					cfg := config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{
								Upstream: config.Upstream{
									Net:  config.NetProtocolTcpUdp,
									Host: "bootstrapUpstream.invalid",
								},
							},
						},
					}

					_, err := NewBootstrap(ctx, &cfg)
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).Should(ContainSubstring("must use IP instead of hostname"))
				})
			})

			When("extra IPs are configured", func() {
				BeforeEach(func() {
					sutConfig = config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{
								Upstream: config.Upstream{
									Net:  config.NetProtocolTcpUdp,
									Host: "0.0.0.0",
								},
								IPs: []net.IP{net.IPv4allrouter},
							},
						},
					}
				})
				It("uses them", func() {
					Expect(sut).ShouldNot(BeNil())

					for _, ips := range sut.bootstraped {
						Expect(ips).Should(ContainElements(net.IPv4zero, net.IPv4allrouter))
					}
				})
			})
		})

		Context("using a resolvFile", func() {
			When("the file lists nameservers", func() {
				var resolvFile *os.File

				BeforeEach(func() {
					resolvFile = TempFile("nameserver 9.9.9.9\nnameserver 1.0.0.1\n")
					DeferCleanup(func() {
						_ = resolvFile.Close()
						_ = os.Remove(resolvFile.Name())
					})

					sutConfig = config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{ResolvFile: resolvFile.Name()},
						},
					}
				})

				It("uses the file's nameservers as bootstrap upstreams", func() {
					Expect(sut).ShouldNot(BeNil())
					Expect(sut.bootstraped).Should(HaveLen(2))

					var ips []net.IP
					for _, serverIPs := range sut.bootstraped {
						ips = append(ips, serverIPs...)
					}

					Expect(ips).Should(ConsistOf(net.ParseIP("9.9.9.9"), net.ParseIP("1.0.0.1")))
				})
			})

			When("the file lists an IPv6 nameserver", func() {
				var resolvFile *os.File

				BeforeEach(func() {
					resolvFile = TempFile("nameserver 2606:4700:4700::1111\n")
					DeferCleanup(func() {
						_ = resolvFile.Close()
						_ = os.Remove(resolvFile.Name())
					})

					sutConfig = config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{ResolvFile: resolvFile.Name()},
						},
					}
				})

				It("uses the IPv6 nameserver as a bootstrap upstream", func() {
					Expect(sut).ShouldNot(BeNil())
					Expect(sut.bootstraped).Should(HaveLen(1))

					var ips []net.IP
					for _, serverIPs := range sut.bootstraped {
						ips = append(ips, serverIPs...)
					}

					Expect(ips).Should(ConsistOf(Equal(net.ParseIP("2606:4700:4700::1111"))))
				})
			})

			When("the file does not exist", func() {
				It("errors", func() {
					cfg := config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{ResolvFile: "/does/not/exist/resolv.conf"},
						},
					}

					_, err := NewBootstrap(ctx, &cfg)
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).Should(ContainSubstring("resolvFile"))
				})
			})

			When("the file has no usable nameservers", func() {
				It("errors", func() {
					resolvFile := TempFile("# only comments and a search domain\nsearch example.com\n")
					DeferCleanup(func() {
						_ = resolvFile.Close()
						_ = os.Remove(resolvFile.Name())
					})

					cfg := config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{ResolvFile: resolvFile.Name()},
						},
					}

					_, err := NewBootstrap(ctx, &cfg)
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).Should(ContainSubstring("no usable nameservers"))
				})
			})

			When("combined with an inline upstream or ips in the same entry", func() {
				It("errors instead of silently ignoring them", func() {
					resolvFile := TempFile("nameserver 9.9.9.9\n")
					DeferCleanup(func() {
						_ = resolvFile.Close()
						_ = os.Remove(resolvFile.Name())
					})

					cfg := config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{
								ResolvFile: resolvFile.Name(),
								Upstream:   config.Upstream{Net: config.NetProtocolTcpUdp, Host: "1.1.1.1", Port: 53},
							},
						},
					}

					_, err := NewBootstrap(ctx, &cfg)
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).Should(ContainSubstring("cannot be combined"))
				})
			})
		})

		Context("using encrypted DNS", func() {
			When("IPs are missing", func() {
				It("errors", func() {
					cfg := config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{
								Upstream: config.Upstream{
									Net:  config.NetProtocolTcpTls,
									Host: "bootstrapUpstream.invalid",
								},
							},
						},
					}

					_, err := NewBootstrap(ctx, &cfg)
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).Should(ContainSubstring("no IPs configured"))
				})
			})

			When("hostname is IP", func() {
				It("doesn't require extra IPs", func() {
					cfg := config.Config{
						BootstrapDNS: []config.BootstrappedUpstream{
							{
								Upstream: config.Upstream{
									Net:  config.NetProtocolTcpTls,
									Host: "0.0.0.0",
								},
							},
						},
					}

					_, err := NewBootstrap(ctx, &cfg)
					Expect(err).Should(Succeed())
				})
			})
		})
	})

	Describe("resolving", func() {
		var bootstrapUpstream *mockResolver

		BeforeEach(func() {
			bootstrapUpstream = &mockResolver{}

			sutConfig.BootstrapDNS = []config.BootstrappedUpstream{
				{
					Upstream: config.Upstream{
						Net:  config.NetProtocolTcpTls,
						Host: "bootstrapUpstream.invalid",
					},
					IPs: []net.IP{net.IPv4zero},
				},
			}
		})

		JustBeforeEach(func() {
			sut.resolver = bootstrapUpstream
			sut.bootstraped = bootstrapedResolvers{bootstrapUpstream: sutConfig.BootstrapDNS[0].IPs}
		})

		AfterEach(func() {
			bootstrapUpstream.AssertExpectations(GinkgoT())
		})

		When("called from bootstrap.upstream", func() {
			It("uses hardcoded IPs", func() {
				ips, err := sut.resolveUpstream(ctx, bootstrapUpstream, "host")

				Expect(err).Should(Succeed())
				Expect(ips).Should(Equal(sutConfig.BootstrapDNS[0].IPs))
			})
		})

		When("hostname is an IP", func() {
			It("returns immediately", func() {
				ips, err := sut.resolve(ctx, "0.0.0.0", config.IPVersionDual.QTypes())

				Expect(err).Should(Succeed())
				Expect(ips).Should(ContainElement(net.IPv4zero))
			})
		})

		When("upstream returns an IPv6", func() {
			It("it is used", func() {
				bootstrapResponse, err := util.NewMsgWithAnswer(
					"localhost.", 123, AAAA, net.IPv6loopback.String(),
				)
				Expect(err).Should(Succeed())

				bootstrapUpstream.On("Resolve", mock.Anything).Return(&model.Response{Res: bootstrapResponse}, nil)

				ips, err := sut.resolve(ctx, "localhost", []dns.Type{AAAA})

				Expect(err).Should(Succeed())
				Expect(ips).Should(HaveLen(1))
				Expect(ips).Should(ContainElement(net.IPv6loopback))
			})
		})

		When("upstream returns an error", func() {
			It("it is returned", func() {
				resolveErr := errors.New("test")

				bootstrapUpstream.On("Resolve", mock.Anything).Return(nil, resolveErr)

				ips, err := sut.resolve(ctx, "localhost", []dns.Type{A})

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring(resolveErr.Error()))
				Expect(ips).Should(BeEmpty())
			})
		})

		When("upstream returns an error response", func() {
			It("an error is returned", func() {
				bootstrapResponse := &dns.Msg{Rcode: dns.RcodeNameError}

				bootstrapUpstream.On("Resolve", mock.Anything).Return(&model.Response{Res: bootstrapResponse}, nil)

				ips, err := sut.resolve(ctx, "unknownhost.invalid", []dns.Type{A})

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("no such host"))
				Expect(ips).Should(BeEmpty())
			})
		})

		When("upstream answers the A query with a failure reply", func() {
			// answer answers the A query with a reply that has the RCODE a, and the AAAA query with aaaa
			answer := func(a int, aaaa *dns.Msg) {
				bootstrapUpstream.On("Resolve", mock.Anything)
				bootstrapUpstream.ResponseFn = func(request *dns.Msg) *dns.Msg {
					if request.Question[0].Qtype == dns.TypeAAAA {
						return aaaa
					}

					return &dns.Msg{Rcode: a}
				}
			}

			DescribeTable("the error names the failure when the host has no address",
				func(a int, aaaa *dns.Msg, named string) {
					answer(a, aaaa)

					ips, err := sut.resolve(ctx, "host.example", config.IPVersionDual.QTypes())

					Expect(err).Should(MatchError(ContainSubstring(
						"DNS query failed for host.example (type A): the upstream answered " + named)))
					Expect(err).ShouldNot(MatchError(ContainSubstring("no such host")))
					Expect(ips).Should(BeEmpty())
				},
				Entry("SERVFAIL, and the AAAA query got SERVFAIL too",
					dns.RcodeServerFailure, &dns.Msg{Rcode: dns.RcodeServerFailure}, "SERVFAIL"),
				Entry("SERVFAIL, and the host has no AAAA record", dns.RcodeServerFailure, &dns.Msg{}, "SERVFAIL"),
				Entry("REFUSED, and the host has no AAAA record", dns.RcodeRefused, &dns.Msg{}, "REFUSED"),
				Entry("NOTIMP, and the AAAA query got REFUSED",
					dns.RcodeNotImplemented, &dns.Msg{Rcode: dns.RcodeRefused}, "NOTIMP"),
			)

			DescribeTable("the addresses of the AAAA query are used",
				func(a int) {
					aaaa, err := util.NewMsgWithAnswer("host.example.", 123, AAAA, net.IPv6loopback.String())
					Expect(err).Should(Succeed())

					answer(a, aaaa)

					ips, err := sut.resolve(ctx, "host.example", config.IPVersionDual.QTypes())

					Expect(err).Should(Succeed())
					Expect(ips).Should(Equal([]net.IP{net.IPv6loopback}))
				},
				Entry("after SERVFAIL", dns.RcodeServerFailure),
				Entry("after REFUSED", dns.RcodeRefused),
			)
		})

		When("called from another UpstreamResolver", func() {
			It("uses the bootstrap upstream", func() {
				mainReq := &model.Request{
					Req: util.NewMsgWithQuestion("example.com.", A),
				}

				mockUpstreamServer := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
				upstream := mockUpstreamServer.Start()

				upstreamIP := upstream.Host

				bootstrapResponse, err := util.NewMsgWithAnswer(
					"localhost.", 123, A, upstreamIP,
				)
				Expect(err).Should(Succeed())

				bootstrapUpstream.On("Resolve", mock.Anything).Return(&model.Response{Res: bootstrapResponse}, nil)

				upstream.Host = "localhost" // force bootstrap to do resolve, and not just return the IP as is

				r := newUpstreamResolverUnchecked(newUpstreamConfig(upstream, sutConfig.Upstreams), sut)

				rsp, err := r.Resolve(ctx, mainReq)
				Expect(err).Should(Succeed())
				Expect(mockUpstreamServer.GetCallCount()).Should(Equal(1))
				Expect(rsp.Res.Question[0].Name).Should(Equal("example.com."))
				Expect(rsp.Res.Id).ShouldNot(Equal(bootstrapResponse.Id))
			})

			Describe("Resolve", func() {
				It("calls the usptream resolver", func(ctx context.Context) {
					expected := new(model.Response)

					bootstrapUpstream.On("Resolve", mock.Anything).Return(expected, nil)

					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(BeIdenticalTo(expected))
				})

				When("using the system resolver", func() {
					JustBeforeEach(func() {
						sut = systemResolverBootstrap
					})

					It("can't resolve arbitrary requests", func(ctx context.Context) {
						_, err := sut.Resolve(ctx, newRequest("example.com.", A))
						Expect(err).
							Should(MatchError(errArbitrarySystemResolverRequest))
					})
				})
			})
		})

		Describe("HTTP Transport", func() {
			It("uses the bootstrap upstream", func() {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				}))
				DeferCleanup(server.Close)

				url, err := url.Parse(server.URL)
				Expect(err).Should(Succeed())

				host, port, err := net.SplitHostPort(url.Host)
				Expect(err).Should(Succeed())

				bootstrapResponse, err := util.NewMsgWithAnswer(
					"localhost.", 123, A, host,
				)
				Expect(err).Should(Succeed())

				bootstrapUpstream.On("Resolve", mock.Anything).Return(&model.Response{Res: bootstrapResponse}, nil)

				// force bootstrap to do resolve, and not just return the IP as is
				url.Host = net.JoinHostPort("localhost", port)

				c := http.Client{
					Transport: sut.NewHTTPTransport(),
				}

				_, err = c.Get(url.String())
				Expect(err).Should(Succeed())
			})

			It("should error with malformed address", func() {
				t := sut.NewHTTPTransport()

				// implicit expectation of 0 bootstrapUpstream.Resolve calls

				_, err = t.DialContext(ctx, "ip", "!bad-addr!")
				Expect(err).Should(HaveOccurred())
			})

			It("returns upstream errors", func() {
				resolveErr := errors.New("test")

				bootstrapUpstream.On("Resolve", mock.Anything).Return(nil, resolveErr)

				t := sut.NewHTTPTransport()

				_, err = t.DialContext(ctx, "ip", "abc:123")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring(resolveErr.Error()))
			})

			It("errors for unknown host", func() {
				bootstrapResponse := &dns.Msg{Rcode: dns.RcodeNameError}

				bootstrapUpstream.On("Resolve", mock.Anything).Return(&model.Response{Res: bootstrapResponse}, nil)

				t := sut.NewHTTPTransport()

				_, err = t.DialContext(ctx, "ip", "abc:123")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("no such host"))
			})
		})
	})

	Describe("connectIPVersion", func() {
		var (
			m             *mockResolver
			dialIPVersion config.IPVersion
		)

		BeforeEach(func() {
			dialIPVersion = config.IPVersionDual
		})

		JustBeforeEach(func() {
			m = &mockResolver{AnswerFn: autoAnswer}
			sut.resolver = m

			m.On("Resolve", mock.Anything).
				Times(len(sutConfig.ConnectIPVersion.QTypes())).
				Run(func(args mock.Arguments) {
					req, ok := args.Get(0).(*model.Request)
					Expect(ok).Should(BeTrue())

					qType := dns.Type(req.Req.Question[0].Qtype)

					if sutConfig.ConnectIPVersion != config.IPVersionDual {
						Expect(qType).Should(BeElementOf(sutConfig.ConnectIPVersion.QTypes()))
					} else {
						Expect(qType).Should(BeElementOf(dialIPVersion.QTypes()))
					}
				})
		})

		Describe("resolve", func() {
			AfterEach(func() {
				_, err := sut.resolveUpstream(ctx, nil, "example.com")
				Expect(err).Should(Succeed())

				m.AssertExpectations(GinkgoT())
			})

			Context("using dual", func() {
				BeforeEach(func() {
					sutConfig.ConnectIPVersion = config.IPVersionV4
				})

				It("should query both IPv4 and IPv6", func() {})
			})

			Context("using v4", func() {
				BeforeEach(func() {
					sutConfig.ConnectIPVersion = config.IPVersionV4
				})

				It("should query IPv4 only", func() {})
			})

			Context("using v6", func() {
				BeforeEach(func() {
					sutConfig.ConnectIPVersion = config.IPVersionV6
				})

				It("should query IPv6 only", func() {})
			})
		})

		Describe("HTTP Transport", func() {
			var (
				d *mockDialer

				validIPs []string
			)

			JustBeforeEach(func() {
				d = newMockDialer()
				sut.dialer = d

				m.On("Resolve", mock.Anything).Once()

				d.On("DialContext", mock.Anything, mock.Anything, mock.Anything).
					Once().
					Run(func(args mock.Arguments) {
						network, ok := args.Get(1).(string)
						Expect(ok).Should(BeTrue())
						Expect(network).Should(Equal(dialIPVersion.Net()))

						addr, ok := args.Get(2).(string)
						Expect(ok).Should(BeTrue())

						ip, port, err := net.SplitHostPort(addr)
						Expect(err).Should(Succeed())
						Expect(ip).Should(BeElementOf(validIPs))
						Expect(port).Should(Equal("0"))
					})
			})

			AfterEach(func() {
				t := sut.NewHTTPTransport()

				conn, err := t.DialContext(ctx, dialIPVersion.Net(), "localhost:0")
				Expect(err).Should(Succeed())
				Expect(conn).Should(Equal(aMockConn))

				d.AssertExpectations(GinkgoT())
			})

			Context("using dual", func() {
				BeforeEach(func() {
					sutConfig.ConnectIPVersion = config.IPVersionDual
					validIPs = []string{autoAnswerIPv4.String(), autoAnswerIPv6.String()}
				})

				It("should dial one of IPv4 and IPv6", func() {})

				Context("and dialing IPv4", func() {
					BeforeEach(func() {
						dialIPVersion = config.IPVersionV4 // overrides ipVersion
						validIPs = []string{autoAnswerIPv4.String()}
					})

					It("should use IPv4 only", func() {})
				})

				Context("and dialing IPv6", func() {
					BeforeEach(func() {
						dialIPVersion = config.IPVersionV6 // overrides ipVersion
						validIPs = []string{autoAnswerIPv6.String()}
					})

					It("should use IPv6 only", func() {})
				})
			})

			Context("using v4", func() {
				BeforeEach(func() {
					sutConfig.ConnectIPVersion = config.IPVersionV4
					validIPs = []string{autoAnswerIPv4.String()}
				})

				It("should dial IPv4 only", func() {})

				It("should ignore the dial IP version", func() {
					dialIPVersion = config.IPVersionV6 // overridden by ipVersion
				})
			})

			Context("using v6", func() {
				BeforeEach(func() {
					sutConfig.ConnectIPVersion = config.IPVersionV6
					validIPs = []string{autoAnswerIPv6.String()}
				})

				It("should dial IPv6 only", func() {})

				It("should ignore the dial IP version", func() {
					dialIPVersion = config.IPVersionV4 // overridden by ipVersion
				})
			})
		})
	})

	Describe("HTTP transport dial fallback", func() {
		var m *mockResolver

		BeforeEach(func() {
			sutConfig.ConnectIPVersion = config.IPVersionDual
		})

		JustBeforeEach(func() {
			m = &mockResolver{AnswerFn: autoAnswer}
			sut.resolver = m

			m.On("Resolve", mock.Anything).Times(len(config.IPVersionDual.QTypes()))
		})

		It("falls back to the next resolved address when a dial fails", func() {
			var dialed []string

			sut.dialer = funcDialer{fn: func(_ context.Context, _, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)

				// Fail the first dial to mimic dialing an unreachable address
				// family (e.g. an AAAA on an IPv4-only host); succeed on fallback.
				if len(dialed) == 1 {
					return nil, errors.New("network is unreachable")
				}

				return aMockConn, nil
			}}

			t := sut.NewHTTPTransport()

			conn, err := t.DialContext(ctx, config.IPVersionDual.Net(), "example.com:0")

			Expect(err).Should(Succeed())
			Expect(conn).Should(Equal(aMockConn))
			Expect(dialed).Should(HaveLen(2))             // first failed, fell back to the second
			Expect(dialed[0]).ShouldNot(Equal(dialed[1])) // a different resolved address

			m.AssertExpectations(GinkgoT())
		})
	})

	Describe("multiple upstreams", func() {
		var (
			mockUpstream1 *MockUDPUpstreamServer
			mockUpstream2 *MockUDPUpstreamServer
		)

		BeforeEach(func() {
			// The first answer cancels the request to the other upstream, which may not
			// have been sent yet. So neither answers before both have been queried.
			var (
				queried     atomic.Int32
				bothQueried = make(chan struct{})
			)

			answer := rrAnswerFn("example.com 123 IN A 123.124.122.122")
			answerWhenBothQueried := func(request *dns.Msg) *dns.Msg {
				if queried.Add(1) == 2 {
					close(bothQueried)
				}
				<-bothQueried

				return answer(request)
			}

			mockUpstream1 = NewMockUDPUpstreamServer().WithAnswerFn(answerWhenBothQueried)
			mockUpstream2 = NewMockUDPUpstreamServer().WithAnswerFn(answerWhenBothQueried)

			sutConfig.BootstrapDNS = []config.BootstrappedUpstream{
				{Upstream: mockUpstream1.Start()},
				{Upstream: mockUpstream2.Start()},
			}
		})

		It("uses both", func() {
			_, err := sut.resolve(ctx, "example.com.", []dns.Type{dns.Type(dns.TypeA)})

			Expect(err).To(Succeed())

			// calls are counted before answering, and resolve returns only after an answer
			Expect(mockUpstream1.GetCallCount()).To(Equal(1))
			Expect(mockUpstream2.GetCallCount()).To(Equal(1))
		})
	})

	Describe("UpstreamIPs with DNS stamp IPs", func() {
		var (
			mockBootstrap *MockUDPUpstreamServer
			testUpstream  config.Upstream
		)

		BeforeEach(func() {
			mockBootstrap = NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 1.2.3.4")
			sutConfig.BootstrapDNS = []config.BootstrappedUpstream{
				{Upstream: mockBootstrap.Start()},
			}
		})

		JustBeforeEach(func() {
			sut, err = NewBootstrap(ctx, &sutConfig)
			Expect(err).Should(Succeed())
		})

		When("upstream has IPs from DNS stamp", func() {
			BeforeEach(func() {
				// Simulate upstream parsed from DNS stamp with embedded IP
				testUpstream = config.Upstream{
					Net:  config.NetProtocolHttps,
					Host: "dns.example.com", // Hostname, not IP
					Port: 443,
					Path: "/dns-query",
					IPs:  []net.IP{net.ParseIP("194.242.2.2")}, // IP from DNS stamp
				}
			})

			It("should use IPs from stamp without bootstrap resolution", func() {
				r := newUpstreamResolverUnchecked(newUpstreamConfig(testUpstream, sutConfig.Upstreams), sut)
				ips, err := sut.UpstreamIPs(ctx, r)

				Expect(err).Should(Succeed())
				Expect(ips).ShouldNot(BeNil())
				Expect(ips.Current()).Should(Equal(net.ParseIP("194.242.2.2")))
				// Verify bootstrap was NOT called (no resolution needed)
				Expect(mockBootstrap.GetCallCount()).Should(Equal(0))
			})

			It("should use all IPs from stamp", func() {
				testUpstream.IPs = []net.IP{
					net.ParseIP("194.242.2.2"),
					net.ParseIP("194.242.2.3"),
				}

				r := newUpstreamResolverUnchecked(newUpstreamConfig(testUpstream, sutConfig.Upstreams), sut)
				ips, err := sut.UpstreamIPs(ctx, r)

				Expect(err).Should(Succeed())
				// Should have both IPs available
				Expect(ips.Current()).Should(Or(
					Equal(net.ParseIP("194.242.2.2")),
					Equal(net.ParseIP("194.242.2.3")),
				))
			})
		})

		When("upstream has no IPs from stamp", func() {
			BeforeEach(func() {
				// Upstream without embedded IP - needs bootstrap resolution
				testUpstream = config.Upstream{
					Net:  config.NetProtocolHttps,
					Host: "dns.example.com",
					Port: 443,
					IPs:  nil, // No IPs from stamp
				}
			})

			It("should use bootstrap resolver", func() {
				r := newUpstreamResolverUnchecked(newUpstreamConfig(testUpstream, sutConfig.Upstreams), sut)
				ips, err := sut.UpstreamIPs(ctx, r)

				Expect(err).Should(Succeed())
				Expect(ips).ShouldNot(BeNil())
				// Bootstrap should have been called to resolve the hostname
				Expect(mockBootstrap.GetCallCount()).Should(BeNumerically(">", 0))
			})
		})

		When("upstream Host is already an IP", func() {
			BeforeEach(func() {
				testUpstream = config.Upstream{
					Net:  config.NetProtocolTcpUdp,
					Host: "8.8.8.8", // Direct IP
					Port: 53,
				}
			})

			It("should use the IP directly", func() {
				r := newUpstreamResolverUnchecked(newUpstreamConfig(testUpstream, sutConfig.Upstreams), sut)
				ips, err := sut.UpstreamIPs(ctx, r)

				Expect(err).Should(Succeed())
				Expect(ips.Current()).Should(Equal(net.ParseIP("8.8.8.8")))
			})
		})
	})
})
