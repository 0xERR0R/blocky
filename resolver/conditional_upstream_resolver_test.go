package resolver

import (
	"context"
	"errors"
	"net/http"
	"strings"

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

var _ = Describe("ConditionalUpstreamResolver", Label("conditionalResolver"), func() {
	var (
		sut       *ConditionalUpstreamResolver
		sutConfig config.ConditionalUpstream

		m *mockResolver

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		fbTestUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
			response, _ = util.NewMsgWithAnswer(request.Question[0].Name, 123, A, "123.124.122.122")

			return response
		})

		otherTestUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
			response, _ = util.NewMsgWithAnswer(request.Question[0].Name, 250, A, "192.192.192.192")

			return response
		})

		dotTestUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
			response, _ = util.NewMsgWithAnswer(request.Question[0].Name, 223, A, "168.168.168.168")

			return response
		})

		tldTestUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
			response, _ = util.NewMsgWithAnswer(request.Question[0].Name, 321, A, "10.10.10.10")

			return response
		})

		refuseTestUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
			response = new(dns.Msg)
			response.Rcode = dns.RcodeRefused
			// question section in response should be empty
			request.Question = make([]dns.Question, 0)

			return response
		})

		sutConfig = config.ConditionalUpstream{
			Mapping: config.ConditionalUpstreamMapping{
				Upstreams: map[string][]config.Upstream{
					"fritz.box":      {fbTestUpstream.Start()},
					"other.box":      {otherTestUpstream.Start()},
					"refused.domain": {refuseTestUpstream.Start()},
					"xyz":            {tldTestUpstream.Start()},
					".":              {dotTestUpstream.Start()},
				},
			},
		}
	})

	JustBeforeEach(func() {
		sut, _ = NewConditionalUpstreamResolver(ctx, sutConfig, defaultUpstreamsConfig, systemResolverBootstrap)
		m = &mockResolver{}
		m.On("Resolve", mock.Anything).Return(&Response{Res: new(dns.Msg)}, nil)
		sut.Next(m)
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

	Describe("Resolve conditional DNS queries via defined DNS server", func() {
		When("conditional resolver returns error code", func() {
			It("Should be returned without changes", func() {
				Expect(sut.Resolve(ctx, newRequest("refused.domain.", A))).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeCONDITIONAL),
							HaveReason("CONDITIONAL"),
							HaveReturnCode(dns.RcodeRefused),
						))

				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			})
		})
		When("Query is exact equal defined condition in mapping", func() {
			Context("first mapping entry", func() {
				It("Should resolve the IP of conditional DNS", func() {
					Expect(sut.Resolve(ctx, newRequest("fritz.box.", A))).
						Should(
							SatisfyAll(
								BeDNSRecord("fritz.box.", A, "123.124.122.122"),
								HaveTTL(BeNumerically("==", 123)),
								HaveResponseType(ResponseTypeCONDITIONAL),
								HaveReason("CONDITIONAL"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// no call to next resolver
					Expect(m.Calls).Should(BeEmpty())
				})
			})
			Context("last mapping entry", func() {
				It("Should resolve the IP of conditional DNS", func() {
					Expect(sut.Resolve(ctx, newRequest("other.box.", A))).
						Should(
							SatisfyAll(
								BeDNSRecord("other.box.", A, "192.192.192.192"),
								HaveTTL(BeNumerically("==", 250)),
								HaveResponseType(ResponseTypeCONDITIONAL),
								HaveReason("CONDITIONAL"),
								HaveReturnCode(dns.RcodeSuccess),
							))
					// no call to next resolver
					Expect(m.Calls).Should(BeEmpty())
				})
			})
		})
		When("Query is a subdomain of defined condition in mapping", func() {
			It("Should resolve the IP of subdomain", func() {
				Expect(sut.Resolve(ctx, newRequest("test.fritz.box.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("test.fritz.box.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("==", 123)),
							HaveResponseType(ResponseTypeCONDITIONAL),
							HaveReason("CONDITIONAL"),
							HaveReturnCode(dns.RcodeSuccess),
						))
				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			})
		})
		When("Query is a subdomain of a TLD in mapping", func() {
			It("Should resolve the IP via the TLD upstream", func() {
				Expect(sut.Resolve(ctx, newRequest("foo.xyz.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("foo.xyz.", A, "10.10.10.10"),
							HaveTTL(BeNumerically("==", 321)),
							HaveResponseType(ResponseTypeCONDITIONAL),
							HaveReason("CONDITIONAL"),
							HaveReturnCode(dns.RcodeSuccess),
						))
				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			})
		})
		When("Query is not fqdn and . condition is defined in mapping", func() {
			It("Should resolve the IP of .", func() {
				Expect(sut.Resolve(ctx, newRequest("test.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("test.", A, "168.168.168.168"),
							HaveTTL(BeNumerically("==", 223)),
							HaveResponseType(ResponseTypeCONDITIONAL),
							HaveReason("CONDITIONAL"),
							HaveReturnCode(dns.RcodeSuccess),
						))
				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			})
		})
	})
	Describe("Delegation to next resolver", func() {
		When("Query doesn't match defined mapping", func() {
			It("should delegate to next resolver", func() {
				Expect(sut.Resolve(ctx, newRequest("google.com.", A))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))
				m.AssertExpectations(GinkgoT())
			})
		})
	})

	When("upstream is invalid", func() {
		It("succeeds with bootstrap resolver during construction", func() {
			b := newTestBootstrap(ctx, &dns.Msg{Rcode: dns.RcodeServerFailure})

			upstreamsCfg := defaultUpstreamsConfig
			upstreamsCfg.Init.Strategy = config.InitStrategyFailOnError

			sutConfig := config.ConditionalUpstream{
				Mapping: config.ConditionalUpstreamMapping{
					Upstreams: map[string][]config.Upstream{
						".": {config.Upstream{Host: "example.com"}},
					},
				},
			}

			// Conditional upstreams should always succeed during construction to ensure
			// they remain available even when default upstreams are unreachable.
			// See: https://github.com/0xERR0R/blocky/issues/1639
			r, err := NewConditionalUpstreamResolver(ctx, sutConfig, upstreamsCfg, b)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(r).ShouldNot(BeNil())
		})
	})

	Describe("Domain rewriting", func() {
		BeforeEach(func() {
			sutConfig.Rewrite = map[string]string{
				"source.test": "fritz.box",
			}

			// Recreate resolver with rewrite configuration
			sut, _ = NewConditionalUpstreamResolver(ctx, sutConfig, defaultUpstreamsConfig, systemResolverBootstrap)
			m = &mockResolver{}
			m.On("Resolve", mock.Anything).Return(&Response{Res: new(dns.Msg)}, nil)
			sut.Next(m)
		})

		When("request matches rewrite rule and conditional mapping", func() {
			It("should rewrite subdomain and resolve via conditional upstream", func() {
				// www.source.test -> www.fritz.box (which has conditional upstream)
				Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.source.test.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("==", 123)),
							HaveResponseType(ResponseTypeCONDITIONAL),
							HaveReason("CONDITIONAL"),
							HaveReturnCode(dns.RcodeSuccess),
						))

				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			})

			It("should preserve original domain name in response", func() {
				resp, err := sut.Resolve(ctx, newRequest("www.source.test.", A))
				Expect(err).ShouldNot(HaveOccurred())

				// Question should have original name, not rewritten name
				Expect(resp.Res.Question[0].Name).Should(Equal("www.source.test."))
				// Answer should have original name, not rewritten name
				Expect(resp.Res.Answer[0].Header().Name).Should(Equal("www.source.test."))
			})
		})

		When("the mapped upstream has no answer and fallbackUpstream is set", func() {
			BeforeEach(func() {
				emptyUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
					response = new(dns.Msg)
					response.SetReply(request)

					return response
				})

				sutConfig.FallbackUpstream = true
				sutConfig.Mapping.Upstreams["empty.box"] = []config.Upstream{emptyUpstream.Start()}
				sutConfig.Rewrite = map[string]string{"source.test": "empty.box"}
			})

			It("should ask the next resolver with the original name", func() {
				var seen *string

				m, seen = newRecordingResolver(A, "192.192.192.192")
				sut.Next(m)

				Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.source.test.", A, "192.192.192.192"),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))

				Expect(*seen).Should(Equal("www.source.test."))
			})
		})

		When("the mapped upstream fails and fallbackUpstream is set", func() {
			BeforeEach(func() {
				sutConfig.FallbackUpstream = true
				sutConfig.Mapping.Upstreams["broken.box"] = []config.Upstream{NewBrokenUDPUpstreamServer()}
				sutConfig.Rewrite = map[string]string{"source.test": "broken.box"}
			})

			It("should ask the next resolver with the original name", func() {
				var seen *string

				m, seen = newRecordingResolver(A, "192.192.192.192")
				sut.Next(m)

				Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
					Should(HaveResponseType(ResponseTypeRESOLVED))

				Expect(*seen).Should(Equal("www.source.test."))
			})
		})

		When("the mapped upstream fails and fallbackUpstream is not set", func() {
			BeforeEach(func() {
				sutConfig.Mapping.Upstreams["broken.box"] = []config.Upstream{NewBrokenUDPUpstreamServer()}
				sutConfig.Rewrite = map[string]string{"source.test": "broken.box"}
			})

			It("should return the error", func() {
				_, err := sut.Resolve(ctx, newRequest("www.source.test.", A))
				Expect(err).Should(HaveOccurred())
				Expect(m.Calls).Should(BeEmpty())
			})
		})

		When("the mapped upstream has no answer and fallbackUpstream is not set", func() {
			BeforeEach(func() {
				emptyUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
					response = new(dns.Msg)
					response.SetReply(request)

					return response
				})

				sutConfig.Mapping.Upstreams["empty.box"] = []config.Upstream{emptyUpstream.Start()}
				sutConfig.Rewrite = map[string]string{"source.test": "empty.box"}
			})

			It("should return the empty answer and not ask the next resolver", func() {
				Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeCONDITIONAL),
							HaveReturnCode(dns.RcodeSuccess),
						))

				Expect(m.Calls).Should(BeEmpty())
			})
		})

		When("the rewritten name matches no conditional mapping", func() {
			BeforeEach(func() {
				sutConfig.Rewrite = map[string]string{"source.test": "nomatch.example"}
			})

			It("should ask the next resolver with the original name", func() {
				var seen *string

				m, seen = newRecordingResolver(A, "192.192.192.192")
				sut.Next(m)

				Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.source.test.", A, "192.192.192.192"),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))

				Expect(*seen).Should(Equal("www.source.test."))
				Expect(m.Calls).Should(HaveLen(1))
			})
		})

		When("the next resolver fails for a rewritten query", func() {
			BeforeEach(func() {
				sutConfig.Rewrite = map[string]string{"source.test": "nomatch.example"}
			})

			It("should restore the original request before returning", func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(nil, errors.New("next resolver failed"))
				sut.Next(m)

				request := newRequest("www.source.test.", A)

				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(HaveOccurred())
				Expect(request.Req.Question[0].Name).Should(Equal("www.source.test."))
			})
		})

		When("request does not match rewrite rule but matches conditional mapping", func() {
			It("should not rewrite and resolve via conditional upstream", func() {
				// Direct request to fritz.box (no rewrite)
				Expect(sut.Resolve(ctx, newRequest("fritz.box.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("fritz.box.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("==", 123)),
							HaveResponseType(ResponseTypeCONDITIONAL),
							HaveReason("CONDITIONAL"),
							HaveReturnCode(dns.RcodeSuccess),
						))

				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			})
		})
	})

	Describe("SERVFAIL of the mapped upstream", func() {
		ede := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError}

		// servfail answers SERVFAIL with an extended DNS error. A name that begins with "upper"
		// comes back in upper case: the mocks copy the question of the request into the reply
		// after this function.
		servfail := func(request *dns.Msg) *dns.Msg {
			if strings.HasPrefix(request.Question[0].Name, "upper.") {
				request.Question[0].Name = strings.ToUpper(request.Question[0].Name)
			}

			response := new(dns.Msg)
			response.Rcode = dns.RcodeServerFailure
			response.SetEdns0(1232, false)
			response.IsEdns0().Option = []dns.EDNS0{ede}

			return response
		}

		// asError leaves the mapped upstream as it is configured: it is asked over UDP and TCP,
		// which deliver its SERVFAIL as an UpstreamServerError
		asError := func() {}

		// asResponse makes the mapped upstream one that is asked over HTTPS, which delivers its
		// SERVFAIL as a response
		asResponse := func() {
			upstream := newUpstreamResolverUnchecked(
				newUpstreamConfig(newTestDOHUpstream(servfail), defaultUpstreamsConfig), systemResolverBootstrap)
			upstream.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

			sut.mapping["failing.box"] = newParallelBestResolver(
				config.NewUpstreamGroup("failing.box", defaultUpstreamsConfig, nil), []Resolver{upstream})
		}

		// replyMsg returns the message that ReplyTo finds in err as the reply to query, or nil
		replyMsg := func(query *dns.Msg, err error) *dns.Msg {
			if upstreamErr := ReplyTo(query, err); upstreamErr != nil {
				return upstreamErr.Msg
			}

			return nil
		}

		BeforeEach(func() {
			sutConfig.Mapping.Upstreams["failing.box"] = []config.Upstream{
				NewMockUDPUpstreamServer().WithAnswerFn(servfail).Start(),
			}
			sutConfig.Rewrite = map[string]string{"source.test": "failing.box"}
		})

		DescribeTable("delivered as an UpstreamServerError, is returned as an error that holds the reply to the query as it was asked",
			func(name string) {
				request := newRequest(name, A)
				request.Req.SetEdns0(1232, false)

				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(HaveOccurred())

				reply := replyMsg(request.Req, err)
				Expect(reply).ShouldNot(BeNil())
				Expect(reply.Rcode).Should(Equal(dns.RcodeServerFailure))
				Expect(reply.Id).Should(Equal(request.Req.Id))
				Expect(reply.Question[0].Name).Should(Equal(name))
				Expect(reply.IsEdns0().Option).Should(ContainElement(ede))

				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			},
			Entry("for a rewritten name", "www.source.test."),
			Entry("for a rewritten name that the upstream answers in upper case", "upper.source.test."),
			Entry("for a name that no rewrite applies to (unchanged)", "www.failing.box."),
		)

		DescribeTable("delivered as a response, is the response to the query as it was asked (unchanged)",
			func(name string) {
				asResponse()

				request := newRequest(name, A)
				request.Req.SetEdns0(1232, false)

				resp, err := sut.Resolve(ctx, request)
				Expect(err).Should(Succeed())
				Expect(resp).Should(
					SatisfyAll(
						HaveNoAnswer(),
						HaveResponseType(ResponseTypeCONDITIONAL),
						HaveReason("CONDITIONAL"),
						HaveReturnCode(dns.RcodeServerFailure),
					))
				Expect(resp.Res.Id).Should(Equal(request.Req.Id))
				Expect(resp.Res.Question[0].Name).Should(Equal(name))
				Expect(resp.Res.IsEdns0().Option).Should(ContainElement(ede))

				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			},
			Entry("for a rewritten name", "www.source.test."),
			Entry("for a name that no rewrite applies to", "www.failing.box."),
		)

		When("fallbackUpstream is set", func() {
			BeforeEach(func() {
				sutConfig.FallbackUpstream = true
			})

			DescribeTable("should ask the next resolver with the original name (unchanged)",
				func(delivered func()) {
					delivered()

					var seen *string

					m, seen = newRecordingResolver(A, "192.192.192.192")
					sut.Next(m)

					Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
						Should(HaveResponseType(ResponseTypeRESOLVED))

					Expect(*seen).Should(Equal("www.source.test."))
				},
				Entry("delivered as an UpstreamServerError", asError),
				Entry("delivered as a response", asResponse),
			)
		})

		It("is not the reply to the query when it answers the bootstrap lookup for the mapped upstream (unchanged)", func() {
			bootstrap, err := NewBootstrap(ctx, &config.Config{
				BootstrapDNS: config.BootstrapDNS{{Upstream: NewMockUDPUpstreamServer().WithAnswerFn(servfail).Start()}},
				Upstreams:    defaultUpstreamsConfig,
			})
			Expect(err).Should(Succeed())

			sutConfig.Mapping.Upstreams["failing.box"] = []config.Upstream{
				{Net: config.NetProtocolTcpUdp, Host: "dns.example.net", Port: 53},
			}
			sut, _ = NewConditionalUpstreamResolver(ctx, sutConfig, defaultUpstreamsConfig, bootstrap)
			sut.Next(m)

			request := newRequest("www.source.test.", A)
			_, err = sut.Resolve(ctx, request)

			upstreamErr, ok := errors.AsType[*UpstreamServerError](err)
			Expect(ok).Should(BeTrue())
			Expect(upstreamErr.Msg.Question[0].Name).Should(Equal("dns.example.net."))
			Expect(replyMsg(request.Req, err)).Should(BeNil())
			Expect(m.Calls).Should(BeEmpty())
		})
	})
})
