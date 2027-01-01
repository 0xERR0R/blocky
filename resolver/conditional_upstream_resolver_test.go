package resolver

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"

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

	Describe("Ancestors of mapped domains in arpa", func() {
		BeforeEach(func() {
			sutConfig.Mapping.Upstreams["0.0.10.In-Addr.Arpa"] = sutConfig.Mapping.Upstreams["other.box"]
			sutConfig.Mapping.Upstreams[`nas\.floor.home.arpa`] = sutConfig.Mapping.Upstreams["other.box"]
			sutConfig.Mapping.Upstreams["nas.floor.internal.box"] = sutConfig.Mapping.Upstreams["other.box"]
			sutConfig.Rewrite = map[string]string{
				"fritz.lan.home.arpa": "fritz.box",
				"lab.home.arpa":       "internal.box",
			}
		})

		DescribeTable("marks a query passed on to the next resolver for an ancestor as one for an existing name",
			func(qName string, hasLocalRecords bool) {
				_, err := sut.Resolve(ctx, newRequest(qName, PTR))
				Expect(err).Should(Succeed())
				m.AssertExpectations(GinkgoT())
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(Equal(hasLocalRecords))
			},
			Entry("an ancestor", "0.10.in-addr.arpa.", true),
			Entry("an ancestor in upper case", "0.10.IN-ADDR.ARPA.", true),
			Entry("a sibling of an ancestor", "1.10.in-addr.arpa.", false),
			Entry("a rewrite key", "fritz.lan.home.arpa.", true),
			Entry("an ancestor of a rewrite key", "lan.home.arpa.", true),
			Entry("a sibling of a rewrite key", "other.lan.home.arpa.", false),
			Entry("the parent of a domain with an escaped dot", "home.arpa.", true),
			Entry("a name split at an escaped dot", "floor.home.arpa.", false),
			Entry("between a rewrite key and a mapped domain below its target", "floor.lab.home.arpa.", true),
			Entry("below a rewrite key, above no mapped domain", "other.lab.home.arpa.", false),
		)

		It("sends a query for a mapped domain below a rewrite target, asked for below the key, to its upstream", func() {
			Expect(sut.Resolve(ctx, newRequest("nas.floor.lab.home.arpa.", A))).
				Should(BeDNSRecord("nas.floor.lab.home.arpa.", A, "192.192.192.192"))
			Expect(m.Calls).Should(BeEmpty())
		})

		It("still sends a query for the mapped domain to its upstream", func() {
			Expect(sut.Resolve(ctx, newRequest("1.0.0.10.in-addr.arpa.", A))).
				Should(BeDNSRecord("1.0.0.10.in-addr.arpa.", A, "192.192.192.192"))
			Expect(m.Calls).Should(BeEmpty())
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

	When("a conditional rewrite has an identity exception", func() {
		var upstreamName *atomic.Value

		BeforeEach(func() {
			upstreamName = new(atomic.Value)
			upstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
				name := request.Question[0].Name
				upstreamName.Store(name)
				response, _ := util.NewMsgWithAnswer(name, 123, A, "10.0.0.1")

				return response
			})
			sutConfig.Mapping.Upstreams = map[string][]config.Upstream{"example.net": {upstream.Start()}}
			sutConfig.Rewrite = map[string]string{
				"example.com":      "example.net",
				"edge.example.com": "edge.example.com",
			}
		})

		It("sends the rewritten sibling upstream and restores the original question and answer", func() {
			req := newRequest("www.example.com.", A)
			resp, err := sut.Resolve(ctx, req)
			Expect(err).NotTo(HaveOccurred())
			Expect(upstreamName.Load()).To(Equal("www.example.net."))
			Expect(m.Calls).To(BeEmpty())
			Expect(req.Req.Question[0].Name).To(Equal("www.example.com."))
			Expect(resp.Res.Question[0].Name).To(Equal("www.example.com."))
			Expect(resp).To(BeDNSRecord("www.example.com.", A, "10.0.0.1"))
		})

		DescribeTable("delegates the original query exactly once", func(name string) {
			upstreamName.Store("")
			m.ResponseFn = func(msg *dns.Msg) *dns.Msg {
				Expect(msg.Question[0].Name).To(Equal(name))

				return new(dns.Msg).SetReply(msg)
			}

			req := newRequest(name, A)
			resp, err := sut.Resolve(ctx, req)
			Expect(err).NotTo(HaveOccurred())
			Expect(upstreamName.Load()).To(Equal(""))
			Expect(m.Calls).To(HaveLen(1))
			Expect(resp.Res.Question[0].Name).To(Equal(name))
			Expect(req.Req.Question[0].Name).To(Equal(name))
		},
			Entry("the exception itself", "edge.example.com."),
			Entry("a descendant", "vpn.edge.example.com."),
			Entry("the ordinary rule's own name", "example.com."),
		)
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
				// the name is in a mapped zone: the rest of the chain must not deny it
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeTrue())
			})
		})

		When("the mapped upstream fails and fallbackUpstream is set", func() {
			BeforeEach(func() {
				sutConfig.FallbackUpstream = true
				sutConfig.Mapping.Upstreams["broken.box"] = []config.Upstream{NewBrokenUDPUpstreamServer()}
				sutConfig.Rewrite = map[string]string{"source.test": "broken.box"}
			})

			It("should ask the next resolver with the original name, and return its answer", func() {
				var seen *string

				m, seen = newRecordingResolver(A, "192.192.192.192")
				sut.Next(m)

				Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
					Should(SatisfyAll(
						BeDNSRecord("www.source.test.", A, "192.192.192.192"),
						HaveResponseType(ResponseTypeRESOLVED),
					))

				Expect(*seen).Should(Equal("www.source.test."))
				// a failure doesn't say whether the name exists
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeFalse())
			})
		})

		When("the mapped upstream of a locally-served zone fails and fallbackUpstream is set", func() {
			var answer atomic.Pointer[func(*dns.Msg) *dns.Msg]

			// answerWith makes the mapped upstream answer every query with what fn returns for it
			answerWith := func(fn func(*dns.Msg) *dns.Msg) { answer.Store(&fn) }

			// rcode returns what the mapped upstream answers every query with: a reply with rcode and nothing else
			rcode := func(rcode int) func(*dns.Msg) *dns.Msg {
				return func(*dns.Msg) *dns.Msg {
					m := new(dns.Msg)
					m.Rcode = rcode

					return m
				}
			}

			BeforeEach(func() {
				answerWith(rcode(dns.RcodeServerFailure))

				upstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
					return (*answer.Load())(request)
				})

				started := upstream.Start()

				sutConfig.FallbackUpstream = true
				sutConfig.Mapping.Upstreams["lan"] = []config.Upstream{started}
				sutConfig.Mapping.Upstreams["test"] = []config.Upstream{started}
				sutConfig.Rewrite = map[string]string{"home.arpa": "lan"}
			})

			JustBeforeEach(func() {
				sudn := NewSpecialUseDomainNamesResolver(config.SUDN{Enable: true})
				sudn.Next(m)
				sut.Next(sudn)
			})

			DescribeTable("passes the failure on rather than the zone's negative answer, and the answer once it recovers",
				func(failure func(*dns.Msg) *dns.Msg, expectFailure func(*Response, error)) {
					answerWith(failure)

					expectFailure(sut.Resolve(ctx, newRequest("nas.home.arpa.", A)))

					answerWith(func(request *dns.Msg) *dns.Msg {
						response, _ := util.NewMsgWithAnswer(request.Question[0].Name, 300, A, "192.168.178.5")

						return response
					})

					Expect(sut.Resolve(ctx, newRequest("nas.home.arpa.", A))).Should(SatisfyAll(
						BeDNSRecord("nas.home.arpa.", A, "192.168.178.5"),
						HaveResponseType(ResponseTypeCONDITIONAL),
					))

					// the zone's negative answer was made, but never left the resolver
					Expect(m.Calls).Should(BeEmpty())
				},
				Entry("SERVFAIL", rcode(dns.RcodeServerFailure), func(resp *Response, err error) {
					Expect(err).Should(Succeed())
					Expect(resp).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCONDITIONAL),
						HaveReturnCode(dns.RcodeServerFailure),
						HaveNoAnswer(),
						WithTransform(ToAuthority, BeEmpty()),
					))
					Expect(resp.Res.Question[0].Name).Should(Equal("nas.home.arpa."))
				}),
				Entry("REFUSED", rcode(dns.RcodeRefused), func(resp *Response, err error) {
					Expect(err).Should(Succeed())
					Expect(resp).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCONDITIONAL),
						HaveReturnCode(dns.RcodeRefused),
						WithTransform(ToAuthority, BeEmpty()),
					))
				}),
				Entry("no reply", func(*dns.Msg) *dns.Msg { return nil }, func(_ *Response, err error) {
					Expect(err).Should(HaveOccurred())
				}),
			)

			It("passes on the negative answer without SOA of a special-use name outside those zones", func() {
				answerWith(rcode(dns.RcodeServerFailure))

				Expect(sut.Resolve(ctx, newRequest("nas.test.", A))).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReturnCode(dns.RcodeNameError),
					WithTransform(ToAuthority, BeEmpty()),
				))
			})

			It("passes on the zone's negative answer when the mapped upstream says the name doesn't exist", func() {
				answerWith(rcode(dns.RcodeNameError))

				Expect(sut.Resolve(ctx, newRequest("nas.home.arpa.", A))).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReturnCode(dns.RcodeNameError),
					HaveSOARecord(sudnNegativeTTL, sudnNegativeTTL),
				))
			})
		})

		When("the mapped upstream answers NXDOMAIN and fallbackUpstream is set", func() {
			BeforeEach(func() {
				nxUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
					response = new(dns.Msg)
					response.SetRcode(request, dns.RcodeNameError)

					return response
				})

				sutConfig.FallbackUpstream = true
				sutConfig.Mapping.Upstreams["nx.box"] = []config.Upstream{nxUpstream.Start()}
				sutConfig.Rewrite = map[string]string{"source.test": "nx.box"}
			})

			It("asks the next resolver without marking the name as one with local records", func() {
				var seen *string

				m, seen = newRecordingResolver(A, "192.192.192.192")
				sut.Next(m)

				_, err := sut.Resolve(ctx, newRequest("www.source.test.", A))
				Expect(err).Should(Succeed())

				Expect(*seen).Should(Equal("www.source.test."))
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeFalse())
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

		When("the client spells the name in mixed case", func() {
			var asked atomic.Pointer[string]

			BeforeEach(func() {
				upstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
					name := request.Question[0].Name
					asked.Store(&name)
					response, _ = util.NewMsgWithAnswer(name, 123, A, "123.124.122.122")

					return response
				})
				sutConfig.Mapping.Upstreams["mixed.box"] = []config.Upstream{upstream.Start()}
			})

			It("asks the upstream under the name as the client spelled it and leaves the query as it is", func() {
				request := newRequest("HoSt.MiXeD.bOx.", A)

				Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
				Expect(*asked.Load()).Should(Equal("HoSt.MiXeD.bOx."))
				Expect(request.Req.Question[0].Name).Should(Equal("HoSt.MiXeD.bOx."))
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
		// what the client is told of it: the error, with its source in the text (RFC 8914 section 3)
		told := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "upstream"}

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

		// overUDP leaves the mapped upstream as it is configured: it is asked over UDP and TCP
		overUDP := func() {}

		// overHTTPS makes the mapped upstream one that is asked over HTTPS
		overHTTPS := func() {
			upstream := newUpstreamResolverUnchecked(
				newUpstreamConfig(newTestDOHUpstream(servfail), defaultUpstreamsConfig), systemResolverBootstrap)
			upstream.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

			sut.global.mapping["failing.box"] = conditionalTarget{resolver: newParallelBestResolver(
				config.NewUpstreamGroup("failing.box", defaultUpstreamsConfig, nil), []Resolver{upstream})}
		}

		BeforeEach(func() {
			sutConfig.Mapping.Upstreams["failing.box"] = []config.Upstream{
				NewMockUDPUpstreamServer().WithAnswerFn(servfail).Start(),
			}
			sutConfig.Rewrite = map[string]string{"source.test": "failing.box"}
		})

		DescribeTable("is the response to the query as it was asked",
			func(transport func(), name string) {
				transport()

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
				Expect(resp.Res.IsEdns0().Option).Should(ContainElement(told))

				// no call to next resolver
				Expect(m.Calls).Should(BeEmpty())
			},
			Entry("over UDP, for a rewritten name", overUDP, "www.source.test."),
			Entry("over UDP, for a rewritten name that the upstream answers in upper case", overUDP, "upper.source.test."),
			Entry("over UDP, for a name that no rewrite applies to", overUDP, "www.failing.box."),
			Entry("over HTTPS, for a rewritten name", overHTTPS, "www.source.test."),
			Entry("over HTTPS, for a name that no rewrite applies to", overHTTPS, "www.failing.box."),
		)

		When("fallbackUpstream is set", func() {
			BeforeEach(func() {
				sutConfig.FallbackUpstream = true
			})

			DescribeTable("should ask the next resolver with the original name",
				func(transport func()) {
					transport()

					var seen *string

					m, seen = newRecordingResolver(A, "192.192.192.192")
					sut.Next(m)

					Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
						Should(HaveResponseType(ResponseTypeRESOLVED))

					Expect(*seen).Should(Equal("www.source.test."))
				},
				Entry("over UDP", overUDP),
				Entry("over HTTPS", overHTTPS),
			)
		})

		It("is an error without a reply when it answers the bootstrap lookup for the mapped upstream", func() {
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

			// The mapped upstream has no address: that is no reply to pass on
			_, err = sut.Resolve(ctx, newRequest("www.source.test.", A))
			Expect(err).Should(MatchError(ContainSubstring("(type A): the upstream answered SERVFAIL")))
			Expect(m.Calls).Should(BeEmpty())
		})
	})
})
