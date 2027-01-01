package resolver

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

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

var _ = Describe("CustomDNSResolver", func() {
	var (
		TTL     = uint32(time.Now().Second())
		zoneTTL = uint32(time.Now().Second() * 2)

		sut *CustomDNSResolver
		m   *mockResolver
		cfg config.CustomDNS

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

		zoneHdr := dns.RR_Header{Ttl: zoneTTL}

		newRR := func(s string) dns.RR {
			rr, err := dns.NewRR(s)
			Expect(err).ShouldNot(HaveOccurred())

			return rr
		}

		cfg = config.CustomDNS{
			Mapping: config.CustomDNSMapping{
				"custom.domain": {&dns.A{A: net.ParseIP("192.168.143.123")}},
				"ip6.domain":    {&dns.AAAA{AAAA: net.ParseIP("2001:0db8:85a3:0000:0000:8a2e:0370:7334")}},
				"multiple.ips": {
					&dns.A{A: net.ParseIP("192.168.143.123")},
					&dns.A{A: net.ParseIP("192.168.143.125")},
					&dns.AAAA{AAAA: net.ParseIP("2001:0db8:85a3:0000:0000:8a2e:0370:7334")},
				},
			},
			Zone: config.ZoneFileDNS{
				RRs: config.CustomDNSMapping{
					"example.zone.":    {&dns.A{A: net.ParseIP("1.2.3.4"), Hdr: zoneHdr}},
					"cname.domain.":    {&dns.CNAME{Target: "custom.domain", Hdr: zoneHdr}},
					"cname.ip6.":       {&dns.CNAME{Target: "ip6.domain", Hdr: zoneHdr}},
					"cname.example.":   {&dns.CNAME{Target: "example.com", Hdr: zoneHdr}},
					"cname.recursive.": {&dns.CNAME{Target: "cname.recursive", Hdr: zoneHdr}},
					"srv.":             {&dns.SRV{Priority: 0, Weight: 5, Port: 12345, Target: "service", Hdr: zoneHdr}},
					"txt.":             {&dns.TXT{Txt: []string{"space", "separated", "value"}, Hdr: zoneHdr}},
					"mx.domain.":       {&dns.MX{Mx: "mx.domain", Hdr: zoneHdr}},
					// A name that carries a supported record next to a type custom DNS
					// cannot answer from.
					"unsupported.mixed.": {
						newRR("unsupported.mixed. 3600 IN A 5.6.7.8"),
						newRR(`unsupported.mixed. 3600 IN CAA 0 issue "ca.example.net"`),
					},
					// HTTPS and SVCB records (RFC 9460) next to the address records of a name
					"https.zone.": {
						newRR("https.zone. 3600 IN A 192.168.1.10"),
						newRR(`https.zone. 1800 IN HTTPS 1 . alpn="h3,h2" ipv4hint=192.168.1.10`),
						newRR(`https.zone. 1800 IN HTTPS 2 alt.https.zone. alpn="h2" port=8443`),
					},
					"alias.zone.": {
						newRR("alias.zone. 3600 IN HTTPS 0 pool.svc.example."),
					},
					"_dns.resolver.zone.": {
						newRR(`_dns.resolver.zone. 3600 IN SVCB 1 dns.resolver.zone. alpn="dot" port=853`),
					},
					// A regular zone apex, which normally carries SOA and NS records.
					"apex.zone.": {
						newRR("apex.zone. 3600 IN SOA ns1.apex.zone. hostmaster.apex.zone. 1 7200 3600 1209600 3600"),
						newRR("apex.zone. 3600 IN NS ns1.apex.zone."),
						newRR("apex.zone. 3600 IN A 9.9.9.9"),
					},
					"ns.zone.": {
						newRR("ns.zone. 3600 IN NS ns1.ns.zone."),
						newRR("ns.zone. 3600 IN A 10.0.0.1"),
					},
				},
			},
			CustomTTL:           config.Duration(time.Duration(TTL) * time.Second),
			FilterUnmappedTypes: true,
		}
	})

	JustBeforeEach(func() {
		sut = NewCustomDNSResolver(cfg)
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

	Describe("Resolving custom name via CustomDNSResolver", func() {
		When("The parent context has an error ", func() {
			It("should return the error", func() {
				cancelledCtx, cancel := context.WithCancel(context.Background())
				cancel()

				_, err := sut.Resolve(cancelledCtx, newRequest("custom.domain.", A))

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("context canceled"))
			})
		})
		When("No records are configured", func() {
			BeforeEach(func() {
				cfg = config.CustomDNS{}
			})

			It("should delegate to the next resolver", func() {
				Expect(sut.Resolve(ctx, newRequest("custom.domain.", A))).ShouldNot(BeNil())

				m.AssertCalled(GinkgoT(), "Resolve", mock.Anything)
			})
		})
		When("Creating the IP response returns an error ", func() {
			It("should return the error", func() {
				createAnswerMock := func(_ dns.Question, _ net.IP, _ uint32) (dns.RR, error) {
					return nil, errors.New("create answer error")
				}

				sut.CreateAnswerFromQuestion(createAnswerMock)

				_, err := sut.Resolve(ctx, newRequest("custom.domain.", A))

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("create answer error"))
			})
		})
		When("The forward request returns an error ", func() {
			It("should return the error if the error occurs when checking ipv4 forward addresses", func() {
				err := errors.New("forward error")
				m = &mockResolver{}

				m.On("Resolve", mock.Anything).Return(nil, err)

				sut.Next(m)
				_, err = sut.Resolve(ctx, newRequest("cname.example.", A))

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("forward error"))
			})
			It("should return the error if the error occurs when checking ipv6 forward addresses", func() {
				err := errors.New("forward error")
				m = &mockResolver{}

				m.On("Resolve", mock.Anything).Return(nil, err)

				sut.Next(m)
				_, err = sut.Resolve(ctx, newRequest("cname.example.", AAAA))

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("forward error"))
			})
		})
		When("Ip 4 mapping is defined for custom domain and", func() {
			Context("filterUnmappedTypes is true", func() {
				BeforeEach(func() { cfg.FilterUnmappedTypes = true })
				It("defined ip4 query should be resolved from zone mappings and should use the TTL defined in the zone", func() {
					Expect(sut.Resolve(ctx, newRequest("example.zone.", A))).
						Should(
							SatisfyAll(
								BeDNSRecord("example.zone.", A, "1.2.3.4"),
								HaveTTL(BeNumerically("==", zoneTTL)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))
					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
				It("defined ip4 query should be resolved", func() {
					Expect(sut.Resolve(ctx, newRequest("custom.domain.", A))).
						Should(
							SatisfyAll(
								BeDNSRecord("custom.domain.", A, "192.168.143.123"),
								HaveTTL(BeNumerically("==", TTL)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))
					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
				It("TXT query for defined mapping should return NOERROR with an SOA in the authority section", func() {
					Expect(sut.Resolve(ctx, newRequest("custom.domain.", TXT))).
						Should(
							SatisfyAll(
								HaveNoAnswer(),
								HaveSOARecord(TTL, TTL),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))
					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
				It("ip6 query should return NOERROR with an SOA in the authority section", func() {
					Expect(sut.Resolve(ctx, newRequest("custom.domain.", AAAA))).
						Should(
							SatisfyAll(
								HaveNoAnswer(),
								HaveSOARecord(TTL, TTL),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))
					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})

			Context("filterUnmappedTypes is false", func() {
				BeforeEach(func() { cfg.FilterUnmappedTypes = false })
				It("defined ip4 query should be resolved", func() {
					Expect(sut.Resolve(ctx, newRequest("custom.domain.", A))).
						Should(
							SatisfyAll(
								BeDNSRecord("custom.domain.", A, "192.168.143.123"),
								HaveTTL(BeNumerically("==", TTL)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))
					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
				It("TXT query for defined mapping should be delegated to next resolver", func() {
					Expect(sut.Resolve(ctx, newRequest("custom.domain.", TXT))).
						Should(
							SatisfyAll(
								HaveNoAnswer(),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// delegate was executed
					m.AssertExpectations(GinkgoT())
				})
				It("ip6 query should return NOERROR and empty result", func() {
					Expect(sut.Resolve(ctx, newRequest("custom.domain.", AAAA))).
						Should(
							SatisfyAll(
								HaveNoAnswer(),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// delegate was executed
					m.AssertExpectations(GinkgoT())
				})
				It("marks a query for an unmapped type as one for a name with local records", func() {
					_, err := sut.Resolve(ctx, newRequest("sub.custom.domain.", AAAA))
					Expect(err).Should(Succeed())
					m.AssertExpectations(GinkgoT())
					Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeTrue())
				})
				It("doesn't mark a query for an unknown name", func() {
					_, err := sut.Resolve(ctx, newRequest("unknown.domain.", AAAA))
					Expect(err).Should(Succeed())
					m.AssertExpectations(GinkgoT())
					Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeFalse())
				})
			})
		})
		When("Ip 6 mapping is defined for custom domain ", func() {
			It("ip6 query should be resolved", func() {
				Expect(sut.Resolve(ctx, newRequest("ip6.domain.", AAAA))).
					Should(
						SatisfyAll(
							BeDNSRecord("ip6.domain.", AAAA, "2001:db8:85a3::8a2e:370:7334"),
							HaveTTL(BeNumerically("==", TTL)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))
				// will not delegate to next resolver
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})
		})
		When("Multiple IPs are defined for custom domain ", func() {
			It("all IPs for the current type should be returned", func() {
				By("IPv6 query", func() {
					Expect(sut.Resolve(ctx, newRequest("multiple.ips.", AAAA))).
						Should(
							SatisfyAll(
								BeDNSRecord("multiple.ips.", AAAA, "2001:db8:85a3::8a2e:370:7334"),
								HaveTTL(BeNumerically("==", TTL)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})

				By("IPv4 query", func() {
					Expect(sut.Resolve(ctx, newRequest("multiple.ips.", A))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
									ContainElements(
										BeDNSRecord("multiple.ips.", A, "192.168.143.123"),
										BeDNSRecord("multiple.ips.", A, "192.168.143.125")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})
		})
		When("A CNAME record is defined for custom domain ", func() {
			It("should not recurse if the request is strictly a CNAME request", func() {
				By("CNAME query", func() {
					Expect(sut.Resolve(ctx, newRequest("cname.domain", CNAME))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(1),
									ContainElements(
										BeDNSRecord("cname.domain.", CNAME, "custom.domain.")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})
			It("all CNAMES for the current type should be recursively resolved when relying on other Mappings", func() {
				By("A query", func() {
					Expect(sut.Resolve(ctx, newRequest("cname.domain", A))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
									ContainElements(
										BeDNSRecord("cname.domain.", CNAME, "custom.domain."),
										BeDNSRecord("custom.domain.", A, "192.168.143.123")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
				By("AAAA query", func() {
					Expect(sut.Resolve(ctx, newRequest("cname.ip6", AAAA))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
									ContainElements(
										BeDNSRecord("cname.ip6.", CNAME, "ip6.domain."),
										BeDNSRecord("ip6.domain.", AAAA, "2001:db8:85a3::8a2e:370:7334")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})
			It("should return an error when the CNAME is recursive", func() {
				By("CNAME query", func() {
					_, err := sut.Resolve(ctx, newRequest("cname.recursive", A))
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).Should(ContainSubstring("CNAME loop detected:"))
					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})
			It("all CNAMES for the current type should be returned when relying on public DNS", func() {
				By("CNAME query", func() {
					Expect(sut.Resolve(ctx, newRequest("cname.example", A))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									ContainElements(
										BeDNSRecord("cname.example.", CNAME, "example.com.")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will delegate to next resolver
					m.AssertCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})
			It("should pass the client names on when the target is resolved by the next resolver", func() {
				request := newRequestWithClient("cname.example", A, "192.168.178.55", "laptop")

				Expect(sut.Resolve(ctx, request)).Should(HaveResponseType(ResponseTypeCUSTOMDNS))

				m.AssertCalled(GinkgoT(), "Resolve", mock.MatchedBy(func(req *Request) bool {
					return req.Req.Question[0].Name == "example.com." &&
						slices.Equal(req.ClientNames, []string{"laptop"})
				}))
			})
			It("should not panic when CNAME points to external domain and next resolver returns NoResponse", func() {
				// This reproduces issue #1867: panic when CNAME points to external domain
				// When CustomDNSResolver is wrapped by RewriterResolver (as it is in server.go),
				// the next resolver is set to NoOpResolver, which returns NoResponse.
				// The bug occurs because processCNAME tries to access targetResp.Res.Answer
				// when targetResp is NoResponse (where Res is nil).

				// Set next resolver to NoOpResolver to simulate RewriterResolver wrapping
				sut.Next(NewNoOpResolver())

				// This should not panic, even though NoOpResolver returns NoResponse
				resp, err := sut.Resolve(ctx, newRequest("cname.example", A))

				// Should not panic or error
				Expect(err).ShouldNot(HaveOccurred())

				// Should return the CNAME record (but not the target A record since next resolver has no answer)
				Expect(resp).Should(
					SatisfyAll(
						WithTransform(ToAnswer, SatisfyAll(
							ContainElements(
								BeDNSRecord("cname.example.", CNAME, "example.com.")),
						)),
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReason("CUSTOM DNS"),
						HaveReturnCode(dns.RcodeSuccess),
					))
			})
		})
		Describe("A CNAME whose target the next resolver resolves", func() {
			// asked is the request for the target as the next resolver got it
			var asked *Request

			rr := func(s string) dns.RR {
				GinkgoHelper()

				record, err := dns.NewRR(s)
				Expect(err).Should(Succeed())

				return record
			}

			subnet := func(scope uint8) *dns.EDNS0_SUBNET {
				return &dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: scope,
					Address: net.ParseIP("198.51.100.0").To4(),
				}
			}

			// answerTarget makes the next resolver answer the query for the target with what reply
			// returns for it
			answerTarget := func(reply func(query *dns.Msg) *dns.Msg) {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything)
				m.ResolveFn = func(_ context.Context, req *Request) (*Response, error) {
					asked = req

					return &Response{Res: reply(req.Req), RType: ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
				}
				sut.Next(m)
			}

			// address answers the target's address, as an upstream does: with records in every
			// section, the scope of the answer and AD
			address := func(query *dns.Msg) *dns.Msg {
				res := new(dns.Msg).SetReply(query)
				res.AuthenticatedData = true
				res.Answer = []dns.RR{rr("example.com. 300 IN A 192.0.2.1")}
				res.Ns = []dns.RR{rr("example.com. 300 IN NS ns.example.com.")}
				res.Extra = []dns.RR{rr("ns.example.com. 300 IN A 192.0.2.53")}
				res.SetEdns0(4096, false)
				res.IsEdns0().Option = []dns.EDNS0{subnet(24)}

				return res
			}

			// noSuchName answers that the target does not exist
			noSuchName := func(query *dns.Msg) *dns.Msg {
				res := new(dns.Msg).SetRcode(query, dns.RcodeNameError)
				res.Ns = []dns.RR{rr("com. 300 IN SOA ns.example. host.example. 1 7200 3600 1209600 300")}

				return res
			}

			cname := BeDNSRecord("cname.example.", CNAME, "example.com.")
			cname2 := BeDNSRecord("cname2.example.", CNAME, "cname.example.")

			BeforeEach(func() {
				asked = nil

				// an alias for an alias: cname2.example -> cname.example -> example.com
				cfg.Zone.RRs["cname2.example."] = config.CustomDNSEntries{
					&dns.CNAME{Target: "cname.example", Hdr: dns.RR_Header{Ttl: zoneTTL}},
				}
			})

			DescribeTable("is asked for with the client's query: its flags and its OPT record",
				func(alias string) {
					answerTarget(address)

					request := newRequestWithClient(alias, A, "192.168.178.55", "laptop")
					request.Req.RecursionDesired = false
					request.Req.CheckingDisabled = true
					request.Req.SetEdns0(1232, true)
					request.Req.IsEdns0().Option = []dns.EDNS0{subnet(0)}
					own := request.Req.String()

					_, err := sut.Resolve(ctx, request)
					Expect(err).Should(Succeed())

					Expect(asked.Req.Question).Should(Equal([]dns.Question{
						{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
					}))
					Expect(asked.Req.RecursionDesired).Should(BeFalse())
					Expect(asked.Req.CheckingDisabled).Should(BeTrue())
					Expect(asked.Req.IsEdns0().UDPSize()).Should(BeNumerically("==", 1232))
					Expect(asked.Req.IsEdns0().Do()).Should(BeTrue())

					sent := util.GetEdns0Option[*dns.EDNS0_SUBNET](asked.Req)
					Expect(sent).ShouldNot(BeNil())
					Expect(sent.Address.String()).Should(Equal("198.51.100.0"))
					Expect(sent.SourceNetmask).Should(BeNumerically("==", 24))
					Expect(sent.Family).Should(BeNumerically("==", 1))

					// it is the same client that asks, and the client's own query is as it was
					Expect(asked.ClientIP.String()).Should(Equal("192.168.178.55"))
					Expect(asked.ClientNames).Should(Equal([]string{"laptop"}))
					Expect(request.Req.String()).Should(Equal(own))
				},
				Entry("for the target of the CNAME", "cname.example."),
				Entry("through another CNAME of the mapping", "cname2.example."),
			)

			It("is asked for with AD set and DO clear when the client's query has them so", func() {
				answerTarget(address)

				request := newRequest("cname.example.", A)
				request.Req.AuthenticatedData = true
				request.Req.SetEdns0(1232, false)

				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(Succeed())

				Expect(asked.Req.AuthenticatedData).Should(BeTrue())
				Expect(asked.Req.IsEdns0().Do()).Should(BeFalse())
			})

			It("is asked for without AD and without an OPT record when the client's query has neither", func() {
				answerTarget(address)

				_, err := sut.Resolve(ctx, newRequest("cname.example.", A))
				Expect(err).Should(Succeed())

				Expect(asked.Req.AuthenticatedData).Should(BeFalse())
				Expect(asked.Req.RecursionDesired).Should(BeTrue())
				Expect(asked.Req.IsEdns0()).Should(BeNil())
			})

			DescribeTable("ends with the reply for the target, the CNAME in front of its answer",
				func(alias string, cnames []any) {
					answerTarget(address)

					request := newRequest(alias, A)
					request.Req.SetEdns0(1232, false)
					request.Req.IsEdns0().Option = []dns.EDNS0{subnet(0)}

					resp, err := sut.Resolve(ctx, request)
					Expect(err).Should(Succeed())
					Expect(resp).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReason("CUSTOM DNS"),
						HaveReturnCode(dns.RcodeSuccess),
					))
					Expect(resp.Res.Id).Should(Equal(request.Req.Id))
					Expect(resp.Res.Question).Should(Equal(request.Req.Question))

					Expect(resp.Res.Answer).Should(HaveExactElements(
						append(cnames, BeDNSRecord("example.com.", A, "192.0.2.1"))...))
					Expect(resp.Res.Ns).Should(HaveLen(1))
					Expect(resp.Res.Ns[0].String()).Should(Equal(rr("example.com. 300 IN NS ns.example.com.").String()))
					Expect(resp.Res.Extra[0]).Should(BeDNSRecord("ns.example.com.", A, "192.0.2.53"))

					// the scope of the upstream's answer is the scope of this one
					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(subnet(24)))

					// the CNAME is not signed, so the answer as a whole is not authenticated
					Expect(resp.Res.AuthenticatedData).Should(BeFalse())
				},
				Entry("for one CNAME", "cname.example.", []any{cname}),
				Entry("for a CNAME to another CNAME of the mapping", "cname2.example.", []any{cname2, cname}),
			)

			DescribeTable("ends in NXDOMAIN, with the CNAME and the authority section, when the target does not exist",
				func(alias string, cnames []any) {
					answerTarget(noSuchName)

					request := newRequest(alias, A)

					resp, err := sut.Resolve(ctx, request)
					Expect(err).Should(Succeed())
					Expect(resp).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReturnCode(dns.RcodeNameError),
					))
					Expect(resp.Res.Id).Should(Equal(request.Req.Id))
					Expect(resp.Res.Question).Should(Equal(request.Req.Question))
					Expect(resp.Res.Answer).Should(HaveExactElements(cnames...))
					Expect(resp.Res.Ns).Should(HaveLen(1))
					Expect(resp.Res.Ns[0].Header().Rrtype).Should(Equal(dns.TypeSOA))
				},
				Entry("for one CNAME", "cname.example.", []any{cname}),
				Entry("for a CNAME to another CNAME of the mapping", "cname2.example.", []any{cname2, cname}),
			)

			It("ends in the REFUSED of a target that is blocked, as a blocked response with its reason and its label", func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything)
				m.ResolveFn = func(_ context.Context, req *Request) (*Response, error) {
					refused := new(dns.Msg).SetRcode(req.Req, dns.RcodeRefused)

					return &Response{
						Res: refused, RType: ResponseTypeBLOCKED,
						Reason: "BLOCKED (ads: example.com)", ReasonLabel: "BLOCKED (ads)",
					}, nil
				}
				sut.Next(m)

				Expect(sut.Resolve(ctx, newRequest("cname.example.", A))).Should(
					SatisfyAll(
						HaveNoAnswer(),
						HaveResponseType(ResponseTypeBLOCKED),
						HaveReason("BLOCKED (ads: example.com)"),
						HaveReasonLabel("BLOCKED (ads)"),
						HaveReturnCode(dns.RcodeRefused),
					))
			})

			// The reply that the alias ends in has the extended DNS errors of the response for the
			// target, which say why it failed, and its response type and reason.
			DescribeTable("ends in the failure of the target, without records",
				func(alias string, rcode int, extendedError *dns.EDNS0_EDE) {
					answerTarget(func(query *dns.Msg) *dns.Msg {
						res := new(dns.Msg).SetRcode(query, rcode)

						if extendedError != nil {
							res.SetEdns0(dns.DefaultMsgSize, false)
							res.IsEdns0().Option = []dns.EDNS0{extendedError}
						}

						return res
					})

					request := newRequest(alias, A)

					resp, err := sut.Resolve(ctx, request)
					Expect(err).Should(Succeed())
					Expect(resp).Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReason("RESOLVED"),
							HaveReturnCode(rcode),
						))
					Expect(resp.Res.Id).Should(Equal(request.Req.Id))
					Expect(resp.Res.Question).Should(Equal(request.Req.Question))

					if extendedError != nil {
						Expect(resp.Res.IsEdns0().Option).Should(ConsistOf(extendedError))
					} else {
						Expect(resp.Res.Extra).Should(BeEmpty())
					}
				},
				Entry("SERVFAIL, with the extended DNS error of the response for the target",
					"cname.example.", dns.RcodeServerFailure, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError}),
				Entry("SERVFAIL, without an extended DNS error when the response for the target has none",
					"cname.example.", dns.RcodeServerFailure, nil),
				Entry("REFUSED", "cname.example.", dns.RcodeRefused, nil),
				Entry("NOTIMP", "cname.example.", dns.RcodeNotImplemented, nil),
				Entry("SERVFAIL through another CNAME of the mapping",
					"cname2.example.", dns.RcodeServerFailure, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError}),
			)
		})

		When("Querying other record types", func() {
			It("Returns an SRV response", func() {
				Expect(sut.Resolve(ctx, newRequest("srv", SRV))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, SatisfyAll(
								ContainElements(
									BeDNSRecord("srv.", SRV, "0 5 12345 service")),
							)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
			It("Returns a TXT response", func() {
				Expect(sut.Resolve(ctx, newRequest("txt", TXT))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, SatisfyAll(
								ContainElements(
									BeDNSRecord("txt.", TXT, "space separated value")),
							)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
		})
		When("HTTPS or SVCB records are defined in the zone", func() {
			It("returns the HTTPS records with their SvcParams and zone TTL", func() {
				resp, err := sut.Resolve(ctx, newRequest("https.zone.", HTTPS))
				Expect(err).Should(Succeed())
				Expect(resp).Should(
					SatisfyAll(
						WithTransform(ToAnswer, SatisfyAll(
							HaveLen(2),
							ContainElements(
								BeDNSRecord("https.zone.", HTTPS, `1 . alpn="h3,h2" ipv4hint="192.168.1.10"`),
								BeDNSRecord("https.zone.", HTTPS, `2 alt.https.zone. alpn="h2" port="8443"`)),
						)),
						HaveTTL(BeNumerically("==", 1800)),
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReason("CUSTOM DNS"),
						HaveReturnCode(dns.RcodeSuccess),
					))

				// will not delegate to next resolver
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})
			It("returns an AliasMode HTTPS record", func() {
				Expect(sut.Resolve(ctx, newRequest("alias.zone.", HTTPS))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, SatisfyAll(
								HaveLen(1),
								ContainElements(BeDNSRecord("alias.zone.", HTTPS, "0 pool.svc.example.")),
							)),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
			It("returns SVCB records for an SVCB query", func() {
				Expect(sut.Resolve(ctx, newRequest("_dns.resolver.zone.", SVCB))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, SatisfyAll(
								HaveLen(1),
								ContainElements(
									BeDNSRecord("_dns.resolver.zone.", SVCB, `1 dns.resolver.zone. alpn="dot" port="853"`)),
							)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
			It("does not answer an HTTPS query with an SVCB record, or the other way round", func() {
				By("HTTPS query for a name with SVCB records", func() {
					Expect(sut.Resolve(ctx, newRequest("_dns.resolver.zone.", HTTPS))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, BeEmpty()),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReturnCode(dns.RcodeSuccess),
							))
				})

				By("SVCB query for a name with HTTPS records", func() {
					Expect(sut.Resolve(ctx, newRequest("https.zone.", SVCB))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, BeEmpty()),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReturnCode(dns.RcodeSuccess),
							))
				})
			})
			It("keeps answering the address records of the same name", func() {
				Expect(sut.Resolve(ctx, newRequest("https.zone.", A))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, SatisfyAll(
								HaveLen(1),
								ContainElements(BeDNSRecord("https.zone.", A, "192.168.1.10")),
							)),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
			It("answers a subdomain under the queried name without sharing the zone record", func() {
				subdomain, err := sut.Resolve(ctx, newRequest("www.https.zone.", HTTPS))
				Expect(err).Should(Succeed())

				apex, err := sut.Resolve(ctx, newRequest("https.zone.", HTTPS))
				Expect(err).Should(Succeed())

				// each response gets its own records: answering the second query must not
				// rename the records of the first one
				Expect(subdomain).Should(
					WithTransform(ToAnswer, SatisfyAll(
						HaveLen(2),
						ContainElements(
							BeDNSRecord("www.https.zone.", HTTPS, `1 . alpn="h3,h2" ipv4hint="192.168.1.10"`),
							BeDNSRecord("www.https.zone.", HTTPS, `2 alt.https.zone. alpn="h2" port="8443"`)),
					)))
				Expect(apex).Should(
					WithTransform(ToAnswer, SatisfyAll(
						HaveLen(2),
						HaveEach(WithTransform(func(rr dns.RR) string { return rr.Header().Name }, Equal("https.zone."))),
					)))
			})
		})
		When("An unsupported DNS record type is defined in the config", func() {
			It("returns NODATA for a query of that type", func() {
				By("MX query", func() {
					Expect(sut.Resolve(ctx, newRequest("mx.domain", MX))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, BeEmpty()),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReturnCode(dns.RcodeSuccess),
							))
				})
			})
		})
		When("A zone entry has a record type custom DNS cannot answer from", func() {
			It("answers the query type that is defined for the name", func() {
				Expect(sut.Resolve(ctx, newRequest("unsupported.mixed.", A))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, SatisfyAll(
								HaveLen(1),
								ContainElements(BeDNSRecord("unsupported.mixed.", A, "5.6.7.8")),
							)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
			It("answers the zone apex although the zone carries SOA and NS records", func() {
				Expect(sut.Resolve(ctx, newRequest("apex.zone.", A))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, SatisfyAll(
								HaveLen(1),
								ContainElements(BeDNSRecord("apex.zone.", A, "9.9.9.9")),
							)),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
			It("returns NODATA for an unmapped query type instead of an error", func() {
				Expect(sut.Resolve(ctx, newRequest("ns.zone.", TXT))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, BeEmpty()),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
			It("returns NODATA when that unsupported type itself is requested", func() {
				Expect(sut.Resolve(ctx, newRequest("unsupported.mixed.", dns.Type(dns.TypeCAA)))).
					Should(
						SatisfyAll(
							WithTransform(ToAnswer, BeEmpty()),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReturnCode(dns.RcodeSuccess),
						))
			})
		})
		When("Reverse DNS request is received", func() {
			It("should resolve the defined domain name", func() {
				By("ipv4", func() {
					Expect(sut.Resolve(ctx, newRequest("123.143.168.192.in-addr.arpa.", PTR))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
									ContainElements(
										BeDNSRecord("123.143.168.192.in-addr.arpa.", PTR, "custom.domain."),
										BeDNSRecord("123.143.168.192.in-addr.arpa.", PTR, "multiple.ips.")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})

				By("ipv6", func() {
					Expect(sut.Resolve(ctx, newRequest("4.3.3.7.0.7.3.0.e.2.a.8.0.0.0.0.0.0.0.0.3.a.5.8.8.b.d.0.1.0.0.2.ip6.arpa.",
						PTR))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
									ContainElements(
										BeDNSRecord("4.3.3.7.0.7.3.0.e.2.a.8.0.0.0.0.0.0.0.0.3.a.5.8.8.b.d.0.1.0.0.2.ip6.arpa.",
											PTR, "ip6.domain."),
										BeDNSRecord("4.3.3.7.0.7.3.0.e.2.a.8.0.0.0.0.0.0.0.0.3.a.5.8.8.b.d.0.1.0.0.2.ip6.arpa.",
											PTR, "multiple.ips.")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})
		})
		When("a query for another type than PTR is received for a reverse name", func() {
			It("calls the next resolver, marking the name as one with local records", func() {
				_, err := sut.Resolve(ctx, newRequest("123.143.168.192.IN-ADDR.ARPA.", dns.Type(dns.TypeSOA)))
				Expect(err).Should(Succeed())
				m.AssertExpectations(GinkgoT())
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeTrue())
			})
			It("doesn't mark the reverse name of an unmapped address", func() {
				_, err := sut.Resolve(ctx, newRequest("9.9.9.10.in-addr.arpa.", dns.Type(dns.TypeSOA)))
				Expect(err).Should(Succeed())
				m.AssertExpectations(GinkgoT())
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeFalse())
			})
		})
		When("a query is received for an ancestor in arpa of a mapped name", func() {
			BeforeEach(func() {
				cfg.Mapping["nas.floor.home.arpa"] = []dns.RR{&dns.A{A: net.ParseIP("192.168.178.5")}}
				cfg.Mapping["public.home.arpa"] = []dns.RR{&dns.A{A: net.ParseIP("8.8.4.5")}}
				cfg.Rewrite = map[string]string{"custom.lan.home.arpa": "custom.domain"}
			})

			DescribeTable("calls the next resolver, marking the name as one with local records",
				func(qName string, hasLocalRecords bool) {
					_, err := sut.Resolve(ctx, newRequest(qName, dns.Type(dns.TypeSOA)))
					Expect(err).Should(Succeed())
					m.AssertExpectations(GinkgoT())
					Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(Equal(hasLocalRecords))
				},
				Entry("of the mapped name", "Floor.Home.Arpa.", true),
				Entry("of its reverse name", "178.168.192.in-addr.arpa.", true),
				Entry("of an unmapped address", "177.168.192.in-addr.arpa.", false),
				Entry("of the reverse name of another mapped private address", "143.168.192.in-addr.arpa.", true),
				Entry("of a public address", "4.8.8.in-addr.arpa.", false),
				Entry("of no name", "other.home.arpa.", false),
				Entry("a rewrite key", "custom.lan.home.arpa.", true),
				Entry("of a rewrite key", "lan.home.arpa.", true),
			)
		})
		When("a rewrite answers a name in arpa from a mapped name below its target", func() {
			BeforeEach(func() {
				cfg.Mapping["nas.floor.internal.example"] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.5")}}
				cfg.Mapping["nas.floor.edge.internal.example"] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.6")}}
				// the rewrite cuts at the escaped dot too: it answers a.nas\.lab.home.arpa with this
				cfg.Mapping[`a.nas\.internal.example`] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.7")}}
				cfg.Rewrite = map[string]string{"lab.home.arpa": "internal.example"}
				cfg.Rewrite["edge.lab.home.arpa"] = "edge.lab.home.arpa"
			})

			DescribeTable("calls the next resolver, marking a name above that name as one with local records",
				func(qName string, hasLocalRecords bool) {
					_, err := sut.Resolve(ctx, newRequest(qName, dns.Type(dns.TypeSOA)))
					Expect(err).Should(Succeed())
					m.AssertExpectations(GinkgoT())
					Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(Equal(hasLocalRecords))
				},
				Entry("between the rewrite key and that name", "floor.lab.home.arpa.", true),
				Entry("above a name excluded from the rewrite", "floor.edge.lab.home.arpa.", false),
				Entry("between the rewrite key and that name, in upper case", "FLOOR.LAB.HOME.ARPA.", true),
				Entry("below the rewrite key, above no mapped name", "other.lab.home.arpa.", false),
				Entry("above a name that the rewrite answers across an escaped dot", `nas\.lab.home.arpa.`, true),
			)

			It("answers the name across the escaped dot, as the index has it", func() {
				Expect(sut.Resolve(ctx, newRequest(`a.nas\.lab.home.arpa.`, A))).
					Should(BeDNSRecord(`a.nas\.lab.home.arpa.`, A, "10.0.0.7"))
			})

			It("answers the name above it with NODATA, and then the name itself, in front of the locally-served zone",
				func() {
					sudn := NewSpecialUseDomainNamesResolver(config.SUDN{Enable: true})
					sudn.Next(m)
					sut.Next(sudn)

					Expect(sut.Resolve(ctx, newRequest("floor.lab.home.arpa.", A))).Should(SatisfyAll(
						HaveResponseType(ResponseTypeSPECIAL),
						HaveReturnCode(dns.RcodeSuccess),
						HaveNoAnswer(),
						HaveSOARecord(sudnNegativeTTL, sudnNegativeTTL),
					))

					Expect(sut.Resolve(ctx, newRequest("nas.floor.lab.home.arpa.", A))).
						Should(BeDNSRecord("nas.floor.lab.home.arpa.", A, "10.0.0.5"))
				})
		})
		When("a rewrite with an empty target answers a name in arpa from a mapped name", func() {
			BeforeEach(func() {
				cfg.Mapping["nas.floor"] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.8")}}
				cfg.Rewrite = map[string]string{"lab.home.arpa": ""}
			})

			It("answers that name, and marks a name above it as one with local records", func() {
				Expect(sut.Resolve(ctx, newRequest("nas.floor.lab.home.arpa.", A))).
					Should(BeDNSRecord("nas.floor.lab.home.arpa.", A, "10.0.0.8"))
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)

				_, err := sut.Resolve(ctx, newRequest("floor.lab.home.arpa.", dns.Type(dns.TypeSOA)))
				Expect(err).Should(Succeed())
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeTrue())
			})
		})
		When("a CNAME target is resolved by the next resolver", func() {
			BeforeEach(func() {
				cfg.Mapping["nas.floor.home.arpa"] = []dns.RR{&dns.A{A: net.ParseIP("192.168.178.5")}}
				cfg.Mapping["to-ancestor.example"] = []dns.RR{&dns.CNAME{Target: "floor.home.arpa."}}
				cfg.Mapping["to-reverse.example"] = []dns.RR{&dns.CNAME{Target: "5.178.168.192.in-addr.arpa."}}
				cfg.Mapping["to-absent.example"] = []dns.RR{&dns.CNAME{Target: "other.home.arpa."}}
			})

			DescribeTable("marks the target request as one for a name with local records if the target exists",
				func(alias, target string, hasLocalRecords bool) {
					_, err := sut.Resolve(ctx, newRequest(alias, A))
					Expect(err).Should(Succeed())
					m.AssertExpectations(GinkgoT())

					targetRequest := m.Calls[0].Arguments.Get(0).(*Request)
					Expect(targetRequest.Req.Question[0].Name).Should(Equal(target))
					Expect(targetRequest.HasLocalRecords).Should(Equal(hasLocalRecords))
				},
				Entry("an ancestor of a mapped name", "to-ancestor.example.", "floor.home.arpa.", true),
				Entry("the reverse name of a mapped address", "to-reverse.example.", "5.178.168.192.in-addr.arpa.", true),
				Entry("a name without records", "to-absent.example.", "other.home.arpa.", false),
			)
		})
		When("an alias points at a name that the mapping answers without records of that name", func() {
			BeforeEach(func() {
				cfg.Mapping["nas.lan"] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.5")}}
				cfg.Mapping["ptr-alias.example"] = []dns.RR{&dns.CNAME{Target: "5.0.0.10.in-addr.arpa."}}
				cfg.Mapping["nas.internal.example"] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.6")}}
				cfg.Mapping["rewritten-alias.example"] = []dns.RR{&dns.CNAME{Target: "nas.lab.home.arpa."}}
				cfg.Rewrite = map[string]string{"lab.home.arpa": "internal.example"}
			})

			DescribeTable("ends in the answer that a query for the target gets",
				func(qType dns.Type, alias, target string) {
					direct, err := sut.Resolve(ctx, newRequest(target, qType))
					Expect(err).Should(Succeed())
					Expect(direct).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCUSTOMDNS),
						WithTransform(ToAnswer, HaveLen(1)),
					))

					Expect(sut.Resolve(ctx, newRequest(alias, qType))).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReturnCode(dns.RcodeSuccess),
						WithTransform(ToAnswer, HaveExactElements(
							BeDNSRecord(alias, CNAME, target),
							Equal(direct.Res.Answer[0]),
						)),
					))

					// neither query left the mapping
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				},
				Entry("PTR at the reverse name of a mapped address", PTR, "ptr-alias.example.", "5.0.0.10.in-addr.arpa."),
				Entry("A at a name that a rewrite answers", A, "rewritten-alias.example.", "nas.lab.home.arpa."),
			)

			It("ends in NODATA for a type that a name a rewrite answers lacks, with the SOA of the CNAME's target",
				func() {
					// the SOA names what the client sees, not the name that the rewrite looks up
					beSOAOf := func(name string) OmegaMatcher {
						return SatisfyAll(
							BeAssignableToTypeOf(&dns.SOA{}),
							WithTransform(func(rr dns.RR) string { return rr.Header().Name }, Equal(name)),
						)
					}

					Expect(sut.Resolve(ctx, newRequest("nas.lab.home.arpa.", AAAA))).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReturnCode(dns.RcodeSuccess),
						HaveNoAnswer(),
						WithTransform(ToAuthority, HaveExactElements(beSOAOf("nas.lab.home.arpa."))),
					))

					Expect(sut.Resolve(ctx, newRequest("rewritten-alias.example.", AAAA))).Should(SatisfyAll(
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReturnCode(dns.RcodeSuccess),
						WithTransform(ToAnswer, HaveExactElements(
							BeDNSRecord("rewritten-alias.example.", CNAME, "nas.lab.home.arpa."),
						)),
						WithTransform(ToAuthority, HaveExactElements(beSOAOf("nas.lab.home.arpa."))),
					))

					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
		})
		When("an alias points at a name the mapping holds and fallbackUpstream is set", func() {
			BeforeEach(func() {
				cfg.FallbackUpstream = true
				cfg.Rewrite = map[string]string{"lab.home.arpa": "internal.example"}
				cfg.Mapping["host.example"] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.5")}}
				cfg.Mapping["www.example"] = []dns.RR{&dns.CNAME{Target: "host.example."}}
				cfg.Mapping["nas.internal.example"] = []dns.RR{&dns.A{A: net.ParseIP("10.0.0.6")}}
				cfg.Mapping["rewritten-alias.example"] = []dns.RR{&dns.CNAME{Target: "nas.lab.home.arpa."}}
			})

			It("ends in the mapping's answer for a target that no rewrite changed", func() {
				Expect(sut.Resolve(ctx, newRequest("www.example.", AAAA))).Should(SatisfyAll(
					HaveResponseType(ResponseTypeCUSTOMDNS),
					HaveReturnCode(dns.RcodeSuccess),
					WithTransform(ToAnswer, HaveExactElements(BeDNSRecord("www.example.", CNAME, "host.example."))),
				))

				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})

			It("asks the next resolver for a target that a rewrite changed, as for a query for it", func() {
				var seen *string

				m, seen = newRecordingResolver(AAAA, "2001:db8::6")
				sut.Next(m)

				Expect(sut.Resolve(ctx, newRequest("rewritten-alias.example.", AAAA))).Should(
					WithTransform(ToAnswer, HaveExactElements(
						BeDNSRecord("rewritten-alias.example.", CNAME, "nas.lab.home.arpa."),
						BeDNSRecord("nas.lab.home.arpa.", AAAA, "2001:db8::6"),
					)))
				Expect(*seen).Should(Equal("nas.lab.home.arpa."))
			})
		})
		When("an alias loops through a rewrite", func() {
			BeforeEach(func() {
				cfg.Mapping["start.example"] = []dns.RR{&dns.CNAME{Target: "loop.lab.home.arpa."}}
				cfg.Mapping["loop.internal.example"] = []dns.RR{&dns.CNAME{Target: "start.example."}}
				cfg.Rewrite = map[string]string{"lab.home.arpa": "internal.example"}
			})

			It("ends in an error", func() {
				_, err := sut.Resolve(ctx, newRequest("start.example.", A))
				Expect(err).Should(MatchError(ContainSubstring("CNAME loop")))
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})

			When("fallbackUpstream is set", func() {
				BeforeEach(func() {
					cfg.FallbackUpstream = true
				})

				It("asks the next resolver for the client's query only", func() {
					var seen *string

					m, seen = newRecordingResolver(A, "192.192.192.192")
					sut.Next(m)

					Expect(sut.Resolve(ctx, newRequest("start.example.", A))).
						Should(BeDNSRecord("start.example.", A, "192.192.192.192"))
					Expect(*seen).Should(Equal("start.example."))
					Expect(m.Calls).Should(HaveLen(1))
				})
			})
		})
		When("Reverse DNS request uses a different case", func() {
			It("should resolve the defined domain name", func() {
				By("ipv4", func() {
					Expect(sut.Resolve(ctx, newRequest("123.143.168.192.IN-ADDR.ARPA.", PTR))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
									ContainElements(
										BeDNSRecord("123.143.168.192.IN-ADDR.ARPA.", PTR, "custom.domain."),
										BeDNSRecord("123.143.168.192.IN-ADDR.ARPA.", PTR, "multiple.ips.")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})

				By("ipv6", func() {
					Expect(sut.Resolve(ctx, newRequest("4.3.3.7.0.7.3.0.E.2.A.8.0.0.0.0.0.0.0.0.3.A.5.8.8.B.D.0.1.0.0.2.IP6.ARPA.",
						PTR))).
						Should(
							SatisfyAll(
								WithTransform(ToAnswer, SatisfyAll(
									HaveLen(2),
									ContainElements(
										BeDNSRecord("4.3.3.7.0.7.3.0.E.2.A.8.0.0.0.0.0.0.0.0.3.A.5.8.8.B.D.0.1.0.0.2.IP6.ARPA.",
											PTR, "ip6.domain."),
										BeDNSRecord("4.3.3.7.0.7.3.0.E.2.A.8.0.0.0.0.0.0.0.0.3.A.5.8.8.B.D.0.1.0.0.2.IP6.ARPA.",
											PTR, "multiple.ips.")),
								)),
								HaveResponseType(ResponseTypeCUSTOMDNS),
								HaveReason("CUSTOM DNS"),
								HaveReturnCode(dns.RcodeSuccess),
							))

					// will not delegate to next resolver
					m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
				})
			})
		})
		When("Domain mapping is defined", func() {
			It("subdomain must also match", func() {
				Expect(sut.Resolve(ctx, newRequest("ABC.CUSTOM.DOMAIN.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("ABC.CUSTOM.DOMAIN.", A, "192.168.143.123"),
							HaveTTL(BeNumerically("==", TTL)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))
				// will not delegate to next resolver
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})
		})
	})

	Describe("Wildcards", func() {
		var clientIP net.IP

		resolve := func(name string, qType dns.Type) *Response {
			resp, err := sut.Resolve(ctx, newRequestWithClient(name, qType, clientIP.String()))
			Expect(err).Should(Succeed())

			return resp
		}

		expectCustom := func(name, address string) {
			GinkgoHelper()
			Expect(resolve(name, A)).Should(SatisfyAll(
				BeDNSRecord(name, A, address),
				HaveResponseType(ResponseTypeCUSTOMDNS),
			))
		}

		expectNextResolver := func(name string, qType dns.Type) {
			GinkgoHelper()

			calls := len(m.Calls)
			Expect(resolve(name, qType)).Should(HaveNoAnswer())
			Expect(m.Calls).Should(HaveLen(calls + 1))
		}

		BeforeEach(func() {
			clientIP = net.ParseIP("192.168.178.20")
			cfg.Zone = config.ZoneFileDNS{}
			cfg.Mapping = config.CustomDNSMapping{
				"*.Wild.lan":    {&dns.A{A: net.ParseIP("10.0.0.1")}},
				"host.wild.lan": {&dns.A{A: net.ParseIP("10.0.0.2")}},
				"both.lan":      {&dns.A{A: net.ParseIP("10.0.0.3")}},
				"*.both.lan":    {&dns.A{A: net.ParseIP("10.0.0.4")}},
			}
		})

		It("should resolve subdomains of any depth, but not the domain itself", func() {
			expectCustom("www.wild.lan.", "10.0.0.1")
			expectCustom("a.b.WILD.lan.", "10.0.0.1")
			expectNextResolver("wild.lan.", A)
			expectNextResolver("notwild.lan.", A)
			expectNextResolver("lan.", A)
		})

		It("should not take an escaped dot for the end of a label", func() {
			expectNextResolver(`www\.wild.lan.`, A)
			expectCustom(`a.www\.x.wild.lan.`, "10.0.0.1")
			expectNextResolver(`sub\.both.lan.`, A)
		})

		It("should prefer a more specific name", func() {
			expectCustom("host.wild.lan.", "10.0.0.2")
			expectCustom("sub.host.wild.lan.", "10.0.0.2")
		})

		It("should use the wildcard for subdomains only if the domain is mapped too", func() {
			expectCustom("both.lan.", "10.0.0.3")
			expectCustom("www.both.lan.", "10.0.0.4")
		})

		It("should filter unmapped types of subdomains only", func() {
			Expect(resolve("www.wild.lan.", AAAA)).Should(SatisfyAll(
				HaveNoAnswer(),
				HaveResponseType(ResponseTypeCUSTOMDNS),
			))
			m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			expectNextResolver("wild.lan.", AAAA)
		})

		It("should have no reverse DNS records", func() {
			expectNextResolver("1.0.0.10.in-addr.arpa.", PTR)
			Expect(sut.LookupReverse(net.ParseIP("10.0.0.1"))).Should(BeEmpty())
			Expect(sut.LookupReverse(net.ParseIP("10.0.0.2"))).Should(ConsistOf("host.wild.lan"))
		})

		When("a domain above the wildcard is mapped", func() {
			BeforeEach(func() {
				cfg.Mapping["lan"] = config.CustomDNSEntries{&dns.A{A: net.ParseIP("10.0.0.5")}}
			})

			It("should resolve the domain of the wildcard as a subdomain of it", func() {
				expectCustom("wild.lan.", "10.0.0.5")
				expectCustom("www.wild.lan.", "10.0.0.1")
			})
		})

		When("a rewrite leads to the wildcard", func() {
			BeforeEach(func() {
				cfg.Rewrite = map[string]string{"wild.home": "wild.lan"}
			})

			It("should resolve subdomains with the original name", func() {
				expectCustom("www.wild.home.", "10.0.0.1")
				expectNextResolver("wild.home.", A)
			})
		})

		When("the zone has a wildcard", func() {
			BeforeEach(func() {
				var zone config.ZoneFileDNS
				Expect(zone.UnmarshalYAML(func(v any) error {
					*(v.(*string)) = "$ORIGIN zone.lan.\nsrv 300 A 10.0.0.6\n* 300 CNAME srv\n"

					return nil
				})).Should(Succeed())

				cfg.Zone = zone
			})

			It("should resolve subdomains", func() {
				resp := resolve("www.zone.lan.", A)
				Expect(resp.Res.Answer).Should(HaveLen(2))
				Expect(resp.Res.Answer[0]).Should(BeDNSRecord("www.zone.lan.", CNAME, "srv.zone.lan."))
				Expect(resp.Res.Answer[1]).Should(BeDNSRecord("srv.zone.lan.", A, "10.0.0.6"))
				expectNextResolver("zone.lan.", A)
			})
		})

		When("the client has its own mapping", func() {
			BeforeEach(func() {
				cfg.ClientMapping = config.CustomDNSClientMapping{
					"192.168.178.20": {
						"*.wild.lan": {&dns.A{A: net.ParseIP("10.0.1.1")}},
						"both.lan":   {&dns.A{A: net.ParseIP("10.0.1.3")}},
					},
				}
			})

			It("should replace the same wildcard and leave more specific names", func() {
				expectCustom("www.wild.lan.", "10.0.1.1")
				expectCustom("host.wild.lan.", "10.0.0.2")
				expectCustom("both.lan.", "10.0.1.3")
				expectCustom("www.both.lan.", "10.0.0.4")
				expectNextResolver("wild.lan.", A)
				expectNextResolver("1.1.0.10.in-addr.arpa.", PTR)
			})

			It("should not apply to other clients", func() {
				clientIP = net.ParseIP("192.168.178.21")

				expectCustom("www.wild.lan.", "10.0.0.1")
			})
		})
	})

	Describe("LookupReverse", func() {
		It("returns the mapped domain names for a known IPv4 address", func() {
			Expect(sut.LookupReverse(net.ParseIP("192.168.143.123"))).
				Should(ConsistOf("custom.domain", "multiple.ips"))
		})

		It("returns the mapped domain names for a known IPv6 address", func() {
			Expect(sut.LookupReverse(net.ParseIP("2001:0db8:85a3:0000:0000:8a2e:0370:7334"))).
				Should(ConsistOf("ip6.domain", "multiple.ips"))
		})

		It("returns nil for an unknown IP", func() {
			Expect(sut.LookupReverse(net.ParseIP("8.8.8.8"))).Should(BeNil())
		})
	})

	Describe("Delegating to next resolver", func() {
		When("no mapping for domain exist", func() {
			It("should delegate to next resolver", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))

				// delegate was executed
				m.AssertExpectations(GinkgoT())
			})
		})
	})

	Describe("Domain rewriting", func() {
		BeforeEach(func() {
			cfg.Rewrite = map[string]string{
				"source.test": "custom.domain",
				"ip6.test":    "ip6.domain",
			}
			// Recreate resolver with rewrite configuration
			sut = NewCustomDNSResolver(cfg)
			m = &mockResolver{}
			m.On("Resolve", mock.Anything).Return(&Response{Res: new(dns.Msg)}, nil)
			sut.Next(m)
		})

		When("the mapping has no answer of the requested type and fallbackUpstream is set", func() {
			BeforeEach(func() {
				cfg.FallbackUpstream = true
			})

			It("should ask the next resolver with the original name", func() {
				var seen *string

				m, seen = newRecordingResolver(AAAA, "2001:db8::1")
				sut.Next(m)

				// custom.domain has an A record only, so the AAAA query ends up
				// as an empty CUSTOM DNS answer
				Expect(sut.Resolve(ctx, newRequest("www.source.test.", AAAA))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))

				Expect(*seen).Should(Equal("www.source.test."))
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(BeTrue())
			})
		})

		When("the rewritten domain is not in the mapping", func() {
			BeforeEach(func() {
				cfg.Rewrite["nomatch.test"] = "nomatch.example"
			})

			It("should ask the next resolver with the original name", func() {
				var seen *string

				m, seen = newRecordingResolver(A, "192.192.192.192")
				sut.Next(m)

				Expect(sut.Resolve(ctx, newRequest("www.nomatch.test.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.nomatch.test.", A, "192.192.192.192"),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))

				Expect(*seen).Should(Equal("www.nomatch.test."))
				Expect(m.Calls).Should(HaveLen(1))
			})
		})

		When("the mapping has no answer of the requested type and filterUnmappedTypes is false", func() {
			BeforeEach(func() {
				cfg.FilterUnmappedTypes = false
			})

			It("should ask the next resolver with the original name", func() {
				var seen *string

				m, seen = newRecordingResolver(AAAA, "2001:db8::1")
				sut.Next(m)

				// custom.domain has an A record only, so the AAAA query is unmapped
				Expect(sut.Resolve(ctx, newRequest("www.source.test.", AAAA))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))

				Expect(*seen).Should(Equal("www.source.test."))
				Expect(m.Calls).Should(HaveLen(1))
			})
		})

		When("the mapping itself fails and fallbackUpstream is set", func() {
			BeforeEach(func() {
				cfg.FallbackUpstream = true
				cfg.Rewrite["loop.test"] = "cname.recursive"
			})

			It("should ask the next resolver with the original name", func() {
				var seen *string

				m, seen = newRecordingResolver(A, "192.192.192.192")
				sut.Next(m)

				// the rewrite target is a self-referential CNAME: processRequest errors
				Expect(sut.Resolve(ctx, newRequest("www.loop.test.", A))).
					Should(HaveResponseType(ResponseTypeRESOLVED))

				Expect(*seen).Should(Equal("www.loop.test."))
			})
		})

		When("a mapped CNAME is followed for a rewritten name and fallbackUpstream is set", func() {
			var asked []string

			// answerTarget makes the next resolver answer the query for the target of the CNAME,
			// example.com, with rcode, and every other query with NOERROR
			answerTarget := func(rcode int) {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything)
				m.ResolveFn = func(_ context.Context, req *Request) (*Response, error) {
					asked = append(asked, req.Req.Question[0].Name)

					res := new(dns.Msg).SetReply(req.Req)
					if req.Req.Question[0].Name == "example.com." {
						res.Rcode = rcode
					}

					return &Response{Res: res, RType: ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
				}
				sut.Next(m)
			}

			BeforeEach(func() {
				asked = nil
				cfg.FallbackUpstream = true
				cfg.Rewrite["alias.test"] = "cname.example"
			})

			DescribeTable("should ask the next resolver with the original name when the target ends in a failure",
				func(rcode int) {
					answerTarget(rcode)

					Expect(sut.Resolve(ctx, newRequest("www.alias.test.", A))).
						Should(SatisfyAll(HaveResponseType(ResponseTypeRESOLVED), HaveReturnCode(dns.RcodeSuccess)))

					Expect(asked).Should(Equal([]string{"example.com.", "www.alias.test."}))
				},
				Entry("SERVFAIL", dns.RcodeServerFailure),
				Entry("REFUSED", dns.RcodeRefused),
			)

			It("should answer NXDOMAIN under the original name, and not ask again, when the target does not exist", func() {
				answerTarget(dns.RcodeNameError)

				resp, err := sut.Resolve(ctx, newRequest("www.alias.test.", A))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(HaveResponseType(ResponseTypeCUSTOMDNS), HaveReturnCode(dns.RcodeNameError)))
				Expect(resp.Res.Question[0].Name).Should(Equal("www.alias.test."))
				Expect(resp.Res.Answer).Should(HaveExactElements(BeDNSRecord("www.alias.test.", CNAME, "example.com.")))

				Expect(asked).Should(Equal([]string{"example.com."}))
			})
		})

		When("request matches rewrite rule", func() {
			It("should rewrite subdomain and resolve from mapping", func() {
				// Request for www.source.test should be rewritten to www.custom.domain
				// and resolved from the mapping (custom.domain matches)
				Expect(sut.Resolve(ctx, newRequest("www.source.test.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.source.test.", A, "192.168.143.123"),
							HaveTTL(BeNumerically("==", TTL)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))

				// will not delegate to next resolver
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})

			It("should rewrite nested subdomain and resolve from mapping", func() {
				// Nested subdomain should also be rewritten
				Expect(sut.Resolve(ctx, newRequest("api.www.source.test.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("api.www.source.test.", A, "192.168.143.123"),
							HaveTTL(BeNumerically("==", TTL)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))

				// will not delegate to next resolver
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})

			It("should rewrite to IPv6 mapping", func() {
				Expect(sut.Resolve(ctx, newRequest("www.ip6.test.", AAAA))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.ip6.test.", AAAA, "2001:db8:85a3::8a2e:370:7334"),
							HaveTTL(BeNumerically("==", TTL)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))

				// will not delegate to next resolver
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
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

		When("request does not match rewrite rule", func() {
			It("should not rewrite and handle normally", func() {
				Expect(sut.Resolve(ctx, newRequest("custom.domain.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("custom.domain.", A, "192.168.143.123"),
							HaveTTL(BeNumerically("==", TTL)),
							HaveResponseType(ResponseTypeCUSTOMDNS),
							HaveReason("CUSTOM DNS"),
							HaveReturnCode(dns.RcodeSuccess),
						))

				// will not delegate to next resolver
				m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
			})
		})
	})
})
