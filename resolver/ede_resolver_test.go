// Description: Tests for ede_resolver.go
package resolver

import (
	"context"
	"errors"
	"math"
	"strings"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/util"

	. "github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("EdeResolver", func() {
	var (
		sut        *EDEResolver
		sutConfig  config.EDE
		m          *mockResolver
		mockAnswer *dns.Msg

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

		mockAnswer = new(dns.Msg)

		// Reset the mock: it is a closure variable, so a resolver installed by one spec's
		// BeforeEach would otherwise survive into the next and be reused by the guard below,
		// leaking both its response type and its accumulated Calls.
		m = nil
	})

	JustBeforeEach(func() {
		if m == nil {
			m = &mockResolver{}
			m.On("Resolve", mock.Anything).Return(&Response{
				Res:    mockAnswer,
				RType:  ResponseTypeCUSTOMDNS,
				Reason: "Test",
			}, nil)
		}

		sut = NewEDEResolver(sutConfig)
		sut.Next(m)
	})

	When("ede is disabled", func() {
		BeforeEach(func() {
			sutConfig = config.EDE{
				Enable: false,
			}
		})
		It("shouldn't add EDE information", func() {
			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(
					SatisfyAll(
						HaveNoAnswer(),
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReturnCode(dns.RcodeSuccess),
						Not(HaveEdnsOption(dns.EDNS0EDE)),
					))

			// delegated to next resolver
			Expect(m.Calls).Should(HaveLen(1))
		})

		Describe("IsEnabled", func() {
			It("is false", func() {
				Expect(sut.IsEnabled()).Should(BeFalse())
			})
		})
	})

	When("ede is enabled", func() {
		BeforeEach(func() {
			sutConfig = config.EDE{
				Enable: true,
			}
		})

		extractEdeOption := func(res *Response) dns.EDNS0_EDE {
			return *util.GetEdns0Option[*dns.EDNS0_EDE](res.Res)
		}

		It("should add EDE information", func() {
			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(
					SatisfyAll(
						HaveNoAnswer(),
						HaveResponseType(ResponseTypeCUSTOMDNS),
						HaveReturnCode(dns.RcodeSuccess),
						HaveEdnsOption(dns.EDNS0EDE),
						WithTransform(extractEdeOption,
							SatisfyAll(
								HaveField("InfoCode", Equal(dns.ExtendedErrorCodeForgedAnswer)),
								HaveField("ExtraText", Equal("Test")),
							)),
					))
		})

		When("resolver returns a blocked response carrying the matched rule", func() {
			BeforeEach(func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(&Response{
					Res:    mockAnswer,
					RType:  ResponseTypeBLOCKED,
					Reason: "BLOCKED CNAME (ads: *.docler.com)",
				}, nil)
			})

			It("returns the matched rule to the client in the EDE extra text", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveEdnsOption(dns.EDNS0EDE),
							WithTransform(extractEdeOption,
								SatisfyAll(
									HaveField("InfoCode", Equal(dns.ExtendedErrorCodeBlocked)),
									HaveField("ExtraText", Equal("BLOCKED CNAME (ads: *.docler.com)")),
								)),
						))
			})
		})

		When("resolver returns a rebinding-protection response", func() {
			BeforeEach(func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(&Response{
					Res:    mockAnswer,
					RType:  ResponseTypeREBIND,
					Reason: "REBIND (rebinding protection)",
				}, nil)
			})

			It("reports it to the client as blocked, not filtered", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveEdnsOption(dns.EDNS0EDE),
							WithTransform(extractEdeOption,
								HaveField("InfoCode", Equal(dns.ExtendedErrorCodeBlocked)),
							),
						))
			})
		})

		When("resolver returns a DNSSEC validation failure", func() {
			BeforeEach(func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(&Response{
					Res:    mockAnswer,
					RType:  ResponseTypeBOGUS,
					Reason: "DNSSEC validation failed: bogus signatures",
				}, nil)
			})

			// this resolver sits above the DNSSEC resolver and rewrites the EDE option from
			// the response type, so a type that mapped to Blocked would silently replace the
			// Bogus code the DNSSEC resolver set on its SERVFAIL
			It("preserves the bogus code instead of overwriting it with blocked", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveEdnsOption(dns.EDNS0EDE),
							WithTransform(extractEdeOption,
								HaveField("InfoCode", Equal(dns.ExtendedErrorCodeDNSBogus)),
							),
						))
			})
		})

		When("resolver returns a DNSSEC validation failure that says why", func() {
			BeforeEach(func() {
				failed := new(dns.Msg)
				util.SetEdns0Option(failed, &dns.EDNS0_EDE{
					InfoCode: dns.ExtendedErrorCodeNoReachableAuthority, ExtraText: "no reply",
				})

				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(&Response{
					Res:    failed,
					RType:  ResponseTypeBOGUS,
					Reason: "DNSSEC validation failed: no reply",
				}, nil)
			})

			// the DNSSEC resolver sets the extended error of its SERVFAIL from the reason that
			// validation failed for, which the response type does not tell
			It("leaves the extended error of the DNSSEC resolver in place", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveEdnsOption(dns.EDNS0EDE),
							WithTransform(extractEdeOption,
								SatisfyAll(
									HaveField("InfoCode", Equal(dns.ExtendedErrorCodeNoReachableAuthority)),
									HaveField("ExtraText", Equal("no reply")),
								)),
						))
			})
		})

		// The response type tells where an answer came from, not why a query failed
		DescribeTable("gives an upstream's failure reply no extended error from its response type",
			func(rType ResponseType, rcode int, has *dns.EDNS0_EDE) {
				failed := new(dns.Msg)
				failed.Rcode = rcode

				if has != nil {
					util.SetEdns0Option(failed, has)
				}

				next := &mockResolver{}
				next.On("Resolve", mock.Anything).Return(&Response{Res: failed, RType: rType, Reason: rType.String()}, nil)
				sut.Next(next)

				resp, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(Succeed())

				if has == nil {
					Expect(resp).ShouldNot(HaveEdnsOption(dns.EDNS0EDE))
				} else {
					Expect(util.GetEdns0Option[*dns.EDNS0_EDE](resp.Res)).Should(Equal(has))
				}
			},
			Entry("the SERVFAIL of a conditional upstream, which keeps the extended error that it has",
				ResponseTypeCONDITIONAL, dns.RcodeServerFailure, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError}),
			Entry("the SERVFAIL of a conditional upstream that has none",
				ResponseTypeCONDITIONAL, dns.RcodeServerFailure, nil),
			Entry("the REFUSED of a conditional upstream, which keeps the extended error that it has",
				ResponseTypeCONDITIONAL, dns.RcodeRefused, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeProhibited}),
			Entry("the REFUSED of a conditional upstream that has none", ResponseTypeCONDITIONAL, dns.RcodeRefused, nil),
		)

		// A failure reply that is given again from the cache of resolution failures
		DescribeTable("leaves a failure reply from blocky's memory its extended errors, and adds Cached Error to a SERVFAIL",
			func(rcode int, has *dns.EDNS0_EDE, wanted []uint16) {
				failed := new(dns.Msg)
				failed.Rcode = rcode

				if has != nil {
					util.SetEdns0Option(failed, has)
				}

				next := &mockResolver{}
				next.On("Resolve", mock.Anything).
					Return(&Response{Res: failed, RType: ResponseTypeCACHED, Reason: "CACHED FAILURE"}, nil)
				sut.Next(next)

				resp, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(Succeed())

				codes := []uint16{}

				if opt := resp.Res.IsEdns0(); opt != nil {
					for _, option := range opt.Option {
						if ede, ok := option.(*dns.EDNS0_EDE); ok {
							codes = append(codes, ede.InfoCode)
						}
					}
				}

				Expect(codes).Should(Equal(wanted))
			},
			Entry("a SERVFAIL with an extended error, next to it", dns.RcodeServerFailure,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError},
				[]uint16{dns.ExtendedErrorCodeNetworkError, dns.ExtendedErrorCodeCachedError}),
			Entry("a SERVFAIL without one", dns.RcodeServerFailure, nil, []uint16{dns.ExtendedErrorCodeCachedError}),
			Entry("a REFUSED with an extended error, and nothing else", dns.RcodeRefused,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeProhibited}, []uint16{dns.ExtendedErrorCodeProhibited}),
			Entry("a REFUSED without one, and none", dns.RcodeRefused, nil, []uint16{}),
		)

		It("gives the REFUSED of a blocked query the extended error of its type", func() {
			refused := new(dns.Msg)
			refused.Rcode = dns.RcodeRefused

			next := &mockResolver{}
			next.On("Resolve", mock.Anything).Return(&Response{Res: refused, RType: ResponseTypeBLOCKED, Reason: "BLOCKED"}, nil)
			sut.Next(next)

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(WithTransform(extractEdeOption, HaveField("InfoCode", Equal(dns.ExtendedErrorCodeBlocked))))
		})

		It("gives the NXDOMAIN of a conditional upstream, which is an answer, the extended error of its type", func() {
			noSuchName := new(dns.Msg)
			noSuchName.Rcode = dns.RcodeNameError

			next := &mockResolver{}
			next.On("Resolve", mock.Anything).
				Return(&Response{Res: noSuchName, RType: ResponseTypeCONDITIONAL, Reason: "CONDITIONAL"}, nil)
			sut.Next(next)

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(WithTransform(extractEdeOption, HaveField("InfoCode", Equal(dns.ExtendedErrorCodeForgedAnswer))))
		})

		// RFC 8914 section 3: "Senders MAY include more than one EDE option"
		DescribeTable("adds the extended error of the response type beside those that the reply of an upstream came with",
			func(rType ResponseType, rcode int, has ...dns.EDNS0) {
				reply := new(dns.Msg)
				reply.Rcode = rcode
				reply.SetEdns0(4096, false)
				reply.IsEdns0().Option = append([]dns.EDNS0{}, has...)

				next := &mockResolver{}
				next.On("Resolve", mock.Anything).Return(&Response{Res: reply, RType: rType, Reason: "Test"}, nil)
				sut.Next(next)

				resp, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(Succeed())

				own := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeForgedAnswer, ExtraText: "Test"}
				Expect(resp.Res.IsEdns0().Option).Should(Equal(append(append([]dns.EDNS0{}, has...), own)))
			},
			Entry("the answer of a conditional upstream", ResponseTypeCONDITIONAL, dns.RcodeSuccess,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeStaleAnswer, ExtraText: "upstream"}),
			Entry("the NXDOMAIN of a conditional upstream", ResponseTypeCONDITIONAL, dns.RcodeNameError,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeStaleNXDOMAINAnswer, ExtraText: "upstream"}),
			Entry("an answer that came with two", ResponseTypeCONDITIONAL, dns.RcodeSuccess,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeStaleAnswer, ExtraText: "upstream"},
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNoReachableAuthority, ExtraText: "upstream: a text"}),
			Entry("an answer that came with one of the same code", ResponseTypeCONDITIONAL, dns.RcodeSuccess,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeForgedAnswer, ExtraText: "upstream"}),
			Entry("a DNS64 answer, which has those of the A reply", ResponseTypeSYNTHESIZED, dns.RcodeSuccess,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeStaleAnswer, ExtraText: "upstream"}),
			Entry("a reply of customDNS that came with one", ResponseTypeCUSTOMDNS, dns.RcodeSuccess,
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeStaleAnswer, ExtraText: "upstream"}),
		)

		It("gives a SERVFAIL of the DNSSEC resolver that has no extended error DNSSEC Bogus", func() {
			failed := new(dns.Msg)
			failed.Rcode = dns.RcodeServerFailure

			next := &mockResolver{}
			next.On("Resolve", mock.Anything).Return(&Response{Res: failed, RType: ResponseTypeBOGUS}, nil)
			sut.Next(next)

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(WithTransform(extractEdeOption, HaveField("InfoCode", Equal(dns.ExtendedErrorCodeDNSBogus))))
		})

		When("resolver returns a blocked response with an oversized reason", func() {
			longReason := "BLOCKED (ads: /" + strings.Repeat("a", 500) + "/)"

			BeforeEach(func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(&Response{
					Res:    mockAnswer,
					RType:  ResponseTypeBLOCKED,
					Reason: longReason,
				}, nil)
			})

			It("caps the EDE extra text so it can't bloat the OPT record", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveEdnsOption(dns.EDNS0EDE),
							WithTransform(extractEdeOption,
								WithTransform(func(o dns.EDNS0_EDE) int { return len(o.ExtraText) },
									BeNumerically("<=", maxEDETextLength))),
						))
			})
		})

		When("resolver returns other", func() {
			BeforeEach(func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(&Response{
					Res:    mockAnswer,
					RType:  ResponseType(math.MaxInt),
					Reason: "Test",
				}, nil)
			})

			It("shouldn't add EDE information", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveReturnCode(dns.RcodeSuccess),
							Not(HaveEdnsOption(dns.EDNS0EDE)),
						))

				// delegated to next resolver
				Expect(m.Calls).Should(HaveLen(1))
			})
		})

		When("resolver returns an error", func() {
			resolveErr := errors.New("test")

			BeforeEach(func() {
				m = &mockResolver{}
				m.On("Resolve", mock.Anything).Return(nil, resolveErr)
			})

			It("should return it", func() {
				resp, err := sut.Resolve(ctx, newRequest("example.com", A))
				Expect(resp).To(BeNil())
				Expect(err).To(MatchError(ContainSubstring(resolveErr.Error())))
			})
		})

		Describe("LogConfig", func() {
			It("should log something", func() {
				logger, hook := log.NewMockEntry()

				sut.LogConfig(logger)

				Expect(hook.Calls).ShouldNot(BeEmpty())
			})
		})
	})
})

var _ = Describe("The extended DNS errors of an upstream's reply", func() {
	// RFC 8914 section 3: the client takes an option of a reply for one of the resolver that sent
	// it, so an extended error that is passed on says in its text that it is another's
	It("are marked as an upstream's, with the text that they came with", func() {
		nsid := &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6e73"}

		reply := new(dns.Msg)
		reply.SetEdns0(1232, false)
		reply.IsEdns0().Option = []dns.EDNS0{
			&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "no reply from 192.0.2.53"},
			nsid,
			&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNoReachableAuthority},
		}

		Expect(attributed(reply)).Should(BeIdenticalTo(reply))
		Expect(reply.IsEdns0().Option).Should(Equal([]dns.EDNS0{
			&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "upstream: no reply from 192.0.2.53"},
			nsid,
			&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNoReachableAuthority, ExtraText: "upstream"},
		}))
	})

	// RFC 8914 section 3: "implementers and operators creating EDE options SHOULD avoid lengthy
	// EXTRA-TEXT contents"
	It("have a text no longer than that of blocky's own, cut at a character", func() {
		reply := new(dns.Msg)
		reply.SetEdns0(1232, false)
		reply.IsEdns0().Option = []dns.EDNS0{
			&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: strings.Repeat("e", 189) + "é and more"},
		}

		attributed(reply)

		Expect(util.GetEdns0Option[*dns.EDNS0_EDE](reply).ExtraText).Should(Equal("upstream: " + strings.Repeat("e", 189)))
	})

	It("leaves a reply without an OPT record as it is", func() {
		reply := new(dns.Msg)

		Expect(attributed(reply)).Should(BeIdenticalTo(reply))
		Expect(reply.Extra).Should(BeEmpty())
	})
})
