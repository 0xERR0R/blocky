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
