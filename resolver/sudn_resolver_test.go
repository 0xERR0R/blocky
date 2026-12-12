package resolver

import (
	"context"
	"fmt"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("SudnResolver", Label("sudnResolver"), func() {
	var (
		sut       *SpecialUseDomainNamesResolver
		sutConfig config.SUDN
		m         *mockResolver

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		var err error

		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		sutConfig, err = config.WithDefaults[config.SUDN]()
		Expect(err).Should(Succeed())
	})

	JustBeforeEach(func() {
		mockAnswer, err := util.NewMsgWithAnswer("example.com.", 300, A, "123.145.123.145")
		Expect(err).Should(Succeed())

		m = &mockResolver{}
		m.On("Resolve", mock.Anything).Return(&Response{Res: mockAnswer}, nil)

		sut = NewSpecialUseDomainNamesResolver(sutConfig)
		sut.Next(m)
	})

	Describe("handlers", func() {
		It("should have correct response type", func() {
			for domain, handler := range sudnHandlers {
				resp, err := sut.Resolve(ctx, newRequest(domain, A))
				Expect(err).Should(Succeed())

				if handler == nil {
					Expect(resp).ShouldNot(HaveResponseType(ResponseTypeSPECIAL))

					continue
				}

				Expect(resp).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeSPECIAL),
							HaveReason("Special-Use Domain Name"),
						))
			}
		})
	})

	Describe("Resolve", func() {
		//nolint:unparam // linter thinks `qName` is always `A` because of "RFC 6762 Appendix G" table
		entry := func(qType dns.Type, qName string, expectedRCode int, extraMatchers ...any) TableEntry {
			GinkgoHelper()

			var verb string
			switch expectedRCode {
			case dns.RcodeSuccess:
				verb = "resolve"
			case dns.RcodeNameError:
				verb = "block"
			}

			description := fmt.Sprintf("should %s %s IN %s", verb, qName, qType)

			args := make([]any, 0, 3+len(extraMatchers))
			args = append(args, qType, qName, expectedRCode)
			args = append(args, extraMatchers...)

			return Entry(description, args...)
		}

		It("should be true by default", func() {
			Expect(sutConfig.IsEnabled()).Should(BeTrue())
		})

		When("enabled", func() {
			It("should be true", func() {
				sutConfig.Enable = true
				Expect(sutConfig.IsEnabled()).Should(BeTrue())
			})
		})

		When("disabled", func() {
			It("should be false", func() {
				sutConfig.Enable = false
				Expect(sutConfig.IsEnabled()).Should(BeFalse())
			})
		})

		DescribeTable("handled domains",
			func(qType dns.Type, qName string, expectedRCode int, extraMatchers ...types.GomegaMatcher) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReason("Special-Use Domain Name"),
					HaveReturnCode(expectedRCode),
				))

				switch expectedRCode {
				case dns.RcodeSuccess:
					Expect(resp).Should(HaveTTL(BeNumerically("==", 0)))
				case dns.RcodeNameError:
					Expect(resp).Should(HaveNoAnswer())
				}

				Expect(resp).Should(SatisfyAll(extraMatchers...))
			},

			entry(A, "1.0.0.10.in-addr.arpa.", dns.RcodeNameError),
			entry(PTR, "1.0.64.100.in-addr.arpa.", dns.RcodeNameError),
			entry(PTR, "254.255.127.100.in-addr.arpa.", dns.RcodeNameError),
			entry(PTR, "1.0.0.0.in-addr.arpa.", dns.RcodeNameError),
			entry(PTR, "1.2.0.192.in-addr.arpa.", dns.RcodeNameError),
			entry(PTR, "1.100.51.198.in-addr.arpa.", dns.RcodeNameError),
			entry(PTR, "1.113.0.203.in-addr.arpa.", dns.RcodeNameError),
			entry(PTR, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.d.f.ip6.arpa.", dns.RcodeNameError),
			entry(PTR, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", dns.RcodeNameError),
			entry(A, "something.test.", dns.RcodeNameError),
			entry(A, "something.localhost.", dns.RcodeSuccess, BeDNSRecord("something.localhost.", A, loopbackV4.String())),
			entry(AAAA, "thing.localhost.", dns.RcodeSuccess, BeDNSRecord("thing.localhost.", AAAA, loopbackV6.String())),
			entry(HTTPS, "something.localhost.", dns.RcodeNameError),
			entry(PTR, "1.0.0.127.in-addr.arpa.", dns.RcodeSuccess, BeDNSRecord("1.0.0.127.in-addr.arpa.", PTR, "localhost.")),
			entry(PTR, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", dns.RcodeSuccess,
				BeDNSRecord("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", PTR, "localhost.")),
			entry(PTR, "2.0.0.127.in-addr.arpa.", dns.RcodeNameError),
			entry(A, "something.invalid.", dns.RcodeNameError),
			entry(A, "something.local.", dns.RcodeNameError),
			entry(HTTPS, "something.local.", dns.RcodeNameError),
			entry(A, "1.0.254.169.in-addr.arpa.", dns.RcodeNameError),
			entry(A, "something.intranet.", dns.RcodeNameError),
			entry(A, "something.internal.", dns.RcodeNameError),
			entry(A, "something.private.", dns.RcodeNameError),
			entry(A, "something.corp.", dns.RcodeNameError),
			entry(A, "something.home.", dns.RcodeNameError),
			entry(A, "something.lan.", dns.RcodeNameError),
			entry(A, "something.onion.", dns.RcodeNameError),
			entry(A, "something.home.arpa.", dns.RcodeNameError),
			entry(DS, "something.home.arpa.", dns.RcodeNameError),
			entry(PTR, "_matter._tcp.default.service.arpa.", dns.RcodeNameError),
			entry(SRV, "device._matter._tcp.default.service.arpa.", dns.RcodeNameError),
			entry(AAAA, "host.default.service.arpa.", dns.RcodeNameError),
			entry(DS, "default.service.arpa.", dns.RcodeNameError),

			// DNS names are case-insensitive (RFC 4343): mixed-case queries
			// (clients, dns0x20 randomization) must not skip special-use handling
			entry(A, "LOCALHOST.", dns.RcodeSuccess, BeDNSRecord("LOCALHOST.", A, loopbackV4.String())),
			entry(A, "SoMeThInG.TeSt.", dns.RcodeNameError),
			entry(PTR, "1.0.0.127.IN-ADDR.ARPA.", dns.RcodeSuccess, BeDNSRecord("1.0.0.127.IN-ADDR.ARPA.", PTR, "localhost.")),
		)

		When("RFC 6762 Appendix G is disabled", func() {
			BeforeEach(func() {
				sutConfig.RFC6762AppendixG = false
			})

			DescribeTable("",
				func(qType dns.Type, qName string, expectedRCode int) {
					resp, err := sut.Resolve(ctx, newRequest(qName, qType))
					Expect(err).Should(Succeed())
					Expect(resp).Should(HaveReturnCode(expectedRCode))
					Expect(resp).ShouldNot(HaveResponseType(ResponseTypeSPECIAL))
				},

				entry(A, "something.intranet.", dns.RcodeSuccess),
				entry(A, "something.intranet.", dns.RcodeSuccess),
				entry(A, "something.internal.", dns.RcodeSuccess),
				entry(A, "something.private.", dns.RcodeSuccess),
				entry(A, "something.corp.", dns.RcodeSuccess),
				entry(A, "something.home.", dns.RcodeSuccess),
				entry(A, "something.lan.", dns.RcodeSuccess),
			)
		})

		It("should forward example.com", func() {
			Expect(sut.Resolve(ctx, newRequest("example.com", A))).
				Should(
					SatisfyAll(
						BeDNSRecord("example.com.", A, "123.145.123.145"),
						HaveTTL(BeNumerically("==", 300)),
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))
		})

		DescribeTable("locally-served zone apex (NODATA)",
			func(qType dns.Type, qName string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReason("Special-Use Domain Name"),
					HaveReturnCode(dns.RcodeSuccess),
					HaveNoAnswer(),
				))
			},
			Entry("A for home.arpa.", A, "home.arpa."),
			Entry("NS for service.arpa.", dns.Type(dns.TypeNS), "service.arpa."),
			Entry("SOA for service.arpa.", dns.Type(dns.TypeSOA), "service.arpa."),
		)

		DescribeTable("should forward DS queries for the apex of locally-served zones",
			func(qName string) {
				Expect(sut.Resolve(ctx, newRequest(qName, DS))).
					Should(
						SatisfyAll(
							// setup code doesn't care about the question
							BeDNSRecord("example.com.", A, "123.145.123.145"),
							HaveTTL(BeNumerically("==", 300)),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))
			},
			Entry("home.arpa.", "home.arpa."),
			Entry("service.arpa.", "service.arpa."),
			Entry("service.arpa. mixed case", "SeRvIcE.ArPa."),
		)

		It("should forward non special use domains", func() {
			resp, err := sut.Resolve(ctx, newRequest("something.not-special.", AAAA))
			Expect(err).Should(Succeed())
			Expect(resp).ShouldNot(HaveResponseType(ResponseTypeSPECIAL))
		})

		DescribeTable("should forward reverse queries outside of the Shared Address Space",
			func(qName string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, PTR))
				Expect(err).Should(Succeed())
				Expect(resp).ShouldNot(HaveResponseType(ResponseTypeSPECIAL))
			},
			Entry("100.63.255.254", "254.255.63.100.in-addr.arpa."),
			Entry("100.128.0.1", "1.0.128.100.in-addr.arpa."),
		)

		DescribeTable("RFC 6303 reverse zones: the apex is answered locally",
			func(qType dns.Type, qName string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(HaveResponseType(ResponseTypeSPECIAL))
			},
			Entry("PTR for d.f.ip6.arpa.", PTR, "d.f.ip6.arpa."),
			Entry("DS for d.f.ip6.arpa.", DS, "d.f.ip6.arpa."),
			Entry("PTR for 127.in-addr.arpa.", PTR, "127.in-addr.arpa."),
			Entry("PTR for 255.255.255.255", PTR, "255.255.255.255.in-addr.arpa."),
			Entry("PTR for ::", PTR, "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."),
		)

		DescribeTable("should forward reverse queries next to the RFC 6303 reverse zones",
			func(qName string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, PTR))
				Expect(err).Should(Succeed())
				Expect(resp).ShouldNot(HaveResponseType(ResponseTypeSPECIAL))
			},
			Entry("1.0.0.1", "1.0.0.1.in-addr.arpa."),
			Entry("128.0.0.1", "1.0.0.128.in-addr.arpa."),
			Entry("192.0.3.1", "1.3.0.192.in-addr.arpa."),
			Entry("198.51.101.1", "1.101.51.198.in-addr.arpa."),
			Entry("203.0.114.1", "1.114.0.203.in-addr.arpa."),
			Entry("255.255.255.254", "254.255.255.255.in-addr.arpa."),
			Entry("::2", "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."),
			// not locally assigned: RFC 6303 section 5 leaves `c.f.ip6.arpa.` out
			Entry("fc12:3456:789a:1::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.c.f.ip6.arpa."),
			Entry("2001:db9::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.9.b.d.0.1.0.0.2.ip6.arpa."),
		)

		DescribeTable("should answer NODATA for the other types of a loopback reverse name and for the names above it",
			func(qType dns.Type, qName string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReason("Special-Use Domain Name"),
					HaveReturnCode(dns.RcodeSuccess),
					HaveNoAnswer(),
				))
			},
			Entry("AAAA for 127.0.0.1", AAAA, "1.0.0.127.in-addr.arpa."),
			Entry("PTR for 0.0.127.in-addr.arpa.", PTR, "0.0.127.in-addr.arpa."),
		)

		// RFC 9462: Discovery of Designated Resolvers (DDR).
		// Section 4 + 6.1 + 6.4: blocky has no Designated Resolvers to announce
		// and MUST NOT forward queries for `resolver.arpa.` upstream. Reply
		// NODATA (NOERROR + empty Answer) for every QTYPE across the zone.
		DescribeTable("RFC 9462 resolver.arpa zone (NODATA)",
			func(qType dns.Type, qName string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReason("Special-Use Domain Name"),
					HaveReturnCode(dns.RcodeSuccess),
					HaveNoAnswer(),
				))
			},
			Entry("SVCB for _dns.resolver.arpa.", dns.Type(dns.TypeSVCB), "_dns.resolver.arpa."),
			Entry("A for _dns.resolver.arpa.", A, "_dns.resolver.arpa."),
			Entry("AAAA for _dns.resolver.arpa.", AAAA, "_dns.resolver.arpa."),
			Entry("A for the zone apex resolver.arpa.", A, "resolver.arpa."),
			Entry("HTTPS for an arbitrary subdomain", HTTPS, "foo.bar.resolver.arpa."),
			Entry("DS for the zone apex (no forwarding)", DS, "resolver.arpa."),
		)
	})
})
