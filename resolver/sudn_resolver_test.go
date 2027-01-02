package resolver

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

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
			entry(dns.Type(dns.TypeANY), "1.0.0.127.in-addr.arpa.", dns.RcodeSuccess,
				BeDNSRecord("1.0.0.127.in-addr.arpa.", PTR, "localhost.")),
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

		DescribeTable("locally-served zones: NXDOMAIN below the apex, with the zone's SOA",
			func(qType dns.Type, qName, zone string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReturnCode(dns.RcodeNameError),
					HaveNoAnswer(),
					HaveSOARecord(sudnNegativeTTL, sudnNegativeTTL),
					haveSOAOwners(zone),
				))
			},
			Entry("PTR for 10.0.0.1", PTR, "1.0.0.10.in-addr.arpa.", "10.in-addr.arpa."),
			Entry("PTR for 172.31.255.254", PTR, "254.255.31.172.in-addr.arpa.", "31.172.in-addr.arpa."),
			Entry("PTR for 192.168.1.1", PTR, "1.1.168.192.in-addr.arpa.", "168.192.in-addr.arpa."),
			Entry("PTR for 100.64.0.1", PTR, "1.0.64.100.in-addr.arpa.", "64.100.in-addr.arpa."),
			Entry("PTR for 169.254.0.1", PTR, "1.0.254.169.in-addr.arpa.", "254.169.in-addr.arpa."),
			Entry("PTR for fe80::1", PTR,
				"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.", "8.e.f.ip6.arpa."),
			Entry("PTR for fd12:3456:789a:1::1", PTR,
				"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.d.f.ip6.arpa.", "d.f.ip6.arpa."),
			Entry("PTR for 192.0.2.1", PTR, "1.2.0.192.in-addr.arpa.", "2.0.192.in-addr.arpa."),
			Entry("PTR for 0.0.0.1", PTR, "1.0.0.0.in-addr.arpa.", "0.in-addr.arpa."),
			Entry("PTR for 127.0.0.2", PTR, "2.0.0.127.in-addr.arpa.", "127.in-addr.arpa."),
			Entry("PTR for 127.1.0.1", PTR, "1.0.1.127.in-addr.arpa.", "127.in-addr.arpa."),
			Entry("A below the reverse name of ::1", A, "x."+loopbackV6ReverseName, loopbackV6ReverseName),
			Entry("DS below the apex of 10.in-addr.arpa.", DS, "0.10.in-addr.arpa.", "10.in-addr.arpa."),
			Entry("A under home.arpa.", A, "something.home.arpa.", "home.arpa."),
			Entry("PTR under service.arpa. in mixed case", PTR,
				"_Matter._TCP.Default.Service.Arpa.", "service.arpa."),
		)

		DescribeTable("locally-served zones: NODATA at the apex, with the zone's SOA",
			func(qType dns.Type, qName, zone string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReason("Special-Use Domain Name"),
					HaveReturnCode(dns.RcodeSuccess),
					HaveNoAnswer(),
					HaveSOARecord(sudnNegativeTTL, sudnNegativeTTL),
					haveSOAOwners(zone),
				))
			},
			Entry("A for home.arpa.", A, "home.arpa.", "home.arpa."),
			Entry("NS for service.arpa.", dns.Type(dns.TypeNS), "service.arpa.", "service.arpa."),
			Entry("PTR for 10.in-addr.arpa.", PTR, "10.in-addr.arpa.", "10.in-addr.arpa."),
			Entry("PTR for 64.100.in-addr.arpa.", PTR, "64.100.in-addr.arpa.", "64.100.in-addr.arpa."),
			Entry("PTR for 255.255.255.255", PTR, "255.255.255.255.in-addr.arpa.", "255.255.255.255.in-addr.arpa."),
		)

		DescribeTable("locally-served reverse zones: NODATA without SOA for DS at the apex (no forwarding)",
			func(qName string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, DS))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReturnCode(dns.RcodeSuccess),
					HaveNoAnswer(),
					WithTransform(ToAuthority, BeEmpty()),
				))
			},
			Entry("10.in-addr.arpa.", "10.in-addr.arpa."),
			Entry("168.192.in-addr.arpa. in mixed case", "168.192.In-Addr.Arpa."),
			Entry("8.e.f.ip6.arpa.", "8.e.f.ip6.arpa."),
			Entry("d.f.ip6.arpa.", "d.f.ip6.arpa."),
		)

		DescribeTable("locally-served zones: NODATA with the zone's SOA for a name with local records",
			func(qType dns.Type, qName, zone string) {
				request := newRequest(qName, qType)
				request.HasLocalRecords = true

				resp, err := sut.Resolve(ctx, request)
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReturnCode(dns.RcodeSuccess),
					HaveNoAnswer(),
					HaveSOARecord(sudnNegativeTTL, sudnNegativeTTL),
					haveSOAOwners(zone),
				))
			},
			Entry("AAAA under home.arpa.", AAAA, "nas.home.arpa.", "home.arpa."),
			Entry("SOA for 192.168.1.1", dns.Type(dns.TypeSOA), "1.1.168.192.in-addr.arpa.", "168.192.in-addr.arpa."),
			Entry("A for 10.0.0.1", A, "1.0.0.10.in-addr.arpa.", "10.in-addr.arpa."),
			Entry("A for fd00::5", A,
				"5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.", "d.f.ip6.arpa."),
			Entry("A for 127.0.1.1, a name of the hosts file", A, "1.1.0.127.in-addr.arpa.", "127.in-addr.arpa."),
		)

		DescribeTable("locally-served zones: SOA at the apex",
			func(qType dns.Type, qName, zone string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReturnCode(dns.RcodeSuccess),
					WithTransform(ToAuthority, BeEmpty()),
				))
				Expect(resp.Res.Answer).Should(HaveLen(1))
				Expect(resp.Res.Answer[0]).Should(BeAssignableToTypeOf(&dns.SOA{}))

				soa := resp.Res.Answer[0].(*dns.SOA)
				Expect(soa.Hdr.Name).Should(Equal(qName))
				Expect(soa.Hdr.Ttl).Should(BeEquivalentTo(sudnNegativeTTL))
				Expect(soa.Minttl).Should(BeEquivalentTo(sudnNegativeTTL))
				Expect(strings.EqualFold(soa.Hdr.Name, zone)).Should(BeTrue())
			},
			Entry("service.arpa.", dns.Type(dns.TypeSOA), "service.arpa.", "service.arpa."),
			Entry("168.192.in-addr.arpa. in mixed case", dns.Type(dns.TypeSOA),
				"168.192.In-Addr.Arpa.", "168.192.in-addr.arpa."),
			Entry("ANY for service.arpa.", dns.Type(dns.TypeANY), "service.arpa.", "service.arpa."),
			Entry("127.in-addr.arpa.", dns.Type(dns.TypeSOA), "127.in-addr.arpa.", "127.in-addr.arpa."),
			Entry("the zone of ::1", dns.Type(dns.TypeSOA), loopbackV6ReverseName, loopbackV6ReverseName),
			Entry("ANY for 168.192.in-addr.arpa.", dns.Type(dns.TypeANY), "168.192.in-addr.arpa.", "168.192.in-addr.arpa."),
		)

		It("should not add an SOA to other special-use NXDOMAIN answers", func() {
			resp, err := sut.Resolve(ctx, newRequest("something.test.", A))
			Expect(err).Should(Succeed())
			Expect(resp).Should(SatisfyAll(
				HaveReturnCode(dns.RcodeNameError),
				WithTransform(ToAuthority, BeEmpty()),
			))
		})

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
			func(qType dns.Type, qName, zone string) {
				resp, err := sut.Resolve(ctx, newRequest(qName, qType))
				Expect(err).Should(Succeed())
				Expect(resp).Should(SatisfyAll(
					HaveResponseType(ResponseTypeSPECIAL),
					HaveReason("Special-Use Domain Name"),
					HaveReturnCode(dns.RcodeSuccess),
					HaveNoAnswer(),
					HaveSOARecord(sudnNegativeTTL, sudnNegativeTTL),
					haveSOAOwners(zone),
				))
			},
			Entry("AAAA for 127.0.0.1", AAAA, "1.0.0.127.in-addr.arpa.", "127.in-addr.arpa."),
			Entry("PTR for 0.0.127.in-addr.arpa.", PTR, "0.0.127.in-addr.arpa.", "127.in-addr.arpa."),
			Entry("PTR for 0.127.in-addr.arpa. in upper case", PTR, "0.127.IN-ADDR.ARPA.", "127.in-addr.arpa."),
			Entry("AAAA for ::1", AAAA, loopbackV6ReverseName, loopbackV6ReverseName),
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

		When("a designated resolver is configured", func() {
			const (
				dot = `1 dns.example.com. alpn="dot" port="853" ipv4hint="192.168.178.3" ipv6hint="fd00::3"`
				doh = `1 dns.example.com. alpn="h2,h3" port="443" ipv4hint="192.168.178.3" ipv6hint="fd00::3" ` +
					`dohpath="/dns-query{?dns}"`
			)

			BeforeEach(func() {
				sutConfig.DesignatedResolver = config.DesignatedResolver{
					Name:    "dns.example.com",
					IPs:     []netip.Addr{netip.MustParseAddr("192.168.178.3"), netip.MustParseAddr("fd00::3")},
					DoTPort: 853,
					DoHPort: 443,
					DoHPath: "/dns-query",
					DoHALPN: []string{"h2", "h3"},
				}
			})

			DescribeTable("should announce DoT and DoH",
				func(qName string) {
					resp, err := sut.Resolve(ctx, newRequest(qName, SVCB))
					Expect(err).Should(Succeed())
					Expect(resp).Should(SatisfyAll(
						HaveResponseType(ResponseTypeSPECIAL),
						HaveReturnCode(dns.RcodeSuccess),
						HaveTTL(BeNumerically("==", designatedResolverTTL)),
					))
					Expect(resp.Res.Answer).Should(HaveExactElements(
						BeDNSRecord(qName, SVCB, dot), BeDNSRecord(qName, SVCB, doh)))
					Expect(resp.Res.Extra).Should(HaveExactElements(
						BeDNSRecord("dns.example.com.", A, "192.168.178.3"),
						BeDNSRecord("dns.example.com.", AAAA, "fd00::3"),
					))

					_, err = resp.Res.Pack()
					Expect(err).Should(Succeed())
				},
				Entry("lower case", "_dns.resolver.arpa."),
				Entry("mixed case", "_DNS.Resolver.Arpa."),
			)

			DescribeTable("should answer everything else in the zone with NODATA",
				func(qType dns.Type, qName string) {
					resp, err := sut.Resolve(ctx, newRequest(qName, qType))
					Expect(err).Should(Succeed())
					Expect(resp).Should(SatisfyAll(
						HaveResponseType(ResponseTypeSPECIAL), HaveReturnCode(dns.RcodeSuccess), HaveNoAnswer(),
					))
					Expect(resp.Res.Extra).Should(BeEmpty())
				},
				Entry("A for _dns.resolver.arpa.", A, "_dns.resolver.arpa."),
				Entry("ANY for _dns.resolver.arpa. (RFC 9462 Section 6.4)", dns.Type(dns.TypeANY), "_dns.resolver.arpa."),
				Entry("SVCB for the apex", SVCB, "resolver.arpa."),
				Entry("SVCB for a name below", SVCB, "x._dns.resolver.arpa."),
			)

			When("only DoT without addresses is configured", func() {
				BeforeEach(func() {
					sutConfig.DesignatedResolver = config.DesignatedResolver{Name: "dns.example.com", DoTPort: 853}
				})

				It("should announce DoT without hints", func() {
					resp, err := sut.Resolve(ctx, newRequest("_dns.resolver.arpa.", SVCB))
					Expect(err).Should(Succeed())
					Expect(resp.Res.Answer).Should(HaveExactElements(
						BeDNSRecord("_dns.resolver.arpa.", SVCB, `1 dns.example.com. alpn="dot" port="853"`)))
					Expect(resp.Res.Extra).Should(BeEmpty())
				})
			})
		})
	})
})

var _ = DescribeTable("addArpaAncestors",
	func(name string, expected []string) {
		names := map[string]struct{}{}
		addArpaAncestors(names, name)
		Expect(slices.Collect(maps.Keys(names))).Should(ConsistOf(expected))
	},
	Entry("name in home.arpa", "nas.floor.home.arpa", []string{"floor.home.arpa", "home.arpa"}),
	Entry("reverse name", "5.178.168.192.in-addr.arpa",
		[]string{"178.168.192.in-addr.arpa", "168.192.in-addr.arpa", "192.in-addr.arpa", "in-addr.arpa"}),
	Entry("child of arpa", "home.arpa", []string{}),
	Entry("arpa itself", "arpa", []string{}),
	Entry("name outside arpa", "nas.home.lan", []string{}),
	Entry("name ending in arpa without a dot", "nas.notarpa", []string{}),
	Entry("escaped dot in a label", `nas\.floor.home.arpa`, []string{"home.arpa"}),
	Entry("escaped backslash before a dot", `nas\\.floor.home.arpa`, []string{"floor.home.arpa", "home.arpa"}),
	Entry("escaped dot before arpa", `nas.home\.arpa`, []string{}),
)

// haveSOAOwners matches a response whose authority section holds SOA records
// owned by exactly the given names.
func haveSOAOwners(owners ...string) types.GomegaMatcher {
	return WithTransform(func(resp *Response) []string {
		var names []string

		for _, rr := range resp.Res.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				names = append(names, soa.Hdr.Name)
			}
		}

		return names
	}, ConsistOf(owners))
}
