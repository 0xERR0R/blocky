package e2e

import (
	"context"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	"github.com/testcontainers/testcontainers-go"
)

var _ = Describe("Special Use Domain Names (SUDN)", func() {
	var (
		e2eNet *testcontainers.DockerNetwork
		blocky testcontainers.Container
		err    error
	)

	BeforeEach(func(ctx context.Context) {
		e2eNet = getRandomNetwork(ctx)

		_, err = createDNSMokkaContainer(ctx, "moka", e2eNet,
			`A something.localhost/NOERROR("A 1.2.3.4 300")`,
			`A something.invalid/NOERROR("A 1.2.3.4 300")`,
			`A mydevice.local/NOERROR("A 1.2.3.4 300")`,
			`A myhost.lan/NOERROR("A 1.2.3.4 300")`,
			`A myhost.internal/NOERROR("A 1.2.3.4 300")`,
			`A myhost.home/NOERROR("A 1.2.3.4 300")`,
			`A myhost.corp/NOERROR("A 1.2.3.4 300")`,
			`A google.com/NOERROR("A 8.8.8.8 300")`,
			`PTR 1.0.64.100.in-addr.arpa/NOERROR("PTR shared.example. 300")`,
			`PTR 1.0.128.100.in-addr.arpa/NOERROR("PTR public.example. 300")`,
			`PTR 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.d.f.ip6.arpa/NOERROR("PTR ula.example. 300")`,
			`PTR 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.c.f.ip6.arpa/NOERROR("PTR nonlocal.example. 300")`,
			`PTR 1.0.0.127.in-addr.arpa/NOERROR("PTR upstream.example. 300")`,
			`PTR _matter._tcp.default.service.arpa/NOERROR("PTR device._matter._tcp.default.service.arpa. 300")`,
			`AAAA host.default.service.arpa/NOERROR("AAAA fd00::1 300")`,
			`DS service.arpa/NOERROR("DS 12345 8 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF 300")`,
			`DS 64.100.in-addr.arpa/NOERROR("DS 11111 8 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF 300")`,
			`DS default.service.arpa/NOERROR("DS 54321 8 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF 300")`,
		)
		Expect(err).Should(Succeed())
	})

	Describe("RFC 6761 reserved domains", func() {
		When("SUDN is enabled (default)", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					`))
				Expect(err).Should(Succeed())
			})

			It("should handle .localhost locally and return loopback", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("something.localhost.", A)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("something.localhost.", A, "127.0.0.1"))
			})

			It("should answer PTR for the loopback address locally with localhost", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("1.0.0.127.in-addr.arpa.", PTR)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("1.0.0.127.in-addr.arpa.", PTR, "localhost."))
			})

			It("should return NXDOMAIN for .invalid", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("something.invalid.", A)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
			})

			It("should handle PTR for private ranges locally", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("1.0.168.192.in-addr.arpa.", dns.Type(dns.TypePTR))
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).ShouldNot(Equal(dns.RcodeServerFailure))
			})
		})
	})

	Describe("RFC 6598 Shared Address Space", func() {
		When("SUDN is enabled (default)", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					`))
				Expect(err).Should(Succeed())
			})

			It("should return NXDOMAIN for PTR (not forward to upstream)", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("1.0.64.100.in-addr.arpa.", PTR)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
				Expect(resp.Answer).Should(BeEmpty())
				Expect(resp.Ns).Should(ConsistOf(beZoneSOA("64.100.in-addr.arpa.")))
			})

			It("should answer DS queries for the zone apex locally", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("64.100.in-addr.arpa.", DS)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeSuccess))
				Expect(resp.Answer).Should(BeEmpty())
				Expect(resp.Ns).Should(BeEmpty())
			})

			It("should forward PTR outside of the range to upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("1.0.128.100.in-addr.arpa.", PTR)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("1.0.128.100.in-addr.arpa.", PTR, "public.example."))
			})
		})
	})

	Describe("A zone mapped with conditional below a locally-served zone", func() {
		BeforeEach(func(ctx context.Context) {
			blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
				upstreams:
				  groups:
				    default:
				      - moka
				conditional:
				  mapping:
				    0.0.64.100.in-addr.arpa: moka
				`))
			Expect(err).Should(Succeed())
		})

		It("should answer NODATA, not NXDOMAIN, for the names above it", func(ctx context.Context) {
			msg := util.NewMsgWithQuestion("0.64.100.in-addr.arpa.", PTR)
			resp, err := doDNSRequest(ctx, blocky, msg)
			Expect(err).Should(Succeed())
			Expect(resp.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(resp.Answer).Should(BeEmpty())
			Expect(resp.Ns).Should(ConsistOf(beZoneSOA("64.100.in-addr.arpa.")))

			msg = util.NewMsgWithQuestion("1.64.100.in-addr.arpa.", PTR)
			resp, err = doDNSRequest(ctx, blocky, msg)
			Expect(err).Should(Succeed())
			Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
		})
	})

	Describe("RFC 9665 service.arpa", func() {
		When("SUDN is enabled (default)", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					`))
				Expect(err).Should(Succeed())
			})

			It("should return NXDOMAIN for DNS-SD queries (not forward to upstream)", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("_matter._tcp.default.service.arpa.", PTR)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
				Expect(resp.Answer).Should(BeEmpty())

				msg = util.NewMsgWithQuestion("host.default.service.arpa.", AAAA)
				resp, err = doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
				Expect(resp.Answer).Should(BeEmpty())
			})

			It("should forward DS queries for the zone apex to upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("service.arpa.", DS)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeSuccess))
				Expect(resp.Answer).Should(ContainElement(
					WithTransform(func(rr dns.RR) uint16 {
						if ds, ok := rr.(*dns.DS); ok {
							return ds.KeyTag
						}

						return 0
					}, Equal(uint16(12345)))))
			})

			It("should answer DS queries below the zone apex locally", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("default.service.arpa.", DS)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
				Expect(resp.Answer).Should(BeEmpty())
			})
		})

		When("custom DNS has a name in the zone", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					customDNS:
					  filterUnmappedTypes: false
					  mapping:
					    nas.service.arpa: 192.168.178.5
					`))
				Expect(err).Should(Succeed())
			})

			It("should answer NODATA, not NXDOMAIN, for its other types, its reverse name and the names above that", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("nas.service.arpa.", AAAA)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeSuccess))
				Expect(resp.Answer).Should(BeEmpty())
				Expect(resp.Ns).Should(ConsistOf(beZoneSOA("service.arpa.")))

				msg = util.NewMsgWithQuestion("5.178.168.192.in-addr.arpa.", dns.Type(dns.TypeSOA))
				resp, err = doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeSuccess))
				Expect(resp.Answer).Should(BeEmpty())
				Expect(resp.Ns).Should(ConsistOf(beZoneSOA("168.192.in-addr.arpa.")))

				msg = util.NewMsgWithQuestion("178.168.192.in-addr.arpa.", PTR)
				resp, err = doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeSuccess))
				Expect(resp.Answer).Should(BeEmpty())
				Expect(resp.Ns).Should(ConsistOf(beZoneSOA("168.192.in-addr.arpa.")))
			})
		})

		When("the zone is mapped to a local server with conditional", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					conditional:
					  mapping:
					    service.arpa: moka
					`))
				Expect(err).Should(Succeed())
			})

			It("should forward DNS-SD queries to the mapped server", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("_matter._tcp.default.service.arpa.", PTR)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("_matter._tcp.default.service.arpa.", PTR,
						"device._matter._tcp.default.service.arpa."))
			})
		})
	})

	Describe("RFC 6303 locally assigned unique local addresses", func() {
		When("SUDN is enabled (default)", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					`))
				Expect(err).Should(Succeed())
			})

			It("should return NXDOMAIN for PTR (not forward to upstream)", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.d.f.ip6.arpa.", PTR)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
				Expect(resp.Answer).Should(BeEmpty())
			})

			It("should forward PTR of a non-locally assigned address to upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.c.f.ip6.arpa.", PTR)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.a.9.8.7.6.5.4.3.2.1.c.f.ip6.arpa.", PTR,
						"nonlocal.example."))
			})
		})
	})

	Describe("RFC 6762 mDNS", func() {
		When("SUDN is enabled (default)", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					`))
				Expect(err).Should(Succeed())
			})

			It("should block .local domains (not forward to upstream)", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("mydevice.local.", A)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Answer).ShouldNot(ContainElement(BeDNSRecord("mydevice.local.", A, "1.2.3.4")))
			})
		})
	})

	Describe("RFC 6762 Appendix G TLDs", func() {
		When("rfc6762-appendixG is enabled (default)", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					`))
				Expect(err).Should(Succeed())
			})

			It("should block .lan domains", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("myhost.lan.", A)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
			})

			It("should block .internal domains", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("myhost.internal.", A)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
			})

			It("should block .home domains", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("myhost.home.", A)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
			})

			It("should block .corp domains", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("myhost.corp.", A)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
			})

			It("should still resolve normal domains via upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("google.com.", A)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("google.com.", A, "8.8.8.8"))
			})
		})
	})

	Describe("SUDN disabled", func() {
		When("SUDN is completely disabled", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					specialUseDomains:
					  enable: false
					`))
				Expect(err).Should(Succeed())
			})

			It("should forward .invalid to upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("something.invalid.", A)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("something.invalid.", A, "1.2.3.4"))
			})

			It("should forward .lan to upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("myhost.lan.", A)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("myhost.lan.", A, "1.2.3.4"))
			})
		})
	})

	Describe("Partial config", func() {
		When("base SUDN enabled but Appendix G disabled", func() {
			BeforeEach(func(ctx context.Context) {
				blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
					upstreams:
					  groups:
					    default:
					      - moka
					specialUseDomains:
					  rfc6762-appendixG: false
					`))
				Expect(err).Should(Succeed())
			})

			It("should still handle RFC 6761 domains locally", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("something.invalid.", A)
				resp, err := doDNSRequest(ctx, blocky, msg)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeNameError))
			})

			It("should forward Appendix G TLDs to upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("myhost.lan.", A)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("myhost.lan.", A, "1.2.3.4"))
			})

			It("should forward .home to upstream", func(ctx context.Context) {
				msg := util.NewMsgWithQuestion("myhost.home.", A)
				Expect(doDNSRequest(ctx, blocky, msg)).
					Should(BeDNSRecord("myhost.home.", A, "1.2.3.4"))
			})
		})
	})
})

// beZoneSOA matches the SOA record blocky synthesizes for a locally-served zone.
func beZoneSOA(zone string) types.GomegaMatcher {
	return SatisfyAll(
		BeAssignableToTypeOf(&dns.SOA{}),
		WithTransform(func(rr dns.RR) string { return rr.Header().Name }, Equal(zone)),
		WithTransform(func(rr dns.RR) uint32 { return rr.Header().Ttl }, BeNumerically(">", 0)),
	)
}
