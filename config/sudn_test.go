package config

import (
	"net/netip"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("SUDNConfig", func() {
	var cfg SUDN

	suiteBeforeEach()

	BeforeEach(func() {
		var err error

		cfg, err = WithDefaults[SUDN]()
		Expect(err).Should(Succeed())
	})

	Describe("IsEnabled", func() {
		It("should be true by default", func() {
			Expect(cfg.IsEnabled()).Should(BeTrue())
		})

		When("enabled", func() {
			It("should be true", func() {
				cfg := SUDN{
					Enable: true,
				}
				Expect(cfg.IsEnabled()).Should(BeTrue())
			})
		})

		When("disabled", func() {
			It("should be false", func() {
				cfg := SUDN{
					Enable: false,
				}
				Expect(cfg.IsEnabled()).Should(BeFalse())
			})
		})
	})

	Describe("LogConfig", func() {
		It("should log configuration", func() {
			cfg.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
			Expect(hook.Messages).Should(ContainElement(ContainSubstring("rfc6762-appendixG = true")))
		})
	})

	Describe("designatedResolver", func() {
		var (
			ports Ports
			http3 HTTP3
		)

		BeforeEach(func() {
			cfg.DesignatedResolver.Name = "dns.example.com"
			ports = Ports{DOHPath: "/dns-query", TLS: ListenConfig{"127.0.0.1:0", ":8853"}, HTTPS: ListenConfig{"[::1]:8443"}}
			http3 = HTTP3{}
		})

		It("should be off by default", func() {
			cfg.DesignatedResolver.Name = ""
			Expect(cfg.validate(logger, &ports, &http3)).Should(Succeed())
			Expect(cfg.DesignatedResolver).Should(BeZero())
		})

		It("should take ports and path from the listeners", func() {
			Expect(cfg.validate(logger, &ports, &http3)).Should(Succeed())
			Expect(cfg.DesignatedResolver).Should(Equal(DesignatedResolver{
				Name: "dns.example.com", DoTPort: 8853, DoHPort: 8443, DoHPath: "/dns-query", DoHALPN: []string{"h2"},
			}))

			cfg.LogConfig(logger)
			Expect(hook.Messages).Should(ContainElement(ContainSubstring("designated resolver = dns.example.com")))
		})

		It("should prefer the configured ports, also without a listener", func() {
			cfg.DesignatedResolver.DoTPort = 853
			cfg.DesignatedResolver.DoHPort = 443
			ports.HTTPS = nil
			http3.Enable = true
			Expect(cfg.validate(logger, &ports, &http3)).Should(Succeed())
			Expect(cfg.DesignatedResolver.DoTPort).Should(BeEquivalentTo(853))
			Expect(cfg.DesignatedResolver.DoHPort).Should(BeEquivalentTo(443))
			Expect(cfg.DesignatedResolver.DoHALPN).Should(Equal([]string{"h2"}))
		})

		It("should announce HTTP/3 only if it is served", func() {
			http3.Enable = true
			Expect(cfg.validate(logger, &ports, &http3)).Should(Succeed())
			Expect(cfg.DesignatedResolver.DoHALPN).Should(Equal([]string{"h2", "h3"}))

			ports.ProxyProtocol = ProxyProtocolListeners{ProxyProtocolTypeHttps}
			Expect(cfg.validate(logger, &ports, &http3)).Should(Succeed())
			Expect(cfg.DesignatedResolver.DoHALPN).Should(Equal([]string{"h2"}))
		})

		It("should fail if there is no encrypted service", func() {
			full, err := WithDefaults[Config]()
			Expect(err).Should(Succeed())

			full.SUDN = cfg
			Expect(full.validate(logger)).Should(MatchError(
				ContainSubstring("specialUseDomains.designatedResolver: nothing to announce")))
		})

		It("should warn if special use domains are disabled", func() {
			cfg.Enable = false
			Expect(cfg.validate(logger, &ports, &http3)).Should(Succeed())
			Expect(hook.Messages).Should(ContainElement(ContainSubstring("has no effect")))
		})

		DescribeTable("should reject invalid names",
			func(name string) {
				cfg.DesignatedResolver.Name = name
				Expect(cfg.validate(logger, &ports, &http3)).Should(MatchError(ContainSubstring("must be a host name")))
			},
			Entry("IPv4 address", "192.168.178.3"),
			Entry("IPv6 address", "fd00::3"),
			Entry("root", "."),
			Entry("wildcard", "*.example.com"),
			Entry("empty label", "dns..example.com"),
		)

		It("should require a name for the other settings", func() {
			cfg.DesignatedResolver = DesignatedResolver{DoTPort: 853}
			Expect(cfg.validate(logger, &ports, &http3)).Should(MatchError(ContainSubstring("name is required")))
		})

		It("should reject an unspecified address", func() {
			cfg.DesignatedResolver.IPs = []netip.Addr{netip.IPv4Unspecified()}
			Expect(cfg.validate(logger, &ports, &http3)).Should(MatchError(ContainSubstring("ips:")))
		})
	})
})
