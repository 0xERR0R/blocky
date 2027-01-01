package config

import (
	"errors"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/creasty/defaults"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("ConditionalUpstreamConfig", func() {
	var cfg ConditionalUpstream

	suiteBeforeEach()

	BeforeEach(func() {
		cfg = ConditionalUpstream{
			Mapping: ConditionalUpstreamMapping{
				Upstreams: map[string][]Upstream{
					"fritz.box": {Upstream{Net: NetProtocolTcpUdp, Host: "fbTest"}},
					"other.box": {Upstream{Net: NetProtocolTcpUdp, Host: "otherTest"}},
					".":         {Upstream{Net: NetProtocolTcpUdp, Host: "dotTest"}},
				},
			},
		}
	})

	Describe("IsEnabled", func() {
		It("should be false by default", func() {
			cfg := ConditionalUpstream{}
			Expect(defaults.Set(&cfg)).Should(Succeed())

			Expect(cfg.IsEnabled()).Should(BeFalse())
		})

		When("enabled", func() {
			It("should be true", func() {
				Expect(cfg.IsEnabled()).Should(BeTrue())
			})
		})

		When("disabled", func() {
			It("should be false", func() {
				cfg := ConditionalUpstream{
					Mapping: ConditionalUpstreamMapping{Upstreams: map[string][]Upstream{}},
				}

				Expect(cfg.IsEnabled()).Should(BeFalse())
			})
		})
	})

	Describe("LogConfig", func() {
		It("should log configuration", func() {
			cfg.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
			Expect(hook.Messages).Should(ContainElement(ContainSubstring("fritz.box = ")))
		})
	})

	Describe("clientMapping", func() {
		load := func(lines ...string) (*Config, error) {
			cfgFile := NewTmpFolder("config").CreateStringFile("config.yml", append([]string{"conditional:"}, lines...)...)

			return LoadConfigWithLogger(logger, cfgFile.Path, true)
		}

		It("parses per-client mappings next to the global one", func() {
			c, err := load(
				"  mapping:",
				"    fritz.box: 192.168.178.1",
				"  clientMapping:",
				"    'laptop*, 10.0.0.1':",
				"      home.example: 10.0.0.5,tcp-tls:dns.example:853",
				"    192.168.0.0/24: {}",
				"    0.0.0.0/0,::/0:",
				"      home.example: 10.0.0.6",
			)
			Expect(err).Should(Succeed())

			Expect(c.Conditional.Mapping.Upstreams).Should(HaveKey("fritz.box"))
			Expect(c.Conditional.ClientMapping).Should(HaveLen(3))
			Expect(c.Conditional.ClientMapping["laptop*, 10.0.0.1"].Upstreams["home.example"]).Should(Equal([]Upstream{
				{Net: NetProtocolTcpUdp, Host: "10.0.0.5", Port: 53},
				{Net: NetProtocolTcpTls, Host: "dns.example", Port: 853},
			}))
			Expect(c.Conditional.ClientMapping["192.168.0.0/24"].Upstreams).Should(BeEmpty())
			Expect(hook.Messages).ShouldNot(ContainElement(ContainSubstring("does not match schema")))
		})

		It("enables the resolver on its own", func() {
			cfg := ConditionalUpstream{ClientMapping: map[string]ConditionalUpstreamMapping{"laptop": {}}}

			Expect(cfg.IsEnabled()).Should(BeTrue())
		})

		It("logs every client's entries", func() {
			cfg.ClientMapping = map[string]ConditionalUpstreamMapping{"192.168.0.0/24": cfg.Mapping}

			cfg.LogConfig(logger)

			Expect(hook.Messages).Should(ContainElements(
				"clientMapping:",
				"  192.168.0.0/24:",
				ContainSubstring("    fritz.box = "),
			))
		})

		It("rejects a client listed under two keys", func() {
			_, err := load(
				"  clientMapping:",
				"    Laptop, 10.0.0.1:",
				"      home.example: 10.0.0.5",
				"    laptop:",
				"      home.example: 10.0.0.6",
			)
			Expect(err).Should(MatchError(ContainSubstring(
				"conditional.clientMapping: client 'laptop' is listed under both 'Laptop, 10.0.0.1' and 'laptop'")))
		})

		It("rejects an invalid upstream", func() {
			_, err := load("  clientMapping:", "    laptop:", "      home.example: 'tcp-tls:'")
			Expect(err).Should(MatchError(ContainSubstring("can't convert upstream 'tcp-tls:'")))
		})
	})

	Describe("UnmarshalYAML", func() {
		It("Should parse config as map", func() {
			c := &ConditionalUpstreamMapping{}
			err := c.UnmarshalYAML(func(i any) error {
				*i.(*map[string]string) = map[string]string{"key": "1.2.3.4"}

				return nil
			})
			Expect(err).Should(Succeed())
			Expect(c.Upstreams).Should(HaveLen(1))
			Expect(c.Upstreams["key"]).Should(HaveLen(1))
			Expect(c.Upstreams["key"][0]).Should(Equal(Upstream{
				Net: NetProtocolTcpUdp, Host: "1.2.3.4", Port: 53,
			}))
		})

		It("should fail if wrong YAML format", func() {
			c := &ConditionalUpstreamMapping{}
			err := c.UnmarshalYAML(func(i any) error {
				return errors.New("some err")
			})
			Expect(err).Should(HaveOccurred())
			Expect(err).Should(MatchError("some err"))
		})
	})
})
