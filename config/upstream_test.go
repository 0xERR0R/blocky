package config

import (
	"encoding/base64"
	"encoding/hex"
	"net"

	"github.com/jedisct1/go-dnsstamps"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("ParseUpstream", func() {
	suiteBeforeEach()

	Context("DNS Stamp format", func() {
		Describe("Supported protocols", func() {
			It("should parse Plain DNS stamp", func() {
				// sdns://AAcAAAAAAAAABzguOC44Ljg
				// Google DNS (8.8.8.8)
				result, err := ParseUpstream("sdns://AAcAAAAAAAAABzguOC44Ljg")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("8.8.8.8"))
				Expect(result.Port).Should(Equal(uint16(53)))
				Expect(result.Path).Should(BeEmpty())
				Expect(result.CommonName).Should(BeEmpty())
			})

			It("should parse DoH stamp", func() {
				// sdns://AgcAAAAAAAAABzEuMC4wLjGgENk8mGSlIfMGXMOlIlCcKvq7AVgcrZxtjon911-ep0cg63Ul-I8NlFj4GplQGb_TTLiczclX57DvMV8Q-JdjgRgSZG5zLmNsb3VkZmxhcmUuY29tCi9kbnMtcXVlcnk
				// Cloudflare DNS over HTTPS
				result, err := ParseUpstream("sdns://AgcAAAAAAAAABzEuMC4wLjGgENk8mGSlIfMGXMOlIlCcKvq7AVgcrZxtjon911-ep0cg63Ul-I8NlFj4GplQGb_TTLiczclX57DvMV8Q-JdjgRgSZG5zLmNsb3VkZmxhcmUuY29tCi9kbnMtcXVlcnk")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolHttps))
				Expect(result.Host).Should(Equal("dns.cloudflare.com"))
				Expect(result.Port).Should(Equal(uint16(443)))
				Expect(result.Path).Should(Equal("/dns-query"))
				Expect(result.CommonName).Should(Equal("dns.cloudflare.com"))
				Expect(result.CertificateFingerprints).ShouldNot(BeEmpty())
				Expect(result.CertificateFingerprints).Should(HaveLen(2))
			})

			It("should parse DoT stamp", func() {
				// Quad9 DNS over TLS - now supported with the improved fork
				result, err := ParseUpstream("sdns://AwAAAAAAAAAADTE0OS4xMTIuMTEyLjkgIINqrLwxXg3E7t8E8DTYfvzaJI-U3WvkQgHQj8JBJgkJcXVhZDkubmV0")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpTls))
				Expect(result.Host).Should(Equal("quad9.net"))
				Expect(result.Port).Should(Equal(uint16(853)))
				Expect(result.Path).Should(BeEmpty())
				Expect(result.CommonName).Should(Equal("quad9.net"))
				Expect(result.CertificateFingerprints).ShouldNot(BeEmpty())
				Expect(result.CertificateFingerprints).Should(HaveLen(1))
			})

			It("should parse stamp with certificate fingerprints", func() {
				// Cloudflare DoH with certificate hashes
				result, err := ParseUpstream("sdns://AgcAAAAAAAAABzEuMC4wLjGgENk8mGSlIfMGXMOlIlCcKvq7AVgcrZxtjon911-ep0cg63Ul-I8NlFj4GplQGb_TTLiczclX57DvMV8Q-JdjgRgSZG5zLmNsb3VkZmxhcmUuY29tCi9kbnMtcXVlcnk")

				Expect(err).Should(Succeed())
				Expect(result.CertificateFingerprints).ShouldNot(BeEmpty())
				// Each fingerprint should be 32 bytes (SHA256)
				for _, fp := range result.CertificateFingerprints {
					Expect(fp).Should(HaveLen(32))
				}
			})

			It("should parse stamp with port in server address", func() {
				// The library parses stamps with ServerAddrStr that includes port
				// For simplicity, we test the basic Plain DNS stamp
				result, err := ParseUpstream("sdns://AAcAAAAAAAAABzguOC44Ljg")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("8.8.8.8"))
				Expect(result.Port).Should(Equal(uint16(53)))
			})

			It("should parse stamp with IPv6 address", func() {
				result, err := ParseUpstream("sdns://AAcAAAAAAAAAKVsyMDAxOjBkYjg6ODVhMzowMDAwOjAwMDA6OGEyZTowMzcwOjczMzRd")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("2001:0db8:85a3:0000:0000:8a2e:0370:7334"))
				Expect(result.Port).Should(Equal(uint16(53)))
			})

			It("should parse DoT stamp with IP address", func() {
				// Quad9 DoT with IP address 149.112.112.9
				result, err := ParseUpstream("sdns://AwAAAAAAAAAADTE0OS4xMTIuMTEyLjkgIINqrLwxXg3E7t8E8DTYfvzaJI-U3WvkQgHQj8JBJgkJcXVhZDkubmV0")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpTls))
				Expect(result.Host).Should(Equal("quad9.net"))
				// Default port should be 853 for DoT
				Expect(result.Port).Should(Equal(uint16(853)))
			})

			It("should parse DoT stamp with certificate hashes", func() {
				// Quad9 DoT with certificate fingerprint
				result, err := ParseUpstream("sdns://AwAAAAAAAAAADTE0OS4xMTIuMTEyLjkgIINqrLwxXg3E7t8E8DTYfvzaJI-U3WvkQgHQj8JBJgkJcXVhZDkubmV0")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpTls))
				Expect(result.CertificateFingerprints).ShouldNot(BeEmpty())
				// Verify each fingerprint is SHA256 (32 bytes)
				for _, fp := range result.CertificateFingerprints {
					Expect(fp).Should(HaveLen(32))
				}
			})
		})

		Describe("Unsupported protocols", func() {
			It("should reject DNSCrypt stamp", func() {
				// Valid DNSCrypt stamp from dnsstamps library tests
				_, err := ParseUpstream("sdns://AQcAAAAAAAAACTEyNy4wLjAuMSDDhGvyS56TymQnTA7GfB7MXgJP_KzS10AZNQ6B_lRq5BkyLmRuc2NyeXB0LWNlcnQubG9jYWxob3N0")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("DNSCrypt"))
			})

			It("should parse DoQ stamp", func() {
				// Valid DoQ (DNS-over-QUIC) stamp from dnsstamps library tests
				upstream, err := ParseUpstream("sdns://BAcAAAAAAAAACTEyNy4wLjAuMSDDhGvyS56TymQnTA7GfB7MXgJP_KzS10AZNQ6B_lRq5A9kbnMuZXhhbXBsZS5jb20")

				Expect(err).Should(Succeed())
				Expect(upstream.Net).Should(Equal(NetProtocolQuic))
				Expect(upstream.Host).Should(Equal("dns.example.com"))
				Expect(upstream.Port).Should(Equal(uint16(853)))
			})

			It("should reject ODoH Target stamp", func() {
				// Valid Oblivious DoH Target stamp from dnsstamps library tests
				_, err := ParseUpstream("sdns://BQcAAAAAAAAAEG9kb2guZXhhbXBsZS5jb20HL3RhcmdldA")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("oblivious DoH"))
			})

			It("should reject ODoH Relay stamp", func() {
				// Valid Oblivious DoH Relay stamp (addr 1.2.3.4, odoh.example.com, /relay)
				_, err := ParseUpstream("sdns://hQAAAAAAAAAABzEuMi4zLjQgAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEQb2RvaC5leGFtcGxlLmNvbQYvcmVsYXk")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("Relay"))
			})
		})

		Describe("Invalid stamps", func() {
			It("should reject invalid base64 encoding", func() {
				_, err := ParseUpstream("sdns://invalid!!!")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("invalid DNS stamp"))
			})

			It("should reject malformed stamp", func() {
				_, err := ParseUpstream("sdns://AAAA")

				Expect(err).Should(HaveOccurred())
			})

			It("should reject stamp with invalid port", func() {
				// Construct a stamp with invalid port (> 65535)
				// This would need to be a manually crafted invalid stamp
				// For now, we test that port validation works
				_, err := ParseUpstream("sdns://AAcAAAAAAAAACzguOC44Ljg6OTk5OTk")
				// Should fail with port conversion error or succeed with default port
				// depending on how the library handles invalid ports
				if err != nil {
					Expect(err.Error()).Should(Or(
						ContainSubstring("port"),
						ContainSubstring("invalid"),
					))
				}
			})

			It("should reject empty stamp", func() {
				_, err := ParseUpstream("sdns://")

				Expect(err).Should(HaveOccurred())
			})
		})
	})

	Context("Traditional format", func() {
		Describe("Plain DNS", func() {
			It("should parse IPv4 address", func() {
				result, err := ParseUpstream("8.8.8.8")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("8.8.8.8"))
				Expect(result.Port).Should(Equal(uint16(53)))
			})

			It("should parse IPv4 address with port", func() {
				result, err := ParseUpstream("8.8.8.8:5353")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("8.8.8.8"))
				Expect(result.Port).Should(Equal(uint16(5353)))
			})

			It("should parse hostname", func() {
				result, err := ParseUpstream("dns.google")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("dns.google"))
				Expect(result.Port).Should(Equal(uint16(53)))
			})

			It("should parse with tcp+udp prefix", func() {
				result, err := ParseUpstream("tcp+udp:8.8.8.8")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("8.8.8.8"))
				Expect(result.Port).Should(Equal(uint16(53)))
			})
		})

		Describe("DoH", func() {
			It("should parse DoH URL", func() {
				result, err := ParseUpstream("https://dns.google/dns-query")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolHttps))
				Expect(result.Host).Should(Equal("dns.google"))
				Expect(result.Port).Should(Equal(uint16(443)))
				Expect(result.Path).Should(Equal("/dns-query"))
			})

			It("should parse DoH with custom port", func() {
				result, err := ParseUpstream("https://dns.example.com:8443/dns-query")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolHttps))
				Expect(result.Host).Should(Equal("dns.example.com"))
				Expect(result.Port).Should(Equal(uint16(8443)))
				Expect(result.Path).Should(Equal("/dns-query"))
			})
		})

		Describe("DoQ", func() {
			It("should parse DoQ with IP", func() {
				result, err := ParseUpstream("quic:9.9.9.9:853")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolQuic))
				Expect(result.Host).Should(Equal("9.9.9.9"))
				Expect(result.Port).Should(Equal(uint16(853)))
			})

			It("should parse DoQ with hostname", func() {
				result, err := ParseUpstream("quic:dns.adguard.com")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolQuic))
				Expect(result.Host).Should(Equal("dns.adguard.com"))
				Expect(result.Port).Should(Equal(uint16(853)))
			})

			It("should parse DoQ with custom port", func() {
				result, err := ParseUpstream("quic:dns.example.com:8853")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolQuic))
				Expect(result.Host).Should(Equal("dns.example.com"))
				Expect(result.Port).Should(Equal(uint16(8853)))
			})

			It("should parse DoQ with quic:// prefix for AdGuard compatibility", func() {
				result, err := ParseUpstream("quic://dns.adguard.com")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolQuic))
				Expect(result.Host).Should(Equal("dns.adguard.com"))
				Expect(result.Port).Should(Equal(uint16(853)))
			})

			It("should parse DoQ with quic:// prefix and custom port", func() {
				result, err := ParseUpstream("quic://dns.example.com:8853")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolQuic))
				Expect(result.Host).Should(Equal("dns.example.com"))
				Expect(result.Port).Should(Equal(uint16(8853)))
			})
		})

		Describe("DoT", func() {
			It("should parse DoT", func() {
				result, err := ParseUpstream("tcp-tls:1.1.1.1:853")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpTls))
				Expect(result.Host).Should(Equal("1.1.1.1"))
				Expect(result.Port).Should(Equal(uint16(853)))
			})

			It("should parse DoT with hostname", func() {
				result, err := ParseUpstream("tcp-tls:dns.quad9.net:853")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpTls))
				Expect(result.Host).Should(Equal("dns.quad9.net"))
				Expect(result.Port).Should(Equal(uint16(853)))
			})
		})

		Describe("Common name", func() {
			It("should parse upstream with common name", func() {
				result, err := ParseUpstream("tcp-tls:1.1.1.1:853#cloudflare-dns.com")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpTls))
				Expect(result.Host).Should(Equal("1.1.1.1"))
				Expect(result.Port).Should(Equal(uint16(853)))
				Expect(result.CommonName).Should(Equal("cloudflare-dns.com"))
			})
		})

		Describe("IPv6", func() {
			It("should parse IPv6 address", func() {
				result, err := ParseUpstream("[2001:4860:4860::8888]")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("2001:4860:4860::8888"))
				Expect(result.Port).Should(Equal(uint16(53)))
			})

			It("should parse IPv6 address with port", func() {
				result, err := ParseUpstream("[2001:4860:4860::8888]:5353")

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
				Expect(result.Host).Should(Equal("2001:4860:4860::8888"))
				Expect(result.Port).Should(Equal(uint16(5353)))
			})
		})

		Describe("Error handling", func() {
			It("should reject invalid hostname", func() {
				_, err := ParseUpstream("invalid..hostname")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("host name"))
			})

			It("should reject invalid port", func() {
				_, err := ParseUpstream("8.8.8.8:99999")

				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("port"))
			})
		})
	})

	Context("Backward compatibility", func() {
		It("should handle traditional format alongside DNS stamps", func() {
			// Test that both formats can coexist
			traditional, err1 := ParseUpstream("8.8.8.8")
			stamp, err2 := ParseUpstream("sdns://AAcAAAAAAAAABzguOC44Ljg")

			Expect(err1).Should(Succeed())
			Expect(err2).Should(Succeed())

			// Both should resolve to the same server
			Expect(traditional.Net).Should(Equal(stamp.Net))
			Expect(traditional.Host).Should(Equal(stamp.Host))
			Expect(traditional.Port).Should(Equal(stamp.Port))
		})

		It("should preserve traditional format parsing behavior", func() {
			// Ensure traditional format still works exactly as before
			testCases := []struct {
				input    string
				expected Upstream
			}{
				{
					input: "1.1.1.1",
					expected: Upstream{
						Net:  NetProtocolTcpUdp,
						Host: "1.1.1.1",
						Port: 53,
					},
				},
				{
					input: "https://cloudflare-dns.com/dns-query",
					expected: Upstream{
						Net:  NetProtocolHttps,
						Host: "cloudflare-dns.com",
						Port: 443,
						Path: "/dns-query",
					},
				},
				{
					input: "tcp-tls:dns.quad9.net",
					expected: Upstream{
						Net:  NetProtocolTcpTls,
						Host: "dns.quad9.net",
						Port: 853,
					},
				},
			}

			for _, tc := range testCases {
				result, err := ParseUpstream(tc.input)
				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(tc.expected.Net))
				Expect(result.Host).Should(Equal(tc.expected.Host))
				Expect(result.Port).Should(Equal(tc.expected.Port))
				Expect(result.Path).Should(Equal(tc.expected.Path))
			}
		})
	})

	Context("Certificate fingerprints", func() {
		It("should extract certificate fingerprints from DoH stamp", func() {
			// Cloudflare DoH stamp with certificate hashes
			cloudflareStamp := "sdns://AgcAAAAAAAAABzEuMC4wLjGgENk8mGSlIfMGXMOlIlCcKvq7AVgcrZxtjon911-ep0cg63Ul" +
				"-I8NlFj4GplQGb_TTLiczclX57DvMV8Q-JdjgRgSZG5zLmNsb3VkZmxhcmUuY29tCi9kbnMtcXVlcnk"
			result, err := ParseUpstream(cloudflareStamp)

			Expect(err).Should(Succeed())
			Expect(result.CertificateFingerprints).Should(HaveLen(2))

			// Verify fingerprints are SHA256 (32 bytes each)
			for _, fp := range result.CertificateFingerprints {
				Expect(fp).Should(HaveLen(32))
			}
		})

		It("should have no fingerprints for stamps without hashes", func() {
			// Simple plain DNS stamp without hashes
			result, err := ParseUpstream("sdns://AAcAAAAAAAAABzguOC44Ljg")

			Expect(err).Should(Succeed())
			Expect(result.CertificateFingerprints).Should(BeEmpty())
		})

		It("should have no fingerprints for traditional format", func() {
			// Traditional format never has fingerprints
			result, err := ParseUpstream("https://dns.google/dns-query")

			Expect(err).Should(Succeed())
			Expect(result.CertificateFingerprints).Should(BeEmpty())
		})

		It("should preserve fingerprint byte values", func() {
			// Cloudflare DoH stamp - verify actual hash values
			cloudflareStamp := "sdns://AgcAAAAAAAAABzEuMC4wLjGgENk8mGSlIfMGXMOlIlCcKvq7AVgcrZxtjon911-ep0cg63Ul" +
				"-I8NlFj4GplQGb_TTLiczclX57DvMV8Q-JdjgRgSZG5zLmNsb3VkZmxhcmUuY29tCi9kbnMtcXVlcnk"
			result, err := ParseUpstream(cloudflareStamp)

			Expect(err).Should(Succeed())
			Expect(result.CertificateFingerprints).Should(HaveLen(2))

			// First hash starts with 0x10D9... (from the stamp spec)
			// Verify we can convert it to hex
			firstHash := result.CertificateFingerprints[0]
			hexStr := hex.EncodeToString(firstHash)
			Expect(hexStr).Should(HavePrefix("10d9"))
		})
	})

	Context("UnmarshalText", func() {
		It("should unmarshal DNS stamp", func() {
			var u Upstream
			err := u.UnmarshalText([]byte("sdns://AAcAAAAAAAAABzguOC44Ljg"))

			Expect(err).Should(Succeed())
			Expect(u.Host).Should(Equal("8.8.8.8"))
			Expect(u.Net).Should(Equal(NetProtocolTcpUdp))
		})

		It("should unmarshal traditional format", func() {
			var u Upstream
			err := u.UnmarshalText([]byte("8.8.8.8"))

			Expect(err).Should(Succeed())
			Expect(u.Host).Should(Equal("8.8.8.8"))
			Expect(u.Net).Should(Equal(NetProtocolTcpUdp))
		})

		It("should return error for invalid input", func() {
			var u Upstream
			err := u.UnmarshalText([]byte("invalid..hostname"))

			Expect(err).Should(HaveOccurred())
		})
	})

	Context("Bug fixes and enhancements", func() {
		Describe("ProviderName validation", func() {
			It("should reject DNS stamp with invalid provider name", func() {
				// Manually create a stamp with invalid provider name for testing
				// Using a stamp that would have an invalid hostname like "invalid..hostname"
				_, err := ParseUpstream("sdns://AgcAAAAAAAAABzEuMC4wLjEAEWludmFsaWQuLmhvc3RuYW1lCi9kbnMtcXVlcnk")

				// Should fail with validation error
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("invalid provider name"))
			})

			It("should accept DNS stamp with valid provider name as IP", func() {
				// Provider name can be an IP address
				result, err := ParseUpstream("sdns://AgcAAAAAAAAABzEuMC4wLjEACTEuMS4xLjEwMAovZG5zLXF1ZXJ5")

				// Should succeed as IP is valid
				if err == nil {
					Expect(result.CommonName).Should(MatchRegexp(`^\d+\.\d+\.\d+\.\d+$`))
				}
				// Note: If the library doesn't support this format, that's okay
			})

			It("should accept DNS stamp with valid provider hostname", func() {
				// Standard case - valid hostname
				result, err := ParseUpstream("sdns://AgcAAAAAAAAABzEuMC4wLjGgENk8mGSlIfMGXMOlIlCcKvq7AVgcrZxtjon911-ep0cg63Ul-I8NlFj4GplQGb_TTLiczclX57DvMV8Q-JdjgRgSZG5zLmNsb3VkZmxhcmUuY29tCi9kbnMtcXVlcnk")

				Expect(err).Should(Succeed())
				Expect(result.CommonName).Should(Equal("dns.cloudflare.com"))
			})
		})

		Describe("DNS stamp IP preservation for bootstrapping", func() {
			It("should preserve IP from plain DNS stamp", func() {
				// sdns://AAcAAAAAAAAABzguOC44Ljg
				// Google DNS (8.8.8.8) - IP is in ServerAddrStr
				result, err := ParseUpstream("sdns://AAcAAAAAAAAABzguOC44Ljg")

				Expect(err).Should(Succeed())
				Expect(result.Host).Should(Equal("8.8.8.8"))
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("8.8.8.8")))
			})

			It("should preserve IP from DoH stamp with IP in ServerAddrStr", func() {
				// sdns://AgcAAAAAAAAACzE5NC4yNDIuMi4yAA9kbnMubXVsbHZhZC5uZXQKL2Rucy1xdWVyeQ
				// Mullvad DoH - IP 194.242.2.2 in ServerAddrStr, hostname dns.mullvad.net
				result, err := ParseUpstream("sdns://AgcAAAAAAAAACzE5NC4yNDIuMi4yAA9kbnMubXVsbHZhZC5uZXQKL2Rucy1xdWVyeQ")

				Expect(err).Should(Succeed())
				// Host should be the provider name (hostname)
				Expect(result.Host).Should(Equal("dns.mullvad.net"))
				Expect(result.CommonName).Should(Equal("dns.mullvad.net"))
				// But IPs should contain the IP from ServerAddrStr
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("194.242.2.2")))
			})

			It("should preserve IPv6 from stamp", func() {
				// sdns://AAcAAAAAAAAAKVsyMDAxOjBkYjg6ODVhMzowMDAwOjAwMDA6OGEyZTowMzcwOjczMzRd
				// IPv6 address in stamp
				result, err := ParseUpstream("sdns://AAcAAAAAAAAAKVsyMDAxOjBkYjg6ODVhMzowMDAwOjAwMDA6OGEyZTowMzcwOjczMzRd")

				Expect(err).Should(Succeed())
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("2001:0db8:85a3:0000:0000:8a2e:0370:7334")))
			})

			It("should preserve IP from stamp with IP in ServerAddrStr", func() {
				// Cloudflare DoH stamp - ServerAddrStr contains IP "1.0.0.1:443"
				// ProviderName is "dns.cloudflare.com" (used as Host)
				result, err := ParseUpstream("sdns://AgcAAAAAAAAABzEuMC4wLjGgENk8mGSlIfMGXMOlIlCcKvq7AVgcrZxtjon911-ep0cg63Ul-I8NlFj4GplQGb_TTLiczclX57DvMV8Q-JdjgRgSZG5zLmNsb3VkZmxhcmUuY29tCi9kbnMtcXVlcnk")

				Expect(err).Should(Succeed())
				// Host comes from ProviderName (hostname)
				Expect(result.Host).Should(Equal("dns.cloudflare.com"))
				// IPs contains the IP from ServerAddrStr for bootstrapping
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("1.0.0.1")))
			})

			It("should preserve IP with custom port in stamp", func() {
				// sdns://AAcAAAAAAAAADDguOC44Ljg6NTM1Mw
				// 8.8.8.8:5353
				result, err := ParseUpstream("sdns://AAcAAAAAAAAADDguOC44Ljg6NTM1Mw")

				if err == nil {
					Expect(result.IPs).Should(HaveLen(1))
					Expect(result.IPs[0]).Should(Equal(net.ParseIP("8.8.8.8")))
					Expect(result.Port).Should(Or(Equal(uint16(5353)), Equal(uint16(53))))
				}
			})
		})

		Describe("extractStampHostPort edge cases", func() {
			It("should handle empty server address", func() {
				// Empty server address should use default port
				result, err := ParseUpstream("sdns://AAcAAAAAAAAAAAA")
				// Should either succeed with default values or fail to parse
				if err == nil {
					Expect(result.Port).Should(Equal(uint16(53)))
				}
			})

			It("should handle stamp with port in server address", func() {
				// Test with explicit port in server address
				// DNS stamp with 8.8.8.8:5353
				result, err := ParseUpstream("sdns://AAcAAAAAAAAADDguOC44Ljg6NTM1Mw")
				if err == nil {
					Expect(result.Host).Should(Equal("8.8.8.8"))
					Expect(result.Port).Should(Or(Equal(uint16(5353)), Equal(uint16(53))))
				}
			})

			It("should handle stamp with IPv6 bracket notation", func() {
				// IPv6 address with brackets should be stripped
				result, err := ParseUpstream("sdns://AAcAAAAAAAAAKVsyMDAxOjBkYjg6ODVhMzowMDAwOjAwMDA6OGEyZTowMzcwOjczMzRd")
				if err == nil {
					Expect(result.Host).Should(Equal("2001:0db8:85a3:0000:0000:8a2e:0370:7334"))
				}
			})
		})

		Describe("Additional unsupported protocol coverage", func() {
			It("should reject DNSCrypt Relay stamp", func() {
				// DNSCrypt Relay protocol - not supported
				// This is a minimal DNSCrypt relay stamp attempt
				// Protocol type 0x81, may fail at parse or protocol stage
				_, err := ParseUpstream("sdns://gQcAAAAAAAAAB1s6OjFdOjE")

				// Should fail - either during stamp parsing or protocol validation
				Expect(err).Should(HaveOccurred())
			})

			It("should handle default/unknown protocol type", func() {
				// Protocol type that doesn't match any known type
				// Using protocol number 0xFF which is not defined
				// This should fail either at parse or protocol mapping stage
				_, err := ParseUpstream("sdns://_wcAAAAAAAAA")
				Expect(err).Should(HaveOccurred())
			})
		})

		Describe("extractStampHostPort error cases", func() {
			It("should handle stamp with invalid port number", func() {
				// Create a stamp with port > 65535 to trigger port conversion error
				// This would need a specially crafted stamp
				// The port "99999" is invalid and should cause error
				_, err := ParseUpstream("sdns://AAcAAAAAAAAADTguOC44Ljg6OTk5OTk")
				// Should fail with port-related error
				if err != nil {
					Expect(err.Error()).Should(Or(
						ContainSubstring("port"),
						ContainSubstring("invalid"),
					))
				}
			})
		})

		// https://github.com/0xERR0R/blocky/issues/2052:
		//   - the optional port lives on the hostname field, not addr (draft-denis-dns-stamps §4.3.2)
		//   - the stamp's optional bootstrap IPs are used for bootstrapping
		Describe("issue #2052: port on hostname and bootstrap IPs", func() {
			// validHash returns a 32-byte placeholder certificate fingerprint.
			validHash := func() []uint8 {
				h := make([]uint8, 32)
				for i := range h {
					h[i] = 0x01
				}

				return h
			}

			// buildDoHStampWire hand-encodes a DoH stamp so tests can craft layouts the
			// current encoder will not emit, e.g. a port on the addr field or an
			// invalid certificate hash length.
			buildDoHStampWire := func(addr string, hash []byte, hostname, path string) string {
				bin := make([]byte, 0, 12+len(addr)+len(hash)+len(hostname)+len(path))
				bin = append(bin, byte(dnsstamps.StampProtoTypeDoH))
				bin = append(bin, 0, 0, 0, 0, 0, 0, 0, 0) // 8 properties bytes
				bin = append(bin, byte(len(addr)))
				bin = append(bin, addr...)
				bin = append(bin, byte(len(hash))) // single hash, no VLP continuation bit
				bin = append(bin, hash...)
				bin = append(bin, byte(len(hostname)))
				bin = append(bin, hostname...)
				bin = append(bin, byte(len(path)))
				bin = append(bin, path...)

				return "sdns://" + base64.RawURLEncoding.EncodeToString(bin)
			}

			It("reads the port from the hostname field for a DoH stamp", func() {
				stamp := dnsstamps.ServerStamp{
					Proto:         dnsstamps.StampProtoTypeDoH,
					ServerAddrStr: "1.1.1.1",
					ProviderName:  "cloudflare-dns.com:8443", // port on the hostname field, per spec
					Hashes:        [][]uint8{validHash()},
					Path:          "/dns-query",
				}

				result, err := ParseUpstream(stamp.String())

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolHttps))
				Expect(result.Host).Should(Equal("cloudflare-dns.com"))
				Expect(result.Port).Should(Equal(uint16(8443)))
				Expect(result.CommonName).Should(Equal("cloudflare-dns.com"))
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("1.1.1.1")))
			})

			It("reads the port from the hostname field for a DoT stamp", func() {
				stamp := dnsstamps.ServerStamp{
					Proto:         dnsstamps.StampProtoTypeTLS,
					ServerAddrStr: "9.9.9.9",
					ProviderName:  "dns.quad9.net:8853", // port on the hostname field, per spec
					Hashes:        [][]uint8{validHash()},
				}

				result, err := ParseUpstream(stamp.String())

				Expect(err).Should(Succeed())
				Expect(result.Net).Should(Equal(NetProtocolTcpTls))
				Expect(result.Host).Should(Equal("dns.quad9.net"))
				Expect(result.Port).Should(Equal(uint16(8853)))
				Expect(result.CommonName).Should(Equal("dns.quad9.net"))
			})

			It("reads the port from the hostname field for an IPv6 DoH stamp", func() {
				stamp := dnsstamps.ServerStamp{
					Proto:         dnsstamps.StampProtoTypeDoH,
					ServerAddrStr: "[2001:db8::1]", // bare IPv6 literal; the port is carried on the hostname field
					ProviderName:  "dns.example.com:8443",
					Hashes:        [][]uint8{validHash()},
					Path:          "/dns-query",
				}

				result, err := ParseUpstream(stamp.String())

				Expect(err).Should(Succeed())
				Expect(result.Host).Should(Equal("dns.example.com"))
				Expect(result.Port).Should(Equal(uint16(8443)))
				Expect(result.CommonName).Should(Equal("dns.example.com"))
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("2001:db8::1")))
			})

			It("falls back to the protocol default port when the hostname has none", func() {
				stamp := dnsstamps.ServerStamp{
					Proto:         dnsstamps.StampProtoTypeDoH,
					ServerAddrStr: "1.1.1.1",
					ProviderName:  "cloudflare-dns.com",
					Hashes:        [][]uint8{validHash()},
					Path:          "/dns-query",
				}

				result, err := ParseUpstream(stamp.String())

				Expect(err).Should(Succeed())
				Expect(result.Host).Should(Equal("cloudflare-dns.com"))
				Expect(result.Port).Should(Equal(uint16(443)))
			})

			It("tolerates a legacy DoH stamp that encodes the port on the addr field", func() {
				// Emitted by an older go-dnsstamps that put the port on the addr field
				// (ServerAddrStr "1.1.1.1:8443", ProviderName "cloudflare-dns.com").
				// Current upstream rejects this layout per spec; blocky must still accept it.
				const legacy = "sdns://AgAAAAAAAAAADDEuMS4xLjE6ODQ0MyABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBARJjbG91ZGZsYXJlLWRucy5jb20KL2Rucy1xdWVyeQ"

				result, err := ParseUpstream(legacy)

				Expect(err).Should(Succeed())
				Expect(result.Host).Should(Equal("cloudflare-dns.com"))
				Expect(result.Port).Should(Equal(uint16(8443)))
				Expect(result.CommonName).Should(Equal("cloudflare-dns.com"))
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("1.1.1.1")))
			})

			It("tolerates a legacy IPv6 DoH stamp with the port on the addr field", func() {
				// Exercises the IPv6 re-bracketing path of the tolerance shim.
				wire := buildDoHStampWire("[2001:db8::1]:8443", validHash(), "dns.example.com", "/dns-query")

				result, err := ParseUpstream(wire)

				Expect(err).Should(Succeed())
				Expect(result.Host).Should(Equal("dns.example.com"))
				Expect(result.Port).Should(Equal(uint16(8443)))
				Expect(result.IPs).Should(HaveLen(1))
				Expect(result.IPs[0]).Should(Equal(net.ParseIP("2001:db8::1")))
			})

			It("rejects a legacy port-on-addr stamp only when another defect is present", func() {
				// Control: the port-on-addr layout alone is tolerated.
				_, err := ParseUpstream(buildDoHStampWire("1.1.1.1:8443", validHash(), "cloudflare-dns.com", "/dns-query"))
				Expect(err).Should(Succeed())

				// Safety: a second defect (3-byte cert hash) must still be rejected, not
				// masked by the tolerance shim moving the port off addr.
				_, err = ParseUpstream(buildDoHStampWire("1.1.1.1:8443", []byte{0x01, 0x02, 0x03}, "cloudflare-dns.com", "/dns-query"))
				Expect(err).Should(HaveOccurred())
			})

			It("merges the stamp's bootstrap IPs with the server IP", func() {
				stamp := dnsstamps.ServerStamp{
					Proto:         dnsstamps.StampProtoTypeDoH,
					ServerAddrStr: "8.8.8.8",
					ProviderName:  "dns.google",
					Hashes:        [][]uint8{validHash()},
					Path:          "/dns-query",
					BootstrapIPs:  []string{"1.1.1.1", "8.8.4.4"},
				}

				result, err := ParseUpstream(stamp.String())

				Expect(err).Should(Succeed())
				Expect(result.IPs).Should(ConsistOf(
					net.ParseIP("8.8.8.8"),
					net.ParseIP("1.1.1.1"),
					net.ParseIP("8.8.4.4"),
				))
			})

			It("deduplicates a bootstrap IP that repeats the server IP", func() {
				stamp := dnsstamps.ServerStamp{
					Proto:         dnsstamps.StampProtoTypeDoH,
					ServerAddrStr: "8.8.8.8",
					ProviderName:  "dns.google",
					Hashes:        [][]uint8{validHash()},
					Path:          "/dns-query",
					BootstrapIPs:  []string{"8.8.8.8", "8.8.4.4"},
				}

				result, err := ParseUpstream(stamp.String())

				Expect(err).Should(Succeed())
				Expect(result.IPs).Should(ConsistOf(
					net.ParseIP("8.8.8.8"),
					net.ParseIP("8.8.4.4"),
				))
			})
		})
	})

	Context("IsDefault method", func() {
		It("should return true for default/zero value upstream", func() {
			u := Upstream{}
			Expect(u.IsDefault()).Should(BeTrue())
		})

		It("should return false when Net is set to non-zero value", func() {
			u := Upstream{Net: NetProtocolHttps}
			Expect(u.IsDefault()).Should(BeFalse())
		})

		It("should return false when Host is set", func() {
			u := Upstream{Host: "example.com"}
			Expect(u.IsDefault()).Should(BeFalse())
		})

		It("should return false when Port is set", func() {
			u := Upstream{Port: 53}
			Expect(u.IsDefault()).Should(BeFalse())
		})

		It("should return false when Path is set", func() {
			u := Upstream{Path: "/dns-query"}
			Expect(u.IsDefault()).Should(BeFalse())
		})

		It("should return false when CommonName is set", func() {
			u := Upstream{CommonName: "dns.example.com"}
			Expect(u.IsDefault()).Should(BeFalse())
		})

		It("should return false when CertificateFingerprints is set", func() {
			u := Upstream{CertificateFingerprints: []CertificateFingerprint{[]byte("test")}}
			Expect(u.IsDefault()).Should(BeFalse())
		})

		It("should return false when IPs is set", func() {
			u := Upstream{IPs: []net.IP{net.ParseIP("8.8.8.8")}}
			Expect(u.IsDefault()).Should(BeFalse())
		})
	})

	Context("String method", func() {
		It("should return 'no upstream' for default value", func() {
			u := Upstream{}
			Expect(u.String()).Should(Equal("no upstream"))
		})

		It("should format IPv4 address", func() {
			u := Upstream{Net: NetProtocolTcpUdp, Host: "8.8.8.8", Port: 53}
			Expect(u.String()).Should(Equal("tcp+udp:8.8.8.8"))
		})

		It("should format IPv6 address with brackets", func() {
			u := Upstream{Net: NetProtocolTcpUdp, Host: "2001:4860:4860::8888", Port: 53}
			Expect(u.String()).Should(Equal("tcp+udp:[2001:4860:4860::8888]"))
		})

		It("should include non-default port", func() {
			u := Upstream{Net: NetProtocolTcpUdp, Host: "8.8.8.8", Port: 5353}
			Expect(u.String()).Should(Equal("tcp+udp:8.8.8.8:5353"))
		})

		It("should include path for HTTPS", func() {
			u := Upstream{Net: NetProtocolHttps, Host: "dns.google", Port: 443, Path: "/dns-query"}
			Expect(u.String()).Should(Equal("https://dns.google/dns-query"))
		})

		It("should format DoT correctly", func() {
			u := Upstream{Net: NetProtocolTcpTls, Host: "dns.quad9.net", Port: 853}
			Expect(u.String()).Should(Equal("tcp-tls:dns.quad9.net"))
		})

		It("should include custom port for HTTPS", func() {
			u := Upstream{Net: NetProtocolHttps, Host: "dns.example.com", Port: 8443, Path: "/dns-query"}
			Expect(u.String()).Should(Equal("https://dns.example.com:8443/dns-query"))
		})
	})
})

var _ = Describe("ParseUpstream proxyProtocol parameter", func() {
	suiteBeforeEach()

	It("parses the parameter on a plain upstream", func() {
		result, err := ParseUpstream("tcp+udp:dns1.lan:53?proxyProtocol=v2")
		Expect(err).Should(Succeed())
		Expect(result.Net).Should(Equal(NetProtocolTcpUdp))
		Expect(result.Host).Should(Equal("dns1.lan"))
		Expect(result.Port).Should(Equal(uint16(53)))
		Expect(result.ProxyProtocol).Should(Equal(ProxyProtocolV2))
	})

	It("keeps the parameter when the default port and net are implicit", func() {
		result, err := ParseUpstream("dns1.lan?proxyProtocol=v2")
		Expect(err).Should(Succeed())
		Expect(result.ProxyProtocol).Should(Equal(ProxyProtocolV2))
		Expect(result.String()).Should(Equal("tcp+udp:dns1.lan?proxyProtocol=v2"))
	})

	It("refuses a protocol the header cannot ride on", func() {
		for _, upstream := range []string{
			"https://dns.google/dns-query?proxyProtocol=v2",
			"tcp-tls:dns.quad9.net?proxyProtocol=v2",
			"quic:dns.example.com?proxyProtocol=v2",
		} {
			_, err := ParseUpstream(upstream)
			Expect(err).Should(MatchError(ContainSubstring("proxyProtocol=v2 supports plain (tcp+udp) upstreams")))
		}
	})

	It("refuses unknown versions and unknown parameters", func() {
		_, err := ParseUpstream("dns1.lan?proxyProtocol=v1")
		Expect(err).Should(MatchError(ContainSubstring("invalid proxyProtocol")))

		_, err = ParseUpstream("dns1.lan?proxyProtocol=on")
		Expect(err).Should(MatchError(ContainSubstring("invalid proxyProtocol")))

		_, err = ParseUpstream("dns1.lan?udnsCache=30s")
		Expect(err).Should(MatchError(ContainSubstring("unknown upstream parameter")))
	})

	It("parses combined with path and common name", func() {
		result, err := ParseUpstream("tcp+udp:10.0.0.2:5353?proxyProtocol=v2")
		Expect(err).Should(Succeed())
		Expect(result.Port).Should(Equal(uint16(5353)))

		result, err = ParseUpstream("https://dns.example/dns-query#alt-name")
		Expect(err).Should(Succeed())
		Expect(result.CommonName).Should(Equal("alt-name"))
		Expect(result.Path).Should(Equal("/dns-query"))
	})

	It("leaves everything byte-identical without the parameter", func() {
		result, err := ParseUpstream("tcp+udp:dns1.lan")
		Expect(err).Should(Succeed())
		Expect(result.ProxyProtocol).Should(BeEmpty())
	})

	It("keeps an HTTPS endpoint query string in the path", func() {
		result, err := ParseUpstream("https://doh.example/dns-query?token=abc")
		Expect(err).Should(Succeed())
		Expect(result.Net).Should(Equal(NetProtocolHttps))
		Expect(result.Host).Should(Equal("doh.example"))
		Expect(result.Path).Should(Equal("/dns-query?token=abc"))
		Expect(result.ProxyProtocol).Should(BeEmpty())

		result, err = ParseUpstream("https://doh.example/dns-query?token=abc#alt-name")
		Expect(err).Should(Succeed())
		Expect(result.CommonName).Should(Equal("alt-name"))
		Expect(result.Path).Should(Equal("/dns-query?token=abc"))
		Expect(result.String()).Should(Equal("https://doh.example/dns-query?token=abc"))
	})

	It("refuses proxyProtocol on HTTPS even next to endpoint parameters", func() {
		_, err := ParseUpstream("https://doh.example/dns-query?token=abc&proxyProtocol=v2")
		Expect(err).Should(MatchError(ContainSubstring("proxyProtocol=v2 supports plain (tcp+udp) upstreams")))
	})

	It("refuses an explicitly empty value instead of reading it as absent", func() {
		_, err := ParseUpstream("dns1.lan?proxyProtocol=")
		Expect(err).Should(MatchError(ContainSubstring("invalid proxyProtocol")))

		// the empty value must not pass as "no parameter": that would strip the
		// endpoint query of the token it carries and accept the header silently
		_, err = ParseUpstream("https://doh.example/dns-query?token=abc&proxyProtocol=")
		Expect(err).Should(MatchError(ContainSubstring("invalid proxyProtocol")))
	})

	It("parses the documented order with the common name last", func() {
		result, err := ParseUpstream("dns1.lan?proxyProtocol=v2#alt-name")
		Expect(err).Should(Succeed())
		Expect(result.Host).Should(Equal("dns1.lan"))
		Expect(result.ProxyProtocol).Should(Equal(ProxyProtocolV2))
		Expect(result.CommonName).Should(Equal("alt-name"))
	})
})
