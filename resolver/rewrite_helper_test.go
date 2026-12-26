package resolver

import (
	"maps"
	"net"
	"slices"
	"testing"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
)

func BenchmarkRewriteDomain(b *testing.B) {
	rules := map[string]string{"example.com": "example.net", "edge.example.com": "edge.example.com"}
	for _, name := range []string{"www.example.com", "vpn.edge.example.com", "other.org"} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				rewriteDomain(name, rules)
			}
		})
	}
}

var _ = Describe("RewriteHelper", func() {
	var (
		logger     *logrus.Entry
		rewriteMap map[string]string
	)

	BeforeEach(func() {
		logger = logrus.NewEntry(log.Log())
	})

	BeforeEach(func() {
		rewriteMap = map[string]string{
			"original":  "rewritten",
			"test.zone": "example.com",
		}
	})

	It("honors a trailing-dot exception both at lookup and in the arpa index", func() {
		cfg := config.RewriterConfig{Rewrite: map[string]string{
			"lab.home.arpa":       "internal.example",
			"Edge.Lab.Home.Arpa.": "edge.lab.home.arpa.",
		}}
		Expect(cfg.NormalizeRewrites()).To(Succeed())

		const query = "nas.floor.edge.lab.home.arpa"
		result, key := rewriteDomain(query, cfg.Rewrite)
		Expect(result).To(Equal(query))
		Expect(key).To(Equal("edge.lab.home.arpa"))

		names := map[string]struct{}{}
		addRewrittenArpaAncestors(names, cfg.Rewrite, slices.Values([]string{"nas.floor.edge.internal.example"}))
		Expect(names).NotTo(HaveKey("floor.edge.lab.home.arpa"))
	})

	Describe("rewriteDomain", func() {
		DescribeTable("uses the most specific matching suffix", func(domain, want, wantKey string) {
			rules := map[string]string{
				"example.com":          "example.net",
				"lab.example.com":      "lab.test",
				"edge.example.com":     "edge.example.com",
				"dev.edge.example.com": "internal.test",
			}

			result, key := rewriteDomain(domain, rules)
			Expect(result).To(Equal(want))
			Expect(key).To(Equal(wantKey))
		},
			Entry("prefers the narrower ordinary rule", "vpn.lab.example.com", "vpn.lab.test", "lab.example.com"),
			Entry("skips an exact ordinary rule", "lab.example.com", "lab.example.net", "example.com"),
			Entry("leaves the base name alone", "example.com", "example.com", ""),
			Entry("exempts the exact identity name", "edge.example.com", "edge.example.com", "edge.example.com"),
			Entry("exempts its descendants", "vpn.edge.example.com", "vpn.edge.example.com", "edge.example.com"),
			Entry("allows a narrower rewrite", "app.dev.edge.example.com", "app.internal.test", "dev.edge.example.com"),
			Entry("still rewrites siblings", "otheredge.example.com", "otheredge.example.net", "example.com"),
			Entry("matches across escaped dots", `vpn\.edge.example.com`, `vpn\.edge.example.com`, "edge.example.com"),
		)

		When("domain matches rewrite rule exactly", func() {
			It("should not rewrite (exact matches without subdomain are not supported)", func() {
				// The rewriteDomain function only rewrites if domain has suffix ".original"
				// An exact match "original" without the dot prefix is not rewritten
				result, key := rewriteDomain("original", rewriteMap)
				Expect(result).Should(Equal("original"))
				Expect(key).Should(Equal(""))
			})
		})

		When("domain is a subdomain of rewrite rule", func() {
			It("should rewrite the subdomain", func() {
				result, key := rewriteDomain("sub.original", rewriteMap)
				Expect(result).Should(Equal("sub.rewritten"))
				Expect(key).Should(Equal("original"))
			})

			It("should handle multiple levels of subdomains", func() {
				result, key := rewriteDomain("deep.sub.test.zone", rewriteMap)
				Expect(result).Should(Equal("deep.sub.example.com"))
				Expect(key).Should(Equal("test.zone"))
			})
		})

		When("domain does not match any rewrite rule", func() {
			It("should return domain unchanged", func() {
				result, key := rewriteDomain("untouched.domain", rewriteMap)
				Expect(result).Should(Equal("untouched.domain"))
				Expect(key).Should(Equal(""))
			})
		})

		When("domain is parent of rewrite rule", func() {
			It("should not rewrite (pattern must be subdomain match)", func() {
				result, key := rewriteDomain("riginal", rewriteMap)
				Expect(result).Should(Equal("riginal"))
				Expect(key).Should(Equal(""))
			})
		})

		When("rewrite map is empty", func() {
			It("should return domain unchanged", func() {
				result, key := rewriteDomain("any.domain", map[string]string{})
				Expect(result).Should(Equal("any.domain"))
				Expect(key).Should(Equal(""))
			})
		})

		When("domain has mixed case", func() {
			It("should handle case-insensitive matching", func() {
				result, key := rewriteDomain("SUB.ORIGINAL", rewriteMap)
				Expect(result).Should(Equal("sub.rewritten"))
				Expect(key).Should(Equal("original"))
			})
		})
	})

	Describe("rewriteRequest", func() {
		When("request has rewritable domain", func() {
			It("should return rewritten request and track original names", func() {
				req := new(dns.Msg)
				req.SetQuestion(dns.Fqdn("test.original"), dns.TypeA)

				rewritten, originalNames := rewriteRequest(logger, req, rewriteMap)

				Expect(rewritten).ShouldNot(BeNil())
				Expect(rewritten.Question[0].Name).Should(Equal("test.rewritten."))
				Expect(originalNames).Should(HaveKey("test.rewritten."))
				Expect(originalNames["test.rewritten."]).Should(Equal("test.original."))
			})

			It("should not modify original request", func() {
				req := new(dns.Msg)
				req.SetQuestion(dns.Fqdn("test.original"), dns.TypeA)
				originalQuestion := req.Question[0].Name

				rewritten, _ := rewriteRequest(logger, req, rewriteMap)

				Expect(rewritten).ShouldNot(BeNil())
				Expect(req.Question[0].Name).Should(Equal(originalQuestion))
			})
		})

		When("request has multiple questions with rewrites", func() {
			It("should rewrite all applicable questions", func() {
				req := new(dns.Msg)
				req.Question = []dns.Question{
					{Name: dns.Fqdn("sub1.original"), Qtype: dns.TypeA, Qclass: dns.ClassINET},
					{Name: dns.Fqdn("sub2.test.zone"), Qtype: dns.TypeAAAA, Qclass: dns.ClassINET},
				}

				rewritten, originalNames := rewriteRequest(logger, req, rewriteMap)

				Expect(rewritten).ShouldNot(BeNil())
				Expect(rewritten.Question[0].Name).Should(Equal("sub1.rewritten."))
				Expect(rewritten.Question[1].Name).Should(Equal("sub2.example.com."))
				Expect(originalNames).Should(HaveLen(2))
			})
		})

		When("request does not match any rewrite rule", func() {
			It("should return nil", func() {
				req := new(dns.Msg)
				req.SetQuestion(dns.Fqdn("untouched.domain"), dns.TypeA)

				rewritten, originalNames := rewriteRequest(logger, req, rewriteMap)

				Expect(rewritten).Should(BeNil())
				Expect(originalNames).Should(BeEmpty())
			})
		})

		When("rewrite map is empty", func() {
			It("should return nil", func() {
				req := new(dns.Msg)
				req.SetQuestion(dns.Fqdn("any.domain"), dns.TypeA)

				rewritten, originalNames := rewriteRequest(logger, req, map[string]string{})

				Expect(rewritten).Should(BeNil())
				Expect(originalNames).Should(BeNil())
			})
		})

		When("request has no questions", func() {
			It("should handle gracefully", func() {
				req := new(dns.Msg)
				req.Question = []dns.Question{}

				rewritten, originalNames := rewriteRequest(logger, req, rewriteMap)

				Expect(rewritten).Should(BeNil())
				Expect(originalNames).Should(BeEmpty())
			})
		})
	})

	Describe("revertRewritesInResponse", func() {
		When("response has rewritten names", func() {
			It("should revert question names", func() {
				resp := new(dns.Msg)
				resp.Question = []dns.Question{
					{Name: "test.rewritten.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
				}

				originalNames := map[string]string{
					"test.rewritten.": "test.original.",
				}

				revertRewritesInResponse(resp, originalNames)

				Expect(resp.Question[0].Name).Should(Equal("test.original."))
			})

			It("should revert answer names", func() {
				resp := new(dns.Msg)
				resp.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: "test.rewritten.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   nil,
					},
				}

				originalNames := map[string]string{
					"test.rewritten.": "test.original.",
				}

				revertRewritesInResponse(resp, originalNames)

				Expect(resp.Answer[0].Header().Name).Should(Equal("test.original."))
			})

			It("should revert both question and answer names", func() {
				resp := new(dns.Msg)
				resp.Question = []dns.Question{
					{Name: "test.rewritten.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
				}
				resp.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: "test.rewritten.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   nil,
					},
				}

				originalNames := map[string]string{
					"test.rewritten.": "test.original.",
				}

				revertRewritesInResponse(resp, originalNames)

				Expect(resp.Question[0].Name).Should(Equal("test.original."))
				Expect(resp.Answer[0].Header().Name).Should(Equal("test.original."))
			})

			It("should handle multiple answers", func() {
				resp := new(dns.Msg)
				resp.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: "sub1.rewritten.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   nil,
					},
					&dns.A{
						Hdr: dns.RR_Header{Name: "sub2.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   nil,
					},
				}

				originalNames := map[string]string{
					"sub1.rewritten.":   "sub1.original.",
					"sub2.example.com.": "sub2.test.zone.",
				}

				revertRewritesInResponse(resp, originalNames)

				Expect(resp.Answer[0].Header().Name).Should(Equal("sub1.original."))
				Expect(resp.Answer[1].Header().Name).Should(Equal("sub2.test.zone."))
			})

			It("should not revert names not in originalNames map", func() {
				resp := new(dns.Msg)
				resp.Question = []dns.Question{
					{Name: "untouched.domain.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
				}
				resp.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: "untouched.domain.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   nil,
					},
				}

				originalNames := map[string]string{
					"test.rewritten.": "test.original.",
				}

				revertRewritesInResponse(resp, originalNames)

				Expect(resp.Question[0].Name).Should(Equal("untouched.domain."))
				Expect(resp.Answer[0].Header().Name).Should(Equal("untouched.domain."))
			})
		})

		When("originalNames map is empty", func() {
			It("should not modify response", func() {
				resp := new(dns.Msg)
				resp.Question = []dns.Question{
					{Name: "test.domain.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
				}
				resp.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: "test.domain.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   nil,
					},
				}

				originalQuestion := resp.Question[0].Name
				originalAnswer := resp.Answer[0].Header().Name

				revertRewritesInResponse(resp, map[string]string{})

				Expect(resp.Question[0].Name).Should(Equal(originalQuestion))
				Expect(resp.Answer[0].Header().Name).Should(Equal(originalAnswer))
			})
		})

		When("response has more answers than questions", func() {
			It("should handle all answers", func() {
				resp := new(dns.Msg)
				resp.Question = []dns.Question{
					{Name: "test.rewritten.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
				}
				resp.Answer = []dns.RR{
					&dns.CNAME{
						Hdr:    dns.RR_Header{Name: "test.rewritten.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
						Target: "target.example.com.",
					},
					&dns.A{
						Hdr: dns.RR_Header{Name: "target.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   nil,
					},
				}

				originalNames := map[string]string{
					"test.rewritten.": "test.original.",
				}

				revertRewritesInResponse(resp, originalNames)

				Expect(resp.Question[0].Name).Should(Equal("test.original."))
				Expect(resp.Answer[0].Header().Name).Should(Equal("test.original."))
				Expect(resp.Answer[1].Header().Name).Should(Equal("target.example.com."))
			})
		})

		When("response has no questions or answers", func() {
			It("should handle gracefully", func() {
				resp := new(dns.Msg)

				originalNames := map[string]string{
					"test.rewritten.": "test.original.",
				}

				// Should not panic
				revertRewritesInResponse(resp, originalNames)
			})
		})
	})

	Describe("Integration: rewrite and revert round-trip", func() {
		It("should preserve original request after rewrite and revert", func() {
			// Create original request
			originalReq := new(dns.Msg)
			originalReq.SetQuestion(dns.Fqdn("sub.original"), dns.TypeA)
			originalQuestion := originalReq.Question[0].Name

			// Rewrite request
			rewritten, originalNames := rewriteRequest(logger, originalReq, rewriteMap)
			Expect(rewritten).ShouldNot(BeNil())
			Expect(rewritten.Question[0].Name).Should(Equal("sub.rewritten."))

			// Simulate response with rewritten name
			resp := new(dns.Msg)
			resp.SetReply(rewritten)
			resp.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   "sub.rewritten.",
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					A: net.ParseIP("1.2.3.4"),
				},
			}

			// Revert response
			revertRewritesInResponse(resp, originalNames)

			// Verify original name is restored
			Expect(resp.Question[0].Name).Should(Equal(originalQuestion))
			Expect(resp.Answer[0].Header().Name).Should(Equal(originalQuestion))
		})
	})
})

var _ = DescribeTable("addRewrittenArpaAncestors",
	func(rewrite map[string]string, mapped, expected []string) {
		names := map[string]struct{}{}
		cfg := config.RewriterConfig{Rewrite: rewrite}
		Expect(cfg.NormalizeRewrites()).To(Succeed())
		addRewrittenArpaAncestors(names, cfg.Rewrite, slices.Values(mapped))
		Expect(slices.Collect(maps.Keys(names))).Should(ConsistOf(expected))
	},
	Entry("a mapped name below the target",
		map[string]string{"lab.home.arpa": "internal.example"}, []string{"nas.floor.internal.example"},
		[]string{"floor.lab.home.arpa", "lab.home.arpa", "home.arpa"}),
	Entry("a key and target in other spellings",
		map[string]string{"Lab.Home.Arpa.": "Internal.Example."}, []string{"nas.floor.internal.example"},
		[]string{"floor.lab.home.arpa", "lab.home.arpa", "home.arpa"}),
	Entry("the target itself, which the rewrite doesn't answer below the key",
		map[string]string{"lab.home.arpa": "internal.example"}, []string{"internal.example"}, []string{}),
	Entry("mapped names outside the target",
		map[string]string{"lab.home.arpa": "internal.example"}, []string{"nas.other.example", "xinternal.example"},
		[]string{}),
	Entry("the key arpa itself",
		map[string]string{"arpa": "internal.example"}, []string{"nas.floor.home.internal.example"},
		[]string{"floor.home.arpa", "home.arpa"}),
	Entry("the key arpa itself, in another spelling",
		map[string]string{"ARPA.": "internal.example"}, []string{"nas.floor.home.internal.example"},
		[]string{"floor.home.arpa", "home.arpa"}),
	Entry("a key outside arpa",
		map[string]string{"lab.home.lan": "internal.example"}, []string{"nas.floor.internal.example"}, []string{}),
	Entry("a key that only ends in arpa",
		map[string]string{"xarpa": "internal.example"}, []string{"nas.floor.internal.example"}, []string{}),
	Entry("a key with an escaped dot in front of arpa, which is one label",
		map[string]string{`home\.arpa`: "internal.example"}, []string{"nas.floor.internal.example"}, []string{}),
	Entry("a cut at an escaped dot, as rewriteDomain makes it",
		map[string]string{"lab.home.arpa": "internal.example"}, []string{`a.nas\.internal.example`},
		[]string{`nas\.lab.home.arpa`, "home.arpa"}),
	Entry("an empty target, which answers every mapped name below the key",
		map[string]string{"lab.home.arpa": ""}, []string{"nas.floor", "nas"},
		[]string{"floor.lab.home.arpa", "lab.home.arpa", "home.arpa"}),
	Entry("an empty target and the root mapping of conditional",
		map[string]string{"home.arpa": ""}, []string{"."}, []string{}),
)
