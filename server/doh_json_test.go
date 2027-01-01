package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/go-chi/chi/v5"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("JSON over DoH", Label("issue-2189"), func() {
	const jsonType = "application/dns-json"

	var (
		upstream *resolver.MockUDPUpstreamServer
		router   *chi.Mux
		cfg      *config.Config
	)

	BeforeEach(func(ctx context.Context) {
		upstream = resolver.NewMockUDPUpstreamServer().WithAnswerRR(
			"www.example.net. 300 IN CNAME target.example.net.",
			"target.example.net. 60 IN A 192.0.2.1",
		)
		cfg = testConfig()
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
	})

	JustBeforeEach(func(ctx context.Context) {
		cfg.Upstreams.Groups["default"] = []config.Upstream{upstream.Start()}
		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		router = chi.NewRouter()
		srv.registerDoHEndpoints(router, cfg)
		upstream.ResetCallCount()
	})

	ask := func(method, path, accept, contentType, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if contentType != "" {
			req.Header.Set(contentTypeHeader, contentType)
		}

		answer := httptest.NewRecorder()
		router.ServeHTTP(answer, req)

		return answer
	}

	expectJSON := func(answer *httptest.ResponseRecorder, status, qtype int, records string) {
		GinkgoHelper()
		Expect(answer).Should(HaveHTTPStatus(http.StatusOK))
		Expect(answer).Should(HaveHTTPHeaderWithValue(contentTypeHeader, jsonType))
		Expect(answer.Body.String()).Should(MatchJSON(fmt.Sprintf(`{
			"Status":%d,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,
			"Question":[{"name":"www.example.net.","type":%d}],"Answer":%s
		}`, status, qtype, records)))
	}

	DescribeTable("answers a name-only query with records in order and the minimum TTL",
		func(method, path, contentType, body string) {
			answer := ask(method, path, jsonType, contentType, body)
			expectJSON(answer, 0, 1, `[
				{"name":"www.example.net.","type":5,"TTL":300,"data":"target.example.net."},
				{"name":"target.example.net.","type":1,"TTL":60,"data":"192.0.2.1"}
			]`)
			Expect(answer).Should(HaveHTTPHeaderWithValue(cacheControlHeader, "max-age=60"))
			Expect(upstream.GetCallCount()).Should(Equal(1))
		},
		Entry("GET", http.MethodGet, "/dns-query?name=www.example.net", "", ""),
		Entry("GET with decimal escapes", http.MethodGet, "/dns-query?name=%5C119ww.example.net", "", ""),
		Entry("POST with decimal escapes", http.MethodPost, "/dns-query", jsonType, `{"name":"\\119ww.example.net"}`),
	)

	Context("DNSSEC flags", func() {
		BeforeEach(func() {
			upstream.WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				Expect(q.AuthenticatedData).Should(BeFalse())
				Expect(q.CheckingDisabled).Should(BeFalse())
				Expect(q.IsEdns0() != nil && q.IsEdns0().Do()).Should(BeFalse())

				return &dns.Msg{AuthenticatedData: true}
			})
		})

		DescribeTable("leaves AD and CD clear even if the upstream sets AD", func(params string) {
			answer := ask(http.MethodGet, "/dns-query?name=www.example.net"+params, jsonType, "", "")
			expectJSON(answer, dns.RcodeSuccess, 1, "[]")
			Expect(upstream.GetCallCount()).Should(Equal(1))
		},
			Entry("without DNSSEC parameters", ""),
			Entry("with unsupported do and cd parameters", "&do=1&cd=1"),
		)
	})

	Context("NULL records", func() {
		BeforeEach(func() {
			h := dns.RR_Header{Name: "www.example.net.", Rrtype: dns.TypeNULL, Class: dns.ClassINET, Ttl: 90}
			upstream.WithAnswerMsg(&dns.Msg{Answer: []dns.RR{
				&dns.NULL{Hdr: h, Data: ";payload"},
				&dns.NULL{Hdr: h, Data: "\xff\x00\x80"},
				&dns.NULL{Hdr: h},
			}})
		})

		It("preserves ASCII, binary and empty payloads as RFC 3597 data", func() {
			answer := ask(http.MethodGet, "/dns-query?name=www.example.net&type=NULL", jsonType, "", "")
			expectJSON(answer, 0, 10, `[
				{"name":"www.example.net.","type":10,"TTL":90,"data":"\\# 8 3b7061796c6f6164"},
				{"name":"www.example.net.","type":10,"TTL":90,"data":"\\# 3 ff0080"},
				{"name":"www.example.net.","type":10,"TTL":90,"data":"\\# 0"}
			]`)
		})
	})

	Context("unknown record types", func() {
		BeforeEach(func() {
			upstream.WithAnswerMsg(&dns.Msg{Answer: []dns.RR{&dns.RFC3597{
				Hdr:   dns.RR_Header{Name: "www.example.net.", Rrtype: 65000, Class: dns.ClassINET, Ttl: 60},
				Rdata: "ff00",
			}}})
		})

		It("returns only the RFC 3597 data without the CLASS and TYPE header", func() {
			answer := ask(http.MethodGet, "/dns-query?name=www.example.net&type=ANY", jsonType, "", "")
			expectJSON(answer, 0, 255, `[{"name":"www.example.net.","type":65000,"TTL":60,"data":"\\# 2 ff00"}]`)
		})
	})

	Context("AAAA questions", func() {
		BeforeEach(func() {
			upstream.WithAnswerRR("www.example.net. 120 IN AAAA 2001:db8::1")
		})

		const records = `[{"name":"www.example.net.","type":28,"TTL":120,"data":"2001:db8::1"}]`

		DescribeTable("answers a JSON POST without Accept", func(qtype string) {
			body := `{"name":"www.example.net.","type":` + qtype + `}`
			answer := ask(http.MethodPost, "/dns-query/client", "", jsonType, body)
			expectJSON(answer, 0, 28, records)
		},
			Entry("mixed case", `"AaAa"`),
			Entry("integer", "28"),
		)

		It("accepts a numeric type on GET", func() {
			answer := ask(http.MethodGet, "/dns-query/?name=www.example.net&type=28", jsonType, "", "")
			expectJSON(answer, 0, 28, records)
		})
	})

	Context("TXT records", func() {
		BeforeEach(func() {
			upstream.WithAnswerRR(`www.example.net. 90 IN TXT "one  two" "three"`)
		})

		It("preserves quotes and spaces", func() {
			answer := ask(http.MethodGet, "/dns-query?name=www.example.net&type=txt", jsonType, "", "")
			expectJSON(answer, 0, 16, `[{"name":"www.example.net.","type":16,"TTL":90,"data":"\"one  two\" \"three\""}]`)
		})
	})

	Context("MX records", func() {
		BeforeEach(func() {
			upstream.WithAnswerRR("www.example.net. 90 IN MX 10 mail.example.net.")
		})

		It("keeps the preference and exchange together", func() {
			answer := ask(http.MethodGet, "/dns-query?name=www.example.net&type=MX", jsonType, "", "")
			expectJSON(answer, 0, 15, `[{"name":"www.example.net.","type":15,"TTL":90,"data":"10 mail.example.net."}]`)
		})
	})

	for _, code := range []int{dns.RcodeNameError, dns.RcodeServerFailure} {
		Context(dns.RcodeToString[code], func() {
			BeforeEach(func() { upstream.WithAnswerError(code) })

			It("returns the DNS status with HTTP 200 and an empty array", func() {
				answer := ask(http.MethodPost, "/dns-query", "", jsonType, `{"name":"www.example.net"}`)
				expectJSON(answer, code, 1, "[]")
				Expect(answer).Should(HaveHTTPHeaderWithValue(cacheControlHeader, "max-age=0"))
			})
		})
	}

	Context("rate limiting", func() {
		BeforeEach(func() {
			cfg.RateLimit.Enable = true
			cfg.RateLimit.Rate = 1
			cfg.RateLimit.Burst = 1
		})

		It("shares the client's allowance across both methods", func() {
			first := ask(http.MethodGet, "/dns-query?name=www.example.net", jsonType, "", "")
			Expect(first).Should(HaveHTTPStatus(http.StatusOK))
			second := ask(http.MethodPost, "/dns-query", "", jsonType, `{"name":"www.example.net"}`)
			Expect(second).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		})
	})

	// Four label lengths and the root make this 256 bytes on the wire.
	tooLong := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 62)
	DescribeTableSubtree("rejects invalid JSON questions before resolution",
		func(query, body string) {
			It("returns HTTP 400 on GET", func() {
				get := ask(http.MethodGet, "/dns-query?"+query, jsonType, "", "")
				Expect(get).Should(HaveHTTPStatus(http.StatusBadRequest))
				Expect(upstream.GetCallCount()).Should(BeZero())
			})

			It("returns HTTP 400 on JSON POST", func() {
				post := ask(http.MethodPost, "/dns-query", "", jsonType, body)
				Expect(post).Should(HaveHTTPStatus(http.StatusBadRequest))
				Expect(post.Body.String()).ShouldNot(ContainSubstring(body))
				Expect(upstream.GetCallCount()).Should(BeZero())
			})
		},
		Entry("missing name", "type=A", `{"type":"A"}`),
		Entry("blank name", "name=%20", `{"name":" "}`),
		Entry("empty label", "name=a..b", `{"name":"a..b"}`),
		Entry("oversized name", "name="+tooLong, `{"name":"`+tooLong+`"}`),
		Entry("unknown mnemonic", "name=example.com&type=BADTYPE", `{"name":"example.com","type":"BADTYPE"}`),
		Entry("empty type", "name=example.com&type=", `{"name":"example.com","type":""}`),
		Entry("zero type", "name=example.com&type=0", `{"name":"example.com","type":0}`),
		Entry("unknown code", "name=example.com&type=65000", `{"name":"example.com","type":65000}`),
	)

	const validBody = `{"name":"private.example.com"}`

	It("accepts a JSON POST at the 512-byte limit", func() {
		body := validBody + strings.Repeat(" ", 512-len(validBody))
		answer := ask(http.MethodPost, "/dns-query", "", jsonType, body)
		Expect(answer).Should(HaveHTTPStatus(http.StatusOK))
		Expect(answer).Should(HaveHTTPHeaderWithValue(contentTypeHeader, jsonType))
	})

	DescribeTable("rejects invalid JSON bodies before resolution",
		func(body string, status int) {
			post := ask(http.MethodPost, "/dns-query", "", jsonType, body)
			Expect(post).Should(HaveHTTPStatus(status))
			Expect(post.Body.String()).ShouldNot(ContainSubstring("private.example.com"))
			Expect(upstream.GetCallCount()).Should(BeZero())
		},
		Entry("malformed object", `{"name":"private.example.com"`, http.StatusBadRequest),
		Entry("invalid UTF-8", `{"name":"`+"\xff"+`.example.com"}`, http.StatusBadRequest),
		Entry("trailing object", validBody+" {}", http.StatusBadRequest),
		Entry("fractional type", `{"name":"private.example.com","type":1.5}`, http.StatusBadRequest),
		Entry("null type", `{"name":"private.example.com","type":null}`, http.StatusBadRequest),
		Entry("one byte over the limit", validBody+strings.Repeat(" ", 513-len(validBody)), http.StatusRequestEntityTooLarge),
	)

	Context("DoH media types", func() {
		var query *dns.Msg
		var wire []byte

		BeforeEach(func() {
			query = new(dns.Msg).SetQuestion("www.example.net.", dns.TypeA)
			var err error
			wire, err = query.Pack()
			Expect(err).Should(Succeed())
		})

		expectBinary := func(answer *httptest.ResponseRecorder) {
			GinkgoHelper()
			Expect(answer).Should(HaveHTTPStatus(http.StatusOK))
			Expect(answer).Should(HaveHTTPHeaderWithValue(contentTypeHeader, dnsContentType))
			msg := new(dns.Msg)
			Expect(msg.Unpack(answer.Body.Bytes())).Should(Succeed())
			Expect(msg.Response).Should(BeTrue())
			Expect(msg.Question).Should(Equal(query.Question))
		}

		DescribeTable("negotiates GET using Accept", func(accept, want string) {
			path := "/dns-query?name=www.example.net&dns=" + base64.RawURLEncoding.EncodeToString(wire)
			answer := ask(http.MethodGet, path, accept, "", "")
			if want == dnsContentType {
				expectBinary(answer)
			} else {
				Expect(answer).Should(HaveHTTPStatus(http.StatusOK))
				Expect(answer).Should(HaveHTTPHeaderWithValue(contentTypeHeader, want))
			}
			Expect(answer.Header().Values("Vary")).Should(ContainElement("Accept"))
		},
			Entry("wildcard", "*/*", dnsContentType),
			Entry("quoted commas", `text/plain;note="x,application/dns-json,y"`, dnsContentType),
			Entry("JSON disabled", "application/dns-json;q=0", dnsContentType),
			Entry("binary wins a tie", "application/dns-json, application/dns-message", dnsContentType),
			Entry("higher binary quality", "application/dns-json;q=0.5, application/dns-message", dnsContentType),
			Entry("higher wildcard quality", "application/dns-json;q=0.5, */*;q=1", dnsContentType),
			Entry("higher JSON quality than wildcard", "*/*;q=0.2, application/dns-json;q=0.5", jsonType),
			Entry("more specific binary quality", "application/dns-json;q=0.5, */*;q=1, application/dns-message;q=0", jsonType),
			Entry("higher application wildcard quality", "application/dns-json;q=0.5, application/*;q=0.8", dnsContentType),
			Entry("more specific application wildcard", "application/dns-json;q=0.5, application/*;q=0.1, */*;q=1", jsonType),
			Entry("higher JSON quality", "application/dns-message;q=0.5, Application/DNS-JSON;q=0.8", jsonType),
		)

		It("uses the POST content type even when Accept requests the other format", func() {
			expectBinary(ask(http.MethodPost, "/dns-query", jsonType, dnsContentType, string(wire)))
			answer := ask(http.MethodPost, "/dns-query", dnsContentType, jsonType+"; charset=utf-8", `{"name":"www.example.net"}`)
			Expect(answer).Should(HaveHTTPStatus(http.StatusOK))
			Expect(answer).Should(HaveHTTPHeaderWithValue(contentTypeHeader, jsonType))
		})

		It("keeps binary validation and unsupported media errors", func() {
			Expect(ask(http.MethodGet, "/dns-query?name=www.example.net", "", "", "")).
				Should(HaveHTTPStatus(http.StatusBadRequest))
			Expect(ask(http.MethodGet, "/dns-query?name=www.example.net&type=A", "", "", "")).
				Should(HaveHTTPStatus(http.StatusBadRequest))
			Expect(ask(http.MethodGet, "/dns-query?dns=!", "*/*", "", "")).
				Should(HaveHTTPStatus(http.StatusBadRequest))
			Expect(ask(http.MethodPost, "/dns-query", jsonType, dnsContentType, "bad")).
				Should(HaveHTTPStatus(http.StatusBadRequest))
			Expect(ask(http.MethodPost, "/dns-query", jsonType, "application/json", "{}")).
				Should(HaveHTTPStatus(http.StatusUnsupportedMediaType))
		})
	})
})
