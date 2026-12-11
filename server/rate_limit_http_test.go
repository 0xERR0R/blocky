package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/0xERR0R/blocky/api"
	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// A query that the rate limiter drops gets no reply. An HTTP request cannot be left without a
// response, so over HTTP the client gets the status that says why (RFC 6585 §4).
var _ = Describe("A query that the rate limiter drops", func() {
	// rate 1 and burst 1: the second query of an address is dropped
	limited := func(ctx context.Context) *Server {
		GinkgoHelper()

		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")

		cfg := testConfig(upstream.Start())
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 1
		cfg.RateLimit.Burst = 1
		cfg.Statistics.Enable = true

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	query := func() []byte {
		GinkgoHelper()

		raw, err := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA)).Pack()
		Expect(err).Should(Succeed())

		return raw
	}

	post := func(ctx context.Context, srv *Server) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(query()))
		request.Header.Set(contentTypeHeader, dnsContentType)

		answer := httptest.NewRecorder()
		srv.dohPostRequestHandler(answer, request)

		return answer
	}

	get := func(ctx context.Context, srv *Server) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, http.MethodGet,
			"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(query()), nil)

		answer := httptest.NewRecorder()
		srv.dohGetRequestHandler(answer, request)

		return answer
	}

	DescribeTable("gets the status 429 over DoH, and no DNS message",
		func(ctx context.Context, ask func(context.Context, *Server) *httptest.ResponseRecorder) {
			srv := limited(ctx)

			answered := ask(ctx, srv)
			Expect(answered).Should(HaveHTTPStatus(http.StatusOK))
			Expect(new(dns.Msg).Unpack(answered.Body.Bytes())).Should(Succeed())

			dropped := ask(ctx, srv)
			Expect(dropped).Should(HaveHTTPStatus(http.StatusTooManyRequests))
			Expect(dropped.Header().Get(contentTypeHeader)).ShouldNot(Equal(dnsContentType))
		},
		Entry("POST", post),
		Entry("GET", get),
	)

	It("is counted as dropped, as before", func(ctx context.Context) {
		srv := limited(ctx)

		statistics, err := resolver.GetFromChainWithType[api.StatsProvider](srv.queryResolver)
		Expect(err).Should(Succeed())

		post(ctx, srv)
		post(ctx, srv)

		Eventually(func() int { return statistics.Stats().Summary.Dropped }).Should(Equal(1))
	})

	// A request that /api/query cannot read takes a token like a query: its 400 is no reply that
	// a client over its limit gets.
	DescribeTable("gets the status 429 from /api/query",
		func(ctx context.Context, body string, status int) {
			srv := limited(ctx)

			impl, err := srv.createOpenAPIInterfaceImpl()
			Expect(err).Should(Succeed())

			router := createHTTPRouter(srv.cfg, impl)

			ask := func() *httptest.ResponseRecorder {
				request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/query", strings.NewReader(body))
				request.Header.Set("Content-Type", "application/json")

				answer := httptest.NewRecorder()
				router.ServeHTTP(answer, request)

				return answer
			}

			Expect(ask()).Should(HaveHTTPStatus(status))
			Expect(ask()).Should(SatisfyAll(
				HaveHTTPStatus(http.StatusTooManyRequests),
				HaveHTTPBody("rate limit exceeded"),
			))

			statistics, err := resolver.GetFromChainWithType[api.StatsProvider](srv.queryResolver)
			Expect(err).Should(Succeed())

			Eventually(func() int { return statistics.Stats().Summary.Dropped }).Should(Equal(1))
		},
		Entry("after a query, as before", `{"query": "www.example.net", "type": "A"}`, http.StatusOK),
		Entry("after a type that is none", `{"query": "www.example.net", "type": "WRONGTYPE"}`, http.StatusBadRequest),
		Entry("after a body that is no JSON", `{"query": `, http.StatusBadRequest),
	)
})
