package server

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/0xERR0R/blocky/api"
	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/stats"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The health check name is answered by the server itself, on every listener and as every reply
// is formed. An upstream that has an address for it shows when it is asked.
var _ = Describe("The health check name", func() {
	var upstream *resolver.MockUDPUpstreamServer

	probe := func() *dns.Msg {
		return util.NewMsgWithQuestion("healthcheck.blocky.", dns.Type(dns.TypeA))
	}

	BeforeEach(func() {
		upstream = resolver.NewMockUDPUpstreamServer().WithAnswerRR("healthcheck.blocky. 300 IN A 192.0.2.1")
	})

	It("is answered over UDP with an OPT record for a query that has one (RFC 6891 §6.1.1)", func(ctx context.Context) {
		send := serveUDP(ctx, testConfig(upstream.Start()))

		q := probe()
		q.SetEdns0(1232, true)

		r := send(q)

		Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
		Expect(r.Question).Should(Equal(q.Question))
		Expect(r.Answer).Should(BeEmpty())
		Expect(r.IsEdns0()).ShouldNot(BeNil())
		Expect(r.IsEdns0().Do()).Should(BeTrue())
	})

	var (
		thisHost   = net.IPv4(127, 0, 0, 1)
		allowed    = net.IPv4(192, 0, 2, 53)
		otherHost  = net.IPv4(198, 51, 100, 7)
		otherQuery = func() *dns.Msg { return util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeA)) }
	)

	// what a DNS listener hands a query from the address to, without the socket
	overDNS := func(_ context.Context, srv *Server, from net.IP, q *dns.Msg) *dns.Msg {
		w := &benchResponseWriter{client: &net.UDPAddr{IP: from, Port: 40000}}
		srv.dnsServers[0].Handler.ServeDNS(w, q)

		return w.response
	}

	// nil for a response without a DNS message
	overDoH := func(ctx context.Context, srv *Server, from net.IP, q *dns.Msg) *dns.Msg {
		raw, err := q.Pack()
		Expect(err).Should(Succeed())

		post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
		post.Header.Set(contentTypeHeader, dnsContentType)
		post.RemoteAddr = net.JoinHostPort(from.String(), "40000")

		answer := httptest.NewRecorder()
		srv.dohPostRequestHandler(answer, post)

		if answer.Header().Get(contentTypeHeader) != dnsContentType {
			return nil
		}

		r := new(dns.Msg)
		Expect(r.Unpack(answer.Body.Bytes())).Should(Succeed())

		return r
	}

	newServer := func(ctx context.Context, adapt func(cfg *config.Config)) *Server {
		cfg := testConfig(upstream.Start())
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
		adapt(cfg)

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	// one query a second for each address, but for the allowlist
	limited := func(cfg *config.Config) {
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 1
		cfg.RateLimit.Burst = 1
		cfg.RateLimit.Allowlist = []string{allowed.String()}
		Expect(cfg.RateLimit.ValidateForTest()).Should(Succeed())
	}

	type asker = func(context.Context, *Server, net.IP, *dns.Msg) *dns.Msg

	DescribeTable("is answered over DoH too, and no upstream is asked for it",
		func(ctx context.Context, from net.IP) {
			srv := newServer(ctx, func(*config.Config) {})

			asked := upstream.GetCallCount()

			r := overDoH(ctx, srv, from, probe())

			Expect(r).ShouldNot(BeNil())
			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(BeEmpty())
			Expect(upstream.GetCallCount()).Should(Equal(asked))
		},
		Entry("from this host", thisHost),
		Entry("from another address", otherHost),
	)

	// A probe that is dropped reports a Blocky that serves as unhealthy.
	DescribeTable("takes no token of the rate limit",
		func(ctx context.Context, ask asker, from net.IP) {
			srv := newServer(ctx, limited)

			for range 3 {
				Expect(ask(ctx, srv, from, probe())).ShouldNot(BeNil())
			}

			// the one token of this host is still there, and no second one
			Expect(ask(ctx, srv, thisHost, otherQuery())).ShouldNot(BeNil())
			Expect(ask(ctx, srv, thisHost, otherQuery())).Should(BeNil())
		},
		Entry("from this host, as before on a DNS listener", overDNS, thisHost),
		Entry("from an address in the allowlist, as before on a DNS listener", overDNS, allowed),
	)

	// The reply to any address above the limiter would be a reply without a limit. Over HTTP no
	// query is a probe: a reverse proxy on this host asks from a loopback address for callers
	// that are not this host.
	DescribeTable("takes a token like any query, and no upstream is asked for it",
		func(ctx context.Context, ask asker, from net.IP) {
			srv := newServer(ctx, limited)

			asked := upstream.GetCallCount()

			r := ask(ctx, srv, from, probe())
			Expect(r).ShouldNot(BeNil())
			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(BeEmpty())
			Expect(upstream.GetCallCount()).Should(Equal(asked))

			// the one token of the address is spent
			Expect(ask(ctx, srv, from, probe())).Should(BeNil())
			Expect(ask(ctx, srv, from, otherQuery())).Should(BeNil())
		},
		Entry("from another address, on a DNS listener", overDNS, otherHost),
		Entry("from another address, over DoH", overDoH, otherHost),
		Entry("from this host, over DoH", overDoH, thisHost),
	)

	It("takes a token of this host from /api/query too", func(ctx context.Context) {
		srv := newServer(ctx, limited)

		impl, err := srv.createOpenAPIInterfaceImpl()
		Expect(err).Should(Succeed())

		router := createHTTPRouter(srv.cfg, impl)

		ask := func() *httptest.ResponseRecorder {
			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/query",
				strings.NewReader(`{"query": "healthcheck.blocky", "type": "A"}`))
			request.Header.Set("Content-Type", "application/json")
			request.RemoteAddr = net.JoinHostPort(thisHost.String(), "40000")

			answer := httptest.NewRecorder()
			router.ServeHTTP(answer, request)

			return answer
		}

		Expect(ask()).Should(HaveHTTPStatus(http.StatusOK))
		Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
	})

	// The allowlist exempts its addresses from the limit. Over DoH it does not make the name a
	// probe's.
	It("is in the statistics with a rate limit, unless it is a probe", func(ctx context.Context) {
		srv := newServer(ctx, func(cfg *config.Config) {
			limited(cfg)
			cfg.Statistics.Enable = true
		})

		statistics, err := resolver.GetFromChainWithType[api.StatsProvider](srv.queryResolver)
		Expect(err).Should(Succeed())

		Expect(overDNS(ctx, srv, thisHost, probe())).ShouldNot(BeNil())
		Expect(overDNS(ctx, srv, allowed, probe())).ShouldNot(BeNil())
		Expect(overDoH(ctx, srv, allowed, probe())).ShouldNot(BeNil())
		Expect(overDNS(ctx, srv, otherHost, probe())).ShouldNot(BeNil())
		Expect(overDNS(ctx, srv, thisHost, otherQuery())).ShouldNot(BeNil())

		// The statistics take the queries in their order: with the last one, all are in.
		Eventually(func(g Gomega) {
			result := statistics.Stats()
			g.Expect(result.TopDomains).Should(ConsistOf(
				stats.NameCount{Name: "healthcheck.blocky", Count: 2},
				stats.NameCount{Name: "example.com", Count: 1},
			))
			g.Expect(result.TopClients).Should(ConsistOf(
				stats.NameCount{Name: allowed.String(), Count: 1},
				stats.NameCount{Name: otherHost.String(), Count: 1},
				stats.NameCount{Name: thisHost.String(), Count: 1},
			))
			g.Expect(result.Summary.Queries).Should(Equal(3))
		}).Should(Succeed())
	})

	// Without a rate limit the name is answered first, for every address, as the handler of the
	// DNS listeners answered it: a probe does not wait for the name of its client, and is not
	// counted. With one, a query from another address is one like any other there too.
	DescribeTable("waits for the client name lookup, and is in the statistics, with a rate limit alone",
		func(ctx context.Context, ask asker, adapt func(*config.Config), lookups, counted int) {
			lookup := resolver.NewMockUDPUpstreamServer().WithAnswerRR("7.100.51.198.in-addr.arpa. 300 IN PTR other.example.")

			srv := newServer(ctx, func(cfg *config.Config) {
				adapt(cfg)
				cfg.ClientLookup.Upstream = lookup.Start()
				cfg.Statistics.Enable = true
			})

			statistics, err := resolver.GetFromChainWithType[api.StatsProvider](srv.queryResolver)
			Expect(err).Should(Succeed())

			// what the server asked the upstream when it started is not counted
			asked := lookup.GetCallCount()

			Expect(ask(ctx, srv, otherHost, probe())).ShouldNot(BeNil())
			Expect(lookup.GetCallCount() - asked).Should(Equal(lookups))

			// With the query after it, the statistics have taken the one for the name too.
			Expect(ask(ctx, srv, thisHost, otherQuery())).ShouldNot(BeNil())

			Eventually(func() int { return statistics.Stats().Summary.Queries }).Should(Equal(counted + 1))
			Consistently(func() int { return statistics.Stats().Summary.Queries }, "200ms").Should(Equal(counted + 1))
		},
		Entry("without one, on a DNS listener: neither", overDNS, func(*config.Config) {}, 0, 0),
		Entry("without one, over DoH: neither", overDoH, func(*config.Config) {}, 0, 0),
		Entry("with one, on a DNS listener: both", overDNS, limited, 1, 1),
	)
})
