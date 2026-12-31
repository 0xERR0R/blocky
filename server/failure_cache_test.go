package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// briefFailures makes cfg keep a failed query for a millisecond (caching.cacheTimeFailure), for a
// spec that asks a query again once its upstream answers. What it returns waits until a failed
// query is asked again, also one whose failure followed another.
func briefFailures(cfg *config.Config) (wait func()) {
	cfg.Caching.CacheTimeFailure = config.Duration(time.Millisecond)

	return func() { time.Sleep(10 * time.Millisecond) }
}

var _ = Describe("Server with an upstream that cannot resolve a query", func() {
	why := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeProhibited}
	// what the client is told of it: the error, with its source in the text (RFC 8914 section 3)
	told := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeProhibited, ExtraText: "upstream"}

	// refusing returns an upstream that answers every query with REFUSED and an extended DNS error
	refusing := func() *resolver.MockUDPUpstreamServer {
		return resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			reply := new(dns.Msg).SetRcode(request, dns.RcodeRefused)
			util.SetEdns0Option(reply, why)

			return reply
		})
	}

	// query returns an A query for name, with EDNS
	query := func(name string) *dns.Msg {
		q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
		q.SetEdns0(1232, false)

		return q
	}

	It("asks the upstream once for a query that it answers with a failure, and repeats that failure", func(ctx context.Context) {
		upstream := refusing()
		send := serveUDP(ctx, testConfig(upstream.Start()))

		// the server asked the upstream its test query when it started
		started := upstream.GetCallCount()

		for range 3 {
			q := query("www.example.org.")
			r := send(q)

			Expect(r.Rcode).Should(Equal(dns.RcodeRefused))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(Equal(told))
		}

		Expect(upstream.GetCallCount() - started).Should(Equal(1))

		// another name is another query
		Expect(send(query("other.example.org.")).Rcode).Should(Equal(dns.RcodeRefused))
		Expect(upstream.GetCallCount() - started).Should(Equal(2))
	})

	It("tries the upstream once for a query that gets no reply, and answers SERVFAIL at once after that", func(ctx context.Context) {
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(*dns.Msg) *dns.Msg { return nil })

		cfg := testConfig(upstream.Start())
		cfg.Upstreams.Timeout = config.Duration(50 * time.Millisecond)

		send := serveUDP(ctx, cfg)

		Expect(send(query("www.example.org.")).Rcode).Should(Equal(dns.RcodeServerFailure))

		tries := upstream.GetCallCount()
		Expect(tries).Should(BeNumerically(">", 0))

		start := time.Now()

		Expect(send(query("www.example.org.")).Rcode).Should(Equal(dns.RcodeServerFailure))
		Expect(time.Since(start)).Should(BeNumerically("<", cfg.Upstreams.Timeout.ToDuration()))
		Expect(upstream.GetCallCount()).Should(Equal(tries))
	})

	It("asks the upstream again after the cache flush of the API", func(ctx context.Context) {
		upstream := refusing()

		cfg := testConfig(upstream.Start())
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		impl, err := srv.createOpenAPIInterfaceImpl()
		Expect(err).Should(Succeed())

		router := createHTTPRouter(srv.cfg, impl)

		ask := func() *dns.Msg {
			w := &benchResponseWriter{client: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
			srv.dnsServers[0].Handler.ServeDNS(w, query("www.example.org."))

			return w.response
		}

		started := upstream.GetCallCount()

		for range 2 {
			Expect(ask().Rcode).Should(Equal(dns.RcodeRefused))
		}

		Expect(upstream.GetCallCount() - started).Should(Equal(1))

		flushed := httptest.NewRecorder()
		router.ServeHTTP(flushed, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/cache/flush", nil))
		Expect(flushed).Should(HaveHTTPStatus(http.StatusOK))

		Expect(ask().Rcode).Should(Equal(dns.RcodeRefused))
		Expect(upstream.GetCallCount() - started).Should(Equal(2))
	})

	It("asks the upstream once for the keys of a zone that it fails to give, for two names of the zone", func(ctx context.Context) {
		var keysAsked atomic.Int32

		// the answer to a question comes with a signature of the zone, and the query for the keys
		// of the zone fails
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			question := request.Question[0]

			if question.Qtype == dns.TypeDNSKEY {
				keysAsked.Add(1)

				return new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
			}

			reply := new(dns.Msg).SetReply(request)
			reply.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.IPv4(192, 0, 2, 1),
				},
				&dns.RRSIG{
					Hdr:         dns.RR_Header{Name: question.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
					TypeCovered: dns.TypeA, Algorithm: dns.ECDSAP256SHA256, Labels: 3, OrigTtl: 300,
					Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
					Expiration: uint32(time.Now().Add(time.Hour).Unix()),
					KeyTag:     1, SignerName: "example.org.", Signature: "AAAA",
				},
			}

			return reply
		})

		cfg := testConfig(upstream.Start())
		cfg.DNSSEC.Validate = true
		cfg.DNSSEC.TrustAnchors = []string{
			"example.org. 300 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3",
		}

		send := serveUDP(ctx, cfg)

		// The validator asks for the keys, beside the query of the client. Their failure is kept
		// for the second name too, whose own query is asked.
		for _, name := range []string{"a.example.org.", "b.example.org."} {
			Expect(send(query(name)).Rcode).Should(Equal(dns.RcodeServerFailure))
		}

		Expect(keysAsked.Load()).Should(Equal(int32(1)))
	})

	It("asks the upstream once for the target of a customDNS alias that it answers with a failure", func(ctx context.Context) {
		upstream := refusing()

		cfg := testConfig(upstream.Start())
		cfg.CustomDNS.Mapping = config.CustomDNSMapping{"alias.example.org": {&dns.CNAME{Target: "target.example.net."}}}

		send := serveUDP(ctx, cfg)
		started := upstream.GetCallCount()

		for range 2 {
			r := send(query("alias.example.org."))

			Expect(r.Rcode).Should(Equal(dns.RcodeRefused))
			Expect(r.Answer).Should(BeEmpty())
			Expect(util.GetEdns0Option[*dns.EDNS0_EDE](r)).Should(Equal(told))
		}

		Expect(upstream.GetCallCount() - started).Should(Equal(1))
	})
})
