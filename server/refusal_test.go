package server

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"

	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// A query without a question is refused where every query is answered: by the resolver chain,
// below the rate limiter, with a reply that is formed like every other.
var _ = Describe("A query without a question", func() {
	answering := func() *resolver.MockUDPUpstreamServer {
		return resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")
	}

	noQuestion := func() *dns.Msg {
		q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA))
		q.Question = nil

		return q
	}

	// The DNS library's default refuses a message from its header alone, before it unpacks it. A
	// message without a question goes on to the resolver chain, and no other that the default
	// refuses: the library's own reply to a message that it cannot unpack has every question that
	// it read, and more than one of them can make it longer than the message.
	DescribeTable("goes on from a DNS listener, and nothing else that the library's default refuses",
		func(header dns.Header, action dns.MsgAcceptAction) {
			Expect(acceptQuery(header)).Should(Equal(action))
		},
		Entry("a query", dns.Header{Qdcount: 1}, dns.MsgAccept),
		Entry("no question", dns.Header{}, dns.MsgAccept),
		Entry("no question and an OPT record", dns.Header{Arcount: 1}, dns.MsgAccept),
		Entry("a NOTIFY without a question", dns.Header{Bits: dns.OpcodeNotify << 11}, dns.MsgAccept),
		Entry("two questions", dns.Header{Qdcount: 2}, dns.MsgReject),
		Entry("as many questions as a header can announce", dns.Header{Qdcount: 65535}, dns.MsgReject),
		Entry("no question, and more answer records than a query has", dns.Header{Ancount: 2}, dns.MsgReject),
		Entry("no question, and more additional records than a query has", dns.Header{Arcount: 3}, dns.MsgReject),
		Entry("more authority records than a query has", dns.Header{Qdcount: 1, Nscount: 2}, dns.MsgReject),
		Entry("another opcode, whatever its question count",
			dns.Header{Bits: dns.OpcodeUpdate << 11}, dns.MsgRejectNotImplemented),
		Entry("a response", dns.Header{Bits: 1 << 15}, dns.MsgIgnore),
	)

	DescribeTable("is FORMERR over a DNS listener, no longer than the query, and no upstream is asked",
		func(ctx context.Context, edns bool) {
			upstream := answering()
			send := serveUDP(ctx, testConfig(upstream.Start()))
			asked := upstream.GetCallCount()

			q := noQuestion()
			if edns {
				q.SetEdns0(1232, true)
			}

			r := send(q)

			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Response).Should(BeTrue())
			Expect(r.Question).Should(BeEmpty())
			Expect(r.Answer).Should(BeEmpty())
			Expect(r.IsEdns0() != nil).Should(Equal(edns), "RFC 6891 §6.1.1")
			Expect(r.Len()).Should(BeNumerically("<=", q.Len()))
			Expect(upstream.GetCallCount()).Should(Equal(asked))
		},
		Entry("without an OPT record", false),
		Entry("with the server's OPT record for a query with one", true),
	)

	// limited returns a server whose rate limit lets one query of an address through
	limited := func(ctx context.Context) *Server {
		cfg := testConfig(answering().Start())
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 1
		cfg.RateLimit.Burst = 1

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	It("takes a token of the rate limit, as every query does", func(ctx context.Context) {
		srv := limited(ctx)

		// what a DNS listener hands a message to, without the socket
		overDNS := func() *dns.Msg {
			w := &benchResponseWriter{client: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 40000}}
			srv.dnsServers[0].Handler.ServeDNS(w, noQuestion())

			return w.response
		}

		Expect(overDNS().Rcode).Should(Equal(dns.RcodeFormatError))
		Expect(overDNS()).Should(BeNil())

		overDoH := func() *httptest.ResponseRecorder {
			raw, err := noQuestion().Pack()
			Expect(err).Should(Succeed())

			post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
			post.Header.Set(contentTypeHeader, dnsContentType)
			post.RemoteAddr = "192.0.2.54:40000"

			answer := httptest.NewRecorder()
			srv.dohPostRequestHandler(answer, post)

			return answer
		}

		r := new(dns.Msg)
		Expect(r.Unpack(overDoH().Body.Bytes())).Should(Succeed())
		Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))

		Expect(overDoH()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
	})
})

// The DNS library lets a NOTIFY through, for servers that keep zones. Blocky keeps none: "If a
// NOTIFY request is received by a slave who does not implement the NOTIFY opcode, it will respond
// with a NOTIMP (unimplemented feature error) message" (RFC 1996 §3.12).
var _ = Describe("A NOTIFY", func() {
	notify := func() *dns.Msg {
		q := util.NewMsgWithQuestion("example.net.", dns.Type(dns.TypeSOA))
		q.Opcode = dns.OpcodeNotify

		return q
	}

	It("is NOTIMP over a DNS listener, with its opcode and its question", func(ctx context.Context) {
		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("example.net. 300 IN SOA ns. host. 1 2 3 4 5")
		send := serveUDP(ctx, testConfig(upstream.Start()))
		asked := upstream.GetCallCount()

		q := notify()
		r := send(q)

		Expect(r.Rcode).Should(Equal(dns.RcodeNotImplemented))
		Expect(r.Opcode).Should(Equal(dns.OpcodeNotify))
		Expect(r.Id).Should(Equal(q.Id))
		Expect(r.Question).Should(Equal(q.Question))
		Expect(r.Answer).Should(BeEmpty())
		Expect(upstream.GetCallCount()).Should(Equal(asked))
	})

	It("takes a token of the rate limit, on a DNS listener and over DoH", func(ctx context.Context) {
		cfg := testConfig(resolver.NewMockUDPUpstreamServer().WithAnswerRR("example.net. 300 IN A 192.0.2.1").Start())
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 1
		cfg.RateLimit.Burst = 1

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		overDNS := func() *dns.Msg {
			w := &benchResponseWriter{client: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 40000}}
			srv.dnsServers[0].Handler.ServeDNS(w, notify())

			return w.response
		}

		Expect(overDNS().Rcode).Should(Equal(dns.RcodeNotImplemented))
		Expect(overDNS()).Should(BeNil())

		raw, err := notify().Pack()
		Expect(err).Should(Succeed())

		overDoH := func() *httptest.ResponseRecorder {
			post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
			post.Header.Set(contentTypeHeader, dnsContentType)
			post.RemoteAddr = "192.0.2.54:40000"

			answer := httptest.NewRecorder()
			srv.dohPostRequestHandler(answer, post)

			return answer
		}

		r := new(dns.Msg)
		Expect(r.Unpack(overDoH().Body.Bytes())).Should(Succeed())
		Expect(r.Rcode).Should(Equal(dns.RcodeNotImplemented))
		Expect(r.Opcode).Should(Equal(dns.OpcodeNotify))

		Expect(overDoH()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
	})
})
