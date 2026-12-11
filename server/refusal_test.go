package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// A query that blocky does not serve is refused where every query is answered: below the rate
// limiter, and with a reply that is formed like every other.
var _ = Describe("A query that the server refuses", func() {
	answering := func() config.Upstream {
		return resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1").Start()
	}

	twoQuestions := func() *dns.Msg {
		q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA))
		q.Question = append(q.Question, dns.Question{Name: "second.example.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET})

		return q
	}

	// the health check name is answered above the rate limiter, to a query alone
	twoQuestionsOfAProbe := func() *dns.Msg {
		q := twoQuestions()
		q.Question[0].Name = "healthcheck.blocky."

		return q
	}

	noQuestion := func() *dns.Msg {
		q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA))
		q.Question = nil

		return q
	}

	update := func() *dns.Msg {
		q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA))
		q.Opcode = dns.OpcodeUpdate

		return q
	}

	notify := func() *dns.Msg {
		q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeSOA))
		q.Opcode = dns.OpcodeNotify

		return q
	}

	limited := func(ctx context.Context) *Server {
		GinkgoHelper()

		cfg := testConfig(answering())
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 1
		cfg.RateLimit.Burst = 1

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	It("is handed on by every DNS listener, which ignores only a response", func(ctx context.Context) {
		cfg := testConfig(answering())
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		const response, opcodeUpdate = 1 << 15, dns.OpcodeUpdate << 11

		Expect(srv.dnsServers).ShouldNot(BeEmpty())

		for _, listener := range srv.dnsServers {
			Expect(listener.MsgAcceptFunc(dns.Header{Qdcount: 2})).Should(Equal(dns.MsgAccept), listener.Net)
			Expect(listener.MsgAcceptFunc(dns.Header{})).Should(Equal(dns.MsgAccept), listener.Net)
			Expect(listener.MsgAcceptFunc(dns.Header{Bits: opcodeUpdate, Qdcount: 1})).Should(Equal(dns.MsgAccept), listener.Net)
			Expect(listener.MsgAcceptFunc(dns.Header{Bits: response, Qdcount: 1})).Should(Equal(dns.MsgIgnore), listener.Net)
		}
	})

	DescribeTable("gets a reply over UDP that is formed like every other",
		func(ctx context.Context, query func() *dns.Msg, rcode int) {
			q := query()
			q.SetEdns0(1232, true)

			r := serveUDP(ctx, testConfig(answering()))(q)

			Expect(r.Rcode).Should(Equal(rcode))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Opcode).Should(Equal(q.Opcode))
			Expect(r.Question).Should(HaveLen(min(len(q.Question), 1)))
			Expect(r.Question).Should(BeEquivalentTo(q.Question[:len(r.Question)]))
			Expect(r.Answer).Should(BeEmpty())
			Expect(r.IsEdns0()).ShouldNot(BeNil(), "RFC 6891 §6.1.1")
		},
		Entry("FORMERR for two questions, with the first", twoQuestions, dns.RcodeFormatError),
		Entry("FORMERR for two questions, also of the health check name", twoQuestionsOfAProbe, dns.RcodeFormatError),
		Entry("FORMERR for no question, without one", noQuestion, dns.RcodeFormatError),
		Entry("NOTIMP for another opcode, with that opcode", update, dns.RcodeNotImplemented),
		Entry("NOTIMP for a NOTIFY, which blocky does not implement", notify, dns.RcodeNotImplemented),
	)

	DescribeTable("takes a token of the rate limit on a DNS listener, as every query does",
		func(ctx context.Context, query func() *dns.Msg, rcode int) {
			srv := limited(ctx)

			// what the listener hands a message to, without the socket
			ask := func() *dns.Msg {
				w := &benchResponseWriter{client: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 40000}}
				srv.dnsServers[0].Handler.ServeDNS(w, query())

				return w.response
			}

			Expect(ask().Rcode).Should(Equal(rcode))
			Expect(ask()).Should(BeNil())
		},
		Entry("two questions", twoQuestions, dns.RcodeFormatError),
		Entry("two questions, the first for the health check name", twoQuestionsOfAProbe, dns.RcodeFormatError),
		Entry("no question", noQuestion, dns.RcodeFormatError),
		Entry("another opcode", update, dns.RcodeNotImplemented),
	)

	DescribeTable("takes a token of the rate limit over DoH",
		func(ctx context.Context, query func() *dns.Msg, rcode int) {
			srv := limited(ctx)

			raw, err := query().Pack()
			Expect(err).Should(Succeed())

			ask := func() *httptest.ResponseRecorder {
				post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
				post.Header.Set(contentTypeHeader, dnsContentType)

				answer := httptest.NewRecorder()
				srv.dohPostRequestHandler(answer, post)

				return answer
			}

			r := new(dns.Msg)
			Expect(r.Unpack(ask().Body.Bytes())).Should(Succeed())
			Expect(r.Rcode).Should(Equal(rcode))

			// the next one is over the limit
			Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		},
		Entry("two questions", twoQuestions, dns.RcodeFormatError),
		Entry("two questions, the first for the health check name", twoQuestionsOfAProbe, dns.RcodeFormatError),
		Entry("no question", noQuestion, dns.RcodeFormatError),
		Entry("another opcode", update, dns.RcodeNotImplemented),
	)

	// announcing returns a query whose header announces the given numbers of answer, authority
	// and additional records, of which it has none
	announcing := func(answers, authorities, additionals uint16) []byte {
		GinkgoHelper()

		raw, err := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA)).Pack()
		Expect(err).Should(Succeed())

		const answerCount, authorityCount, additionalCount = 6, 8, 10

		binary.BigEndian.PutUint16(raw[answerCount:], answers)
		binary.BigEndian.PutUint16(raw[authorityCount:], authorities)
		binary.BigEndian.PutUint16(raw[additionalCount:], additionals)

		return raw
	}

	// The DNS library cuts a count that runs past the end of a message: such a query would be
	// answered for the records that it has.
	DescribeTable("is refused with FORMERR, within the rate limit, when it ends before the records of its header",
		func(ctx context.Context, answers, authorities, additionals uint16) {
			srv := limited(ctx)
			raw := announcing(answers, authorities, additionals)

			// what the reader of a DNS listener hands on, to what the listener hands a message to
			onListener := func() *dns.Msg {
				handed := new(dns.Msg)
				Expect(handed.Unpack(handOn(slices.Clone(raw)))).Should(Succeed())

				w := &benchResponseWriter{client: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 40000}}
				srv.dnsServers[0].Handler.ServeDNS(w, handed)

				return w.response
			}

			overDoH := func() *httptest.ResponseRecorder {
				post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
				post.Header.Set(contentTypeHeader, dnsContentType)
				post.RemoteAddr = "192.0.2.54:40000"

				answer := httptest.NewRecorder()
				srv.dohPostRequestHandler(answer, post)

				return answer
			}

			r := onListener()
			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(r.Question).Should(BeEmpty())
			Expect(onListener()).Should(BeNil())

			r = new(dns.Msg)
			Expect(r.Unpack(overDoH().Body.Bytes())).Should(Succeed())
			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(overDoH()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		},
		Entry("65535 answer records", uint16(65535), uint16(0), uint16(0)),
		Entry("two authority records", uint16(0), uint16(2), uint16(0)),
		Entry("three additional records", uint16(0), uint16(0), uint16(3)),
		Entry("one additional record, which a query may have", uint16(0), uint16(0), uint16(1)),
	)

	// The one reply that is given outside the rate limit, on every listener: to a query that
	// cannot be unpacked. The DNS library answers it on a DNS listener, and DoH by its header.
	It("is refused outside the rate limit over DoH when it is a query that can't be unpacked, as before", func(ctx context.Context) {
		srv := limited(ctx)

		post := func(raw []byte) *httptest.ResponseRecorder {
			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
			request.Header.Set(contentTypeHeader, dnsContentType)

			answer := httptest.NewRecorder()
			srv.dohPostRequestHandler(answer, request)

			return answer
		}

		complete, err := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA)).Pack()
		Expect(err).Should(Succeed())

		// the header of a query for two names, and its first question
		cut, err := twoQuestions().Pack()
		Expect(err).Should(Succeed())

		cut = cut[:len(complete)]

		for range 2 {
			r := new(dns.Msg)
			Expect(r.Unpack(post(cut).Body.Bytes())).Should(Succeed())
			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(r.Question).Should(BeEmpty())
		}

		// it took no token: the first query is answered, the second one is over the limit
		r := new(dns.Msg)
		Expect(r.Unpack(post(complete).Body.Bytes())).Should(Succeed())
		Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
		Expect(post(complete)).Should(HaveHTTPStatus(http.StatusTooManyRequests))
	})
})
