package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing/iotest"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// Every message that arrives takes a token of the rate limit, and a client over its limit gets
// no reply: also to a message that cannot be read, which the DNS library and the DoH handler
// answered themselves.
var _ = Describe("A message that cannot be read", func() {
	const (
		// the first octet of the flags: a query, an UPDATE, a response
		query    = 0x00
		update   = dns.OpcodeUpdate << 3
		response = 0x80

		// the question for the A record of www.example.net
		question = "\x03www\x07example\x03net\x00\x00\x01\x00\x01"
	)

	// header returns the header of a message with flags in the first octet of them, which
	// announces count questions
	header := func(flags, count byte) []byte {
		return []byte{0x12, 0x34, flags, 0, 0, count, 0, 0, 0, 0, 0, 0}
	}

	// cut returns a message with flags whose one question ends in the middle
	cut := func(flags byte) []byte {
		return append(header(flags, 1), question[:3]...)
	}

	// twoAnnounced is a query whose header counts two questions, with one
	twoAnnounced := append(header(query, 2), question...)

	// announcing returns a query whose header counts the given numbers of answer and of additional
	// records, with what follows its question
	announcing := func(answers, additionals byte, records ...byte) []byte {
		msg := append(header(query, 1), question...)
		msg[7], msg[11] = answers, additionals

		return append(msg, records...)
	}

	// opt returns an OPT record for a payload size of 1232 with the DO bit, which announces
	// length octets of data and has data
	opt := func(length byte, data ...byte) []byte {
		return append([]byte{0, 0, byte(dns.TypeOPT), 0x04, 0xD0, 0, 0, 0x80, 0, 0, length}, data...)
	}

	// queries whose OPT record the DNS library does not unpack: an ECS option of a family that is
	// none, one with a prefix longer than an address, and more data than the message has
	var (
		noFamily   = announcing(0, 1, opt(8, 0, dns.EDNS0SUBNET, 0, 4, 0, 7, 0, 0)...)
		longPrefix = announcing(0, 1, opt(11, 0, dns.EDNS0SUBNET, 0, 7, 0, 1, 99, 0, 192, 0, 2)...)
		dataCutOff = announcing(0, 1, opt(100)...)

		// the first of them with its OPT record at the name "x." in place of the root
		misnamed = announcing(0, 1, append([]byte{1, 'x'}, opt(8, 0, dns.EDNS0SUBNET, 0, 4, 0, 7, 0, 0)...)...)
	)

	limited := func(ctx context.Context) *Server {
		GinkgoHelper()

		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")

		cfg := testConfig(upstream.Start())
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 1
		cfg.RateLimit.Burst = 1

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	// overUDP starts a server that allows one query a second, and returns what sends a message
	// to its UDP listener and returns the reply, or nil when none comes
	overUDP := func(ctx context.Context) func(msg []byte) *dns.Msg {
		GinkgoHelper()

		srv := limited(ctx)
		srv.Start(ctx, make(chan error, 10))

		send := func(msg []byte) *dns.Msg {
			GinkgoHelper()

			conn, err := (&net.Dialer{}).DialContext(ctx, "udp", srv.cfg.Ports.DNS[0])
			Expect(err).Should(Succeed())

			defer conn.Close()

			Expect(conn.SetDeadline(time.Now().Add(300 * time.Millisecond))).Should(Succeed())

			_, err = conn.Write(msg)
			Expect(err).Should(Succeed())

			out := make([]byte, dns.MaxMsgSize)

			n, err := conn.Read(out)
			if err != nil {
				return nil
			}

			reply := new(dns.Msg)
			Expect(reply.Unpack(out[:n])).Should(Succeed())

			return reply
		}

		// the listener is up once it answers the health check name, which takes no token
		probe, err := util.NewMsgWithQuestion("healthcheck.blocky.", dns.Type(dns.TypeA)).Pack()
		Expect(err).Should(Succeed())
		Eventually(func() *dns.Msg { return send(probe) }, "5s").ShouldNot(BeNil())

		return send
	}

	DescribeTable("takes a token on a DNS listener, and gets the refusal of the resolver chain by its header",
		func(ctx context.Context, msg []byte, rcode int) {
			send := overUDP(ctx)

			reply := send(msg)
			Expect(reply).ShouldNot(BeNil())
			Expect(reply.Rcode).Should(Equal(rcode))
			Expect(reply.Id).Should(Equal(uint16(0x1234)))
			Expect(reply.Response).Should(BeTrue())
			Expect(reply.Question).Should(BeEmpty())
			Expect(reply.Answer).Should(BeEmpty())

			// the token is taken: neither the same message nor a query gets a reply
			Expect(send(msg)).Should(BeNil())

			Expect(send(append(header(query, 1), question...))).Should(BeNil())
		},
		Entry("FORMERR for a query whose question ends in the middle", cut(query), dns.RcodeFormatError),
		Entry("FORMERR for two questions in the header and one in the message", twoAnnounced, dns.RcodeFormatError),
		Entry("NOTIMP for another opcode, whatever follows the header (RFC 8906 §3.1.4), as before",
			cut(update), dns.RcodeNotImplemented),
	)

	// "If there is a problem with processing the OPT record itself, [...] a FORMERR MUST be
	// returned. If this occurs, the response MUST include an OPT record" (RFC 6891 §7).
	DescribeTable("gets a FORMERR with an OPT record on a DNS listener when it has an OPT record",
		func(ctx context.Context, msg []byte) {
			send := overUDP(ctx)

			reply := send(msg)
			Expect(reply).ShouldNot(BeNil())
			Expect(reply.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(reply.Id).Should(Equal(uint16(0x1234)))
			Expect(reply.Question).Should(BeEmpty())
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Version()).Should(BeZero())
			Expect(reply.IsEdns0().Do()).Should(BeTrue(), "RFC 3225 §3")
			Expect(reply.IsEdns0().Option).Should(BeEmpty())

			// the token is taken
			Expect(send(msg)).Should(BeNil())
		},
		Entry("with an ECS option of a family that is none", noFamily),
		Entry("with an ECS option whose prefix is longer than an address", longPrefix),
		Entry("with more data than the message has", dataCutOff),
		Entry("at another name than the root, as the DNS library finds it", misnamed),
		Entry("and announces more additional records than that one", announcing(0, 3, opt(0)...)),
	)

	DescribeTable("still gets a FORMERR without an OPT record on a DNS listener when it ends before its records",
		func(ctx context.Context, msg []byte) {
			send := overUDP(ctx)

			reply := send(msg)
			Expect(reply).ShouldNot(BeNil())
			Expect(reply.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(reply.Question).Should(BeEmpty())
			Expect(reply.IsEdns0()).Should(BeNil())

			// the token is taken
			Expect(send(msg)).Should(BeNil())
		},
		Entry("two answer records in the header and none in the message", announcing(2, 0)),
		Entry("one additional record in the header, which a query may have, and none in the message", announcing(0, 1)),
	)

	post := func(body []byte, contentType string) func(context.Context) *http.Request {
		return func(ctx context.Context) *http.Request {
			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(body))
			request.Header.Set(contentTypeHeader, contentType)

			return request
		}
	}

	get := func(query string) func(context.Context) *http.Request {
		return func(ctx context.Context) *http.Request {
			return httptest.NewRequestWithContext(ctx, http.MethodGet, "/dns-query"+query, http.NoBody)
		}
	}

	DescribeTable("takes a token over DoH, where the next request gets the status 429",
		func(ctx context.Context, request func(context.Context) *http.Request, status, rcode int) {
			srv := limited(ctx)

			ask := func() *httptest.ResponseRecorder {
				answer := httptest.NewRecorder()

				req := request(ctx)
				if req.Method == http.MethodGet {
					srv.dohGetRequestHandler(answer, req)
				} else {
					srv.dohPostRequestHandler(answer, req)
				}

				return answer
			}

			first := ask()
			Expect(first).Should(HaveHTTPStatus(status))

			if status == http.StatusOK {
				reply := new(dns.Msg)
				Expect(reply.Unpack(first.Body.Bytes())).Should(Succeed())
				Expect(reply.Rcode).Should(Equal(rcode))
				Expect(reply.Question).Should(BeEmpty())
			}

			Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		},
		Entry("a query whose question ends in the middle", post(cut(query), dnsContentType), http.StatusBadRequest, 0),
		Entry("a response", post(cut(response), dnsContentType), http.StatusBadRequest, 0),
		Entry("less than a header", post([]byte{0x12, 0x34, 0x01}, dnsContentType), http.StatusBadRequest, 0),
		Entry("two questions in the header and one in the message, FORMERR",
			post(twoAnnounced, dnsContentType), http.StatusOK, dns.RcodeFormatError),
		Entry("another opcode with a question that ends in the middle, NOTIMP, as before",
			post(cut(update), dnsContentType), http.StatusOK, dns.RcodeNotImplemented),
		Entry("a body of another content type", post(cut(query), "text/plain"), http.StatusUnsupportedMediaType, 0),
		Entry("a body that cannot be read", func(ctx context.Context) *http.Request {
			body := iotest.ErrReader(errors.New("the body ends early"))

			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", body)
			request.Header.Set(contentTypeHeader, dnsContentType)

			return request
		}, http.StatusBadRequest, 0),
		Entry("a body over the limit of a message",
			post(make([]byte, dohMessageLimit+1), dnsContentType), http.StatusRequestEntityTooLarge, 0),
		Entry("no dns parameter", get(""), http.StatusBadRequest, 0),
		Entry("a dns parameter that is no base64url", get("?dns=%21%21"), http.StatusBadRequest, 0),
		Entry("a dns parameter over the limit of a message",
			get("?dns="+strings.Repeat("A", base64.RawURLEncoding.EncodedLen(dohMessageLimit)+1)), http.StatusRequestURITooLong, 0),
	)

	// It got the status 400, which has no OPT record (RFC 6891 §7).
	DescribeTable("gets a FORMERR with an OPT record over DoH when its OPT record is what can't be unpacked",
		func(ctx context.Context, msg []byte) {
			srv := limited(ctx)

			ask := func() *httptest.ResponseRecorder {
				answer := httptest.NewRecorder()
				srv.dohPostRequestHandler(answer, post(msg, dnsContentType)(ctx))

				return answer
			}

			first := ask()
			Expect(first).Should(HaveHTTPStatus(http.StatusOK))

			reply := new(dns.Msg)
			Expect(reply.Unpack(first.Body.Bytes())).Should(Succeed())
			Expect(reply.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(reply.Question).Should(BeEmpty())
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Do()).Should(BeTrue(), "RFC 3225 §3")

			Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		},
		Entry("an ECS option of a family that is none", noFamily),
		Entry("an ECS option whose prefix is longer than an address", longPrefix),
		Entry("more data than the message has", dataCutOff),
		Entry("an ECS option of a family that is none, at another name than the root", misnamed),
	)
})
