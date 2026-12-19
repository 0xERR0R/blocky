package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing/iotest"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver"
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

	// an A record for the root name that announces more data than it has
	overrun := []byte{0, 0, byte(dns.TypeA), 0, dns.ClassINET, 0, 0, 0, 60, 0, 100}

	// versioned returns the OPT record above in the EDNS version given
	versioned := func(version, length byte, data ...byte) []byte {
		record := opt(length, data...)
		record[6] = version

		return record
	}

	// with returns msg, which has no record, with the additional records given, counted in its header
	with := func(msg []byte, records ...[]byte) []byte {
		msg = slices.Clone(msg)
		msg[11] = byte(len(records))

		return append(msg, slices.Concat(records...)...)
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

	// limitedConfig returns the configuration of a server that allows one query a second
	limitedConfig := func() *config.Config {
		GinkgoHelper()

		upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")

		cfg := testConfig(upstream.Start())
		cfg.RateLimit.Enable = true
		cfg.RateLimit.Rate = 1
		cfg.RateLimit.Burst = 1

		return cfg
	}

	limited := func(ctx context.Context) *Server {
		GinkgoHelper()

		cfg := limitedConfig()
		cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}

		srv, err := NewServer(ctx, cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		return srv
	}

	// overUDP starts a server that allows one query a second, and returns what sends a message
	// to its UDP listener and returns the reply, or nil when none comes
	overUDP := func(ctx context.Context) func(msg []byte) *dns.Msg {
		GinkgoHelper()

		// serveUDP waits for the server's own answer to the health check name, which takes no token
		cfg := limitedConfig()
		serveUDP(ctx, cfg)

		return func(msg []byte) *dns.Msg {
			GinkgoHelper()

			conn, err := (&net.Dialer{}).DialContext(ctx, "udp", cfg.Ports.DNS[0])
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
	}

	// asked is the question of these messages, as a reply has it
	asked := []dns.Question{{Name: "www.example.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}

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
		Entry("NOTIMP for another opcode, whatever follows the header (RFC 8906 §3.1.4), as before",
			cut(update), dns.RcodeNotImplemented),
	)

	// The DNS library's FORMERR had the question that it read. A client that matches a reply by
	// its question takes no other.
	DescribeTable("gets the refusal with its question, and without an OPT record, on a DNS listener when none can be used",
		func(ctx context.Context, msg []byte, rcode int) {
			send := overUDP(ctx)

			reply := send(msg)
			Expect(reply).ShouldNot(BeNil())
			Expect(reply.Rcode).Should(Equal(rcode))
			Expect(reply.Id).Should(Equal(uint16(0x1234)))
			Expect(reply.Question).Should(Equal(asked))
			Expect(reply.Answer).Should(BeEmpty())
			Expect(reply.Extra).Should(BeEmpty())

			// no longer than the message
			Expect(reply.Len()).Should(BeNumerically("<=", len(msg)))

			// the token is taken
			Expect(send(msg)).Should(BeNil())
		},
		Entry("FORMERR for two answer records in the header and none in the message", announcing(2, 0), dns.RcodeFormatError),
		Entry("FORMERR for one additional record in the header, which a query may have, and none in the message",
			announcing(0, 1), dns.RcodeFormatError),
		Entry("FORMERR for two questions in the header and one in the message", twoAnnounced, dns.RcodeFormatError),
		Entry("FORMERR for a record that can't be unpacked", announcing(0, 1, overrun...), dns.RcodeFormatError),
		Entry("FORMERR for an OPT record behind a record that can't be unpacked",
			announcing(0, 2, slices.Concat(overrun, opt(0))...), dns.RcodeFormatError),
		Entry("FORMERR for an OPT record that ends after its type, where a refusal with one would be longer than the message",
			announcing(0, 1, opt(0)[:3]...), dns.RcodeFormatError),
		Entry("FORMERR for an OPT record of version 1 that ends inside the length of its data, which leaves no room either",
			announcing(0, 1, versioned(1, 0)[:10]...), dns.RcodeFormatError),
		Entry("NOTIMP for another opcode that ends before a record of its header",
			func() []byte {
				msg := append(header(update, 1), question...)
				msg[7] = 1

				return msg
			}(), dns.RcodeNotImplemented),
	)

	// "If there is a problem with processing the OPT record itself, [...] a FORMERR MUST be
	// returned. If this occurs, the response MUST include an OPT record", and "The minimal
	// response MUST be the DNS header, question section, and an OPT record" (RFC 6891 §7).
	DescribeTable("gets a FORMERR with its question and an OPT record on a DNS listener when it has an OPT record",
		func(ctx context.Context, msg []byte) {
			send := overUDP(ctx)

			reply := send(msg)
			Expect(reply).ShouldNot(BeNil())
			Expect(reply.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(reply.Id).Should(Equal(uint16(0x1234)))
			Expect(reply.Question).Should(Equal(asked))
			Expect(reply.Extra).Should(HaveLen(1))
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Version()).Should(BeZero())
			Expect(reply.IsEdns0().Do()).Should(BeTrue(), "RFC 3225 §3")
			Expect(reply.IsEdns0().Option).Should(BeEmpty())

			// no longer than the query, which has the question and a whole OPT record
			Expect(reply.Len()).Should(BeNumerically("<=", len(msg)))

			// the token is taken
			Expect(send(msg)).Should(BeNil())
		},
		Entry("with an ECS option of a family that is none", noFamily),
		Entry("with an ECS option whose prefix is longer than an address", longPrefix),
		Entry("with more data than the message has", dataCutOff),
		Entry("at another name than the root, as the DNS library finds it", misnamed),
		Entry("and announces more additional records than that one", announcing(0, 3, opt(0)...)),
	)

	// an ECS option of a family that is none, which the DNS library does not unpack
	badOption := []byte{0, dns.EDNS0SUBNET, 0, 4, 0, 7, 0, 0}

	// "If a responder does not implement the VERSION level of the request, then it MUST respond
	// with RCODE=BADVERS" (RFC 6891 §6.1.3), and "The only part of the OPT record that needs to
	// be examined is the version field" (RFC 8906 §7).
	DescribeTable("gets BADVERS with its question and an OPT record on a DNS listener when its OPT record is in an EDNS version above 0",
		func(ctx context.Context, msg []byte) {
			send := overUDP(ctx)

			reply := send(msg)
			Expect(reply).ShouldNot(BeNil())
			Expect(reply.Rcode).Should(Equal(dns.RcodeBadVers))
			Expect(reply.Id).Should(Equal(uint16(0x1234)))
			Expect(reply.Question).Should(Equal(asked))
			Expect(reply.Extra).Should(HaveLen(1))
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Version()).Should(BeZero())
			Expect(reply.IsEdns0().Do()).Should(BeTrue(), "RFC 3225 §3")

			// no longer than the query
			Expect(reply.Len()).Should(BeNumerically("<=", len(msg)))

			// the token is taken
			Expect(send(msg)).Should(BeNil())
		},
		Entry("with an option that can't be unpacked", announcing(0, 1, versioned(1, 8, badOption...)...)),
		Entry("with more data than the message has", announcing(0, 1, versioned(1, 100)...)),
		Entry("and announces more additional records than that one", announcing(0, 3, versioned(1, 0)...)),
		Entry("in the version 255", announcing(0, 1, versioned(255, 8, badOption...)...)),
	)

	// The chain refuses these for another fault before it looks at the version. So does it where
	// the message cannot be read: the refusal is that of the same message that can be.
	DescribeTable("is refused on a DNS listener as the same message is that can be read, whatever the version of its OPT record",
		func(ctx context.Context, msg []byte, rcode int) {
			send := overUDP(ctx)

			reply := send(msg)
			Expect(reply).ShouldNot(BeNil())
			Expect(reply.Rcode).Should(Equal(rcode))
			Expect(reply.Question).Should(Equal(asked))
			Expect(reply.Extra).Should(HaveLen(1))
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Version()).Should(BeZero())
		},
		Entry("FORMERR for an OPT record at another name than the root",
			with(announcing(0, 0), append([]byte{1, 'x'}, versioned(1, 8, badOption...)...)), dns.RcodeFormatError),
		Entry("FORMERR for two OPT records, the last in version 1",
			with(announcing(0, 0), opt(8, badOption...), versioned(1, 0)), dns.RcodeFormatError),
		Entry("FORMERR for two OPT records, the first in version 1",
			with(announcing(0, 0), versioned(1, 8, badOption...), opt(0)), dns.RcodeFormatError),
		Entry("FORMERR for two questions",
			with(slices.Concat(header(query, 2), []byte(question), []byte(question)), versioned(1, 8, badOption...)),
			dns.RcodeFormatError),
		Entry("NOTIMP for another opcode",
			with(append(header(update, 1), question...), versioned(1, 8, badOption...)), dns.RcodeNotImplemented),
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
		func(ctx context.Context, request func(context.Context) *http.Request, status, rcode, questions int) {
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
				Expect(reply.Question).Should(HaveLen(questions))
				Expect(reply.Extra).Should(BeEmpty())
			}

			Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		},
		Entry("a query whose question ends in the middle", post(cut(query), dnsContentType), http.StatusBadRequest, 0, 0),
		Entry("a query with a record that can't be unpacked and without an OPT record, as before",
			post(announcing(0, 1, overrun...), dnsContentType), http.StatusBadRequest, 0, 0),
		Entry("a response", post(cut(response), dnsContentType), http.StatusBadRequest, 0, 0),
		Entry("less than a header", post([]byte{0x12, 0x34, 0x01}, dnsContentType), http.StatusBadRequest, 0, 0),
		Entry("two questions in the header and one in the message, FORMERR with the question",
			post(twoAnnounced, dnsContentType), http.StatusOK, dns.RcodeFormatError, 1),
		Entry("two answer records in the header and none in the message, FORMERR with the question",
			post(announcing(2, 0), dnsContentType), http.StatusOK, dns.RcodeFormatError, 1),
		Entry("another opcode with a question that ends in the middle, NOTIMP, as before",
			post(cut(update), dnsContentType), http.StatusOK, dns.RcodeNotImplemented, 0),
		Entry("a body of another content type", post(cut(query), "text/plain"), http.StatusUnsupportedMediaType, 0, 0),
		Entry("a body that cannot be read", func(ctx context.Context) *http.Request {
			body := iotest.ErrReader(errors.New("the body ends early"))

			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", body)
			request.Header.Set(contentTypeHeader, dnsContentType)

			return request
		}, http.StatusBadRequest, 0, 0),
		Entry("a body over the limit of a message",
			post(make([]byte, dohMessageLimit+1), dnsContentType), http.StatusRequestEntityTooLarge, 0, 0),
		Entry("no dns parameter", get(""), http.StatusBadRequest, 0, 0),
		Entry("a dns parameter that is no base64url", get("?dns=%21%21"), http.StatusBadRequest, 0, 0),
		Entry("a dns parameter over the limit of a message",
			get("?dns="+strings.Repeat("A", base64.RawURLEncoding.EncodedLen(dohMessageLimit)+1)), http.StatusRequestURITooLong, 0, 0),
	)

	// It got the status 400, which has no OPT record (RFC 6891 §7).
	DescribeTable("gets a FORMERR with its question and an OPT record over DoH when its OPT record is what can't be unpacked",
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
			Expect(reply.Question).Should(Equal(asked))
			Expect(reply.Extra).Should(HaveLen(1))
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Do()).Should(BeTrue(), "RFC 3225 §3")

			Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		},
		Entry("an ECS option of a family that is none", noFamily),
		Entry("an ECS option whose prefix is longer than an address", longPrefix),
		Entry("more data than the message has", dataCutOff),
		Entry("an ECS option of a family that is none, at another name than the root", misnamed),
	)

	DescribeTable("gets BADVERS with its question and an OPT record over DoH when its OPT record is in an EDNS version above 0",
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
			Expect(reply.Rcode).Should(Equal(dns.RcodeBadVers))
			Expect(reply.Question).Should(Equal(asked))
			Expect(reply.Extra).Should(HaveLen(1))
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Version()).Should(BeZero())

			Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		},
		Entry("with an option that can't be unpacked", announcing(0, 1, versioned(1, 8, badOption...)...)),
		Entry("with more data than the message has", announcing(0, 1, versioned(1, 100)...)),
	)

	// the Padding option with six octets of data
	padding := []byte{0, dns.EDNS0PADDING, 0, 6, 0, 0, 0, 0, 0, 0}

	// Queries with the Padding option that the DNS library does not unpack: one with an option
	// after it that can't be unpacked; one that announces more additional records than its OPT
	// record; one with an OPT record before that one, which has an option that can't be unpacked;
	// and the first of them in EDNS version 1.
	var (
		paddedBadOption  = with(announcing(0, 0), opt(18, slices.Concat(padding, badOption)...))
		paddedAnnouncing = announcing(0, 3, opt(10, padding...)...)
		paddedLast       = with(announcing(0, 0), opt(8, badOption...), opt(10, padding...))
		paddedVersion    = with(announcing(0, 0), versioned(1, 18, slices.Concat(padding, badOption)...))
	)

	// overTLS returns the reply to msg over DoH with TLS, and how long it is on the wire
	overTLS := func(ctx context.Context, msg []byte) (reply *dns.Msg, packed int) {
		GinkgoHelper()

		srv := limited(ctx)

		request := post(msg, dnsContentType)(ctx)
		request.TLS = new(tls.ConnectionState)

		answer := httptest.NewRecorder()
		srv.dohPostRequestHandler(answer, request)

		Expect(answer).Should(HaveHTTPStatus(http.StatusOK))

		reply = new(dns.Msg)
		Expect(reply.Unpack(answer.Body.Bytes())).Should(Succeed())

		return reply, answer.Body.Len()
	}

	// expectPadded expects reply, which is packed long on the wire, to be a refusal with rcode
	// that is padded
	expectPadded := func(reply *dns.Msg, packed, rcode int) {
		GinkgoHelper()

		Expect(reply.Rcode).Should(Equal(rcode))
		Expect(reply.Question).Should(Equal(asked))
		Expect(reply.IsEdns0()).ShouldNot(BeNil())
		Expect(reply.IsEdns0().Option).Should(HaveLen(1))
		Expect(reply.IsEdns0().Option[0].Option()).Should(BeEquivalentTo(dns.EDNS0PADDING))
		Expect(packed).Should(Equal(paddingBlockSize))
	}

	// "Responders MUST pad DNS responses when the respective DNS query included the 'Padding'
	// option" (RFC 7830 §4), over an encrypted transport (§6). The refusal is such a response.
	DescribeTable("gets a padded refusal over DoH with TLS when its OPT record has the Padding option",
		func(ctx context.Context, msg []byte, rcode int) {
			reply, packed := overTLS(ctx, msg)
			expectPadded(reply, packed, rcode)
		},
		Entry("FORMERR, with an option that can't be unpacked", paddedBadOption, dns.RcodeFormatError),
		Entry("FORMERR, where its header announces more additional records than that one",
			paddedAnnouncing, dns.RcodeFormatError),
		Entry("FORMERR, where it is the last of two, after one that can't be unpacked", paddedLast, dns.RcodeFormatError),
		Entry("BADVERS, in EDNS version 1 with an option that can't be unpacked", paddedVersion, dns.RcodeBadVers),
	)

	DescribeTable("gets a padded refusal over DNS over TLS when its OPT record has the Padding option",
		func(ctx context.Context, msg []byte, rcode int) {
			srv := limited(ctx)

			// what the reader of the listener hands on, as the DNS library unpacks it
			handed := new(dns.Msg)
			Expect(handed.Unpack(handOn(slices.Clone(msg)))).Should(Succeed())

			w := &recordingWriter{state: new(tls.ConnectionState)}

			ctx, request := newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolTCP, handed)
			srv.handleReq(ctx, request, w)

			packed, err := w.reply.Pack()
			Expect(err).Should(Succeed())
			expectPadded(w.reply, len(packed), rcode)
		},
		Entry("FORMERR, with an option that can't be unpacked", paddedBadOption, dns.RcodeFormatError),
		Entry("FORMERR, where its header announces more additional records than that one",
			paddedAnnouncing, dns.RcodeFormatError),
		Entry("FORMERR, where it is the last of two, after one that can't be unpacked", paddedLast, dns.RcodeFormatError),
		Entry("BADVERS, in EDNS version 1 with an option that can't be unpacked", paddedVersion, dns.RcodeBadVers),
	)

	// The server reads the last OPT record of a query, in one that can be read and in one that
	// cannot, and an option that runs past its record is none.
	DescribeTable("gets a refusal that is not padded over DoH with TLS",
		func(ctx context.Context, msg []byte) {
			reply, packed := overTLS(ctx, msg)

			Expect(reply.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(reply.Question).Should(Equal(asked))
			Expect(reply.IsEdns0()).ShouldNot(BeNil())
			Expect(reply.IsEdns0().Option).Should(BeEmpty())
			Expect(packed).Should(BeNumerically("<", len(msg)))
		},
		Entry("when the Padding option is in the first of two OPT records, before one that can't be unpacked",
			with(announcing(0, 0), opt(10, padding...), opt(8, badOption...))),
		Entry("when the Padding option announces more data than its record has",
			announcing(0, 1, opt(4, 0, dns.EDNS0PADDING, 0, 255)...)),
	)
})
