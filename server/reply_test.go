package server

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

// brokenWriter writes no message and counts those it is given. Its error is one of the DNS
// library's own type, as the library's writer has for a connection that is closed.
type brokenWriter struct {
	given int
}

func (w *brokenWriter) WriteMsg(*dns.Msg) error {
	w.given++

	return dns.ErrConnEmpty
}

var _ = Describe("The reply to a client", func() {
	// silent returns an upstream that sends nothing a client can read: no reply
	silent := func() config.Upstream {
		return resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(*dns.Msg) *dns.Msg { return nil }).Start()
	}

	// answering returns an upstream that answers every query with an address
	answering := func() config.Upstream {
		return resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1").Start()
	}

	Describe("is formed for the query as the client sent it", func() {
		It("has the ID, the opcode, the RD and CD bits and the question of the query", func() {
			request := &model.Request{Req: util.NewMsgWithQuestion("WwW.ExAmPlE.NeT.", dns.Type(dns.TypeA))}
			request.Req.Id = 4711
			request.Req.CheckingDisabled = true

			// a message that an upstream or a resolver of the chain left in another state
			res := new(dns.Msg)
			res.Id = 1
			res.Opcode = dns.OpcodeNotify
			res.Zero = true
			res.Question = []dns.Question{{Name: "www.example.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}

			newClientQuery(request).normalizeResponse(res)

			Expect(res.Id).Should(Equal(uint16(4711)))
			Expect(res.Response).Should(BeTrue())
			Expect(res.Opcode).Should(Equal(dns.OpcodeQuery))
			Expect(res.Zero).Should(BeFalse())
			Expect(res.RecursionDesired).Should(BeTrue())
			Expect(res.CheckingDisabled).Should(BeTrue())
			Expect(res.Question).Should(Equal(request.Req.Question))
		})

		It("has no question when the query has none", func(ctx context.Context) {
			r := serveUDP(ctx, testConfig(answering()))(new(dns.Msg))

			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(r.Question).Should(BeEmpty())
		})

		It("has the name as the client spelled it when a conditional upstream answered", func(ctx context.Context) {
			cfg := testConfig(silent())
			cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{"example.net": {answering()}}

			q := util.NewMsgWithQuestion("WwW.ExAmPlE.NeT.", dns.Type(dns.TypeA))
			r := serveUDP(ctx, cfg)(q)

			Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(r.Answer).Should(HaveLen(1))
			Expect(r.Question).Should(Equal(q.Question))
		})
	})

	// What the resolver chain returns is the reply only if it has the question of the query. The
	// client's spelling is restored in such a reply, and no other message leaves under the
	// client's question.
	DescribeTable("is the server's own SERVFAIL when the resolver chain ends with a reply to another question",
		func(ctx context.Context, other func(reply *dns.Msg)) {
			chain := resolver.NewMockChainedResolver(GinkgoT())
			chain.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
				func(_ context.Context, req *model.Request) (*model.Response, error) {
					reply, err := util.NewMsgWithAnswer("www.example.net.", 300, dns.Type(dns.TypeA), "192.0.2.1")
					if err != nil {
						return nil, err
					}

					reply.SetReply(req.Req)
					other(reply)

					return &model.Response{Res: reply, RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
				})

			s := &Server{
				queryResolver: chain,
				cfg:           &config.Config{Upstreams: config.Upstreams{Timeout: config.Duration(time.Second)}},
			}

			q := util.NewMsgWithQuestion("WwW.ExAmPlE.NeT.", dns.Type(dns.TypeA))
			w := new(recordingWriter)

			ctx, request := newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolUDP, q)
			s.handleReq(ctx, request, w)

			Expect(w.reply.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(w.reply.Answer).Should(BeEmpty())
			Expect(w.reply.Question).Should(Equal(q.Question))
		},
		Entry("for another name", func(reply *dns.Msg) { reply.Question[0].Name = "other.example.net." }),
		Entry("for another type", func(reply *dns.Msg) { reply.Question[0].Qtype = dns.TypeAAAA }),
		Entry("for another class", func(reply *dns.Msg) { reply.Question[0].Qclass = dns.ClassCHAOS }),
		Entry("without a question", func(reply *dns.Msg) { reply.Question = nil }),
		Entry("with a second question", func(reply *dns.Msg) { reply.Question = append(reply.Question, reply.Question[0]) }),
	)

	// A reply that cannot be packed is not written. The client is owed one all the same: the
	// server's SERVFAIL, as for a query that could not be resolved.
	Describe("is the server's own SERVFAIL when the reply of the resolver chain cannot be packed", func() {
		// The library fails to pack the first with an error of its own type and the second with a
		// plain one; it unpacks the second, so an upstream can send it.
		notQualified := &dns.A{
			Hdr: dns.RR_Header{Name: "www.example.net", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 1),
		}
		emptyALPN := &dns.HTTPS{
			Hdr:      dns.RR_Header{Name: "www.example.net.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
			Priority: 1,
			Target:   ".",
			Value:    []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: []string{""}}},
		}

		// unpackable answers with the given record
		unpackable := func(answer dns.RR) resolver.ChainedResolver {
			chain := resolver.NewMockChainedResolver(GinkgoT())
			chain.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
				func(_ context.Context, req *model.Request) (*model.Response, error) {
					reply := new(dns.Msg).SetReply(req.Req)
					reply.Answer = []dns.RR{answer}

					return &model.Response{Res: reply, RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
				})

			return chain
		}

		DescribeTable("on a DNS listener",
			func(ctx context.Context, answer dns.RR) {
				s := &Server{
					queryResolver: unpackable(answer),
					cfg:           &config.Config{Upstreams: config.Upstreams{Timeout: config.Duration(time.Second)}},
				}

				q := util.NewMsgWithQuestion("www.example.net.", dns.Type(answer.Header().Rrtype))
				w := &benchResponseWriter{client: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 40000}}

				ctx, request := newRequest(ctx, net.ParseIP("192.0.2.53"), "", model.RequestProtocolUDP, q)
				s.handleReq(ctx, request, w)

				Expect(w.response.Rcode).Should(Equal(dns.RcodeServerFailure))
				Expect(w.response.Question).Should(Equal(q.Question))
				Expect(w.response.Answer).Should(BeEmpty())
			},
			Entry("for a record whose owner name is not fully qualified", notQualified),
			Entry("for an HTTPS record whose alpn has an empty identifier", emptyALPN),
		)

		DescribeTable("over DoH",
			func(ctx context.Context, answer dns.RR) {
				cfg := testConfig(answering())
				cfg.Ports.DNS = config.ListenConfig{}

				srv, err := NewServer(ctx, cfg)
				Expect(err).Should(Succeed())
				DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

				srv.queryResolver = unpackable(answer)

				q := util.NewMsgWithQuestion("www.example.net.", dns.Type(answer.Header().Rrtype))
				raw, err := q.Pack()
				Expect(err).Should(Succeed())

				post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
				post.Header.Set(contentTypeHeader, dnsContentType)

				recorder := httptest.NewRecorder()
				srv.dohPostRequestHandler(recorder, post)

				r := new(dns.Msg)
				Expect(r.Unpack(recorder.Body.Bytes())).Should(Succeed())
				Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
				Expect(r.Question).Should(Equal(q.Question))
				Expect(r.Answer).Should(BeEmpty())
			},
			Entry("for a record whose owner name is not fully qualified", notQualified),
			Entry("for an HTTPS record whose alpn has an empty identifier", emptyALPN),
		)
	})

	It("is written once when it packs and the write fails: the error is the transport's, whatever its type",
		func(ctx context.Context) {
			chain := resolver.NewMockChainedResolver(GinkgoT())
			chain.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
				func(_ context.Context, req *model.Request) (*model.Response, error) {
					reply := new(dns.Msg).SetReply(req.Req)

					return &model.Response{Res: reply, RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
				})

			s := &Server{
				queryResolver: chain,
				cfg:           &config.Config{Upstreams: config.Upstreams{Timeout: config.Duration(time.Second)}},
			}

			q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA))
			w := new(brokenWriter)

			ctx, request := newRequest(ctx, net.ParseIP("192.0.2.53"), "", model.RequestProtocolUDP, q)
			s.handleReq(ctx, request, w)

			Expect(w.given).Should(Equal(1))
		})

	It("is the upstream's answer when that packs: an HTTPS record with the alpn h2, from the cache the second time",
		func(ctx context.Context) {
			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN HTTPS 1 . alpn=h2")
			send := serveUDP(ctx, testConfig(upstream.Start()))

			q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeHTTPS))

			first := send(q)
			Expect(first.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(first.Answer).Should(HaveLen(1))
			Expect(first.Answer[0].String()).Should(HaveSuffix(`alpn="h2"`))

			asked := upstream.GetCallCount()

			again := send(q)
			Expect(again.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(again.Answer).Should(HaveLen(1))
			Expect(again.Answer[0].String()).Should(HaveSuffix(`alpn="h2"`))
			Expect(upstream.GetCallCount()).Should(Equal(asked))
		})

	DescribeTable("is the server's own SERVFAIL, formed as every other reply, when the query can't be resolved",
		func(ctx context.Context, edns, conditional bool) {
			cfg := testConfig(silent())
			if conditional {
				cfg = testConfig(answering())
				cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{"example.net": {silent()}}
			}

			q := util.NewMsgWithQuestion("WwW.ExAmPlE.NeT.", dns.Type(dns.TypeA))
			if edns {
				q.SetEdns0(1232, false)
			}

			r := serveUDP(ctx, cfg)(q)

			Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.RecursionAvailable).Should(BeTrue())
			Expect(r.IsEdns0() != nil).Should(Equal(edns))
		},
		Entry("with RA and an OPT record for a query that has one", true, false),
		Entry("with RA and without an OPT record for a query that has none", false, false),
		Entry("under the name as the client spelled it after a conditional upstream gave no reply", true, true),
	)

	// A responder that "does not implement the VERSION level of the request" answers BADVERS
	// (RFC 6891 §6.1.3). Blocky implements version 0.
	Describe("to a query with an EDNS version above 0", func() {
		versionOne := func(name string) *dns.Msg {
			q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
			q.CheckingDisabled = true
			q.SetEdns0(1232, true)
			q.IsEdns0().SetVersion(1)
			q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_NSID{Code: dns.EDNS0NSID}}

			return q
		}

		// expectBadVersion expects r to be the reply to q that says so: the header and the question
		// of q, and the server's own OPT record, of version 0, with the DO bit of q and no option
		expectBadVersion := func(q, r *dns.Msg) {
			GinkgoHelper()
			Expect(r.Rcode).Should(Equal(dns.RcodeBadVers))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Response).Should(BeTrue())
			Expect(r.RecursionDesired).Should(BeTrue())
			Expect(r.CheckingDisabled).Should(BeTrue())
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.Answer).Should(BeEmpty())
			Expect(r.Ns).Should(BeEmpty())
			Expect(r.Extra).Should(HaveLen(1))
			Expect(r.IsEdns0().Version()).Should(BeZero())
			Expect(r.IsEdns0().Do()).Should(BeTrue())
			Expect(r.IsEdns0().Option).Should(BeEmpty())
		}

		DescribeTable("is BADVERS from blocky itself, and no upstream is asked",
			func(ctx context.Context, name string, answeredBefore bool) {
				upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")
				conditional := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.com. 300 IN A 192.0.2.2")

				cfg := testConfig(upstream.Start())
				cfg.Conditional.Mapping.Upstreams = map[string][]config.Upstream{"example.com": {conditional.Start()}}
				cfg.CustomDNS.Mapping = config.CustomDNSMapping{"custom.example.org": {&dns.A{A: net.ParseIP("192.0.2.3")}}}
				cfg.Blocking.Denylists = map[string][]config.BytesSource{"ads": {config.TextBytesSource("blocked.example.org")}}
				cfg.Blocking.ClientGroupsBlock = map[string][]string{"default": {"ads"}}

				send := serveUDP(ctx, cfg)

				// in version 0 the name is answered, and an answer of an upstream is in the cache then
				if answeredBefore {
					plain := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
					plain.SetEdns0(1232, false)

					Expect(send(plain).Rcode).Should(Equal(dns.RcodeSuccess))
				}

				asked := upstream.GetCallCount() + conditional.GetCallCount()

				q := versionOne(name)
				expectBadVersion(q, send(q))
				Expect(upstream.GetCallCount() + conditional.GetCallCount()).Should(Equal(asked))
			},
			Entry("for a name that an upstream would be asked for", "www.example.net.", false),
			Entry("for a name that is in the cache", "www.example.net.", true),
			Entry("for a name of a conditional upstream", "www.example.com.", true),
			Entry("for a name of customDNS", "custom.example.org.", true),
			Entry("for a blocked name", "blocked.example.org.", true),
			Entry("for the name of the health check", "healthcheck.blocky.", true),
		)

		It("is BADVERS over DoH too", func(ctx context.Context) {
			cfg := testConfig(answering())
			cfg.Ports.DNS = config.ListenConfig{}

			srv, err := NewServer(ctx, cfg)
			Expect(err).Should(Succeed())
			DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

			q := versionOne("www.example.net.")
			raw, err := q.Pack()
			Expect(err).Should(Succeed())

			post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
			post.Header.Set(contentTypeHeader, dnsContentType)

			answer := httptest.NewRecorder()
			srv.dohPostRequestHandler(answer, post)

			r := new(dns.Msg)
			Expect(r.Unpack(answer.Body.Bytes())).Should(Succeed())
			expectBadVersion(q, r)
		})

		DescribeTable("takes a token of the rate limit, as every query does",
			func(ctx context.Context, name string) {
				cfg := testConfig(answering())
				cfg.Ports.DNS = config.ListenConfig{freeDNSAddress(ctx)}
				cfg.RateLimit.Enable = true
				cfg.RateLimit.Rate = 1
				cfg.RateLimit.Burst = 1

				srv, err := NewServer(ctx, cfg)
				Expect(err).Should(Succeed())
				DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

				// what a DNS listener hands a query to, without the socket
				ask := func() *dns.Msg {
					w := &benchResponseWriter{client: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 40000}}
					srv.dnsServers[0].Handler.ServeDNS(w, versionOne(name))

					return w.response
				}

				Expect(ask().Rcode).Should(Equal(dns.RcodeBadVers))
				Expect(ask()).Should(BeNil())
			},
			Entry("for any name", "www.example.net."),
			Entry("for the name of the health check", "healthcheck.blocky."),
		)
	})

	// "If a query message with more than one OPT RR is received, a FORMERR (RCODE=1) MUST be
	// returned" (RFC 6891 §6.1.1).
	Describe("to a query with more than one OPT record", func() {
		twoOPT := func(name string) *dns.Msg {
			q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
			q.SetEdns0(1232, false)
			q.Extra = append(q.Extra, dns.Copy(q.IsEdns0()))

			return q
		}

		DescribeTable("is FORMERR from blocky itself, with one OPT record, and no upstream is asked",
			func(ctx context.Context, name string) {
				upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")
				send := serveUDP(ctx, testConfig(upstream.Start()))
				asked := upstream.GetCallCount()

				q := twoOPT(name)
				r := send(q)

				Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
				Expect(r.Id).Should(Equal(q.Id))
				Expect(r.Question).Should(Equal(q.Question))
				Expect(r.Answer).Should(BeEmpty())
				Expect(r.Extra).Should(HaveLen(1))
				Expect(r.IsEdns0().Version()).Should(BeZero())
				Expect(upstream.GetCallCount()).Should(Equal(asked))
			},
			Entry("for a name that an upstream would be asked for", "www.example.net."),
			Entry("for the name of the health check", "healthcheck.blocky."),
		)
	})

	// The NAME of an OPT record "MUST be 0 (root domain)" (RFC 6891 §6.1.2). For "a problem with
	// processing the OPT record itself [...] the response MUST include an OPT record" (§7).
	Describe("to a query whose OPT record has another name than the root", func() {
		misnamed := func(name string) *dns.Msg {
			q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
			q.SetEdns0(1232, true)
			q.IsEdns0().Hdr.Name = "opt.example."

			return q
		}

		// expectFormatError expects r to be the FORMERR for q, with the server's own OPT record
		expectFormatError := func(q, r *dns.Msg) {
			GinkgoHelper()
			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(r.Id).Should(Equal(q.Id))
			Expect(r.Question).Should(Equal(q.Question))
			Expect(r.Answer).Should(BeEmpty())
			Expect(r.Extra).Should(HaveLen(1))
			Expect(r.IsEdns0().Hdr.Name).Should(Equal("."))
			Expect(r.IsEdns0().Version()).Should(BeZero())
			Expect(r.IsEdns0().Do()).Should(BeTrue(), "RFC 3225 §3")
		}

		DescribeTable("is FORMERR from blocky itself, with an OPT record at the root, and no upstream is asked",
			func(ctx context.Context, name string) {
				upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")
				send := serveUDP(ctx, testConfig(upstream.Start()))
				asked := upstream.GetCallCount()

				q := misnamed(name)

				expectFormatError(q, send(q))
				Expect(upstream.GetCallCount()).Should(Equal(asked))
			},
			Entry("for a name that an upstream would be asked for", "www.example.net."),
			Entry("for the name of the health check", "healthcheck.blocky."),
		)

		It("is FORMERR over DoH too, and takes a token of the rate limit", func(ctx context.Context) {
			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")

			cfg := testConfig(upstream.Start())
			cfg.Ports.DNS = config.ListenConfig{}
			cfg.RateLimit.Enable = true
			cfg.RateLimit.Rate = 1
			cfg.RateLimit.Burst = 1

			srv, err := NewServer(ctx, cfg)
			Expect(err).Should(Succeed())
			DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

			q := misnamed("www.example.net.")
			raw, err := q.Pack()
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
			expectFormatError(q, r)

			Expect(ask()).Should(HaveHTTPStatus(http.StatusTooManyRequests))
		})

		It("is NOTIMP under another opcode, as before", func(ctx context.Context) {
			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerRR("www.example.net. 300 IN A 192.0.2.1")
			send := serveUDP(ctx, testConfig(upstream.Start()))

			q := misnamed("www.example.net.")
			q.Opcode = dns.OpcodeUpdate

			r := send(q)

			Expect(r.Rcode).Should(Equal(dns.RcodeNotImplemented))
			Expect(r.Opcode).Should(Equal(dns.OpcodeUpdate))
			Expect(r.IsEdns0()).ShouldNot(BeNil())
		})
	})
})
