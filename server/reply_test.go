package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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

		It("over JSON DoH for an HTTPS record whose alpn has an empty identifier", func(ctx context.Context) {
			srv := &Server{cfg: testConfig(), queryResolver: unpackable(emptyALPN)}
			get := httptest.NewRequestWithContext(ctx, http.MethodGet, "/dns-query?name=www.example.net&type=HTTPS", nil)
			get.Header.Set("Accept", dnsJSONContentType)
			recorder := httptest.NewRecorder()
			srv.dohGetRequestHandler(recorder, get)

			Expect(recorder).Should(HaveHTTPStatus(http.StatusOK))
			Expect(recorder).Should(HaveHTTPHeaderWithValue(contentTypeHeader, dnsJSONContentType))
			var reply dnsJSONResponse
			Expect(json.Unmarshal(recorder.Body.Bytes(), &reply)).Should(Succeed())
			Expect(reply.Status).Should(Equal(dns.RcodeServerFailure))
			Expect(reply.Question).Should(Equal([]dnsJSONQuestion{{Name: "www.example.net.", Type: dns.TypeHTTPS}}))
			Expect(reply.Answer).Should(Equal([]dnsJSONAnswer{}))
			Expect(recorder).Should(HaveHTTPHeaderWithValue(cacheControlHeader, "max-age=0"))
		})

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
			q.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_NSID{Code: dns.EDNS0NSID},
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4()},
			}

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
			q.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4()},
			}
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
				Expect(r.IsEdns0().Option).Should(BeEmpty())
				Expect(upstream.GetCallCount()).Should(Equal(asked))
			},
			Entry("for a name that an upstream would be asked for", "www.example.net."),
			Entry("for the name of the health check", "healthcheck.blocky."),
		)
	})

	// The order of the options of an OPT record "is not defined" (RFC 6891 §6.1.2): of two client
	// subnets neither is the one that the query is for. "If there is a problem with processing the
	// OPT record itself [...] a FORMERR MUST be returned", with an OPT record (§7).
	Describe("to a query with more than one client subnet option", func() {
		subnet := func(address net.IP, prefix uint8) *dns.EDNS0_SUBNET {
			return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: prefix, Address: address.To4()}
		}

		one, other := subnet(net.IPv4(198, 51, 100, 7), 32), subnet(net.IPv4(203, 0, 113, 0), 24)

		// forSubnets returns an upstream that answers a query with a client subnet with another
		// address than a query without one
		forSubnets := func() *resolver.MockUDPUpstreamServer {
			return resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				address := "192.0.2.1"
				if util.GetEdns0Option[*dns.EDNS0_SUBNET](q) != nil {
					address = "192.0.2.2"
				}

				r, err := util.NewMsgWithAnswer(q.Question[0].Name, 300, dns.Type(dns.TypeA), address)
				Expect(err).Should(Succeed())

				return r
			})
		}

		DescribeTable("is FORMERR from blocky itself, with its own OPT record, and no upstream is asked",
			func(ctx context.Context, ecs config.ECS, name string, options ...dns.EDNS0) {
				upstream := forSubnets()

				cfg := testConfig(upstream.Start())
				cfg.ECS = ecs

				send := serveUDP(ctx, cfg)
				asked := upstream.GetCallCount()

				q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
				q.SetEdns0(1232, false)
				q.IsEdns0().Option = options

				r := send(q)

				Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
				Expect(r.Id).Should(Equal(q.Id))
				Expect(r.Question).Should(Equal(q.Question))
				Expect(r.Answer).Should(BeEmpty())
				Expect(r.Extra).Should(HaveLen(1))
				Expect(r.IsEdns0().Option).Should(BeEmpty())
				Expect(upstream.GetCallCount()).Should(Equal(asked))

				// nothing of it is in the cache: a query without the option gets the answer for all clients
				if name != "healthcheck.blocky." {
					plain := send(util.NewMsgWithQuestion(name, dns.Type(dns.TypeA)))

					Expect(plain.Answer).Should(HaveLen(1))
					Expect(plain.Answer[0].(*dns.A).A.String()).Should(Equal("192.0.2.1"))
					Expect(upstream.GetCallCount()).Should(Equal(asked + 1))
				}
			},
			Entry("with ecs.useAsClient, which removes a client's option", config.ECS{UseAsClient: true},
				"www.example.net.", one, other),
			Entry("with ecs.useAsClient, in the other order", config.ECS{UseAsClient: true}, "www.example.net.", other, one),
			Entry("with a mask for the other address family", config.ECS{IPv6Mask: 56}, "www.example.net.", one, other),
			Entry("with ecs.forward", config.ECS{Forward: true}, "www.example.net.", one, other),
			Entry("without an ecs setting", config.ECS{}, "www.example.net.", one, other),
			Entry("for the same subnet twice", config.ECS{}, "www.example.net.", other, other),
			Entry("for the name of the health check", config.ECS{}, "healthcheck.blocky.", one, other),
		)

		// A query without a question is refused for that, and so is one that has a single subnet
		// option: no option of a query that is refused is read.
		It("is not given back in the FORMERR for a query without a question", func(ctx context.Context) {
			send := serveUDP(ctx, testConfig(forSubnets().Start()))

			q := new(dns.Msg)
			q.SetEdns0(1232, false)
			q.IsEdns0().Option = []dns.EDNS0{one}

			r := send(q)

			Expect(r.Rcode).Should(Equal(dns.RcodeFormatError))
			Expect(r.Extra).Should(HaveLen(1))
			Expect(r.IsEdns0().Option).Should(BeEmpty())
		})
	})

	// Where an ECS setting keeps the client's option from the upstream, the query goes without
	// one and no option of its reply is read: the client is told what the cache will tell it.
	Describe("to a query whose client subnet option did not go to the upstream", func() {
		subnet := func(address net.IP, scope uint8) *dns.EDNS0_SUBNET {
			return &dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: scope, Address: address.To4(),
			}
		}

		// told returns the client subnet options of a reply, each as address/prefix@scope
		told := func(reply *dns.Msg) (options []string) {
			for _, option := range reply.IsEdns0().Option {
				if s, ok := option.(*dns.EDNS0_SUBNET); ok {
					options = append(options, fmt.Sprintf("%s/%d@%d", s.Address, s.SourceNetmask, s.SourceScope))
				}
			}

			return options
		}

		DescribeTable("has the client's option with the scope 0, from the upstream and from the cache alike",
			func(ctx context.Context, ecs config.ECS, own net.IP, answered ...dns.EDNS0) {
				upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
					r, err := util.NewMsgWithAnswer(q.Question[0].Name, 300, dns.Type(dns.TypeA), "192.0.2.1")
					Expect(err).Should(Succeed())

					r.SetEdns0(1232, false)
					r.IsEdns0().Option = answered

					return r
				})

				cfg := testConfig(upstream.Start())
				cfg.ECS = ecs

				send := serveUDP(ctx, cfg)
				asked := upstream.GetCallCount()

				for range 2 {
					q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA))
					q.SetEdns0(1232, false)
					q.IsEdns0().Option = []dns.EDNS0{subnet(own, 0)}

					r := send(q)

					Expect(r.Answer).Should(HaveLen(1))
					Expect(told(r)).Should(Equal([]string{own.String() + "/24@0"}))
				}

				Expect(upstream.GetCallCount()).Should(Equal(asked + 1))
			},
			Entry("with ecs.useAsClient and one option in the upstream's reply",
				config.ECS{UseAsClient: true}, net.IPv4zero, subnet(net.IPv4(198, 51, 100, 0), 24)),
			Entry("with ecs.useAsClient and two options in the upstream's reply",
				config.ECS{UseAsClient: true}, net.IPv4zero,
				subnet(net.IPv4(198, 51, 100, 0), 24), subnet(net.IPv4(203, 0, 113, 0), 0)),
			Entry("with a mask for the other address family and one option in the upstream's reply",
				config.ECS{IPv6Mask: 56}, net.IPv4(192, 0, 2, 0), subnet(net.IPv4(192, 0, 2, 0), 24)),
			Entry("with a mask for the other address family and two options in the upstream's reply",
				config.ECS{IPv6Mask: 56}, net.IPv4(192, 0, 2, 0),
				subnet(net.IPv4(192, 0, 2, 0), 24), subnet(net.IPv4(203, 0, 113, 0), 0)),
		)
	})

	// "When an OPT RR is included within any DNS message, it MUST be the only OPT RR in that
	// message" (RFC 6891 §6.1.1): a message of an upstream with two is no reply to the query,
	// whichever of them a reader would take, and the client gets the server's SERVFAIL.
	Describe("to a query that an upstream answers with more than one OPT record", func() {
		It("is SERVFAIL for conflicting ECS options in separate OPT records, one of them the query's, "+
			"and nothing of that reply is in the cache", func(ctx context.Context) {
			own, other := net.IPv4(198, 51, 100, 0).To4(), net.IPv4(203, 0, 113, 0).To4()

			record := func(address net.IP) *dns.OPT {
				opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
				opt.SetUDPSize(1232)
				opt.Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24, Address: address,
				}}

				return opt
			}

			// which of its replies the upstream sends: the one with one OPT record, or one with two
			var sends atomic.Int32

			upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
				records := [][]dns.RR{
					{record(own)}, {record(own), record(other)}, {record(other), record(own)},
				}[sends.Load()]

				// a reply with two records has an answer of its own, which no client may get
				address := "192.0.2.1"
				if len(records) > 1 {
					address = "192.0.2.66"
				}

				r, err := util.NewMsgWithAnswer(q.Question[0].Name, 300, dns.Type(dns.TypeA), address)
				Expect(err).Should(Succeed())

				r.Extra = records

				return r
			})

			cfg := testConfig(upstream.Start())
			cfg.ECS = config.ECS{Forward: true}
			untilAskedAgain := briefFailures(cfg)

			send := serveUDP(ctx, cfg)

			query := func() *dns.Msg {
				q := util.NewMsgWithQuestion("www.example.net.", dns.Type(dns.TypeA))
				q.SetEdns0(1232, false)
				q.IsEdns0().Option = []dns.EDNS0{
					&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: own},
				}

				return q
			}

			for _, twoRecords := range []int32{1, 2} {
				sends.Store(twoRecords)

				r := send(query())

				Expect(r.Rcode).Should(Equal(dns.RcodeServerFailure))
				Expect(r.Answer).Should(BeEmpty())
				Expect(r.Extra).Should(HaveLen(1))

				// the query fails once more for each of these replies, and is asked again after that
				untilAskedAgain()
			}

			// nothing of them is in the cache: the upstream is asked, and its reply with one record is kept
			sends.Store(0)

			asked := upstream.GetCallCount()

			for range 2 {
				r := send(query())

				Expect(r.Answer).Should(HaveLen(1))
				Expect(r.Answer[0].(*dns.A).A.String()).Should(Equal("192.0.2.1"))
			}

			Expect(upstream.GetCallCount()).Should(Equal(asked + 1))
		})
	})

	// "The OPT RR MAY be placed anywhere within the additional data section", and "OPT RRs MUST NOT
	// be cached, forwarded" (RFC 6891 §6.1.1): a message of an upstream with a record of that type
	// in another section is no reply either, and nothing of it reaches the cache or a client.
	Describe("to a query that an upstream answers with an OPT record outside the additional section", func() {
		DescribeTable("is the answer of the next upstream, and nothing of that reply is passed on or kept",
			func(ctx context.Context, inAnswer, beside bool) {
				const name = "www.example.net."

				// answering returns an upstream that answers with address and the OPT record of a
				// reply; its reply for the name is what change makes of that
				answering := func(address string, change func(r *dns.Msg)) *resolver.MockUDPUpstreamServer {
					return resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(q *dns.Msg) *dns.Msg {
						r, err := util.NewMsgWithAnswer(q.Question[0].Name, 300, dns.Type(dns.TypeA), address)
						Expect(err).Should(Succeed())

						r.SetEdns0(1232, false)

						if option := util.GetEdns0Option[*dns.EDNS0_SUBNET](q); option != nil {
							echo := *option
							echo.SourceScope = option.SourceNetmask
							util.SetEdns0Option(r, &echo)
						}

						if q.Question[0].Name == name {
							change(r)
						}

						return r
					})
				}

				stray := answering("192.0.2.66", func(r *dns.Msg) {
					record := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
					record.Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
						Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24, Address: net.IPv4(203, 0, 113, 0).To4(),
					}}

					if !beside {
						r.Extra = nil
					}

					if inAnswer {
						r.Answer = append(r.Answer, record)
					} else {
						r.Ns = append(r.Ns, record)
					}
				})
				next := answering("192.0.2.1", func(*dns.Msg) {})

				cfg := testConfig(stray.Start(), next.Start())
				cfg.Upstreams.Strategy = config.UpstreamStrategyStrict
				cfg.ECS = config.ECS{Forward: true}

				send := serveUDP(ctx, cfg)
				asked, askedNext := stray.GetCallCount(), next.GetCallCount()

				// the second time from the cache, which has the answer of the next upstream
				for range 2 {
					q := util.NewMsgWithQuestion(name, dns.Type(dns.TypeA))
					q.SetEdns0(1232, false)
					q.IsEdns0().Option = []dns.EDNS0{
						&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(198, 51, 100, 0).To4()},
					}

					r := send(q)

					Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
					Expect(r.Answer).Should(HaveLen(1))
					Expect(r.Answer[0].(*dns.A).A.String()).Should(Equal("192.0.2.1"))
					Expect(r.Ns).Should(BeEmpty())
					Expect(r.Extra).Should(HaveLen(1))
				}

				Expect(stray.GetCallCount()).Should(Equal(asked + 1))
				Expect(next.GetCallCount()).Should(Equal(askedNext + 1))
			},
			Entry("in the answer section, beside the OPT record of the reply", true, true),
			Entry("in the answer section, without an OPT record", true, false),
			Entry("in the authority section, beside the OPT record of the reply", false, true),
			Entry("in the authority section, without an OPT record", false, false),
		)
	})
})
