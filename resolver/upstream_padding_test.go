package resolver

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("The query to an upstream", Label("upstreamResolver"), func() {
	var (
		mu      sync.Mutex
		queries []*dns.Msg
	)

	BeforeEach(func() {
		queries = nil
	})

	// received returns the queries as the upstream got them
	received := func() []*dns.Msg {
		mu.Lock()
		defer mu.Unlock()

		return slices.Clone(queries)
	}

	// answer keeps the query as the upstream got it and answers it as a server answers a padded
	// query: with an OPT record that has padding of its own
	answer := func(request *dns.Msg) *dns.Msg {
		mu.Lock()
		defer mu.Unlock()

		queries = append(queries, util.CopyMsg(request))

		reply := new(dns.Msg)
		reply.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 123},
			A:   net.ParseIP("192.0.2.1"),
		}}
		reply.SetEdns0(1232, false)
		reply.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, 8)}}

		return reply
	}

	overTLS := func() *UpstreamResolver {
		upstream := NewMockDoTUpstreamServer().WithAnswerFn(answer).Start()

		r := newUpstreamResolverUnchecked(newUpstreamConfig(upstream, defaultUpstreamsConfig), nil)
		r.upstreamClient.(*dnsUpstreamClient).tcpClient.TLSConfig.InsecureSkipVerify = true

		DeferCleanup(r.upstreamClient.Close)

		return r
	}

	overHTTPS := func() *UpstreamResolver {
		r := newUpstreamResolverUnchecked(newUpstreamConfig(newTestDOHUpstream(answer), defaultUpstreamsConfig), nil)
		r.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

		return r
	}

	overQUIC := func() *UpstreamResolver {
		upstream := NewMockDoQUpstreamServer().
			WithReply(func(request *dns.Msg) *dns.Msg { return mockReply(request, answer(request)) }).
			Start()

		r := newUpstreamResolverUnchecked(newUpstreamConfig(upstream, defaultUpstreamsConfig), nil)
		r.upstreamClient.(*quicUpstreamClient).tlsConfig.InsecureSkipVerify = true

		DeferCleanup(r.upstreamClient.Close)

		return r
	}

	// paddingOf returns the data of the padding options of msg
	paddingOf := func(msg *dns.Msg) [][]byte {
		var padding [][]byte

		for _, option := range msg.IsEdns0().Option {
			if p, ok := option.(*dns.EDNS0_PADDING); ok {
				padding = append(padding, p.Padding)
			}
		}

		return padding
	}

	// What a query for example.com. is long with an OPT record without options: the header, the
	// question and the OPT record
	const unpadded = 12 + 17 + 11

	// lengthOf returns the body of a spec: a query that is length octets long and advertises
	// payloadSize goes to the upstream padded octets long, with that many Padding options
	lengthOf := func(over func() *UpstreamResolver) func(context.Context, uint16, int, int, int) {
		return func(ctx context.Context, payloadSize uint16, length, padded, options int) {
			request := newRequest("example.com.", A)
			request.Req.SetEdns0(payloadSize, false)
			request.Req.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: make([]byte, length-unpadded-4)},
			}

			_, err := over().Resolve(ctx, request)
			Expect(err).Should(Succeed())

			query := received()[0]
			Expect(query.Len()).Should(Equal(padded))
			Expect(paddingOf(query)).Should(HaveLen(options))
		}
	}

	// RFC 8467 section 4.1: "Clients SHOULD pad queries to the closest multiple of 128 octets"
	for _, transport := range []struct {
		name        string
		over        func() *UpstreamResolver
		sizeIgnored bool
	}{
		{"DNS over TLS", overTLS, false}, {"DNS over HTTPS", overHTTPS, true}, {"DNS over QUIC", overQUIC, true},
	} {
		Describe("over "+transport.name, func() {
			It("is padded with zeros to a multiple of 128 octets, in an OPT record of its own if it had none",
				func(ctx context.Context) {
					request := newRequest("example.com.", A)

					response, err := transport.over().Resolve(ctx, request)
					Expect(err).Should(Succeed())

					query := received()[0]
					Expect(query.Len()).Should(Equal(128))
					Expect(paddingOf(query)).Should(Equal([][]byte{make([]byte, 128-unpadded-4)}))
					Expect(query.IsEdns0().UDPSize()).Should(BeNumerically("==", upstreamUDPBufferFloor))

					// the request of the client is as it was, and the reply has no OPT record either
					Expect(request.Req.IsEdns0()).Should(BeNil())
					Expect(response.Res.IsEdns0()).Should(BeNil())
					Expect(response.Res.Answer).Should(HaveLen(1))
				})

			It("is padded in its own OPT record, which stays as it is otherwise", func(ctx context.Context) {
				request := newRequest("example.com.", A)
				request.Req.SetEdns0(4096, true)

				response, err := transport.over().Resolve(ctx, request)
				Expect(err).Should(Succeed())

				query := received()[0]
				Expect(query.Len()).Should(Equal(128))
				Expect(query.IsEdns0().UDPSize()).Should(BeNumerically("==", 4096))
				Expect(query.IsEdns0().Do()).Should(BeTrue())

				Expect(request.Req.IsEdns0().Option).Should(BeEmpty())
				Expect(response.Res.IsEdns0()).ShouldNot(BeNil())
			})

			It("is padded to the next multiple when it is longer than one block", func(ctx context.Context) {
				// a name of 255 octets, the longest that there is
				name := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 49) + ".example.com."

				_, err := transport.over().Resolve(ctx, newRequest(name, A))
				Expect(err).Should(Succeed())

				Expect(received()[0].Len()).Should(Equal(384))
			})

			if transport.sizeIgnored {
				// RFC 8484 section 6: "DoH servers using this media type MUST ignore the value given
				// for the EDNS UDP payload size". RFC 9250 section 4.6: "This parameter is ignored by DoQ."
				DescribeTable("is padded to a multiple of 128 octets whatever payload size it advertises",
					lengthOf(transport.over),
					Entry("when the next multiple is beyond that size", uint16(600), 520, 640, 1),
					Entry("when the option does not fit within that size", uint16(600), 598, 640, 1),
					Entry("when it is longer than that size itself", uint16(512), 520, 640, 1),
				)
			} else {
				// RFC 7830 section 4: "padded DNS messages MUST NOT exceed the number of octets
				// specified in the Requestor's Payload Size field"
				DescribeTable("stays within the payload size that it advertises",
					lengthOf(transport.over),
					Entry("it is padded up to that size when the next multiple is beyond it", uint16(600), 520, 600, 1),
					Entry("it has no padding when the option does not fit", uint16(600), 598, 598, 0),
					// RFC 6891 section 6.2.3: "Values lower than 512 MUST be treated as equal to 512"
					Entry("a size below 512 octets is one of 512", uint16(0), 400, 512, 1),
				)
			}
		})
	}

	// RFC 7830 section 6: "implementations MUST NOT use this option if the DNS transport is not
	// encrypted"
	It("is padded over an encrypted transport only: not over plain DNS, neither over UDP nor over TCP",
		func(ctx context.Context) {
			_, err := overTLS().Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(Succeed())

			upstream := newMockTCPUDPUpstreamServer(
				func(request *dns.Msg) *dns.Msg {
					reply := answer(request).SetReply(request)
					reply.Truncated = true

					return reply
				},
				func(request *dns.Msg) *dns.Msg { return answer(request).SetReply(request) },
			).Start()

			r := newUpstreamResolverUnchecked(newUpstreamConfig(upstream, defaultUpstreamsConfig), nil)

			response, err := r.Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(Succeed())

			tlsQuery, udpQuery, tcpQuery := received()[0], received()[1], received()[2]
			Expect(paddingOf(tlsQuery)).Should(HaveLen(1))
			Expect(paddingOf(udpQuery)).Should(BeEmpty())
			Expect(tcpQuery.IsEdns0()).Should(BeNil())
			Expect(response.Res.IsEdns0()).Should(BeNil())
		})

	It("is padded when it is the test query of an upstream at startup", func(ctx context.Context) {
		Expect(overTLS().testResolve(ctx)).Should(Succeed())
		Expect(received()[0].Len()).Should(Equal(128))
	})
})
