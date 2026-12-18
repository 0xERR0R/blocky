package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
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

var _ = Describe("The reply to a padded query", func() {
	// What a reply with n address records is long without padding: the header, the question for
	// example.com., the records with a compressed name, and an OPT record without options.
	unpadded := func(n int) int { return 12 + 17 + 16*n + 11 }

	// serverAnswering returns a server whose resolver chain answers every query with the given
	// number of address records, in a reply that an upstream padded
	serverAnswering := func(records int) *Server {
		chain := resolver.NewMockChainedResolver(GinkgoT())
		chain.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
			func(_ context.Context, req *model.Request) (*model.Response, error) {
				res := new(dns.Msg).SetReply(req.Req)

				for i := range records {
					rr, err := dns.NewRR(fmt.Sprintf("example.com. 300 IN A 192.0.2.%d", i))
					if err != nil {
						return nil, err
					}

					res.Answer = append(res.Answer, rr)
				}

				res.SetEdns0(4096, false)
				res.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: []byte{1, 2, 3, 4, 5, 6, 7}}}

				return &model.Response{Res: res, RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
			})

		return &Server{
			queryResolver: chain,
			cfg:           &config.Config{Upstreams: config.Upstreams{Timeout: config.Duration(time.Second)}},
		}
	}

	// serverAnsweringWith returns a server whose resolver chain answers every query with one TXT
	// record that makes the reply as long on the wire, without padding, as given
	serverAnsweringWith := func(octets int) *Server {
		// the header, the question for example.com., a record with a compressed name and without
		// data, and an OPT record without options
		const rest = 12 + 17 + 12 + 11

		chain := resolver.NewMockChainedResolver(GinkgoT())
		chain.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
			func(_ context.Context, req *model.Request) (*model.Response, error) {
				txt := &dns.TXT{
					Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
				}

				// a string of a TXT record is an octet for its length and up to 255 octets
				for left := octets - rest; left > 0; left -= 256 {
					txt.Txt = append(txt.Txt, strings.Repeat("x", min(left, 256)-1))
				}

				res := new(dns.Msg).SetReply(req.Req)
				res.Answer = []dns.RR{txt}
				res.SetEdns0(4096, false)

				return &model.Response{Res: res, RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
			})

		return &Server{
			queryResolver: chain,
			cfg:           &config.Config{Upstreams: config.Upstreams{Timeout: config.Duration(time.Second)}},
		}
	}

	// query returns a query that advertises the given payload size, with the EDNS Padding option
	// if padded
	query := func(ctx context.Context, payloadSize uint16, padded bool) (context.Context, *model.Request) {
		q := util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeA))
		q.SetEdns0(payloadSize, false)

		if padded {
			q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, 16)}}
		}

		return newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolTCP, q)
	}

	// paddingOf returns the data of the padding options of reply, and its length on the wire
	paddingOf := func(reply *dns.Msg) ([][]byte, int) {
		GinkgoHelper()

		var padding [][]byte

		for _, option := range reply.IsEdns0().Option {
			if p, ok := option.(*dns.EDNS0_PADDING); ok {
				padding = append(padding, p.Padding)
			}
		}

		packed, err := reply.Pack()
		Expect(err).Should(Succeed())

		return padding, len(packed)
	}

	overTLS := func() *recordingWriter { return &recordingWriter{state: new(tls.ConnectionState)} }

	It("is padded with zeros of blocky's own to a multiple of 468 octets over DNS over TLS", func(ctx context.Context) {
		w := overTLS()

		ctx, request := query(ctx, 4096, true)
		serverAnswering(1).handleReq(ctx, request, w)

		padding, length := paddingOf(w.reply)
		Expect(length).Should(Equal(468))
		Expect(padding).Should(HaveLen(1))
		Expect(padding[0]).Should(Equal(make([]byte, 468-unpadded(1)-4)))
		Expect(w.reply.Answer).Should(HaveLen(1))
	})

	It("is padded over DNS over HTTPS", func(ctx context.Context) {
		recorder := httptest.NewRecorder()

		ctx, request := query(ctx, 4096, true)
		serverAnswering(1).handleReq(ctx, request, httpMsgWriter{rw: recorder, encrypted: true})

		Expect(recorder.Body.Len()).Should(Equal(468))

		reply := new(dns.Msg)
		Expect(reply.Unpack(recorder.Body.Bytes())).Should(Succeed())
		Expect(reply.Answer).Should(HaveLen(1))
	})

	It("is padded to the next multiple when it is longer than 468 octets", func(ctx context.Context) {
		w := overTLS()

		ctx, request := query(ctx, 4096, true)
		serverAnswering(30).handleReq(ctx, request, w)

		Expect(unpadded(30)).Should(BeNumerically(">", 468))

		padding, length := paddingOf(w.reply)
		Expect(length).Should(Equal(2 * 468))
		Expect(padding).Should(HaveLen(1))
	})

	// RFC 7830 §4: "padded DNS messages MUST NOT exceed the number of octets specified in the
	// Requestor's Payload Size field", and a reply is padded "unless doing so would violate" it
	DescribeTable("stays within the payload size of the query over DNS over TLS",
		func(ctx context.Context, payloadSize uint16, unpadded, padded, options int) {
			w := overTLS()

			ctx, request := query(ctx, payloadSize, true)
			serverAnsweringWith(unpadded).handleReq(ctx, request, w)

			padding, length := paddingOf(w.reply)
			Expect(length).Should(Equal(padded))
			Expect(padding).Should(HaveLen(options))
		},
		Entry("it is padded to the next multiple when that fits", uint16(1232), 500, 936, 1),
		Entry("it is padded up to that size when the next multiple is beyond it", uint16(1232), 1000, 1232, 1),
		Entry("it gets the option without data when no more fits", uint16(1232), 1228, 1232, 1),
		Entry("it has no padding when the option does not fit", uint16(1232), 1229, 1229, 0),
		Entry("it has no padding when it is longer than that size itself", uint16(1232), 2000, 2000, 0),
		// RFC 6891 §6.2.3: "Values lower than 512 MUST be treated as equal to 512"
		Entry("a size below 512 octets is one of 512", uint16(100), 480, 512, 1),
	)

	// RFC 8484 §6: "DoH servers using this media type MUST ignore the value given for the EDNS UDP
	// payload size in DNS requests"
	DescribeTable("is as long as a DNS message can be at most over DNS over HTTPS, whatever the payload size of the query",
		func(ctx context.Context, unpadded, padded, options int) {
			recorder := httptest.NewRecorder()

			ctx, request := query(ctx, 512, true)
			serverAnsweringWith(unpadded).handleReq(ctx, request, httpMsgWriter{rw: recorder, encrypted: true})

			reply := new(dns.Msg)
			Expect(reply.Unpack(recorder.Body.Bytes())).Should(Succeed())

			padding, _ := paddingOf(reply)
			Expect(recorder.Body.Len()).Should(Equal(padded))
			Expect(padding).Should(HaveLen(options))
		},
		Entry("it is padded to the next multiple beyond that size", 520, 936, 1),
		Entry("it is padded up to that length when the next multiple is beyond it",
			dns.MaxMsgSize-7, dns.MaxMsgSize, 1),
		Entry("it gets the option without data when no more fits",
			dns.MaxMsgSize-4, dns.MaxMsgSize, 1),
		Entry("it has no padding when the option does not fit",
			dns.MaxMsgSize-3, dns.MaxMsgSize-3, 0),
	)

	It("has no padding, also none of the upstream's, when the query has none", func(ctx context.Context) {
		w := overTLS()

		ctx, request := query(ctx, 4096, false)
		serverAnswering(1).handleReq(ctx, request, w)

		padding, length := paddingOf(w.reply)
		Expect(length).Should(Equal(unpadded(1)))
		Expect(padding).Should(BeEmpty())
	})

	It("has no padding over a transport that is not encrypted", func(ctx context.Context) {
		w := new(recordingWriter)

		ctx, request := query(ctx, 4096, true)
		serverAnswering(1).handleReq(ctx, request, w)

		padding, length := paddingOf(w.reply)
		Expect(length).Should(Equal(unpadded(1)))
		Expect(padding).Should(BeEmpty())
	})

	It("has no padding over HTTP without TLS", func(ctx context.Context) {
		recorder := httptest.NewRecorder()

		ctx, request := query(ctx, 4096, true)
		serverAnswering(1).handleReq(ctx, request, httpMsgWriter{rw: recorder})

		Expect(recorder.Body.Len()).Should(Equal(unpadded(1)))
	})

	It("is padded when it is the server's own SERVFAIL", func(ctx context.Context) {
		chain := resolver.NewMockChainedResolver(GinkgoT())
		chain.EXPECT().Resolve(mock.Anything, mock.Anything).Return(nil, errors.New("no reply"))

		s := &Server{
			queryResolver: chain,
			cfg:           &config.Config{Upstreams: config.Upstreams{Timeout: config.Duration(time.Second)}},
		}

		w := overTLS()

		ctx, request := query(ctx, 4096, true)
		s.handleReq(ctx, request, w)

		padding, length := paddingOf(w.reply)
		Expect(w.reply.Rcode).Should(Equal(dns.RcodeServerFailure))
		Expect(length).Should(Equal(468))
		Expect(padding).Should(HaveLen(1))
	})
})
