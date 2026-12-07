package server

import (
	"context"
	"net"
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

var _ = Describe("a SERVFAIL for a lookup the chain ran on the client's behalf", func() {
	// Before it can answer the client, the chain may look something up for itself: the hostname of
	// a configured upstream goes through the bootstrap resolver, and a customDNS CNAME target goes
	// through the rest of the chain. A SERVFAIL to either lookup answers that lookup's ID and
	// question, not the client's, so it is not a reply to the client's query.

	var ctx context.Context

	BeforeEach(func() {
		ctx = context.Background()
	})

	newServerReturning := func(err error) *Server {
		m := resolver.NewMockChainedResolver(GinkgoT())
		m.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
			func(_ context.Context, _ *model.Request) (*model.Response, error) {
				return nil, err
			})

		return &Server{
			queryResolver: m,
			cfg: &config.Config{Upstreams: config.Upstreams{
				Timeout: config.Duration(time.Second),
			}},
		}
	}

	// servFailFor builds the message an upstream sends for a lookup the chain ran under lookupID.
	servFailFor := func(lookupID uint16, name string, qType dns.Type) *dns.Msg {
		msg := util.NewMsgWithQuestion(name, qType)
		msg.Id = lookupID
		msg.SetRcode(msg, dns.RcodeServerFailure)

		return msg
	}

	clientRequest := func(tweaks ...func(*dns.Msg)) *model.Request {
		msg := util.NewMsgWithQuestion("www.example.org.", dns.Type(dns.TypeA))
		msg.Id = 4242

		for _, tweak := range tweaks {
			tweak(msg)
		}

		_, req := newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolUDP, msg)

		return req
	}

	When("the lookup was the bootstrap of an upstream's hostname", func() {
		It("answers the client's own query instead of the lookup's", func() {
			sut := newServerReturning(&resolver.UpstreamServerError{
				Msg: servFailFor(4711, "dns.example.net.", dns.Type(dns.TypeA)),
			})

			resp, err := sut.resolve(ctx, clientRequest())
			Expect(err).Should(Succeed())
			Expect(resp.Res.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(resp.Res.Id).Should(Equal(uint16(4242)))
			Expect(resp.Res.Question).Should(HaveLen(1))
			Expect(resp.Res.Question[0].Name).Should(Equal("www.example.org."))
			Expect(resp.Res.Question[0].Qtype).Should(Equal(uint16(dns.TypeA)))
		})
	})

	When("the lookup was the target of a customDNS CNAME", func() {
		It("answers the client's own query instead of the target's", func() {
			sut := newServerReturning(&resolver.UpstreamServerError{
				Msg: servFailFor(4712, "target.example.net.", dns.Type(dns.TypeA)),
			})

			resp, err := sut.resolve(ctx, clientRequest())
			Expect(err).Should(Succeed())
			Expect(resp.Res.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(resp.Res.Id).Should(Equal(uint16(4242)))
			Expect(resp.Res.Question[0].Name).Should(Equal("www.example.org."))
		})
	})

	When("the upstream answered the client's own query with SERVFAIL", func() {
		It("passes that message on as it is", func() {
			msg := servFailFor(4242, "www.example.org.", dns.Type(dns.TypeA))
			sut := newServerReturning(&resolver.UpstreamServerError{Msg: msg})

			resp, err := sut.resolve(ctx, clientRequest())
			Expect(err).Should(Succeed())
			Expect(resp.Res).Should(BeIdenticalTo(msg))
			Expect(resp.Res.Rcode).Should(Equal(dns.RcodeServerFailure))
		})
	})

	When("the client set the Checking Disabled bit", func() {
		It("repeats that bit in the SERVFAIL it builds", func() {
			// RFC 4035 §3.2.2: the CD bit is copied into the response. Dropping it would tell the
			// client the chain had validated data it never checked.
			sut := newServerReturning(&resolver.UpstreamServerError{
				Msg: servFailFor(4711, "dns.example.net.", dns.Type(dns.TypeA)),
			})

			resp, err := sut.resolve(ctx, clientRequest(func(msg *dns.Msg) {
				msg.CheckingDisabled = true
			}))
			Expect(err).Should(Succeed())
			Expect(resp.Res.CheckingDisabled).Should(BeTrue())
		})
	})

	When("the reply matches the client's ID, name and type but not its class", func() {
		It("does not treat that reply as the client's own", func() {
			// A reply for another QCLASS answers another question; a client that checks the class
			// would discard it just as it discards a different name. Everything else about this
			// message matches the client's query, so only the class can tell them apart.
			other := util.NewMsgWithQuestion("www.example.org.", dns.Type(dns.TypeA))
			other.Question[0].Qclass = dns.ClassCHAOS
			other.Id = 4242
			other.SetRcode(other, dns.RcodeServerFailure)

			sut := newServerReturning(&resolver.UpstreamServerError{Msg: other})

			resp, err := sut.resolve(ctx, clientRequest())
			Expect(err).Should(Succeed())
			Expect(resp.Res).ShouldNot(BeIdenticalTo(other))
			Expect(resp.Res.Question[0].Qclass).Should(Equal(uint16(dns.ClassINET)))
		})
	})
})
