package resolver

import (
	"context"
	"errors"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("ExtendedRcodeResolver", func() {
	var (
		sut *ExtendedRcodeResolver
		m   *mockResolver

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		sut = NewExtendedRcodeResolver()
		m = &mockResolver{}
		sut.Next(m)
	})

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	Describe("IsEnabled", func() {
		It("is true", func() {
			Expect(sut.IsEnabled()).Should(BeTrue())
		})
	})

	Describe("LogConfig", func() {
		It("should log something", func() {
			logger, hook := log.NewMockEntry()

			sut.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
		})
	})

	DescribeTable("passes a reply with an RCODE above 15 on as SERVFAIL",
		func(rcode int) {
			request := newRequest("example.com.", A)

			why := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "why"}
			reply := new(dns.Msg).SetRcode(request.Req, rcode)
			reply.SetEdns0(1232, false)
			reply.IsEdns0().Option = []dns.EDNS0{why}

			below := &Response{Res: reply, RType: ResponseTypeRESOLVED, Reason: "RESOLVED (upstream)"}
			m.On("Resolve", mock.Anything).Return(below, nil)

			resp, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(resp).Should(
				SatisfyAll(
					HaveNoAnswer(),
					HaveResponseType(ResponseTypeRESOLVED),
					HaveReason("RESOLVED (upstream)"),
					HaveReturnCode(dns.RcodeServerFailure),
				))
			Expect(resp.Res.Id).Should(Equal(request.Req.Id))
			Expect(resp.Res.Question).Should(Equal(request.Req.Question))
			Expect(resp.Res.IsEdns0().Option).Should(Equal([]dns.EDNS0{why}))

			// the reply of the next resolver is not changed: it may be another caller's too
			Expect(below.Res.Rcode).Should(Equal(rcode))

			// a client that sent no OPT record gets none, and the reply can be packed without one
			resp.Res.Extra = nil

			_, err = resp.Res.Pack()
			Expect(err).Should(Succeed())
		},
		Entry("BADVERS", dns.RcodeBadVers),
		Entry("BADCOOKIE", dns.RcodeBadCookie),
		Entry("one without a name", 1000),
	)

	DescribeTable("passes every other reply on as it is",
		func(rcode int) {
			reply := new(dns.Msg)
			reply.Rcode = rcode

			below := &Response{Res: reply}
			m.On("Resolve", mock.Anything).Return(below, nil)

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(BeIdenticalTo(below))
		},
		Entry("NOERROR", dns.RcodeSuccess),
		Entry("NXDOMAIN", dns.RcodeNameError),
		Entry("SERVFAIL", dns.RcodeServerFailure),
		Entry("REFUSED", dns.RcodeRefused),
		Entry("the highest RCODE of the header", 15),
	)

	It("passes an error on", func() {
		m.On("Resolve", mock.Anything).Return(nil, errors.New("no reply"))

		_, err := sut.Resolve(ctx, newRequest("example.com.", A))
		Expect(err).Should(MatchError("no reply"))
	})
})
