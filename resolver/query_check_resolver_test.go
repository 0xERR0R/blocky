package resolver

import (
	"context"
	"net"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("QueryCheckResolver", func() {
	var (
		sut *QueryCheckResolver
		m   *mockResolver

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		sut = NewQueryCheckResolver()
		m = &mockResolver{}
		m.On("Resolve", mock.Anything).Return(&Response{Res: new(dns.Msg)}, nil)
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

	DescribeTable("refuses a query that blocky does not serve, and the next resolver is not asked",
		func(change func(query *dns.Msg), rcode int) {
			request := newRequest("example.com.", A)
			change(request.Req)

			resp, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(resp).Should(
				SatisfyAll(
					HaveNoAnswer(),
					HaveResponseType(ResponseTypeREJECTED),
					HaveReturnCode(rcode),
				))
			Expect(resp.Res.Response).Should(BeTrue())
			Expect(resp.Res.Id).Should(Equal(request.Req.Id))

			Expect(m.Calls).Should(BeZero())
		},
		Entry("NOTIMP for a NOTIFY, which blocky does not implement (RFC 1996 §3.12)", func(query *dns.Msg) {
			query.Opcode = dns.OpcodeNotify
		}, dns.RcodeNotImplemented),
		Entry("NOTIMP for a NOTIFY, whatever its question count", func(query *dns.Msg) {
			query.Opcode = dns.OpcodeNotify
			query.Question = nil
		}, dns.RcodeNotImplemented),
		Entry("FORMERR for more than one question (RFC 9619 §4)", func(query *dns.Msg) {
			query.Question = append(query.Question, query.Question[0])
		}, dns.RcodeFormatError),
		Entry("FORMERR for no question", func(query *dns.Msg) { query.Question = nil }, dns.RcodeFormatError),
		Entry("BADVERS for an EDNS version above 0 (RFC 6891 §6.1.3)", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.IsEdns0().SetVersion(1)
		}, dns.RcodeBadVers),
		Entry("FORMERR for more than one OPT record (RFC 6891 §6.1.1)", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.Extra = append(query.Extra, dns.Copy(query.IsEdns0()))
		}, dns.RcodeFormatError),
		Entry("FORMERR for more than one OPT record, whatever their version", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.IsEdns0().SetVersion(1)
			query.Extra = append(query.Extra, dns.Copy(query.IsEdns0()))
		}, dns.RcodeFormatError),
		Entry("FORMERR for more than one client subnet option (RFC 6891 §6.1.2, §7)", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4()},
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4()},
			}
		}, dns.RcodeFormatError),
		Entry("BADVERS for more than one client subnet option in another EDNS version", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.IsEdns0().SetVersion(1)
			query.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1}, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1},
			}
		}, dns.RcodeBadVers),
	)

	DescribeTable("passes a query on",
		func(change func(query *dns.Msg)) {
			request := newRequest("example.com.", A)
			change(request.Req)

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			Expect(m.Calls).Should(HaveLen(1))
		},
		Entry("without an OPT record", func(*dns.Msg) {}),
		Entry("with EDNS version 0", func(query *dns.Msg) { query.SetEdns0(1232, true) }),
		Entry("with one client subnet option beside another option", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4()},
				&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART},
			}
		}),
	)
})
