package resolver

import (
	"context"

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

	records := func(count int) []dns.RR {
		rrs := make([]dns.RR, 0, count)

		for range count {
			rr, err := dns.NewRR("example.com. 300 IN TXT text")
			Expect(err).Should(Succeed())

			rrs = append(rrs, rr)
		}

		return rrs
	}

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

			Expect(Refuses(request.Req)).Should(BeTrue())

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
			Expect(resp.Res.Opcode).Should(Equal(request.Req.Opcode))

			Expect(m.Calls).Should(BeZero())
		},
		Entry("FORMERR for two questions (RFC 9619 §4)", func(query *dns.Msg) {
			query.Question = append(query.Question, query.Question[0])
		}, dns.RcodeFormatError),
		Entry("FORMERR for no question", func(query *dns.Msg) { query.Question = nil }, dns.RcodeFormatError),
		Entry("FORMERR for two answer records", func(query *dns.Msg) { query.Answer = records(2) }, dns.RcodeFormatError),
		Entry("FORMERR for two authority records", func(query *dns.Msg) { query.Ns = records(2) }, dns.RcodeFormatError),
		Entry("FORMERR for three additional records", func(query *dns.Msg) { query.Extra = records(3) }, dns.RcodeFormatError),
		Entry("NOTIMP for the opcode UPDATE", func(query *dns.Msg) { query.Opcode = dns.OpcodeUpdate }, dns.RcodeNotImplemented),
		Entry("NOTIMP for the opcode STATUS", func(query *dns.Msg) { query.Opcode = dns.OpcodeStatus }, dns.RcodeNotImplemented),
		Entry("NOTIMP for a NOTIFY, which is not implemented (RFC 1996 §3.12)", func(query *dns.Msg) {
			query.Opcode = dns.OpcodeNotify
			query.Answer = records(1)
		}, dns.RcodeNotImplemented),
		Entry("NOTIMP for another opcode, whatever its sections", func(query *dns.Msg) {
			query.Opcode = dns.OpcodeUpdate
			query.Question = nil
		}, dns.RcodeNotImplemented),
		Entry("FORMERR for two questions, whatever the EDNS version", func(query *dns.Msg) {
			query.Question = append(query.Question, query.Question[0])
			query.SetEdns0(1232, true)
			query.IsEdns0().SetVersion(1)
		}, dns.RcodeFormatError),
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
		Entry("FORMERR for an OPT record at another name than the root (RFC 6891 §6.1.2)", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.IsEdns0().Hdr.Name = "example.com."
		}, dns.RcodeFormatError),
		Entry("FORMERR for an OPT record at another name, whatever its version", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.IsEdns0().SetVersion(1)
			query.IsEdns0().Hdr.Name = "example.com."
		}, dns.RcodeFormatError),
	)

	DescribeTable("passes a query on",
		func(change func(query *dns.Msg)) {
			request := newRequest("example.com.", A)
			change(request.Req)

			Expect(Refuses(request.Req)).Should(BeFalse())
			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			Expect(m.Calls).Should(HaveLen(1))
		},
		Entry("without an OPT record", func(*dns.Msg) {}),
		Entry("with EDNS version 0", func(query *dns.Msg) { query.SetEdns0(1232, true) }),
		Entry("with an OPT and a TSIG record", func(query *dns.Msg) {
			query.SetEdns0(1232, true)
			query.Extra = append(query.Extra, records(1)...)
		}),
		Entry("still with a record of the type OPT in its answer section, which is no OPT record of the query",
			func(query *dns.Msg) {
				query.Answer = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeOPT}}}
			}),
		Entry("with a record in its answer section", func(query *dns.Msg) { query.Answer = records(1) }),
		Entry("with a record in its authority section", func(query *dns.Msg) { query.Ns = records(1) }),
	)
})
