package resolver

import (
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = DescribeTable("isFailure: a response with any RCODE that is no answer is a failure reply",
	func(rcode int, failure bool) {
		res := new(dns.Msg)
		res.Rcode = rcode

		Expect(isFailure(&model.Response{Res: res})).Should(Equal(failure))
	},
	Entry("NOERROR", dns.RcodeSuccess, false),
	Entry("NXDOMAIN", dns.RcodeNameError, false),
	Entry("YXDOMAIN", dns.RcodeYXDomain, false),
	Entry("SERVFAIL", dns.RcodeServerFailure, true),
	Entry("REFUSED", dns.RcodeRefused, true),
	Entry("NOTIMP", dns.RcodeNotImplemented, true),
	Entry("FORMERR", dns.RcodeFormatError, true),
)

var _ = Describe("failureError", func() {
	It("names the RCODE of the failure reply, and is known as such an error", func() {
		Expect(failureError(dns.RcodeRefused)).Should(MatchError("the upstream answered REFUSED"))
		Expect(failureError(dns.RcodeRefused)).Should(MatchError(errFailureReply))
		Expect(failureError(4000)).Should(MatchError("the upstream answered RCODE 4000"))
	})
})

var _ = Describe("failureFor", func() {
	var (
		query, reply *dns.Msg
		why, whyElse *dns.EDNS0_EDE
	)

	newRR := func(s string) dns.RR {
		rr, err := dns.NewRR(s)
		Expect(err).Should(Succeed())

		return rr
	}

	BeforeEach(func() {
		query = util.NewMsgWithQuestion("Example.com.", dns.Type(dns.TypeA))
		query.CheckingDisabled = true
		query.SetEdns0(1232, true)

		why = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "timeout"}
		whyElse = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNoReachableAuthority}

		// a reply to another query, with every flag set and every section filled
		reply = new(dns.Msg).SetQuestion("other.example.", dns.TypeAAAA)
		reply.Response = true
		reply.Rcode = dns.RcodeServerFailure
		reply.Authoritative = true
		reply.RecursionAvailable = true
		reply.AuthenticatedData = true
		reply.Answer = []dns.RR{newRR("other.example. 300 IN AAAA 2001:db8::1")}
		reply.Ns = []dns.RR{newRR("example. 300 IN NS ns.example.")}
		reply.Extra = []dns.RR{newRR("ns.example. 300 IN A 192.0.2.53")}
		reply.SetEdns0(4096, true)
		reply.IsEdns0().Option = []dns.EDNS0{why, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6e73"}, whyElse}
	})

	DescribeTable("is a reply to the query with the RCODE of the failure: its ID, its RD and CD flags and its question",
		func(rcode int) {
			reply.Rcode = rcode

			failure := failureFor(query, reply)

			Expect(failure.MsgHdr).Should(Equal(dns.MsgHdr{
				Id: query.Id, Response: true, RecursionDesired: true, CheckingDisabled: true,
				Rcode: rcode,
			}))
			Expect(failure.Question).Should(Equal(query.Question))
		},
		Entry("SERVFAIL", dns.RcodeServerFailure),
		Entry("REFUSED", dns.RcodeRefused),
		Entry("NOTIMP", dns.RcodeNotImplemented),
		Entry("FORMERR", dns.RcodeFormatError),
	)

	It("has the extended DNS errors of the reply, and nothing else of it", func() {
		failure := failureFor(query, reply)

		Expect(failure.Answer).Should(BeEmpty())
		Expect(failure.Ns).Should(BeEmpty())
		Expect(failure.Extra).Should(HaveLen(1))
		Expect(failure.IsEdns0().Option).Should(Equal([]dns.EDNS0{why, whyElse}))
	})

	It("has no OPT record for a reply without an extended DNS error", func() {
		reply.IsEdns0().Option = nil

		Expect(failureFor(query, reply).Extra).Should(BeEmpty())
	})
})
