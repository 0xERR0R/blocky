package resolver

import (
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("servFailFor", func() {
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

	It("is a SERVFAIL for the query: its ID, its RD and CD flags and its question", func() {
		servFail := servFailFor(query, reply)

		Expect(servFail.MsgHdr).Should(Equal(dns.MsgHdr{
			Id: query.Id, Response: true, RecursionDesired: true, CheckingDisabled: true,
			Rcode: dns.RcodeServerFailure,
		}))
		Expect(servFail.Question).Should(Equal(query.Question))
	})

	It("has the extended DNS errors of the reply, and nothing else of it", func() {
		servFail := servFailFor(query, reply)

		Expect(servFail.Answer).Should(BeEmpty())
		Expect(servFail.Ns).Should(BeEmpty())
		Expect(servFail.Extra).Should(HaveLen(1))
		Expect(servFail.IsEdns0().Option).Should(Equal([]dns.EDNS0{why, whyElse}))
	})

	It("has no OPT record for a reply without an extended DNS error", func() {
		reply.IsEdns0().Option = nil

		Expect(servFailFor(query, reply).Extra).Should(BeEmpty())
	})
})
