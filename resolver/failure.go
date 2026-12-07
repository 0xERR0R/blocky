package resolver

import (
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/miekg/dns"
)

// isFailure reports whether response is a failure reply: one that says that the query could not
// be answered, with SERVFAIL, REFUSED or any other RCODE that is no answer (util.IsFailureRcode).
// Whatever the RCODE, it is the one notion that every resolver decides by.
func isFailure(response *model.Response) bool {
	return response != nil && response.Res != nil && util.IsFailureRcode(response.Res.Rcode)
}

// failureFor returns the reply that is passed on for query when reply, a failure reply,
// answered it: the ID, the RD and CD flags and the question of query, with the RCODE and the
// extended DNS errors of reply. A failure has nothing else to pass on.
func failureFor(query, reply *dns.Msg) *dns.Msg {
	failure := new(dns.Msg).SetRcode(query, reply.Rcode)

	opt := reply.IsEdns0()
	if opt == nil {
		return failure
	}

	var extendedErrors []dns.EDNS0

	for _, option := range opt.Option {
		if option.Option() == dns.EDNS0EDE {
			extendedErrors = append(extendedErrors, option)
		}
	}

	if len(extendedErrors) > 0 {
		opt = new(dns.OPT)
		opt.Hdr.Name = "."
		opt.Hdr.Rrtype = dns.TypeOPT
		opt.SetUDPSize(ednsUDPSize)
		opt.Option = extendedErrors
		failure.Extra = []dns.RR{opt}
	}

	return failure
}
