package resolver

import (
	"errors"
	"fmt"

	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/miekg/dns"
)

// errFailureReply is in the error that one of blocky's own lookups reports when its upstream
// answered with a failure reply and the lookup handles that like no reply (see failureError).
var errFailureReply = errors.New("the upstream answered")

// failureError returns the error for a failure reply with rcode. It says what happened and holds
// no reply.
func failureError(rcode int) error {
	return fmt.Errorf("%w %s", errFailureReply, util.RcodeName(rcode))
}

// isFailure reports whether response is a failure reply: one that says that the query could not
// be answered, with SERVFAIL, REFUSED or any other RCODE that is no answer (util.IsFailureRcode).
// Whatever the RCODE, it is the one notion that every resolver decides by.
func isFailure(response *model.Response) bool {
	return response != nil && response.Res != nil && util.IsFailureRcode(response.Res.Rcode)
}

// maxHeaderRcode is the highest RCODE that the header of a message holds. A higher one, such as
// BADVERS or BADCOOKIE, has its upper bits in the OPT record (RFC 6891 §6.1.3), which is of the
// hop that it came over and is not passed on (§6.1.1).
const maxHeaderRcode = 0xF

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
