package resolver

import (
	"errors"

	"github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
)

// errServFail is what a lookup of blocky's own reports when its upstream answered SERVFAIL and
// it treats that as it treats an error. It says what happened, and holds no reply.
var errServFail = errors.New("the upstream answered SERVFAIL")

// isServFail reports whether response is a SERVFAIL: the one that was asked answered, and has
// no answer.
func isServFail(response *model.Response) bool {
	return response != nil && response.Res != nil && response.Res.Rcode == dns.RcodeServerFailure
}

// servFailFor returns the SERVFAIL that is passed on for query when it was answered with reply,
// a SERVFAIL: a failure built for the query, with its ID, its RD and CD flags and its question,
// and with the extended DNS errors of reply, which say why it failed (RFC 8914 §3 leaves
// passing them on to the forwarder). A failure has nothing else to pass on.
func servFailFor(query, reply *dns.Msg) *dns.Msg {
	servFail := new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)

	opt := reply.IsEdns0()
	if opt == nil {
		return servFail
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
		servFail.Extra = []dns.RR{opt}
	}

	return servFail
}
