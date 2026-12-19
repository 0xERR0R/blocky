package resolver

import (
	"context"

	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// What a query may have besides its one question: an IXFR query has an SOA record in its
// authority section (RFC 1995 §3), and the OPT and the TSIG record are additional records. One
// answer record is the count of the DNS library, with which a listener let a query through.
const (
	maxQueryAnswers     = 1
	maxQueryAuthorities = 1
	maxQueryAdditionals = 2
)

// QueryCheckResolver refuses a query that blocky does not serve, with the RCODE that says why
// (refusalRcode). No resolver below it gets such a query.
type QueryCheckResolver struct {
	NextResolver
	typed
}

func NewQueryCheckResolver() *QueryCheckResolver {
	return &QueryCheckResolver{typed: withType("query_check")}
}

// IsEnabled implements `config.Configurable`.
func (*QueryCheckResolver) IsEnabled() bool {
	return true
}

// LogConfig implements `config.Configurable`.
func (*QueryCheckResolver) LogConfig(logger *logrus.Entry) {
	logger.Info("questions per query = 1")
	logger.Info("EDNS version = 0")
	logger.Info("OPT records per query = 1, at the root name")
}

func (r *QueryCheckResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if rcode, refused := refusalRcode(request.Req); refused {
		return model.NewResponseWithRcode(request, rcode, model.ResponseTypeREJECTED, "REJECTED"), nil
	}

	return r.next.Resolve(ctx, request)
}

// Refuses reports whether QueryCheckResolver refuses query. A listener asks it of what it could
// read of a message that it cannot read, which it hands on to be refused.
func Refuses(query *dns.Msg) bool {
	_, refused := refusalRcode(query)

	return refused
}

// refusalRcode returns the RCODE that query is refused with, if blocky does not serve it.
func refusalRcode(query *dns.Msg) (rcode int, refused bool) {
	switch {
	// another opcode (RFC 1035 §4.1.1): a NOTIFY too, which blocky does not implement (RFC 1996 §3.12)
	case query.Opcode != dns.OpcodeQuery:
		return dns.RcodeNotImplemented, true
	// more than one question (RFC 9619 §4) or none (RFC 7873 §5.4), more records than a query
	// has, more than one OPT record (RFC 6891 §6.1.1), or one that is not at the root (§6.1.2)
	case len(query.Question) != 1, len(query.Answer) > maxQueryAnswers,
		len(query.Ns) > maxQueryAuthorities, len(query.Extra) > maxQueryAdditionals,
		util.HasMultipleOptRecords(query), util.HasMisnamedOptRecord(query):
		return dns.RcodeFormatError, true
	// an EDNS version that blocky does not implement (RFC 6891 §6.1.3)
	case util.HasUnsupportedEdns0Version(query):
		return dns.RcodeBadVers, true
	}

	return dns.RcodeSuccess, false
}
