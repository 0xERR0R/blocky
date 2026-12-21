package resolver

import (
	"context"

	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// QueryCheckResolver refuses a query that blocky does not serve, with the RCODE that says why
// (RefusalRcode). No resolver below it gets such a query.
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
	logger.Info("opcode = QUERY")
	logger.Info("questions per query = 1")
	logger.Info("EDNS version = 0")
	logger.Info("OPT records per query = 1")
	logger.Info("client subnet options per query = 1")
}

func (r *QueryCheckResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if rcode, refused := RefusalRcode(request.Req); refused {
		return model.NewResponseWithRcode(request, rcode, model.ResponseTypeREJECTED, "REJECTED"), nil
	}

	return r.next.Resolve(ctx, request)
}

// RefusalRcode returns the RCODE that query is refused with, if blocky does not serve it.
func RefusalRcode(query *dns.Msg) (rcode int, refused bool) {
	switch {
	// a NOTIFY, which the DNS library lets through and blocky does not implement (RFC 1996 §3.12)
	case query.Opcode != dns.OpcodeQuery:
		return dns.RcodeNotImplemented, true
	// no question (RFC 7873 §5.4), which a listener lets through, or more than one (RFC 9619 §4),
	// or more than one OPT record (RFC 6891 §6.1.1)
	case len(query.Question) != 1, util.HasMultipleOptRecords(query):
		return dns.RcodeFormatError, true
	// an EDNS version that blocky does not implement (RFC 6891 §6.1.3)
	case util.HasUnsupportedEdns0Version(query):
		return dns.RcodeBadVers, true
	// More than one client subnet option: their order "is not defined" (RFC 6891 §6.1.2), so none
	// is the one that the query is for, and the record cannot be processed (§7, RFC 7871 §7.2.1).
	case util.HasMultipleEdns0Options[*dns.EDNS0_SUBNET](query):
		return dns.RcodeFormatError, true
	}

	return dns.RcodeSuccess, false
}
