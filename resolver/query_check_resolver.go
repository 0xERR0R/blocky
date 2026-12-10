package resolver

import (
	"context"

	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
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
	logger.Info("EDNS version = 0")
	logger.Info("OPT records per query = 1")
}

func (r *QueryCheckResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if rcode, refused := refusalRcode(request.Req); refused {
		return model.NewResponseWithRcode(request, rcode, model.ResponseTypeREJECTED, "REJECTED"), nil
	}

	return r.next.Resolve(ctx, request)
}

// refusalRcode returns the RCODE that query is refused with, if blocky does not serve it.
func refusalRcode(query *dns.Msg) (rcode int, refused bool) {
	switch {
	// more than one OPT record (RFC 6891 §6.1.1)
	case util.HasMultipleOptRecords(query):
		return dns.RcodeFormatError, true
	// an EDNS version that blocky does not implement (RFC 6891 §6.1.3)
	case util.HasUnsupportedEdns0Version(query):
		return dns.RcodeBadVers, true
	}

	return dns.RcodeSuccess, false
}
