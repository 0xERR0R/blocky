package resolver

import (
	"context"

	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// ExtendedRcodeResolver passes a reply of the next resolver with an RCODE above maxHeaderRcode
// on as SERVFAIL. Such an RCODE is about the exchange with the upstream, in an OPT record that is
// not forwarded (RFC 6891 §6.1.1) and that a client without EDNS does not get (§7).
type ExtendedRcodeResolver struct {
	NextResolver
	typed
}

func NewExtendedRcodeResolver() *ExtendedRcodeResolver {
	return &ExtendedRcodeResolver{typed: withType("extended_rcode")}
}

// IsEnabled implements `config.Configurable`.
func (*ExtendedRcodeResolver) IsEnabled() bool {
	return true
}

// LogConfig implements `config.Configurable`.
func (*ExtendedRcodeResolver) LogConfig(logger *logrus.Entry) {
	logger.Infof("RCODE above %d = SERVFAIL", maxHeaderRcode)
}

func (r *ExtendedRcodeResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	response, err := r.next.Resolve(ctx, request)
	if err != nil || response.Res.Rcode <= maxHeaderRcode {
		return response, err
	}

	// The next resolver may return the same response to concurrent callers.
	failure := *response
	failure.Res = util.CopyMsg(response.Res)
	failure.Res.Rcode = dns.RcodeServerFailure

	return &failure, nil
}
