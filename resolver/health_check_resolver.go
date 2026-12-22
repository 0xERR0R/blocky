package resolver

import (
	"context"
	"net"
	"slices"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// healthCheckName is the name that a probe asks for to see that blocky answers.
const healthCheckName = "healthcheck.blocky."

// HealthCheckResolver answers a query for the health check name, or for a name below it, with
// NOERROR and no record, whatever its type: nothing else is asked for it.
type HealthCheckResolver struct {
	NextResolver
	typed

	// probeOnly limits the answer to a probe: a query to a DNS listener from this host or from
	// the allowlist
	probeOnly bool
	allowlist []*net.IPNet

	// ecs says which client subnet option is not used (see unusedOption): a query with one is
	// refused below
	ecs config.ECS
}

// NewHealthCheckResolver returns the resolver that answers the name for every client.
func NewHealthCheckResolver() *HealthCheckResolver {
	return &HealthCheckResolver{typed: withType("health_check")}
}

// NewProbeResolver returns the resolver for the head of the chain. Without a rate limit it
// answers the name for every client. With one it answers a probe alone: a query to a DNS listener
// from a loopback address (this host's, RFC 1122 §3.2.1.3) or from one that the rate limit exempts.
func NewProbeResolver(cfg config.RateLimit, ecs config.ECS) *HealthCheckResolver {
	return &HealthCheckResolver{
		typed: withType("health_check_probe"), probeOnly: cfg.IsEnabled(), allowlist: cfg.ParsedAllowlist(), ecs: ecs,
	}
}

// IsEnabled implements `config.Configurable`.
func (*HealthCheckResolver) IsEnabled() bool {
	return true
}

// LogConfig implements `config.Configurable`.
func (r *HealthCheckResolver) LogConfig(logger *logrus.Entry) {
	logger.Infof("name = %s", healthCheckName)

	if r.probeOnly {
		logger.Info("clients = a loopback address or one of rateLimit.allowlist, on a DNS listener")
	}
}

func (r *HealthCheckResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	// a query that blocky does not serve is no probe, whatever it names: it is refused below
	if _, refused := RefusalRcode(request.Req); !refused && !unusedOption(&r.ecs, request) && r.answers(request) &&
		dns.IsSubDomain(healthCheckName, request.Req.Question[0].Name) {
		return model.NewResponseWithRcode(request, dns.RcodeSuccess, model.ResponseTypeSPECIAL, "HEALTH CHECK"), nil
	}

	return r.next.Resolve(ctx, request)
}

// answers reports whether the name is answered here for the request.
func (r *HealthCheckResolver) answers(request *model.Request) bool {
	if !r.probeOnly {
		return true
	}

	// over HTTP no query is a probe: a reverse proxy on this host asks from a loopback address
	// for callers that are not this host
	if request.FromHTTP {
		return false
	}

	ip := request.ClientIP

	return ip.IsLoopback() ||
		slices.ContainsFunc(r.allowlist, func(network *net.IPNet) bool { return network.Contains(ip) })
}
