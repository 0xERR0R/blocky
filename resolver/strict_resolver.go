package resolver

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/sirupsen/logrus"
)

const (
	strictResolverType = "strict"
)

// StrictResolver delegates the DNS message strictly to the first configured upstream resolver
// if it can't provide the answer in time the next resolver is used
type StrictResolver struct {
	configurable[*config.UpstreamGroup]
	typed

	resolvers atomic.Pointer[[]*upstreamResolverStatus]
}

// NewStrictResolver creates a new strict resolver instance
func NewStrictResolver(
	ctx context.Context, cfg config.UpstreamGroup, bootstrap *Bootstrap,
) (*StrictResolver, error) {
	r := newStrictResolver(
		cfg,
		[]Resolver{bootstrap}, // if init strategy is fast, use bootstrap until init finishes
	)

	return initGroupResolvers(ctx, r, cfg, bootstrap)
}

func newStrictResolver(
	cfg config.UpstreamGroup, resolvers []Resolver,
) *StrictResolver {
	r := StrictResolver{
		configurable: withConfig(&cfg),
		typed:        withType(strictResolverType),
	}

	r.setResolvers(newUpstreamResolverStatuses(resolvers))

	return &r
}

func (r *StrictResolver) setResolvers(resolvers []*upstreamResolverStatus) {
	r.resolvers.Store(&resolvers)
}

func (r *StrictResolver) Name() string {
	return r.String()
}

func (r *StrictResolver) String() string {
	return formatUpstreamResolvers(strictResolverType, r.cfg.Name, *r.resolvers.Load())
}

// Resolve sends the query request in a strict order to the upstream resolvers
func (r *StrictResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	ctx, logger := r.log(ctx)

	var (
		errs    []error
		failure *model.Response
	)

	// start with first resolver
	for _, resolver := range *r.resolvers.Load() {
		logger.Debugf("using %s as resolver", resolver.resolver)

		resp, err := resolver.resolve(ctx, request)
		if err != nil {
			// log error and try next upstream
			logger.WithField("resolver", resolver.resolver).Debug("resolution failed from resolver, cause: ", err)

			errs = append(errs, err)

			continue
		}

		if isFailure(resp) {
			// try next upstream; the first failure reply is the response if none has an answer
			logger.WithField("resolver", resolver.resolver).
				Debugf("resolver answered %s", util.RcodeName(resp.Res.Rcode))

			if failure == nil {
				failure = resp
			}

			continue
		}

		if isDebugEnabled(logger) {
			logger.WithFields(logrus.Fields{
				"resolver":     *resolver,
				logFieldAnswer: util.Obfuscate(util.AnswerToString(resp.Res.Answer)),
			}).Debug("using response from resolver")
		}

		return resp, nil
	}

	if failure != nil {
		return failure, nil
	}

	// Keep the upstreams' errors, as parallel_best does: an upstream's SERVFAIL comes as an
	// UpstreamServerError, and the server answers the client with its message.
	return nil, fmt.Errorf("resolution was not successful, no resolver returned an answer in time: %w",
		errors.Join(errs...))
}
