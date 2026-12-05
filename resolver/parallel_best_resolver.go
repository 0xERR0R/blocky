package resolver

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/sirupsen/logrus"
)

const (
	upstreamDefaultCfgName    = config.UpstreamDefaultCfgName
	parallelResolverType      = "parallel_best"
	randomResolverType        = "random"
	parallelBestResolverCount = 2

	// upstreamStackSize is the call frame the goroutine of a raced upstream makes room
	// for, see util.GrowStack. It gives the goroutine an 8 KiB stack.
	upstreamStackSize = 4 << 10
)

// ParallelBestResolver delegates the DNS message to 2 upstream resolvers and returns the fastest answer
type ParallelBestResolver struct {
	configurable[*config.UpstreamGroup]
	typed

	resolvers atomic.Pointer[[]*upstreamResolverStatus]

	resolverCount              int
	retryWithDifferentResolver bool
}

type upstreamResolverStatus struct {
	resolver      Resolver
	lastErrorTime atomic.Value
}

func newUpstreamResolverStatus(resolver Resolver) *upstreamResolverStatus {
	status := &upstreamResolverStatus{
		resolver: resolver,
	}

	status.lastErrorTime.Store(time.Unix(0, 0))

	return status
}

func newUpstreamResolverStatuses(resolvers []Resolver) []*upstreamResolverStatus {
	statuses := make([]*upstreamResolverStatus, 0, len(resolvers))

	for _, r := range resolvers {
		statuses = append(statuses, newUpstreamResolverStatus(r))
	}

	return statuses
}

func (r *upstreamResolverStatus) resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	resp, err := r.resolver.Resolve(ctx, req)
	if err != nil {
		// Ignore `Canceled`: resolver lost the race, not an error
		if !errors.Is(err, context.Canceled) {
			r.lastErrorTime.Store(time.Now())
		}

		return nil, fmt.Errorf("%s: %w", r.resolver, err)
	}

	// An upstream that answers SERVFAIL has failed like one that did not answer: the group asks
	// another upstream for an answer, and passes the first SERVFAIL on if none has one
	if isServFail(resp) {
		r.lastErrorTime.Store(time.Now())
	}

	return resp, nil
}

func (r *upstreamResolverStatus) resolveToChan(ctx context.Context, req *model.Request, ch chan<- requestResponse) {
	// The goroutine is new: asking an upstream needs a deeper stack than it starts with.
	util.GrowStack[[upstreamStackSize]byte]()

	resp, err := r.resolve(ctx, req)

	ch <- requestResponse{
		resolver: &r.resolver,
		response: resp,
		err:      err,
	}
}

type requestResponse struct {
	resolver *Resolver
	response *model.Response
	err      error
}

// NewParallelBestResolver creates new resolver instance
func NewParallelBestResolver(
	ctx context.Context, cfg config.UpstreamGroup, bootstrap *Bootstrap,
) (*ParallelBestResolver, error) {
	r := newParallelBestResolver(
		cfg,
		[]Resolver{bootstrap}, // if init strategy is fast, use bootstrap until init finishes
	)

	return initGroupResolvers(ctx, r, cfg, bootstrap)
}

func newParallelBestResolver(cfg config.UpstreamGroup, resolvers []Resolver) *ParallelBestResolver {
	typeName := "parallel_best"
	resolverCount := parallelBestResolverCount
	retryWithDifferentResolver := false

	if cfg.Strategy == config.UpstreamStrategyRandom {
		typeName = "random"
		resolverCount = 1
		retryWithDifferentResolver = true
	}

	r := ParallelBestResolver{
		configurable: withConfig(&cfg),
		typed:        withType(typeName),

		resolverCount:              resolverCount,
		retryWithDifferentResolver: retryWithDifferentResolver,
	}

	r.setResolvers(newUpstreamResolverStatuses(resolvers))

	return &r
}

func (r *ParallelBestResolver) setResolvers(resolvers []*upstreamResolverStatus) {
	r.resolvers.Store(&resolvers)
}

func (r *ParallelBestResolver) Name() string {
	return r.String()
}

func (r *ParallelBestResolver) String() string {
	return formatUpstreamResolvers(r.Type(), r.cfg.Name, *r.resolvers.Load())
}

// Resolve sends the query request to multiple upstream resolvers and returns the fastest result
func (r *ParallelBestResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	ctx, logger := r.log(ctx)

	allResolvers := *r.resolvers.Load()

	if len(allResolvers) == 1 {
		resolver := allResolvers[0]
		if isDebugEnabled(logger) {
			logger.WithField("resolver", resolver.resolver).Debug("delegating to resolver")
		}

		return resolver.resolve(ctx, request)
	}

	resolvers := pickRandom(allResolvers, r.resolverCount)

	// Only a parallel race (more than one resolver) needs a cancel context to abort the losers.
	// The random strategy queries a single resolver per attempt, so it skips this allocation.
	if len(resolvers) > 1 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithCancel(ctx)
		defer cancel() // abort requests to resolvers that lost the race
	}

	ch := make(chan requestResponse, len(resolvers))

	for _, resolver := range resolvers {
		if isDebugEnabled(logger) {
			logger.WithField("resolver", resolver.resolver).Debug("delegating to resolver")
		}

		upstreamRequest := request
		if len(resolvers) > 1 {
			// Packing mutates EDNS records, and a losing upstream may outlive Resolve.
			clone := *request
			clone.Req = request.Req.Copy()
			upstreamRequest = &clone
		}

		go resolver.resolveToChan(ctx, upstreamRequest, ch)
	}

	response, collectedErrors := evaluateResponses(logger, ch, resolvers)
	if response != nil && !isServFail(response) {
		return response, nil
	}

	if r.retryWithDifferentResolver {
		return r.retryWithDifferent(ctx, logger, request, resolvers, response)
	}

	if response != nil {
		return response, nil
	}

	return nil, fmt.Errorf("resolution failed: %w", errors.Join(collectedErrors...))
}

// evaluateResponses returns the first response of the resolvers that is no SERVFAIL. If none
// has one, it returns the first SERVFAIL, or nil with the errors if no resolver answered.
func evaluateResponses(
	logger *logrus.Entry, ch chan requestResponse, resolvers []*upstreamResolverStatus,
) (*model.Response, []error) {
	collectedErrors := make([]error, 0, len(resolvers))

	var servFail *model.Response

	for range resolvers {
		result := <-ch

		// only debug lines are logged with the resolver
		logger := logger
		if isDebugEnabled(logger) {
			logger = logger.WithField("resolver", *result.resolver)
		}

		if result.err != nil {
			logger.Debug("resolution failed from resolver, cause: ", result.err)
			collectedErrors = append(collectedErrors, fmt.Errorf("resolver: %q error: %w", *result.resolver, result.err))

			continue
		}

		if isServFail(result.response) {
			logger.Debug("resolver answered SERVFAIL")

			if servFail == nil {
				servFail = result.response
			}

			continue
		}

		if isDebugEnabled(logger) {
			logger.WithField(logFieldAnswer, util.Obfuscate(util.AnswerToString(result.response.Res.Answer))).
				Debug("using response from resolver")
		}

		return result.response, nil
	}

	return servFail, collectedErrors
}

// retryWithDifferent asks another resolver than resolvers, which had no answer. servFail is the
// SERVFAIL of the first try, if it got one: it is the answer if the second try has none either.
func (r *ParallelBestResolver) retryWithDifferent(
	ctx context.Context, logger *logrus.Entry, request *model.Request, resolvers []*upstreamResolverStatus,
	servFail *model.Response,
) (*model.Response, error) {
	// second try (if retryWithDifferentResolver == true)
	resolver := weightedRandom(*r.resolvers.Load(), resolvers)
	logger.Debugf("using %s as second resolver", resolver.resolver)

	resp, err := resolver.resolve(ctx, request)
	if answered := err == nil && !isServFail(resp); !answered && servFail != nil {
		return servFail, nil
	}

	if err != nil {
		return nil, fmt.Errorf("resolution retry failed: %w", err)
	}

	logger.WithFields(logrus.Fields{
		"resolver":     *resolver,
		logFieldAnswer: util.Obfuscate(util.AnswerToString(resp.Res.Answer)),
	}).Debug("using response from resolver")

	return resp, nil
}

// pickRandom picks n (resolverCount) different random resolvers from the given resolver pool
func pickRandom(resolvers []*upstreamResolverStatus, resolverCount int) []*upstreamResolverStatus {
	chosenResolvers := make([]*upstreamResolverStatus, 0, resolverCount)

	for range resolverCount {
		chosenResolvers = append(chosenResolvers, weightedRandom(resolvers, chosenResolvers))
	}

	return chosenResolvers
}

// weightedRandom returns a single resolver from in (skipping excludedResolvers), weighted by
// each resolver's recent error history: a resolver that errored recently is less likely to be
// picked, recovering to full weight an hour after its last error.
//
// It uses single-pass weighted reservoir sampling (k=1), so it allocates nothing and avoids
// rebuilding a weightedrand.Chooser (choices slice + sort + totals) on every request.
func weightedRandom(in, excludedResolvers []*upstreamResolverStatus) *upstreamResolverStatus {
	const errorWindowInSec = 60

	var (
		selected *upstreamResolverStatus
		total    uint
	)

outer:
	for _, res := range in {
		for _, exclude := range excludedResolvers {
			if exclude.resolver == res.resolver {
				continue outer
			}
		}

		var weight float64 = errorWindowInSec

		if t, ok := res.lastErrorTime.Load().(time.Time); ok && time.Since(t) < time.Hour {
			// reduce weight: consider last error time
			weight = math.Max(1, weight-(errorWindowInSec-time.Since(t).Minutes()))
		}

		w := uint(weight)
		total += w

		// reservoir step: keep res with probability w/total, which leaves every resolver
		// selected with probability proportional to its weight once the loop completes.
		if uint(rand.Intn(int(total))) < w { //nolint:gosec // pseudo-randomness is good enough
			selected = res
		}
	}

	return selected
}
