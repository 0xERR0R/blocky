package resolver

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"

	"github.com/sirupsen/logrus"
)

// ConditionalUpstreamResolver delegates DNS question to other DNS resolver dependent on domain name in question
type ConditionalUpstreamResolver struct {
	configurable[*config.ConditionalUpstream]
	NextResolver
	typed

	mapping map[string]Resolver
	// arpaAncestors holds the ancestors in `arpa` of the mapped domains and of the names that
	// a rewrite answers from them, and the rewrite keys in `arpa` with their ancestors: names
	// that exist because a mapped or rewritten zone lies below them
	arpaAncestors map[string]struct{}
}

// NewConditionalUpstreamResolver returns new resolver instance
func NewConditionalUpstreamResolver(
	ctx context.Context, cfg config.ConditionalUpstream, upstreamsCfg config.Upstreams, bootstrap *Bootstrap,
) (*ConditionalUpstreamResolver, error) {
	m := make(map[string]Resolver, len(cfg.Mapping.Upstreams))

	for domain, upstreams := range cfg.Mapping.Upstreams {
		name := fmt.Sprintf("<conditional in %s>", domain)
		groupCfg := config.NewUpstreamGroup(name, upstreamsCfg, upstreams)

		// Override init strategy for conditional upstreams to always use blocking initialization.
		// This ensures conditional upstreams are always ready to resolve their domains,
		// even if the default upstream is unreachable during async initialization.
		// See: https://github.com/0xERR0R/blocky/issues/1639
		groupCfg.Init.Strategy = config.InitStrategyBlocking

		r, err := NewParallelBestResolver(ctx, groupCfg, bootstrap)
		if err != nil {
			return nil, fmt.Errorf("failed to create conditional upstream resolver for domain %s: %w", domain, err)
		}

		m[strings.ToLower(domain)] = r
	}

	// from the same keys that the mapping is searched with
	arpaAncestors := make(map[string]struct{})
	for domain := range m {
		addArpaAncestors(arpaAncestors, domain)
	}

	addRewriteArpaNames(arpaAncestors, cfg.Rewrite)
	addRewrittenArpaAncestors(arpaAncestors, cfg.Rewrite, maps.Keys(m))

	r := ConditionalUpstreamResolver{
		configurable: withConfig(&cfg),
		typed:        withType("conditional_upstream"),

		mapping:       m,
		arpaAncestors: arpaAncestors,
	}

	return &r, nil
}

func (r *ConditionalUpstreamResolver) processRequest(
	ctx context.Context, request *model.Request,
) (bool, *model.Response, error) {
	domainFromQuestion := util.ExtractDomain(request.Req.Question[0])

	if strings.Contains(domainFromQuestion, ".") {
		// try with domain with and without sub-domains
		if domain, resolver, found := searchDomainOrParent(r.mapping, domainFromQuestion); found {
			resp, err := r.internalResolve(ctx, resolver, domain, request)

			return true, resp, err
		}
	} else if resolver, found := r.mapping["."]; found {
		resp, err := r.internalResolve(ctx, resolver, domainFromQuestion, request)

		return true, resp, err
	}

	return false, nil, nil
}

// Resolve uses the conditional resolver to resolve the query
func (r *ConditionalUpstreamResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	ctx, logger := r.log(ctx)

	// An ancestor of a mapped domain exists, so the next resolver must not deny it.
	if _, ok := r.arpaAncestors[util.ExtractDomain(request.Req.Question[0])]; ok {
		request.HasLocalRecords = true
	}

	// Apply domain rewrites if configured
	original := request.Req
	rewritten, originalNames := rewriteRequest(logger, original, r.cfg.Rewrite)
	if rewritten != nil {
		request.Req = rewritten
	}

	var response *model.Response
	var err error

	resolved := false
	if len(r.mapping) > 0 {
		resolved, response, err = r.processRequest(ctx, request)
	}

	// Revert the request before it leaves this resolver: the rewritten name is
	// meant for the mapped upstream, not for the rest of the chain.
	request.Req = original

	// processRequest only reports `resolved` for a query it sent to a mapped
	// upstream, so anything else continues down the chain under its original name.
	if !resolved {
		if isTraceEnabled(logger) {
			logger.WithField("next_resolver", Name(r.next)).Trace("go to next resolver")
		}

		return r.next.Resolve(ctx, request)
	}

	// The mapped resolver failed or had nothing: ask the rest of the chain,
	// using the original name (`fallbackUpstream`).
	if shouldFallbackUpstream(&r.cfg.RewriterConfig, response, err) {
		logger.WithField("next_resolver", Name(r.next)).Trace("fallback to next resolver")

		if err == nil {
			// NODATA: the name exists for the mapped upstream, so the rest of the chain must not deny it
			if response.Res.Rcode == dns.RcodeSuccess {
				request.HasLocalRecords = true
			}

			revertRewritesInResponse(response.Res, originalNames)
		}

		return fallbackToNext(ctx, r.next, request, response, err)
	}

	if err != nil {
		return nil, err
	}

	// Revert rewrites in the response
	if rewritten != nil && response != NoResponse && response != nil && response.Res != nil {
		revertRewritesInResponse(response.Res, originalNames)
	}

	return response, nil
}

func (r *ConditionalUpstreamResolver) internalResolve(ctx context.Context, reso Resolver, do string,
	req *model.Request,
) (*model.Response, error) {
	// internal request resolution
	ctx, logger := r.log(ctx)

	// The upstream is asked with the query as it is, as a default upstream is: the name keeps
	// the letter case in which the client sent it
	response, err := reso.Resolve(ctx, req)

	if err == nil {
		response.Reason = "CONDITIONAL"
		response.RType = model.ResponseTypeCONDITIONAL

		// An upstream may answer under another spelling of the name. A rewrite is put back by
		// the name that was asked, so the response has that one.
		if len(response.Res.Question) > 0 {
			response.Res.Question[0].Name = req.Req.Question[0].Name
		}
	} else {
		return nil, fmt.Errorf("conditional upstream resolution failed for domain '%s': %w", do, err)
	}

	if isDebugEnabled(logger) {
		var answer string
		if response != nil {
			answer = util.Obfuscate(util.AnswerToString(response.Res.Answer))
		}

		logger.WithFields(logrus.Fields{
			logFieldAnswer:   answer,
			logFieldDomain:   util.Obfuscate(do),
			logFieldUpstream: reso,
		}).Debugf("received response from conditional upstream")
	}

	return response, nil
}
