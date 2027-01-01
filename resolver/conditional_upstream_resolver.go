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

	// global is what clients without a clientMapping entry see
	global  *conditionalView
	clients clientIndex[*conditionalView]
}

// conditionalView is what a client sees of the mapped domains: those of mapping and, for a client
// with a clientMapping entry, those of its entry, which replace the same domains of mapping.
type conditionalView struct {
	mapping map[string]conditionalTarget
	// arpaAncestors holds the ancestors in `arpa` of the mapped domains and of the names that
	// a rewrite answers from them, and the rewrite keys in `arpa` with their ancestors: names
	// that exist because a mapped or rewritten zone lies below them
	arpaAncestors map[string]struct{}
}

// conditionalTarget is the resolver for a mapped domain
type conditionalTarget struct {
	resolver Resolver
	// ofClient says that the domain is from a clientMapping entry
	ofClient bool
}

// NewConditionalUpstreamResolver returns new resolver instance
func NewConditionalUpstreamResolver(
	ctx context.Context, cfg config.ConditionalUpstream, upstreamsCfg config.Upstreams, bootstrap *Bootstrap,
) (*ConditionalUpstreamResolver, error) {
	// a domain with the same upstreams in several entries has one resolver: each new one asks its
	// upstreams once, and Blocky doesn't serve before that
	resolvers := make(map[string]Resolver)

	resolverFor := func(domain string, upstreams []config.Upstream) (Resolver, error) {
		key := fmt.Sprintf("%s %#v", domain, upstreams)
		if r, found := resolvers[key]; found {
			return r, nil
		}

		r, err := newConditionalResolver(ctx, domain, upstreams, upstreamsCfg, bootstrap)
		if err != nil {
			return nil, err
		}

		resolvers[key] = r

		return r, nil
	}

	global := make(map[string]conditionalTarget, len(cfg.Mapping.Upstreams))

	for domain, upstreams := range cfg.Mapping.Upstreams {
		r, err := resolverFor(domain, upstreams)
		if err != nil {
			return nil, err
		}

		global[strings.ToLower(domain)] = conditionalTarget{resolver: r}
	}

	clients := make(map[string]*conditionalView, len(cfg.ClientMapping))

	for key, mapping := range cfg.ClientMapping {
		visible := maps.Clone(global)

		for domain, upstreams := range mapping.Upstreams {
			r, err := resolverFor(domain, upstreams)
			if err != nil {
				return nil, err
			}

			visible[strings.ToLower(domain)] = conditionalTarget{resolver: r, ofClient: true}
		}

		view := newConditionalView(visible, cfg.Rewrite)

		// invalid identifiers are rejected when the config is loaded
		ids, _ := config.ParseClientIdentifiers(key)
		for _, id := range ids {
			clients[id] = view
		}
	}

	return &ConditionalUpstreamResolver{
		configurable: withConfig(&cfg),
		typed:        withType("conditional_upstream"),

		global:  newConditionalView(global, cfg.Rewrite),
		clients: newClientIndex(clients),
	}, nil
}

// newConditionalResolver creates the resolver for a mapped domain
func newConditionalResolver(
	ctx context.Context, domain string, upstreams []config.Upstream,
	upstreamsCfg config.Upstreams, bootstrap *Bootstrap,
) (Resolver, error) {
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

	return r, nil
}

func newConditionalView(mapping map[string]conditionalTarget, rewrite map[string]string) *conditionalView {
	// from the same keys that the mapping is searched with
	arpaAncestors := make(map[string]struct{})
	for domain := range mapping {
		addArpaAncestors(arpaAncestors, domain)
	}

	addRewriteArpaNames(arpaAncestors, rewrite)
	addRewrittenArpaAncestors(arpaAncestors, rewrite, maps.Keys(mapping))

	return &conditionalView{mapping: mapping, arpaAncestors: arpaAncestors}
}

// targetFor returns the target that name, in lower case without the trailing dot, is mapped to,
// and the domain that the mapping was found for.
func (v *conditionalView) targetFor(name string) (domain string, target conditionalTarget, found bool) {
	if strings.Contains(name, ".") {
		// try with domain with and without sub-domains
		return searchDomainOrParent(v.mapping, name)
	}

	target, found = v.mapping["."]

	return name, target, found
}

// viewOf returns what the client of request sees
func (r *ConditionalUpstreamResolver) viewOf(request *model.Request) *conditionalView {
	if len(r.cfg.ClientMapping) == 0 {
		return r.global
	}

	if view, found := r.clients.mostSpecific(request.ClientNames, request.ClientIP); found {
		return view
	}

	return r.global
}

// mapsForClient reports whether request goes to an upstream of its client's clientMapping entry.
// Other clients get another answer for the same name, so what is kept for them is not for this
// request, nor its answer for them. A nil resolver maps nothing.
func (r *ConditionalUpstreamResolver) mapsForClient(request *model.Request) bool {
	if r == nil || len(r.cfg.ClientMapping) == 0 {
		return false
	}

	name, _ := rewriteDomain(util.ExtractDomain(request.Req.Question[0]), r.cfg.Rewrite)
	// a rewrite to the root leaves a trailing dot; Fqdn keeps one that is escaped
	_, target, found := r.viewOf(request).targetFor(util.ExtractDomainOnly(dns.Fqdn(name)))

	return found && target.ofClient
}

// ShareClientMapping lets the resolvers of chain that keep what they learn of a name for several
// clients leave out the requests that clientMapping decides (see mapsForClient).
func (r *ConditionalUpstreamResolver) ShareClientMapping(chain ChainedResolver) {
	ForEach(chain, func(res Resolver) {
		switch res := res.(type) {
		case *CachingResolver:
			res.conditional = r
		case *DNSSECResolver:
			res.conditional = r
		case *FailureCacheResolver:
			res.conditional = r
		}
	})
}

func (r *ConditionalUpstreamResolver) processRequest(
	ctx context.Context, request *model.Request, view *conditionalView,
) (bool, *model.Response, error) {
	domain, target, found := view.targetFor(util.ExtractDomain(request.Req.Question[0]))
	if !found {
		return false, nil, nil
	}

	resp, err := r.internalResolve(ctx, target.resolver, domain, request)

	return true, resp, err
}

// Resolve uses the conditional resolver to resolve the query
func (r *ConditionalUpstreamResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	ctx, logger := r.log(ctx)
	view := r.viewOf(request)

	// An ancestor of a mapped domain exists, so the next resolver must not deny it.
	if _, ok := view.arpaAncestors[util.ExtractDomain(request.Req.Question[0])]; ok {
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
	if len(view.mapping) > 0 {
		resolved, response, err = r.processRequest(ctx, request, view)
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
