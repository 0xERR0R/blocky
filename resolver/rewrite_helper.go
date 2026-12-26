package resolver

import (
	"context"
	"errors"
	"iter"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// rewriteRequest applies domain rewrites to the DNS request
func rewriteRequest(
	logger *logrus.Entry,
	request *dns.Msg,
	rewriteMap map[string]string,
) (rewritten *dns.Msg, originalNames map[string]string) {
	if len(rewriteMap) == 0 {
		return nil, nil
	}

	originalNames = make(map[string]string, len(request.Question))

	for i := range request.Question {
		nameOriginal := request.Question[i].Name

		domainOriginal := util.ExtractDomainOnly(nameOriginal)
		domainRewritten, rewriteKey := rewriteDomain(domainOriginal, rewriteMap)

		if domainRewritten != domainOriginal {
			rewrittenFQDN := dns.Fqdn(domainRewritten)

			originalNames[rewrittenFQDN] = nameOriginal

			if rewritten == nil {
				rewritten = request.Copy()
			}

			rewritten.Question[i].Name = rewrittenFQDN

			logger.WithFields(logrus.Fields{
				"rewrite": util.Obfuscate(rewriteKey) + ":" + util.Obfuscate(rewriteMap[rewriteKey]),
			}).Debugf("rewriting %q to %q", util.Obfuscate(domainOriginal), util.Obfuscate(domainRewritten))
		}
	}

	return rewritten, originalNames
}

// addRewriteArpaNames adds the rewrite keys in `arpa` and their ancestors to names:
// a key exists as the ancestor of the names it rewrites.
func addRewriteArpaNames(names map[string]struct{}, rewriteMap map[string]string) {
	for key := range rewriteMap {
		key = util.ExtractDomainOnly(key)

		if inArpa(key) {
			names[key] = struct{}{}
		}

		addArpaAncestors(names, key)
	}
}

// addRewrittenArpaAncestors adds to names the ancestors in `arpa` of the names that a rewrite
// answers from mapped, the names that the resolver holds: a rewrite answers a name below its key
// with the mapped name below its target, so the names between that name and the key exist as
// well (RFC 8020).
func addRewrittenArpaAncestors(names map[string]struct{}, rewriteMap map[string]string, mapped iter.Seq[string]) {
	arpaRules := make(map[string]string)
	for key, target := range rewriteMap {
		key = util.ExtractDomainOnly(key)
		if inArpa(key) {
			arpaRules[key] = util.ExtractDomainOnly(target)
		}
	}

	for key, target := range arpaRules {
		for name := range mapped {
			prefix, ok := belowTarget(name, target)
			if !ok {
				continue
			}

			// A more specific rule may shadow this mapping.
			candidate := prefix + "." + key
			if _, matched := rewriteDomain(candidate, arpaRules); matched == key {
				addArpaAncestors(names, candidate)
			}
		}
	}
}

// inArpa reports whether name, in lower case without the trailing dot, is `arpa` or a name below it.
// Its labels are those of dns.SplitDomainName, so an escaped dot is not a label boundary.
func inArpa(name string) bool {
	labels := dns.SplitDomainName(name)

	return len(labels) > 0 && labels[len(labels)-1] == "arpa"
}

// belowTarget returns what precedes target in name, a mapped name below the target of a rewrite,
// cut as rewriteDomain cuts the key so that its key in front of it is the name the rewrite answers
// with name. An empty target is the root: it answers a name below the key with the name without
// the key, so every name is below it, except the root mapping of conditional.
func belowTarget(name, target string) (string, bool) {
	if target == "" {
		return name, name != "" && name != "."
	}

	return strings.CutSuffix(name, "."+target)
}

// rewriteDomain checks suffixes from most to least specific. Only an identity
// rule matches the name itself, so it can exempt a whole subtree.
func rewriteDomain(domain string, rewriteMap map[string]string) (string, string) {
	if len(rewriteMap) == 0 {
		return domain, ""
	}

	domain = strings.ToLower(domain)

	for start := 0; start < len(domain); {
		key := domain[start:]
		if target, ok := rewriteMap[key]; ok {
			if target == key {
				return domain, key
			}
			if start > 0 {
				return domain[:start] + target, key
			}
		}

		// Match literal dots, including escaped ones, just as belowTarget does.
		dot := strings.IndexByte(key, '.')
		if dot < 0 {
			break
		}
		start += dot + 1
	}

	return domain, ""
}

// shouldFallbackUpstream reports whether a query the resolver answered itself,
// with an error or without an answer, should be retried with its original name
// on the rest of the chain. See `fallbackUpstream` in the documentation.
//
// Callers must delegate queries they did not answer themselves before reaching
// this: a response passed through from the next resolver must not go there again.
func shouldFallbackUpstream(cfg *config.RewriterConfig, response *model.Response, err error) bool {
	if !cfg.FallbackUpstream || len(cfg.Rewrite) == 0 {
		return false
	}

	if err != nil {
		// a dead context fails on the next resolver too, and its error is the useful one
		return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
	}

	return response != nil && response != NoResponse && response.Res != nil && len(response.Res.Answer) == 0
}

// fallbackToNext asks next for request, which the resolver answered itself with response, or
// failed with err, without an answer (see shouldFallbackUpstream). The answer of the rest of the
// chain is returned, unless the resolver failed and the rest of the chain has nothing but the
// negative answer of a locally-served zone: then the failure is returned, as a downstream cache
// would keep that answer for the TTL of its SOA, also once the failure is over.
func fallbackToNext(
	ctx context.Context, next Resolver, request *model.Request, response *model.Response, err error,
) (*model.Response, error) {
	fallback, fallbackErr := next.Resolve(ctx, request)

	failed := err != nil || util.IsFailureRcode(response.Res.Rcode)
	if failed && fallbackErr == nil && isLocallyServedNegative(fallback) {
		return response, err
	}

	return fallback, fallbackErr
}

// revertRewritesInResponse reverts domain rewrites in the DNS response
func revertRewritesInResponse(response *dns.Msg, originalNames map[string]string) {
	if len(originalNames) == 0 {
		return
	}

	n := max(len(response.Question), len(response.Answer))
	for i := range n {
		if i < len(response.Question) {
			original, ok := originalNames[response.Question[i].Name]
			if ok {
				response.Question[i].Name = original
			}
		}

		if i < len(response.Answer) {
			original, ok := originalNames[response.Answer[i].Header().Name]
			if ok {
				response.Answer[i].Header().Name = original
			}
		}
	}
}
