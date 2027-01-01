package resolver

import (
	"context"
	"fmt"
	"slices"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver/dnssec"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// ednsUDPSize is the EDNS0 UDP buffer size
const ednsUDPSize = 4096

// DNSSECResolver is responsible for DNSSEC validation of DNS responses
type DNSSECResolver struct {
	configurable[*config.DNSSEC]
	NextResolver
	typed

	validator *dnssec.Validator
	// upstreams picks the upstream group of a client when there are several; validation
	// results are cached per group
	upstreams *UpstreamTreeResolver
	// failures is the cache of resolution failures, which has the validation failures of this
	// resolver: what the client was told, and for how long its query is refused (see refused)
	failures *FailureCache
	// conditional says which requests go to an upstream of their client alone: they are not
	// refused for a failure of the upstream that other clients ask, nor are others for theirs
	conditional *ConditionalUpstreamResolver
}

// NewDNSSECResolver creates a new DNSSEC resolver instance. failures is the cache of resolution
// failures, in which it keeps the validation failures and the failures of the validator's
// lookups, and which empties what the validator knows of the zones when it is emptied.
func NewDNSSECResolver(
	ctx context.Context, cfg config.DNSSEC, failures *FailureCache, upstream Resolver,
) (ChainedResolver, error) {
	// Create resolver with config
	r := &DNSSECResolver{
		configurable: withConfig(&cfg),
		typed:        withType("dnssec"),
		failures:     failures,
	}
	// NewUpstreamTreeResolver returns the group resolver itself when only one group exists, so
	// any other upstream means a single view
	r.upstreams, _ = upstream.(*UpstreamTreeResolver)

	// Only initialize validator if DNSSEC is enabled
	if cfg.IsEnabled() {
		// Load trust anchors
		trustAnchors, err := dnssec.NewTrustAnchorStore(cfg.TrustAnchors)
		if err != nil {
			return nil, fmt.Errorf("failed to load trust anchors: %w", err)
		}

		// Create logger
		_, logger := r.log(ctx)

		// The DS and DNSKEY lookups of the validator are queries to the upstreams too, beside
		// those of the clients: a lookup that failed is not made again while its failure is kept
		// (RFC 9520 §3.2), whatever name of its zone needs it.
		lookups := newFailureCacheResolver(failureOfLookups, failures, upstream)
		lookups.Next(upstream)

		// Create validator with upstream resolver and config values
		r.validator = dnssec.NewValidator(
			ctx,
			trustAnchors,
			logger,
			lookups,
			cfg.CacheExpirationHours,
			cfg.MaxChainDepth,
			cfg.MaxNSEC3Iterations,
			cfg.MaxUpstreamQueries,
			cfg.ClockSkewToleranceSec,
		)

		// what empties the validation failures empties what they came of
		failures.validator.Store(r.validator)

		logger.Infof("DNSSEC resolver initialized with %d root trust anchor(s)",
			len(trustAnchors.GetRootTrustAnchors()))
	}

	return r, nil
}

// Resolve validates DNSSEC signatures if validation is enabled
func (r *DNSSECResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	// Without validation the resolver changes neither the query nor the answer, so skip
	// the per-request work (matches the disabled-path early-return of other resolvers).
	if !r.cfg.Validate {
		return r.next.Resolve(ctx, request)
	}

	ctx, logger := r.log(ctx)

	// Set the DO (DNSSEC OK) bit. This overwrites what the client
	// asked for, as RFC 4035 §3.2.1 requires of the resolver side; the server undoes it towards the
	// client afterwards (see clientQuery.normalizeResponse in server/client_query.go), so don't
	// make this conditional on the client's DO bit without adapting that.
	// Check if EDNS0 is already present in the request
	if opt := request.Req.IsEdns0(); opt != nil {
		// EDNS0 already exists - just set the DO bit
		opt.SetDo(true)
		// Ensure buffer size is adequate for DNSSEC responses
		if opt.UDPSize() < ednsUDPSize {
			opt.SetUDPSize(ednsUDPSize)
		}

		r.validator.AddSignals(request.Req)
		logger.Debugf("DNSSEC DO bit set for query (existing EDNS0): %s", request.Req.Question[0].Name)
	} else {
		// No EDNS0 present - add it with DO bit
		request.Req.SetEdns0(ednsUDPSize, true)
		logger.Debugf("DNSSEC DO bit set for query (new EDNS0): %s", request.Req.Question[0].Name)
	}

	q := new(askedQuery)

	if r.validator != nil && len(request.Req.Question) > 0 {
		q.view = r.upstreamGroup(logger, request)
		q.subnet = upstreamOption(&r.failures.ecs, request)
	}

	return r.answer(ctx, logger, request, q, r.failures.asking())
}

// askedQuery is a client's query as this resolver handles it: view is its upstream group,
// subnet the client subnet that it goes to the upstream with (see upstreamOption), key its name
// in the cache of resolution failures, once keyed, and last the failure that the cache held
// for it.
type askedQuery struct {
	view   string
	subnet *dns.EDNS0_SUBNET
	key    failureID
	keyed  bool
	last   *resolutionFailure
}

// validationKey returns the key of q, the query of request, in the cache of resolution
// failures (see failureKey). It is formed when something first needs it.
func (q *askedQuery) validationKey(request *model.Request) failureID {
	if !q.keyed {
		q.key, q.keyed = failureKey(failureOfValidation, q.view, request.Req, q.subnet), true
	}

	return q.key
}

// answer returns what the client gets for request, the query q: the reply of the next resolver
// as its validation leaves it. A reply that fails validation is asked for once more before the
// client gets SERVFAIL (see askAgain), and what validation says of the second reply stands,
// whatever that is. A query for which the cache of resolution failures holds a validation
// failure is refused for a while without being asked (see refused). when is what the query
// takes of that cache before this reply is asked for (see FailureCache.asking).
func (r *DNSSECResolver) answer(
	ctx context.Context, logger *logrus.Entry, request *model.Request, q *askedQuery, when asked,
) (*model.Response, error) {
	validates := r.validator != nil && len(request.Req.Question) > 0

	if validates && !r.conditional.mapsForClient(request) {
		if failure := r.refused(request, q); failure != nil {
			logger.Debugf("DNSSEC validation failure cached for %s - returning SERVFAIL without asking: %s",
				request.Req.Question[0].Name, failure.reply.Reason)

			return failure.answer(request)
		}
	}

	// Get response from next resolver (upstream)
	response, err := r.next.Resolve(ctx, request)
	if err != nil {
		return nil, err
	}

	// Validate DNSSEC if the validator is available
	if validates {
		if reason := skipValidationReason(request, response); reason != "" {
			response.Res.AuthenticatedData = false
			logger.Debugf("skipping DNSSEC validation for %s: %s", reason, request.Req.Question[0].Name)

			return response, nil
		}

		// Preserve the originating client's identity so DS/DNSKEY sub-queries issued
		// during validation resolve from the same upstream view as the answer.
		validationCtx := dnssec.WithClientContext(ctx, request.ClientIP, request.ClientNames,
			request.RequestClientID, q.view)

		// The first reply to a question is asked for once more if it fails validation (see failed)
		if !request.AskedAgain {
			validationCtx = dnssec.FirstAsk(validationCtx)
		}

		verdict := r.validator.Validate(validationCtx, response.Res, request.Req.Question[0])
		result := verdict.Result

		logger.Debugf("DNSSEC validation result for %s: %s",
			request.Req.Question[0].Name, result.String())

		switch result {
		case dnssec.ValidationResultBogus:
			return r.failed(validationCtx, logger, request, q, when, verdict)

		case dnssec.ValidationResultSecure:
			r.validated(request, q, when)

			// Valid DNSSEC - set AD flag. The server clears it again for clients that asked for
			// neither DO nor AD, per RFC 6840 §5.8 (see clientQuery.normalizeResponse).
			markAuthentic(response.Res, verdict.Lifetimes)
			logger.Debugf("DNSSEC validation succeeded for %s - AD flag set",
				request.Req.Question[0].Name)

		case dnssec.ValidationResultInsecure, dnssec.ValidationResultIndeterminate:
			r.validated(request, q, when)

			// No DNSSEC, or no trust anchor above the name - clear AD flag
			response.Res.AuthenticatedData = false
			logger.Debugf("DNSSEC validation result %s for %s - AD flag cleared",
				result.String(), request.Req.Question[0].Name)
		}
	}

	return response, nil
}

// failed returns what the client gets for request, the query q, when verdict says that the reply
// to it failed validation. ctx is the context that the reply was validated in, and when what the
// query took of the cache of failures before that reply was asked for. A first reply is
// asked for once more, and what its validation leaves of the second reply is what the client gets
// (see askAgain). Otherwise the client gets the SERVFAIL that tells of the failure: when the
// reply is the second, and when no second reply comes. The query has then failed twice, and goes
// to the cache of resolution failures, which refuses it for a time and remembers the failure
// beyond that (see refused, FailureCache.refusalAfter).
//
// A validation that ran out of a budget says how much work its reply asked for, and nothing that
// is kept (see dnssec.Verdict): its reply is not asked for again, as a second one would not have
// more of the budget, and its query does not go to the cache, whichever reply it was.
//
// A reply is not asked for again either if a DS or DNSKEY lookup of its validation ended without
// a reply (see dnssec.Verdict), whatever the verdict rests on: the second ask would meet the kept
// failure of that lookup, and end the same way. The upstream resolver made its tries for it
// (RFC 9520 §3.1: a resolver "MUST NOT retry a given query to a server address over a given DNS
// transport more than twice"), so the client gets its SERVFAIL after one wait for them. A lookup
// whose two tries both got a reply that does not answer it is no such lookup: the reply is asked
// for again.
//
// A reply whose validation met such a lookup, or a zone that the validator keeps as Bogus, has
// no time of its own, whatever else is wrong with it. The query has failed validation (RFC 9520
// §2.6), which is kept (§3.4): it is refused, with nothing asked or validated for it, until the
// first of what the validation met is over (see dnssec.Verdict), and for no time if the failure
// of the lookup is not kept. A time of the query's own would begin when it is asked, and outlast
// that. With any other verdict the query goes to the cache as one that failed twice does: the
// threshold of two (RFC 4035 §4.7) is for replies that are asked for again.
//
// Nothing is kept for a reply that was asked for before the cache was emptied (see
// FailureCache.asking), and so nothing of a validation that began before: a flush is for
// everything that is kept, and so for what a verdict may rest on.
func (r *DNSSECResolver) failed(
	ctx context.Context, logger *logrus.Entry, request *model.Request, q *askedQuery, when asked,
	verdict dnssec.Verdict,
) (*model.Response, error) {
	name := request.Req.Question[0].Name
	failure := createServFailResponseDNSSEC(request, verdict.EDE, "DNSSEC validation failed: "+verdict.Text)

	if !request.AskedAgain && !verdict.RanOut && !verdict.NoReply {
		logger.Debugf("DNSSEC validation failed for %s - asking again: %s", name, verdict.Text)

		// An upstream's failure reply is no second reply either: the failure of the first one stands
		again, err := r.askAgain(ctx, logger, request, q)
		if err == nil && (!isFailure(again) || again.RType == model.ResponseTypeBOGUS) {
			return again, nil
		}

		logger.Debugf("No second reply for %s: %v", name, err)
	}

	if !verdict.RanOut && (!verdict.NoReply || !verdict.Until.IsZero()) && !r.conditional.mapsForClient(request) {
		r.failures.keep(q.validationKey(request), when, q.last, newResolutionFailure(request, failure, nil), verdict.Until)
	}

	// Invalid DNSSEC, or validation that could not be completed - return SERVFAIL
	logger.Warnf("DNSSEC validation failed for %s - returning SERVFAIL: %s", name, verdict.Text)

	return failure, nil
}

// refused returns the validation failure that the query q is refused for, or nil: a query whose
// replies failed validation twice is answered with that failure for a time, without being
// asked (RFC 9520 §3.4, RFC 4035 §4.7). It is looked up above the cache of answers, which may
// hold what failed. Nothing is validated for a query with CD, so none is kept for it.
func (r *DNSSECResolver) refused(request *model.Request, q *askedQuery) *resolutionFailure {
	q.last = nil

	if r.failures.holdsNone(failureOfValidation) {
		return nil
	}

	refused, last := r.failures.lookup(q.validationKey(request))
	q.last = last

	return refused
}

// validated ends the row of failures of q, the query of request, with a reply that validation
// did not refuse (see FailureCache.resolved): also a failure that came while it was asked. The
// cache is touched only if it holds a validation failure at all. when is what the query took of
// the cache before that reply was asked for.
func (r *DNSSECResolver) validated(request *model.Request, q *askedQuery, when asked) {
	if !r.failures.holdsNone(failureOfValidation) && !r.conditional.mapsForClient(request) {
		r.failures.resolved(q.validationKey(request), when)
	}
}

// askAgain asks the question of request once more and returns what the client gets for the second
// reply (see answer). ctx is the context that the first reply was validated in.
//
// "Many validation errors will be transient" (RFC 4035 §4.7): a reply that fails validation says
// that the reply is bad, not that the name is. A resolver may leave out a part of what a zone
// sent in one reply and send it whole in the next. For a denial of existence the second ask is
// required (RFC 4035 §5.4): "If the complete set of necessary NSEC RRsets is not present in a
// response (perhaps due to message truncation), then a security-aware resolver MUST resend the
// query", and it "MUST bound the work it puts into answering any particular query". So the
// upstream is asked once more, and no more than that, and a question whose replies fail twice
// goes to the cache of resolution failures (see refused). Unbound asks again up to five times,
// past its cache: it prefers another server to the one that sent the reply, and behind a single
// forwarder asks that one again (val-max-restart, val_blacklist). It keeps a result that stays
// bad for a minute (val-bogus-ttl).
//   - The request says that it is asked again, so the cache below does not answer it with the
//     reply that it holds, the one that failed, and no third ask follows.
//   - The second reply is validated on its own, within the budget of the first validation: one
//     client query has one budget (see dnssec.Again). The one more ask and the one budget are
//     the bound of the work.
func (r *DNSSECResolver) askAgain(
	ctx context.Context, logger *logrus.Entry, request *model.Request, q *askedQuery,
) (*model.Response, error) {
	again := *request
	again.AskedAgain = true

	return r.answer(dnssec.Again(ctx), logger, &again, q, r.failures.asking())
}

// markAuthentic sets the AD flag of msg, a reply that validation found Secure, removes from it
// the records that the flag does not cover (RFC 4035 §3.2.3) and leaves no RRset of it a TTL
// beyond lifetimes, the time for which validation found each authentic (RFC 4035 §5.3.3).
// Nothing else changes a reply because of its validation. The TTLs are those that the client
// gets: the cache below this resolver bounds by itself how long it holds a signed reply (see
// prepareCacheTTLs), and every reply that it serves is validated again.
func markAuthentic(msg *dns.Msg, lifetimes dnssec.Lifetimes) {
	msg.AuthenticatedData = true

	// The RRSIG records that cover no RRset of their section: validation reads an RRSIG with the
	// RRset that it covers, so nothing vouches for these
	msg.Answer = slices.DeleteFunc(slices.Clone(msg.Answer), dnssec.CoversNoRRset(msg.Answer))
	msg.Ns = slices.DeleteFunc(slices.Clone(msg.Ns), dnssec.CoversNoRRset(msg.Ns))

	// The NS RRsets without RRSIG, which validation leaves out of the status of a reply
	msg.Ns = dnssec.ValidatedAuthority(msg)

	msg.Answer, msg.Ns = lifetimes.Bound(msg.Answer), lifetimes.Bound(msg.Ns)

	// The additional section, which nothing validates, but for the OPT record, which is no data
	// of a zone
	msg.Extra = slices.DeleteFunc(slices.Clone(msg.Extra), func(rr dns.RR) bool {
		return rr.Header().Rrtype != dns.TypeOPT
	})
}

// skipValidationReason returns why a response is passed on without validation (with AD cleared,
// since it wasn't authenticated), or "" if it must be validated.
func skipValidationReason(request *model.Request, response *model.Response) string {
	if response == nil || response.Res == nil {
		return ""
	}

	// A failure reply is no answer: there is nothing in it to validate, and it is no validation
	// failure to keep. Unbound validates NOERROR and NXDOMAIN only (needs_validation).
	if isFailure(response) {
		return util.RcodeName(response.Res.Rcode) + ", which is no answer"
	}

	// Only public-upstream answers carry a chain of trust in the public DNS hierarchy and
	// form the GHSA-x845 attack surface, so validate exactly those: RESOLVED, plus cached
	// upstream answers re-served as CACHED (re-validated on every hit). Every other response
	// type that can reach this resolver from below is trusted-local - conditional-upstream
	// private/split-horizon zones (CONDITIONAL), special-use names like localhost (SPECIAL) -
	// since DNS64 synthesizes (SYNTHESIZED) above this resolver. Those are inherently unsigned
	// with no public chain of trust, so the post-GHSA-x845 handling would classify them bogus
	// - the whole namespace sits under the default root trust anchor - and turn every such
	// lookup into SERVFAIL (#2126). Mirror the rebinding resolver's response-type whitelist
	// and skip validation for them, clearing AD since we have not authenticated them. The
	// RType is assigned by blocky's own resolvers, never by the (attacker-controlled) upstream
	// answer, so a poisoned public answer cannot mislabel itself out of validation.
	if response.RType != model.ResponseTypeRESOLVED && response.RType != model.ResponseTypeCACHED {
		return fmt.Sprintf("trusted-local/synthesized response (%s)", response.RType)
	}

	// A client that sets CD (Checking Disabled) does its own validation and asks for the data as
	// is, so it gets the data even if Blocky's validation would reject it (RFC 4035 §3.2.2,
	// RFC 6840 §5.9) - otherwise a validating stub couldn't even fetch the records it needs to
	// validate. The CD bit is forwarded upstream with the request. Clients without CD still
	// never get such data: the cache below doesn't store responses to requests with CD, and
	// whatever it does serve them is re-validated as CACHED.
	if request.Req.CheckingDisabled {
		return "query with CD bit set"
	}

	// RRSIG records have no RRSIG of their own, so nothing can validate the answer to a query for
	// them: not the RRSIG records of the query name, and not those of the name that its CNAME
	// leads to. A reply that answers such a query is passed on whatever its answer section holds,
	// as Unbound does (needs_validation). One without answer is a denial, and is validated.
	if answersRRSIGQuestion(request.Req.Question[0], response.Res) {
		return "answer to a query for RRSIG records"
	}

	return ""
}

// answersRRSIGQuestion reports whether response answers question, a query for RRSIG records: it
// reports no error, and its answer section holds records
func answersRRSIGQuestion(question dns.Question, response *dns.Msg) bool {
	return question.Qtype == dns.TypeRRSIG && response.Rcode == dns.RcodeSuccess && len(response.Answer) > 0
}

// upstreamGroup returns the upstream group that answers the DNSSEC sub-queries of a request
func (r *DNSSECResolver) upstreamGroup(logger *logrus.Entry, request *model.Request) string {
	if r.upstreams == nil {
		return ""
	}

	return r.upstreams.upstreamGroupByClient(logger, request)
}

// createServFailResponseDNSSEC creates a SERVFAIL response for a DNSSEC validation failure,
// with the extended DNS error (RFC 8914) that says why validation failed: code is its INFO-CODE
// and reason its text, which names the records that failed.
//
// The response type is BOGUS, not BLOCKED: a validation failure is a resolution error,
// not a query blocked to protect the client, so it must not be counted as a block in the
// statistics or listed among the top blocked domains. EdeResolver, which sits above this
// resolver and sets the EDE option from the response type, leaves the one set below in place.
func createServFailResponseDNSSEC(request *model.Request, code uint16, reason string) *model.Response {
	modelResp := model.NewResponseWithRcode(request, dns.RcodeServerFailure, model.ResponseTypeBOGUS, reason)
	// The metric label has the kind of failure, without the names that the reason holds
	modelResp.ReasonLabel = "DNSSEC validation failed: " + dns.ExtendedErrorCodeToString[code]

	// Add the EDE (Extended DNS Error) of the validation failure, with the text bounded like
	// that of every other EDE
	edeOption := &dns.EDNS0_EDE{
		InfoCode:  code,
		ExtraText: truncateText(reason, maxEDETextLength),
	}

	// Add EDNS0 OPT record with EDE option
	opt := new(dns.OPT)
	opt.Hdr.Name = "."
	opt.Hdr.Rrtype = dns.TypeOPT
	opt.SetUDPSize(ednsUDPSize)
	opt.Option = append(opt.Option, edeOption)
	modelResp.Res.Extra = append(modelResp.Res.Extra, opt)

	return modelResp
}
