package resolver

import (
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// customDNSWildcard starts a mapped name that holds the records of all names below the rest of it
const customDNSWildcard = "*."

type createAnswerFunc func(question dns.Question, ip net.IP, ttl uint32) (dns.RR, error)

// extractIPFromRecord extracts the IP address from A or AAAA records, returns nil for other types
func extractIPFromRecord(entry dns.RR) net.IP {
	switch v := entry.(type) {
	case *dns.A:
		return v.A
	case *dns.AAAA:
		return v.AAAA
	}

	return nil
}

// CustomDNSResolver resolves passed domain name to ip address defined in domain-IP map
type CustomDNSResolver struct {
	configurable[*config.CustomDNS]
	NextResolver
	typed

	createAnswerFromQuestion createAnswerFunc
	mapping                  config.CustomDNSMapping
	reverseAddresses         map[string][]string
	arpaAncestors            map[string]struct{}
	clients                  clientIndex[*customDNSView]
}

// customDNSView is what one clientMapping entry adds for its clients: its own
// mapping, checked before the global one for each name, and the reverse (PTR) index of every
// name those clients resolve locally.
type customDNSView struct {
	mapping          config.CustomDNSMapping
	reverseAddresses map[string][]string
	arpaAncestors    map[string]struct{}
}

// NewCustomDNSResolver creates new resolver instance
func NewCustomDNSResolver(cfg config.CustomDNS) *CustomDNSResolver {
	dnsRecords := mappingRecords(cfg.Mapping, cfg.CustomTTL.SecondsU32(), len(cfg.Zone.RRs))

	for url, entries := range cfg.Zone.RRs {
		url = util.ExtractDomainOnly(url)
		dnsRecords[url] = entries
	}

	clients := make(map[string]*customDNSView, len(cfg.ClientMapping))

	for key, mapping := range cfg.ClientMapping {
		view := newCustomDNSView(mappingRecords(mapping, cfg.CustomTTL.SecondsU32(), 0), dnsRecords, cfg.Rewrite)

		// invalid identifiers are rejected when the config is loaded
		ids, _ := config.ParseClientIdentifiers(key)
		for _, id := range ids {
			clients[id] = view
		}
	}

	reverse := reverseIndex(dnsRecords)

	return &CustomDNSResolver{
		configurable: withConfig(&cfg),
		typed:        withType("custom_dns"),

		createAnswerFromQuestion: util.CreateAnswerFromQuestion,
		mapping:                  dnsRecords,
		reverseAddresses:         reverse,
		arpaAncestors:            arpaAncestorIndex(dnsRecords, reverse, cfg.Rewrite),
		clients:                  newClientIndex(clients),
	}
}

// mappingRecords normalizes the names of a simple mapping and applies customTTL
// to its records. extra reserves room for records added afterwards.
func mappingRecords(mapping config.CustomDNSMapping, ttl uint32, extra int) config.CustomDNSMapping {
	records := make(config.CustomDNSMapping, len(mapping)+extra)

	for url, entries := range mapping {
		url = util.ExtractDomainOnly(url)
		records[url] = entries

		for _, entry := range entries {
			entry.Header().Ttl = ttl
		}
	}

	return records
}

// newCustomDNSView builds the view of a client whose own mapping is client. The
// client resolves every name of both mappings to its own records, except a
// global name that client holds too, so that one is left out of its PTR answers.
func newCustomDNSView(client, global config.CustomDNSMapping, rewrite map[string]string) *customDNSView {
	visible := make(config.CustomDNSMapping, len(global)+len(client))
	maps.Copy(visible, global)
	maps.Copy(visible, client)

	reverse := reverseIndex(visible)

	return &customDNSView{
		mapping:          client,
		reverseAddresses: reverse,
		arpaAncestors:    arpaAncestorIndex(visible, reverse, rewrite),
	}
}

// arpaAncestorIndex returns the ancestors in `arpa` of the mapped names, of the names that a
// rewrite answers from them and of the reverse names of their addresses in the special-use
// reverse zones, and the rewrite keys in `arpa` with their ancestors. These names exist without
// records of their own.
func arpaAncestorIndex(
	records config.CustomDNSMapping, reverse map[string][]string, rewrite map[string]string,
) map[string]struct{} {
	ancestors := make(map[string]struct{})
	addRewriteArpaNames(ancestors, rewrite)
	addRewrittenArpaAncestors(ancestors, rewrite, maps.Keys(records))

	for name := range records {
		addArpaAncestors(ancestors, name)
	}

	for name := range reverse {
		if isSUDNReverseName(name) {
			addArpaAncestors(ancestors, strings.TrimSuffix(name, "."))
		}
	}

	return ancestors
}

// reverseIndex returns the mapped names of each address, by the reverse name of the address. A
// wildcard is left out: it is no name of a host.
func reverseIndex(records config.CustomDNSMapping) map[string][]string {
	reverse := make(map[string][]string, len(records))

	for url, entries := range records {
		if strings.HasPrefix(url, customDNSWildcard) {
			continue
		}

		for _, entry := range entries {
			if ip := extractIPFromRecord(entry); ip != nil {
				r, _ := dns.ReverseAddr(ip.String())
				reverse[r] = append(reverse[r], url)
			}
		}
	}

	return reverse
}

// clientView returns the clientMapping entry that applies to the request's
// client, or nil if none does.
func (r *CustomDNSResolver) clientView(request *model.Request) *customDNSView {
	view, _ := r.clients.mostSpecific(request.ClientNames, request.ClientIP)

	return view
}

func isSupportedType(ip net.IP, question dns.Question) bool {
	return (ip.To4() != nil && question.Qtype == dns.TypeA) ||
		(strings.Contains(ip.String(), ":") && question.Qtype == dns.TypeAAAA)
}

// LookupReverse returns the domain names mapped to the given IP by the custom DNS
// configuration, consulting only in-memory data (no network I/O). Returns nil if there is no match.
// It names clients, so it reads mapping and zone only: clientMapping is chosen by client name.
func (r *CustomDNSResolver) LookupReverse(ip net.IP) []string {
	arpa, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return nil
	}

	urls := r.reverseAddresses[arpa]
	if len(urls) == 0 {
		return nil
	}

	// return a copy so callers can't mutate the internal mapping
	names := make([]string, len(urls))
	copy(names, urls)

	return names
}

// markLocalName marks request as one for a name with local records when it asks for
// the reverse name of a mapped address, or for an ancestor in `arpa` of a mapped name,
// a reverse name or a rewrite key: the name exists, so the next resolver must not deny it.
func (r *CustomDNSResolver) markLocalName(request *model.Request, view *customDNSView) {
	reverseAddresses, arpaAncestors := r.reverseAddresses, r.arpaAncestors
	if view != nil {
		reverseAddresses, arpaAncestors = view.reverseAddresses, view.arpaAncestors
	}

	question := request.Req.Question[0]

	if _, ok := reverseAddresses[strings.ToLower(question.Name)]; ok {
		request.HasLocalRecords = true
	}

	if _, ok := arpaAncestors[util.ExtractDomain(question)]; ok {
		request.HasLocalRecords = true
	}
}

// handleReverseDNS answers a PTR query for the reverse name of a mapped address. A query
// for another type at such a name goes to the next resolver (see markLocalName).
func (r *CustomDNSResolver) handleReverseDNS(request *model.Request, view *customDNSView) *model.Response {
	question := request.Req.Question[0]

	reverseAddresses := r.reverseAddresses
	if view != nil {
		reverseAddresses = view.reverseAddresses
	}

	// reverseAddresses is keyed by dns.ReverseAddr output, which is lower case:
	// DNS names are case insensitive, so normalize before looking up.
	urls, found := reverseAddresses[strings.ToLower(question.Name)]
	if !found {
		return nil
	}

	if question.Qtype != dns.TypePTR {
		return nil
	}

	answers := make([]dns.RR, 0, len(urls))
	for _, url := range urls {
		h := util.CreateHeader(question, r.cfg.CustomTTL.SecondsU32())
		ptr := new(dns.PTR)
		ptr.Ptr = dns.Fqdn(url)
		ptr.Hdr = h
		answers = append(answers, ptr)
	}

	return model.NewResponseWithAnswers(request, answers, model.ResponseTypeCUSTOMDNS, "CUSTOM DNS")
}

// processRequest resolves a query from the configured mapping, as seen by the
// client whose clientMapping entry is view (nil: none). asked is the question as
// the client asked it, before the rewrites that request may have. It reports
// whether the mapping handled the query at all; when it did not, the caller
// continues down the chain itself, so that it can restore a rewritten request first.
func (r *CustomDNSResolver) processRequest(
	ctx context.Context,
	logger *logrus.Entry,
	request *model.Request,
	asked dns.Question,
	view *customDNSView,
	resolvedCnames []string,
) (handled bool, response *model.Response, err error) {
	question := request.Req.Question[0]
	name := util.ExtractDomain(question)
	domain := name

	for len(domain) > 0 {
		if err := ctx.Err(); err != nil {
			return true, nil, fmt.Errorf("context cancelled during custom DNS resolution: %w", err)
		}

		if entries, found := r.entriesAt(view, name, domain); found {
			// The name exists: should the query go on to the next resolver, for an
			// unmapped type or as a fallback, that resolver must not deny it.
			request.HasLocalRecords = true

			reply, err := r.processEntries(ctx, logger, request, view, resolvedCnames, entries)
			if err != nil {
				return true, nil, err
			}

			if len(reply.Res.Answer) > 0 || util.IsFailureRcode(reply.Res.Rcode) {
				logger.WithFields(logrus.Fields{
					logFieldAnswer: util.Obfuscate(util.AnswerToString(reply.Res.Answer)),
					logFieldDomain: util.Obfuscate(domain),
				}).Debugf("returning custom dns entry")

				return true, reply, nil
			}

			// Mapping exists for this domain, but for another type
			if !r.cfg.FilterUnmappedTypes {
				// go to next resolver
				break
			}

			// return NOERROR/NODATA with an SOA record in the authority section (RFC 2308),
			// so caching resolvers know how long to cache the negative result. The SOA is for
			// the name the client asked for, not for the name that a rewrite made of it.
			nodata := model.NewResponseWithReason(request, model.ResponseTypeCUSTOMDNS, "CUSTOM DNS")
			soa := util.CreateSOAForNegativeResponse(asked, r.cfg.CustomTTL.SecondsU32())
			nodata.Res.Ns = []dns.RR{soa}

			return true, nodata, nil
		}

		// not at a dot that is escaped, which is part of a label
		next, end := dns.NextLabel(domain, 0)
		if end {
			break
		}

		domain = domain[next:]
	}

	return false, nil, nil
}

// entriesAt returns the records that domain, which is name or a parent of it, has for name. A
// wildcard holds the names below domain, but not domain itself.
func (r *CustomDNSResolver) entriesAt(view *customDNSView, name, domain string) (config.CustomDNSEntries, bool) {
	if domain != name {
		if entries, found := r.entriesFor(view, customDNSWildcard+domain); found {
			return entries, true
		}
	}

	return r.entriesFor(view, domain)
}

// entriesFor returns the records held for exactly domain: the client's entry
// (view) is asked first, then the global mapping. A name in the client's entry
// replaces the global records of that name whatever their types, so the entry
// alone decides which types of its names are answered.
func (r *CustomDNSResolver) entriesFor(view *customDNSView, domain string) (config.CustomDNSEntries, bool) {
	if view != nil {
		if entries, found := view.mapping[domain]; found {
			return entries, true
		}
	}

	entries, found := r.mapping[domain]

	return entries, found
}

// processEntries returns what entries, the records held for a name, give for request. A CNAME
// is followed (see aliasReply), and an alias that ends in a failure ends the query in it.
func (r *CustomDNSResolver) processEntries(
	ctx context.Context,
	logger *logrus.Entry,
	request *model.Request,
	view *customDNSView,
	resolvedCnames []string,
	entries config.CustomDNSEntries,
) (*model.Response, error) {
	var (
		question = request.Req.Question[0]
		answers  []dns.RR
		reply    *dns.Msg
	)

	for _, entry := range entries {
		cname, isAlias := entry.(*dns.CNAME)
		if !isAlias {
			result, err := r.processDNSEntry(logger, question, entry)
			if err != nil {
				return nil, err
			}

			answers = append(answers, result...)

			continue
		}

		followed, err := r.processCNAME(ctx, logger, request, view, *cname, resolvedCnames, question, cname.Header().Ttl)
		if err != nil {
			return nil, err
		}

		if util.IsFailureRcode(followed.Res.Rcode) {
			return followed, nil
		}

		answers = append(answers, followed.Res.Answer...)

		if reply == nil {
			reply = followed.Res
		}
	}

	if reply == nil {
		reply = new(dns.Msg).SetReply(request.Req)
	}

	reply.Answer = answers

	return customDNSResponse(reply), nil
}

// customDNSResponse returns reply as a response of this resolver
func customDNSResponse(reply *dns.Msg) *model.Response {
	return &model.Response{Res: reply, RType: model.ResponseTypeCUSTOMDNS, Reason: "CUSTOM DNS"}
}

// processDNSEntry returns the records that entry, which is no CNAME, gives for question
func (r *CustomDNSResolver) processDNSEntry(
	logger *logrus.Entry,
	question dns.Question,
	entry dns.RR,
) ([]dns.RR, error) {
	switch v := entry.(type) {
	case *dns.A:
		return r.processIP(v.A, question, v.Header().Ttl)
	case *dns.AAAA:
		return r.processIP(v.AAAA, question, v.Header().Ttl)
	case *dns.TXT:
		return r.processTXT(v.Txt, question, v.Header().Ttl)
	case *dns.SRV:
		return r.processSRV(*v, question, v.Header().Ttl)
	case *dns.HTTPS:
		return processServiceBinding(v, dns.TypeHTTPS, question), nil
	case *dns.SVCB:
		return processServiceBinding(v, dns.TypeSVCB, question), nil
	}

	// A zone can legitimately contain record types blocky does not serve (SOA, NS,
	// MX, CAA, RRSIG, ...). They are simply not answered here: failing the whole
	// query would also break the supported records defined for the same name.
	logger.WithField("rr_type", fmt.Sprintf("%T", entry)).
		Debug("ignoring custom DNS entry with unsupported type")

	return nil, nil
}

// Resolve uses internal mapping to resolve the query
func (r *CustomDNSResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	// Without records, client entries and rewrites the query goes to the next resolver as
	// it is, so skip the per-request work (matches the disabled-path early-return of other
	// resolvers).
	if len(r.mapping) == 0 && len(r.cfg.ClientMapping) == 0 && len(r.cfg.Rewrite) == 0 {
		return r.next.Resolve(ctx, request)
	}

	ctx, logger := r.log(ctx)

	return r.resolve(ctx, logger, request, r.clientView(request), make([]string, 0, len(r.cfg.Mapping)))
}

// resolve answers request as the client whose clientMapping entry is view (nil: none) sees it:
// from the reverse index, from the mapping after the rewrites, or from the rest of the chain.
// The target of an alias is resolved here too, so that following the alias ends in the answer
// that a query for the target gets. resolvedCnames are the alias targets followed so far, none
// for the client's own query.
func (r *CustomDNSResolver) resolve(
	ctx context.Context, logger *logrus.Entry, request *model.Request, view *customDNSView, resolvedCnames []string,
) (*model.Response, error) {
	r.markLocalName(request, view)

	reverseResp := r.handleReverseDNS(request, view)
	if reverseResp != nil {
		return reverseResp, nil
	}

	// Apply domain rewrites if configured
	original := request.Req
	rewritten, originalNames := rewriteRequest(logger, original, r.cfg.Rewrite)
	if rewritten != nil {
		request.Req = rewritten
	}

	handled, response, err := r.processRequest(ctx, logger, request, original.Question[0], view, resolvedCnames)

	// Revert the request before it leaves this resolver: the rewritten name is
	// meant for the mapping, not for the rest of the chain.
	request.Req = original

	if !handled {
		if isTraceEnabled(logger) {
			logger.WithField("next_resolver", Name(r.next)).Trace("go to next resolver")
		}

		return r.next.Resolve(ctx, request)
	}

	// Revert rewrites in the response
	if err == nil && rewritten != nil && response != NoResponse && response.Res != nil {
		revertRewritesInResponse(response.Res, originalNames)
	}

	// The mapping failed or had nothing for this query: ask the rest of the chain, using the
	// original name (`fallbackUpstream`). The target of an alias only falls back when a rewrite
	// changed its name and the mapping had no answer: an error, such as a loop, ends the whole
	// alias, and a name that the mapping holds as it is keeps the mapping's answer.
	isTarget := len(resolvedCnames) > 0
	if shouldFallbackUpstream(&r.cfg.RewriterConfig, response, err) && (!isTarget || (err == nil && rewritten != nil)) {
		logger.WithField("next_resolver", Name(r.next)).Trace("fallback to next resolver")

		return fallbackToNext(ctx, r.next, request, response, err)
	}

	return response, err
}

func (r *CustomDNSResolver) processIP(ip net.IP, question dns.Question, ttl uint32) (result []dns.RR, err error) {
	result = make([]dns.RR, 0)

	if isSupportedType(ip, question) {
		rr, err := r.createAnswerFromQuestion(question, ip, ttl)
		if err != nil {
			return nil, err
		}

		result = append(result, rr)
	}

	return result, nil
}

func (r *CustomDNSResolver) processTXT(value []string, question dns.Question, ttl uint32) (result []dns.RR, err error) {
	if question.Qtype == dns.TypeTXT {
		txt := new(dns.TXT)
		txt.Hdr = dns.RR_Header{Class: dns.ClassINET, Ttl: ttl, Rrtype: dns.TypeTXT, Name: question.Name}
		txt.Txt = value
		result = append(result, txt)
	}

	return result, nil
}

func (r *CustomDNSResolver) processSRV(
	targetSRV dns.SRV,
	question dns.Question,
	ttl uint32,
) (result []dns.RR, err error) {
	if question.Qtype == dns.TypeSRV {
		srv := new(dns.SRV)
		srv.Hdr = dns.RR_Header{Class: dns.ClassINET, Ttl: ttl, Rrtype: dns.TypeSRV, Name: question.Name}
		srv.Priority = targetSRV.Priority
		srv.Weight = targetSRV.Weight
		srv.Port = targetSRV.Port
		srv.Target = targetSRV.Target
		result = append(result, srv)
	}

	return result, nil
}

// processServiceBinding answers an HTTPS or SVCB query (RFC 9460) from a zone entry of
// that type. The record is returned as defined in the zone, with its priority, target
// and SvcParams (alpn, port, ipv4hint, ech, ...), under the queried name, so that a
// subdomain query is answered the same way as for the other record types.
func processServiceBinding(entry dns.RR, rrType uint16, question dns.Question) []dns.RR {
	if question.Qtype != rrType {
		return nil
	}

	rr := dns.Copy(entry)

	hdr := rr.Header()
	hdr.Name = question.Name
	hdr.Rrtype = rrType
	hdr.Class = dns.ClassINET

	return []dns.RR{rr}
}

func (r *CustomDNSResolver) processCNAME(
	ctx context.Context,
	logger *logrus.Entry,
	request *model.Request,
	view *customDNSView,
	targetCname dns.CNAME,
	resolvedCnames []string,
	question dns.Question,
	ttl uint32,
) (*model.Response, error) {
	cname := new(dns.CNAME)
	cname.Hdr = dns.RR_Header{Class: dns.ClassINET, Ttl: ttl, Rrtype: dns.TypeCNAME, Name: question.Name}
	cname.Target = dns.Fqdn(targetCname.Target)

	// the CNAME record itself, for a query for it and for a target that has no response
	cnameAlone := func() *dns.Msg {
		reply := new(dns.Msg).SetReply(request.Req)
		reply.Answer = []dns.RR{cname}

		return reply
	}

	if question.Qtype == dns.TypeCNAME {
		return customDNSResponse(cnameAlone()), nil
	}

	targetWithoutDot := strings.TrimSuffix(targetCname.Target, ".")

	if slices.Contains(resolvedCnames, targetWithoutDot) {
		return nil, fmt.Errorf("CNAME loop detected: %v", append(resolvedCnames, targetWithoutDot))
	}

	cnames := resolvedCnames
	cnames = append(cnames, targetWithoutDot)

	// The query for the target is the client's query with the target's name: it has the flags
	// and the EDNS options of the client's query, and it belongs to the same client, so that the
	// client specific upstream and blocking groups apply to it too.
	target := question
	target.Name = dns.Fqdn(targetWithoutDot)
	targetRequest := requestFor(request, target)
	// the alias has local records: whether its target has them is found when it is resolved
	targetRequest.HasLocalRecords = false

	// resolve the target as a query of the same client for it is resolved
	targetResp, err := r.resolve(ctx, logger, targetRequest, view, cnames)
	if err != nil {
		return nil, err
	}

	// If target resolution returns NoResponse, just return the CNAME record itself
	if targetResp == NoResponse {
		return customDNSResponse(cnameAlone()), nil
	}

	return aliasResponse(request.Req, cname, targetResp), nil
}

// aliasResponse returns the response to query, a query for an alias, that following the alias
// ends with (see aliasReply). A failure is the target's: the response is that of target with
// the reply for the alias, so all that says whose it is, an upstream's or a block's, stays.
func aliasResponse(query *dns.Msg, cname *dns.CNAME, target *model.Response) *model.Response {
	reply := aliasReply(query, cname, target.Res)
	if util.IsFailureRcode(reply.Rcode) {
		failure := *target
		failure.Res = reply

		return &failure
	}

	return customDNSResponse(reply)
}

// aliasReply returns the reply to query, a query for an alias, that following the alias ends
// with: the reply for the target of cname, as a reply to query.
func aliasReply(query *dns.Msg, cname *dns.CNAME, target *dns.Msg) *dns.Msg {
	// A target that ends in a failure has no records to follow the CNAME, and the alias ends in
	// that failure too: "If the xNAME chain was terminated by an error, it will be that error
	// code" (RFC 6604 §3). It has the extended DNS errors of the reply for the target.
	if util.IsFailureRcode(target.Rcode) {
		return failureFor(query, target)
	}

	// Any other reply for the target is the reply for the alias, with the CNAME in front of its
	// answer: NXDOMAIN for a target that does not exist (RFC 2308 §2.1). AD is clear, as the
	// CNAME is not signed (RFC 4035 §3.2.3).
	reply := util.CopyMsg(target)
	reply.Id = query.Id
	reply.Question = slices.Clone(query.Question)
	reply.AuthenticatedData = false
	reply.Answer = append([]dns.RR{cname}, reply.Answer...)

	return reply
}

func (r *CustomDNSResolver) CreateAnswerFromQuestion(newFunc createAnswerFunc) {
	r.createAnswerFromQuestion = newFunc
}
