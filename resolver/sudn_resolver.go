package resolver

import (
	"context"
	"net"
	"slices"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
)

const exampleDomain = "example.com."

// sudnNegativeTTL is the TTL and negative caching TTL of the SOA record in
// answers from locally-served zones. It is shorter than the 10800 seconds of
// RFC 6303 Section 3 so that a `conditional` mapping added for one of these
// zones takes effect downstream within minutes.
const sudnNegativeTTL = 300

// designatedResolverTTL is the TTL of the records that announce blocky's own
// encrypted DNS service, short enough that a changed port or address is picked
// up within minutes.
const designatedResolverTTL = 300

// sudnHandler answers a query for a name in zone, the sudnHandlers key that
// matched it. A nil response forwards the query to the next resolver.
type sudnHandler = func(request *model.Request, cfg *config.SUDN, zone string) *model.Response

//nolint:gochecknoglobals
var (
	loopbackV4 = net.ParseIP(loopbackIPv4Str)
	loopbackV6 = net.IPv6loopback

	// See Wikipedia for an up-to-date reference:
	// https://en.wikipedia.org/wiki/Special-use_domain_name
	sudnHandlers = map[string]sudnHandler{
		// RFC 6303
		// https://www.rfc-editor.org/rfc/rfc6303
		//
		// The reverse zones of the IANA Locally-Served DNS Zones registry that
		// no RFC below covers.
		//
		// Section 4.2
		"0.in-addr.arpa.":               sudnLocallyServed,
		"127.in-addr.arpa.":             sudnLocalhostPTR,
		"2.0.192.in-addr.arpa.":         sudnLocallyServed,
		"100.51.198.in-addr.arpa.":      sudnLocallyServed,
		"113.0.203.in-addr.arpa.":       sudnLocallyServed,
		"255.255.255.255.in-addr.arpa.": sudnLocallyServed,
		// Section 4.3
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.": sudnLocallyServed,
		loopbackV6ReverseName: sudnLocalhostPTR,
		// Section 4.4, also RFC 4193 section 4.4
		"d.f.ip6.arpa.": sudnLocallyServed,
		// Section 4.6
		"8.b.d.0.1.0.0.2.ip6.arpa.": sudnLocallyServed,

		// RFC 6598
		// https://www.rfc-editor.org/rfc/rfc6598
		//
		// Section 4
		"64.100.in-addr.arpa.":  sudnLocallyServed,
		"65.100.in-addr.arpa.":  sudnLocallyServed,
		"66.100.in-addr.arpa.":  sudnLocallyServed,
		"67.100.in-addr.arpa.":  sudnLocallyServed,
		"68.100.in-addr.arpa.":  sudnLocallyServed,
		"69.100.in-addr.arpa.":  sudnLocallyServed,
		"70.100.in-addr.arpa.":  sudnLocallyServed,
		"71.100.in-addr.arpa.":  sudnLocallyServed,
		"72.100.in-addr.arpa.":  sudnLocallyServed,
		"73.100.in-addr.arpa.":  sudnLocallyServed,
		"74.100.in-addr.arpa.":  sudnLocallyServed,
		"75.100.in-addr.arpa.":  sudnLocallyServed,
		"76.100.in-addr.arpa.":  sudnLocallyServed,
		"77.100.in-addr.arpa.":  sudnLocallyServed,
		"78.100.in-addr.arpa.":  sudnLocallyServed,
		"79.100.in-addr.arpa.":  sudnLocallyServed,
		"80.100.in-addr.arpa.":  sudnLocallyServed,
		"81.100.in-addr.arpa.":  sudnLocallyServed,
		"82.100.in-addr.arpa.":  sudnLocallyServed,
		"83.100.in-addr.arpa.":  sudnLocallyServed,
		"84.100.in-addr.arpa.":  sudnLocallyServed,
		"85.100.in-addr.arpa.":  sudnLocallyServed,
		"86.100.in-addr.arpa.":  sudnLocallyServed,
		"87.100.in-addr.arpa.":  sudnLocallyServed,
		"88.100.in-addr.arpa.":  sudnLocallyServed,
		"89.100.in-addr.arpa.":  sudnLocallyServed,
		"90.100.in-addr.arpa.":  sudnLocallyServed,
		"91.100.in-addr.arpa.":  sudnLocallyServed,
		"92.100.in-addr.arpa.":  sudnLocallyServed,
		"93.100.in-addr.arpa.":  sudnLocallyServed,
		"94.100.in-addr.arpa.":  sudnLocallyServed,
		"95.100.in-addr.arpa.":  sudnLocallyServed,
		"96.100.in-addr.arpa.":  sudnLocallyServed,
		"97.100.in-addr.arpa.":  sudnLocallyServed,
		"98.100.in-addr.arpa.":  sudnLocallyServed,
		"99.100.in-addr.arpa.":  sudnLocallyServed,
		"100.100.in-addr.arpa.": sudnLocallyServed,
		"101.100.in-addr.arpa.": sudnLocallyServed,
		"102.100.in-addr.arpa.": sudnLocallyServed,
		"103.100.in-addr.arpa.": sudnLocallyServed,
		"104.100.in-addr.arpa.": sudnLocallyServed,
		"105.100.in-addr.arpa.": sudnLocallyServed,
		"106.100.in-addr.arpa.": sudnLocallyServed,
		"107.100.in-addr.arpa.": sudnLocallyServed,
		"108.100.in-addr.arpa.": sudnLocallyServed,
		"109.100.in-addr.arpa.": sudnLocallyServed,
		"110.100.in-addr.arpa.": sudnLocallyServed,
		"111.100.in-addr.arpa.": sudnLocallyServed,
		"112.100.in-addr.arpa.": sudnLocallyServed,
		"113.100.in-addr.arpa.": sudnLocallyServed,
		"114.100.in-addr.arpa.": sudnLocallyServed,
		"115.100.in-addr.arpa.": sudnLocallyServed,
		"116.100.in-addr.arpa.": sudnLocallyServed,
		"117.100.in-addr.arpa.": sudnLocallyServed,
		"118.100.in-addr.arpa.": sudnLocallyServed,
		"119.100.in-addr.arpa.": sudnLocallyServed,
		"120.100.in-addr.arpa.": sudnLocallyServed,
		"121.100.in-addr.arpa.": sudnLocallyServed,
		"122.100.in-addr.arpa.": sudnLocallyServed,
		"123.100.in-addr.arpa.": sudnLocallyServed,
		"124.100.in-addr.arpa.": sudnLocallyServed,
		"125.100.in-addr.arpa.": sudnLocallyServed,
		"126.100.in-addr.arpa.": sudnLocallyServed,
		"127.100.in-addr.arpa.": sudnLocallyServed,

		// RFC 6761
		// https://www.rfc-editor.org/rfc/rfc6761
		//
		// Section 6.1
		"10.in-addr.arpa.":      sudnLocallyServed,
		"21.172.in-addr.arpa.":  sudnLocallyServed,
		"26.172.in-addr.arpa.":  sudnLocallyServed,
		"16.172.in-addr.arpa.":  sudnLocallyServed,
		"22.172.in-addr.arpa.":  sudnLocallyServed,
		"27.172.in-addr.arpa.":  sudnLocallyServed,
		"17.172.in-addr.arpa.":  sudnLocallyServed,
		"30.172.in-addr.arpa.":  sudnLocallyServed,
		"28.172.in-addr.arpa.":  sudnLocallyServed,
		"18.172.in-addr.arpa.":  sudnLocallyServed,
		"23.172.in-addr.arpa.":  sudnLocallyServed,
		"29.172.in-addr.arpa.":  sudnLocallyServed,
		"19.172.in-addr.arpa.":  sudnLocallyServed,
		"24.172.in-addr.arpa.":  sudnLocallyServed,
		"31.172.in-addr.arpa.":  sudnLocallyServed,
		"20.172.in-addr.arpa.":  sudnLocallyServed,
		"25.172.in-addr.arpa.":  sudnLocallyServed,
		"168.192.in-addr.arpa.": sudnLocallyServed,
		// Section 6.2
		"test.": sudnNXDomain,
		// Section 6.3
		"localhost.": sudnLocalhost,
		// Section 6.4
		"invalid.": sudnNXDomain,
		// Section 6.5
		"example.":     nil,
		exampleDomain:  nil,
		"example.net.": nil,
		"example.org.": nil,

		// RFC 6762
		// https://www.rfc-editor.org/rfc/rfc6762
		//
		// mDNS is not implemented, so just return NXDOMAIN
		//
		// Section 3
		"local.": sudnNXDomain,
		// Section 12
		"254.169.in-addr.arpa.": sudnLocallyServed, // also section 4
		"8.e.f.ip6.arpa.":       sudnLocallyServed,
		"9.e.f.ip6.arpa.":       sudnLocallyServed,
		"a.e.f.ip6.arpa.":       sudnLocallyServed,
		"b.e.f.ip6.arpa.":       sudnLocallyServed,
		// Appendix G
		"intranet.": sudnRFC6762AppendixG,
		"internal.": sudnRFC6762AppendixG,
		"private.":  sudnRFC6762AppendixG,
		"corp.":     sudnRFC6762AppendixG,
		"home.":     sudnRFC6762AppendixG,
		"lan.":      sudnRFC6762AppendixG,

		// RFC 7686
		// https://www.rfc-editor.org/rfc/rfc7686
		"onion.": sudnNXDomain,

		// RFC 8375
		// https://www.rfc-editor.org/rfc/rfc8375
		//
		// Section 4
		"home.arpa.": sudnLocallyServedForwardApexDS,

		// RFC 9665 (DNS-SD Service Registration Protocol)
		// https://www.rfc-editor.org/rfc/rfc9665
		//
		// Section 8.4: same resolver rules as `home.arpa.`. Thread border
		// routers and Matter devices query names under `default.service.arpa.`,
		// which only an on-site SRP registrar can answer.
		"service.arpa.": sudnLocallyServedForwardApexDS,

		// RFC 9462 (Discovery of Designated Resolvers)
		// https://www.rfc-editor.org/rfc/rfc9462
		//
		// Sections 4, 6.1 and 6.4: blocky advertises itself as the Designated
		// Resolver if configured. Otherwise, and for every other name and type
		// (ANY included), reply NODATA across the whole zone and never forward upstream
		// (forwarded answers would fail the client's cert SAN check anyway
		// and let stub resolvers bypass blocky).
		"resolver.arpa.": sudnResolverArpa,
	}
)

type SpecialUseDomainNamesResolver struct {
	NextResolver
	typed
	configurable[*config.SUDN]
}

func NewSpecialUseDomainNamesResolver(cfg config.SUDN) *SpecialUseDomainNamesResolver {
	return &SpecialUseDomainNamesResolver{
		typed:        withType("special_use_domains"),
		configurable: withConfig(&cfg),
	}
}

func (r *SpecialUseDomainNamesResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if !r.cfg.Enable {
		return r.next.Resolve(ctx, request)
	}

	handler, zone := r.handler(request)
	if handler != nil {
		resp := handler(request, r.cfg, zone)
		if resp != nil {
			return resp, nil
		}
	}

	return r.next.Resolve(ctx, request)
}

func (r *SpecialUseDomainNamesResolver) handler(request *model.Request) (sudnHandler, string) {
	// DNS names are case-insensitive (RFC 4343); the sudnHandlers keys are lowercase
	zone, handler, _ := searchDomainOrParent(sudnHandlers, strings.ToLower(request.Req.Question[0].Name))

	return handler, zone
}

// isLocallyServedNegative reports whether response is a negative answer of this resolver that
// carries an SOA, which only the answers for the locally-served zones do: a downstream cache keeps
// it for the TTL of that SOA (RFC 2308).
func isLocallyServedNegative(response *model.Response) bool {
	if response == nil || response.RType != model.ResponseTypeSPECIAL || response.Res == nil ||
		len(response.Res.Answer) > 0 {
		return false
	}

	return slices.ContainsFunc(response.Res.Ns, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA })
}

func newSUDNResponse(response *model.Request, rcode int) *model.Response {
	return newResponse(response, rcode, model.ResponseTypeSPECIAL, "Special-Use Domain Name")
}

func sudnNXDomain(request *model.Request, _ *config.SUDN, _ string) *model.Response {
	return newSUDNResponse(request, dns.RcodeNameError)
}

// sudnResolverArpa answers SVCB queries for `_dns.resolver.arpa.` with
// the configured Designated Resolver, one record for DoT and one for DoH (RFC
// 9462 Section 4, parameters of RFC 9461). The rest of the zone is NODATA.
func sudnResolverArpa(request *model.Request, cfg *config.SUDN, _ string) *model.Response {
	q := request.Req.Question[0]
	designated := &cfg.DesignatedResolver
	response := newSUDNResponse(request, dns.RcodeSuccess)

	if designated.Name == "" || q.Qtype != dns.TypeSVCB || !strings.EqualFold(q.Name, "_dns.resolver.arpa.") {
		return response
	}

	target := dns.Fqdn(designated.Name)
	header := func(name string, rrtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: designatedResolverTTL}
	}

	var v4, v6 []net.IP

	// The addresses go into the additional section, so that the client needs no
	// second query, and into the records as hints for clients that don't read it.
	for _, addr := range designated.IPs {
		ip := net.IP(addr.AsSlice())
		if ip.To4() != nil {
			v4 = append(v4, ip)
			response.Res.Extra = append(response.Res.Extra, &dns.A{Hdr: header(target, dns.TypeA), A: ip})
		} else {
			v6 = append(v6, ip)
			response.Res.Extra = append(response.Res.Extra, &dns.AAAA{Hdr: header(target, dns.TypeAAAA), AAAA: ip})
		}
	}

	announce := func(port uint16, alpn []string, extra ...dns.SVCBKeyValue) {
		params := []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: alpn}, &dns.SVCBPort{Port: port}}

		if len(v4) > 0 {
			params = append(params, &dns.SVCBIPv4Hint{Hint: v4})
		}

		if len(v6) > 0 {
			params = append(params, &dns.SVCBIPv6Hint{Hint: v6})
		}

		// The same priority for all: the client chooses the protocol.
		response.Res.Answer = append(response.Res.Answer, &dns.SVCB{
			Hdr: header(q.Name, dns.TypeSVCB), Priority: 1, Target: target, Value: append(params, extra...),
		})
	}

	if designated.DoTPort != 0 {
		announce(designated.DoTPort, []string{"dot"})
	}

	if designated.DoHPort != 0 {
		announce(designated.DoHPort, designated.DoHALPN, &dns.SVCBDoHPath{Template: designated.DoHPath + "{?dns}"})
	}

	return response
}

func sudnLocalhost(request *model.Request, cfg *config.SUDN, zone string) *model.Response {
	q := request.Req.Question[0]

	var rr dns.RR

	switch q.Qtype {
	case dns.TypeA:
		rr = &dns.A{A: loopbackV4}
	case dns.TypeAAAA:
		rr = &dns.AAAA{AAAA: loopbackV6}
	default:
		return sudnNXDomain(request, cfg, zone)
	}

	*rr.Header() = util.CreateHeader(q, 0)

	response := newSUDNResponse(request, dns.RcodeSuccess)
	response.Res.Answer = []dns.RR{rr}

	return response
}

// The reverse names of 127.0.0.1 and ::1, the addresses of `localhost.`.
const (
	loopbackV4ReverseName = "1.0.0.127.in-addr.arpa."
	loopbackV6ReverseName = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."
)

// sudnLocalhostPTR answers the reverse zones of the loopback addresses (RFC
// 6303 Sections 4.2 and 4.3) like sudnLocallyServed, except that the reverse
// names of the addresses of `localhost.` hold `PTR localhost.` (RFC 1912
// Section 4.1): those names and the names above them exist (RFC 8020).
func sudnLocalhostPTR(request *model.Request, _ *config.SUDN, zone string) *model.Response {
	q := request.Req.Question[0]

	if strings.EqualFold(q.Name, loopbackV4ReverseName) || strings.EqualFold(q.Name, loopbackV6ReverseName) {
		if q.Qtype == dns.TypePTR || q.Qtype == dns.TypeANY {
			hdr := util.CreateHeader(q, 0)
			hdr.Rrtype = dns.TypePTR

			response := newSUDNResponse(request, dns.RcodeSuccess)
			response.Res.Answer = []dns.RR{&dns.PTR{Hdr: hdr, Ptr: "localhost."}}

			return response
		}
	}

	// dns.IsSubDomain takes the parent first: q.Name is one of those names or above one.
	exists := dns.IsSubDomain(q.Name, loopbackV4ReverseName) || dns.IsSubDomain(q.Name, loopbackV6ReverseName)

	return answerLocallyServed(request, zone, exists || request.HasLocalRecords)
}

func sudnRFC6762AppendixG(request *model.Request, cfg *config.SUDN, zone string) *model.Response {
	if !cfg.RFC6762AppendixG {
		return nil
	}

	return sudnNXDomain(request, cfg, zone)
}

// sudnLocallyServed answers zone, an entry of the IANA Locally-Served DNS Zones
// registry, like the empty zone of RFC 6303 Section 3, minus its NS record:
// the apex holds only an SOA record, and every name below it is NXDOMAIN.
// Negative answers carry the SOA so that downstream caches can cache them
// (RFC 2308).
//
// A name that custom DNS or the hosts file holds records for exists, and so do
// its ancestors and those of the zones mapped with conditional
// (request.HasLocalRecords), so a query for another type of it gets
// NODATA: a downstream cache keeps an NXDOMAIN for the name, whatever the type,
// and for the names below it (RFC 8020), and would hide those records.
//
// DS at the apex is answered locally as well, with NODATA and no SOA, since that
// record belongs to the parent zone. Many public resolvers answer it with an
// NXDOMAIN that has no DNSSEC proof, which blocky's own validation would turn
// into SERVFAIL.
func sudnLocallyServed(request *model.Request, _ *config.SUDN, zone string) *model.Response {
	return answerLocallyServed(request, zone, request.HasLocalRecords)
}

// answerLocallyServed is sudnLocallyServed, with exists saying whether the name
// below the apex exists.
func answerLocallyServed(request *model.Request, zone string, exists bool) *model.Response {
	q := request.Req.Question[0]
	soa := util.CreateSOAForNegativeResponse(dns.Question{Name: zone}, sudnNegativeTTL)

	if !strings.EqualFold(q.Name, zone) {
		rcode := dns.RcodeNameError
		if exists {
			rcode = dns.RcodeSuccess
		}

		response := newSUDNResponse(request, rcode)
		response.Res.Ns = []dns.RR{soa}

		return response
	}

	response := newSUDNResponse(request, dns.RcodeSuccess)

	switch q.Qtype {
	case dns.TypeSOA, dns.TypeANY:
		soa.Hdr.Name = q.Name
		response.Res.Answer = []dns.RR{soa}
	case dns.TypeDS:
		// DS at the apex belongs to the parent zone, so the zone's own SOA
		// doesn't belong in the answer.
	default:
		response.Res.Ns = []dns.RR{soa}
	}

	return response
}

// addArpaAncestors adds the ancestors of name below `arpa`, if it is a name in
// `arpa`, to names: the locally-served zones are all in `arpa`, and an ancestor
// of an existing name exists as well (RFC 8020), even without records of its own.
// name is lower case, in presentation format, without the trailing dot. The
// walk follows dns.NextLabel, so an escaped dot is not a label boundary.
func addArpaAncestors(names map[string]struct{}, name string) {
	const arpa = "arpa"

	if !strings.HasSuffix(name, "."+arpa) {
		return
	}

	var ancestors []string
	for offset, end := dns.NextLabel(name, 0); !end; offset, end = dns.NextLabel(name, offset) {
		ancestors = append(ancestors, name[offset:])
	}

	// The last label must be arpa itself, not a label like `home\.arpa`.
	if len(ancestors) == 0 || ancestors[len(ancestors)-1] != arpa {
		return
	}

	for _, ancestor := range ancestors[:len(ancestors)-1] {
		names[ancestor] = struct{}{}
	}
}

// isSUDNReverseName reports whether reverse, a reverse name as dns.ReverseAddr
// returns it, lies in a zone of sudnHandlers. Only there does it matter whether
// the name exists.
func isSUDNReverseName(reverse string) bool {
	_, _, found := searchDomainOrParent(sudnHandlers, reverse)

	return found
}

// sudnLocallyServedForwardApexDS is sudnLocallyServed for zones whose RFC
// requires the DS query at the apex to be answered with the parent's proof
// that no DS exists (RFC 8375 Section 4, RFC 9665 Section 8.4), so that query
// is forwarded. A DS for a name below the apex belongs to the local zone and
// is answered locally like any other type.
func sudnLocallyServedForwardApexDS(request *model.Request, cfg *config.SUDN, zone string) *model.Response {
	q := request.Req.Question[0]
	if q.Qtype == dns.TypeDS && strings.EqualFold(q.Name, zone) {
		return nil
	}

	return sudnLocallyServed(request, cfg, zone)
}
