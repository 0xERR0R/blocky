package server

import (
	"net/netip"
	"strings"

	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
)

// clientQuery holds the properties of a query as the client itself sent it.
//
// The resolver chain mutates request.Req in place: ECS, DNSSEC and the upstream EDNS0 buffer floor
// may add or enlarge an OPT record the client never sent, and the DNSSEC resolver overwrites the DO
// bit because a validating resolver must always query upstream with DO set (RFC 4035 §3.2.1). The
// properties the response has to be normalized against are therefore captured before resolution
// starts, and applied afterwards by normalizeResponse.
type clientQuery struct {
	// id and opcode are those of the query, which its reply has too (RFC 1035 §4.1.1).
	id     uint16
	opcode int

	// question is the first question of the query, with its name in the letter case the client
	// sent, and hasQuestion whether the query has one. A resolver may ask under another spelling
	// and an upstream may answer under one; the reply has the client's.
	question    dns.Question
	hasQuestion bool

	// checkingDisabled is the state of the CD bit in the query, which the reply copies
	// (RFC 4035 §3.2.2).
	checkingDisabled bool

	// maxResponseSize is the largest response the client accepts, derived from its own EDNS0
	// buffer size rather than the buffer the chain advertised upstream.
	maxResponseSize int

	// hadEdns0 records whether the query carried an OPT record.
	hadEdns0 bool

	// subnet is the EDNS Client Subnet option of the query, or nil if it has none. The ECS
	// resolver may put one of its own in its place (ecs.ipv4Mask, ecs.ipv6Mask), or send the
	// client's on under a shorter prefix.
	subnet *dns.EDNS0_SUBNET

	// client is the address of the client that the query was answered for, in its address family,
	// once it is answered (see resolveQuery): that of the connection, or the one of the subnet
	// option if the resolver chain took that for the client (ecs.useAsClient).
	client netip.Addr

	// identity is the ECS option of an answer for the address block that the query was answered
	// for as for blocky itself, with no subnet for the upstream, if the address of its client or
	// of its option is unroutable (see resolver.OwnIdentityBlock), and else nil
	identity *dns.EDNS0_SUBNET

	// wantsDNSSEC is the state of the EDNS0 DO bit in the query.
	wantsDNSSEC bool

	// wantsAD records whether the client signalled interest in the AD bit, by setting AD in the
	// query (RFC 6840 §5.7) or by setting DO, which counts as the same signal (§5.8).
	wantsAD bool

	// recursionDesired is the state of the RD bit in the query.
	recursionDesired bool

	// qType is the QTYPE of the query, which drives the "explicitly requested" exception when
	// DNSSEC records are stripped. Zero when the query carries no question at all.
	qType uint16

	// padTo is the length that the padded reply may have at most, and 0 if the reply is not
	// padded: the server sets it for a padded query that came over an encrypted transport (see
	// handleReq).
	padTo int
}

func newClientQuery(request *model.Request) clientQuery {
	opt := request.Req.IsEdns0()
	do := opt != nil && opt.Do()

	// like every other resolver in the chain, only the first question is considered
	var question dns.Question
	if len(request.Req.Question) > 0 {
		question = request.Req.Question[0]
	}

	// A query that is refused for its OPT record is answered with the server's own: no subnet
	// option is read from a record of another version, or from one that names no one subnet.
	subnet := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)
	if _, refused := resolver.RefusalRcode(request.Req); refused {
		subnet = nil
	}

	return clientQuery{
		id:               request.Req.Id,
		opcode:           request.Req.Opcode,
		question:         question,
		hasQuestion:      len(request.Req.Question) > 0,
		checkingDisabled: request.Req.CheckingDisabled,
		maxResponseSize:  getMaxResponseSize(request),
		hadEdns0:         opt != nil,
		subnet:           subnet,
		wantsDNSSEC:      do,
		wantsAD:          do || request.Req.AuthenticatedData,
		recursionDesired: request.Req.RecursionDesired,
		qType:            question.Qtype,
	}
}

// asked reports whether res has the question of the query: its name, in any letter case, its
// type and its class.
func (q clientQuery) asked(res *dns.Msg) bool {
	if !q.hasQuestion || len(res.Question) != 1 {
		return false
	}

	question := res.Question[0]

	return question.Qtype == q.question.Qtype && question.Qclass == q.question.Qclass &&
		strings.EqualFold(question.Name, q.question.Name)
}

// failureReply returns the SERVFAIL with which the server itself answers a query that could not
// be resolved. It is formed as every other reply is.
func (q clientQuery) failureReply() *dns.Msg {
	res := new(dns.Msg)
	res.Rcode = dns.RcodeServerFailure

	if q.hasQuestion {
		res.Question = []dns.Question{q.question}
	}

	q.normalizeResponse(res)

	return res
}

// normalizeResponse adapts res to the query the client actually sent, as the last step before
// it goes on the wire: it leaves as a response with the ID, the opcode and the RD and CD bits
// of the query (RFC 1035 §4.1.1, RFC 4035 §3.2.2), and with the client's spelling of the name.
func (q clientQuery) normalizeResponse(res *dns.Msg) {
	res.Id = q.id
	res.Response = true
	res.Opcode = q.opcode
	res.Zero = false
	res.RecursionDesired = q.recursionDesired
	res.CheckingDisabled = q.checkingDisabled

	// The question keeps the letter case of the query (RFC 4343 §4.1 has no case folding on
	// output): a client that compares the question, or randomizes the case of the name it asks
	// for, discards a reply under another spelling.
	if q.asked(res) {
		res.Question[0] = q.question
	}

	res.RecursionAvailable = q.recursionDesired

	if !q.wantsAD {
		// RFC 6840 §5.8: only report authenticated data to a client that asked for it by setting
		// DO or AD. The DNSSEC resolver sets AD on every response it validates, without knowing
		// what the client asked for.
		res.AuthenticatedData = false
	}

	if !q.wantsDNSSEC {
		// RFC 4035 §3.2.1: the DNSSEC records the chain requested upstream on the client's behalf
		// are for us to validate with, not for the client to receive. Stub resolvers may reject a
		// response carrying RRs they never asked for. Runs before Truncate, so stripping them can
		// keep a signed answer under the client's buffer size instead of truncating it.
		util.StripDNSSECRecords(res, q.qType)
	}

	if !q.hadEdns0 {
		// don't return an OPT record to a client that didn't use EDNS0 (RFC 6891 section 7)
		util.RemoveEdns0Record(res)
	} else if opt := res.IsEdns0(); opt != nil {
		// Blocky doesn't implement DNS Cookies (RFC 7873), so a Server Cookie in the response is
		// one an upstream issued for blocky itself, and blocky can't validate it when the client
		// returns it. Passing it on also makes the presence of a cookie depend on which upstream
		// answered and on whether the answer came from the cache (stored without one),
		// and a client that tracks cookie support per server address — c-ares does — discards the
		// cookieless answers of such a flip-flopping server as spoofed. An upstream's TCP
		// keepalive timeout, its padding and its identifier (NSID) are between it and blocky in
		// the same way, as every option of one hop is, and go no further either.
		util.RemoveEdns0HopOptions(res)

		// RFC 3225 §3: the DO bit of the query is copied into the response
		opt.SetDo(q.wantsDNSSEC)

		// Not every OPT reaching this point is the upstream's: util.SetEdns0Option, which the EDE
		// resolver uses to annotate cache hits and blocked answers, builds one without a class
		// field. RFC 6891 §6.2.4 makes a peer read that zero as 512 and shrink its buffer to match.
		if opt.UDPSize() == 0 {
			opt.SetUDPSize(dns.DefaultMsgSize)
		}
	} else {
		// RFC 6891 §6.1.1: a response to an EDNS0 query must carry an OPT record. Cache hits
		// are served from bytes packed without one; resolvers such as systemd-resolved read
		// its absence as a server without EDNS0 support and downgrade.
		res.SetEdns0(dns.DefaultMsgSize, q.wantsDNSSEC)
	}

	q.setSubnet(res)

	res.Truncate(q.maxResponseSize)

	// Truncate turns compression off when the message fits uncompressed. Compress anyway: some
	// stub resolvers drop uncompressed answers, and a forwarder in front of blocky may relay the
	// answer to a client with a smaller buffer than the one it advertised.
	res.Compress = true

	// last, when the length of the reply is what it will be on the wire
	if q.padTo > 0 {
		util.PadEdns0(res, paddingBlockSize, q.padTo)
	}
}

// setSubnet makes the ECS option of res the one for the query (RFC 7871 §7.2.2): none for a
// query without the option, and for a query with it the option of the query, with the scope
// of this reply (see subnetScope) and, where it named none, the address of that answer.
func (q clientQuery) setSubnet(res *dns.Msg) {
	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](res)

	if q.subnet == nil {
		if answered != nil {
			util.RemoveEdns0OptionKeepRecord[*dns.EDNS0_SUBNET](res)
		}

		return
	}

	// Blocky asked as itself and gives its answer to every address of that block, to "cover all
	// of the relevant private space" (RFC 7871 §10): it is an answer for the block with the
	// block's prefix as its scope, 8 for 10.1.2.0/24, whatever option the reply came with.
	if q.identity != nil && len(res.Answer) > 0 {
		answered = q.identity
	}

	own := *q.subnet
	own.SourceScope = q.subnetScope(answered, len(res.Answer) > 0)

	// "In a response to a query that specified only SOURCE PREFIX-LENGTH for privacy masking, the
	// FAMILY and ADDRESS fields MUST contain the appropriate non-zero information" (RFC 7871 §7.3)
	if answered != nil {
		if address := resolver.ToldAddress(q.subnet, answered); address != nil {
			own.Address = address
		}
	}

	util.SetEdns0Option(res, &own)
}

// subnetScope returns the scope of the reply to a query with a subnet option (RFC 7871 §7.2.1).
// It is never wider than the network within which blocky gives that answer to another client,
// and 0, which says every address of the family, only where the answer is tied to no network.
func (q clientQuery) subnetScope(answered *dns.EDNS0_SUBNET, hasAnswer bool) uint8 {
	named := resolver.ClientSubnet(q.subnet)

	switch {
	case named.IsSingleIP() && named.Addr() == q.client:
		// blocky answered for that very address of a client
		return q.subnet.SourceNetmask
	case answered == nil || answered.SourceScope == 0 || !hasAnswer:
		// no subnet went upstream, its answer is for every address, or there is none (§7.3, §7.4)
		return 0
	case answered.Family != q.subnet.Family:
		// an answer for a subnet of the other address family names no network of this one
		return q.subnet.SourceNetmask
	case resolver.ToldAddress(q.subnet, answered) != nil || named.Overlaps(resolver.ClientSubnet(answered)):
		// the answer was made for the network of the option, a part of it or one around it, or
		// for the network that the reply tells an option without an address
		return answered.SourceScope
	}

	// The answer was made for another network than the option names. Blocky gives it to the
	// queries that go upstream with the same subnet: no more of the option counts than its prefix.
	return min(q.subnet.SourceNetmask, answered.SourceNetmask)
}

// For TCP returns 64k
// For UDP returns EDNS UDP size or if not present, 512
func getMaxResponseSize(req *model.Request) int {
	if req.Protocol == model.RequestProtocolTCP {
		return dns.MaxMsgSize
	}

	edns := req.Req.IsEdns0()
	if edns != nil && edns.UDPSize() > 0 {
		return int(edns.UDPSize())
	}

	return dns.MinMsgSize
}

// paddingBlockSize is the block length of a padded reply: a server "SHOULD pad the
// corresponding response to a multiple of 468 octets" (RFC 8467 §4.1)
const paddingBlockSize = 468
