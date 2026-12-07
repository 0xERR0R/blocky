package server

import (
	"strings"

	"github.com/0xERR0R/blocky/model"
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
	// maxResponseSize is the largest response the client accepts, derived from its own EDNS0
	// buffer size rather than the buffer the chain advertised upstream.
	maxResponseSize int

	// hadEdns0 records whether the query carried an OPT record.
	hadEdns0 bool

	// wantsDNSSEC is the state of the EDNS0 DO bit in the query.
	wantsDNSSEC bool

	// wantsAD records whether the client signalled interest in the AD bit, by setting AD in the
	// query (RFC 6840 §5.7) or by setting DO, which counts as the same signal (§5.8).
	wantsAD bool

	// recursionDesired is the state of the RD bit in the query.
	recursionDesired bool

	// checkingDisabled is the state of the CD bit in the query. A synthesized reply repeats it,
	// as RFC 4035 §3.2.2 requires: normalizeResponse only touches the DO and AD bits, and
	// dns.Msg.SetReply copies CD from the message it is given.
	checkingDisabled bool

	// qType is the QTYPE of the query, which drives the "explicitly requested" exception when
	// DNSSEC records are stripped. Zero when the query carries no question at all.
	qType uint16

	// id is the message ID of the client's query. A message the chain produced for a lookup of
	// its own carries that lookup's ID instead.
	id uint16

	// question is the question the client asked. Zero when the query carries none.
	question dns.Question
}

func newClientQuery(request *model.Request) clientQuery {
	opt := request.Req.IsEdns0()
	do := opt != nil && opt.Do()

	// like every other resolver in the chain, only the first question is considered
	var question dns.Question
	if len(request.Req.Question) > 0 {
		question = request.Req.Question[0]
	}

	return clientQuery{
		maxResponseSize:  getMaxResponseSize(request),
		hadEdns0:         opt != nil,
		wantsDNSSEC:      do,
		wantsAD:          do || request.Req.AuthenticatedData,
		recursionDesired: request.Req.RecursionDesired,
		checkingDisabled: request.Req.CheckingDisabled,
		qType:            question.Qtype,
		id:               request.Req.Id,
		question:         question,
	}
}

// servFailReply returns the message the client gets for a SERVFAIL that reached it as an error.
//
// Not every such message answers the query the client asked: the bootstrap lookup for a configured
// upstream's hostname and the resolution of a customDNS CNAME target are lookups the chain runs for
// itself, so their replies carry their own ID and question. Handing one of those to the client is
// worse than a bare SERVFAIL: a client that matches replies by ID discards it and times out over UDP,
// and reports a mismatch over TCP. Those get a SERVFAIL built from the client's own query.
func (q clientQuery) servFailReply(msg *dns.Msg) *dns.Msg {
	if q.answersClient(msg) {
		return msg
	}

	reply := new(dns.Msg)
	reply.SetRcode(&dns.Msg{
		MsgHdr: dns.MsgHdr{
			Id:               q.id,
			RecursionDesired: q.recursionDesired,
			CheckingDisabled: q.checkingDisabled,
		},
		Question: []dns.Question{q.question},
	}, dns.RcodeServerFailure)

	return reply
}

// answersClient reports whether msg carries the ID and the question of the client's query. The name
// is compared case insensitively, since the chain may have changed its case on the way. The class is
// part of the comparison, as it is in responseMatchesRequest: a reply for a different QCLASS answers
// a different question, and a client that checks the class would discard it.
func (q clientQuery) answersClient(msg *dns.Msg) bool {
	if msg == nil || msg.Id != q.id || len(msg.Question) != 1 {
		return false
	}

	question := msg.Question[0]

	return question.Qtype == q.question.Qtype &&
		question.Qclass == q.question.Qclass &&
		strings.EqualFold(question.Name, q.question.Name)
}

// normalizeResponse adapts res to the query the client actually sent. It is the last step before
// the response goes on the wire.
func (q clientQuery) normalizeResponse(res *dns.Msg) {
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
		// answered and on whether the answer came from the cache (stored without an OPT record),
		// and a client that tracks cookie support per server address — c-ares does — discards the
		// cookieless answers of such a flip-flopping server as spoofed.
		util.RemoveEdns0OptionKeepRecord[*dns.EDNS0_COOKIE](res)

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

	res.Truncate(q.maxResponseSize)

	// Truncate turns compression off when the message fits uncompressed. Compress anyway: some
	// stub resolvers drop uncompressed answers, and a forwarder in front of blocky may relay the
	// answer to a client with a smaller buffer than the one it advertised.
	res.Compress = true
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
