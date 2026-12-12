package resolver

import (
	"context"
	"unicode/utf8"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
)

// maxEDETextLength bounds the EDE extra text. The reason now embeds the matched
// denylist rule, which is unbounded for regex entries. dns.Msg.Truncate keeps
// the OPT record and subtracts its full length from the size budget, so an
// oversized extra text would shrink (or eliminate) the room left for the actual
// answer on a size-limited (typically UDP) response. Bounding it here keeps the
// OPT small; the full reason is still recorded in the query log.
const maxEDETextLength = 200

// upstreamEDESource is what the text of an upstream's extended DNS error begins with when it goes
// on to the client, to whom every option of a reply is blocky's: "the source of the error SHOULD
// be attributed in the EXTRA-TEXT field" (RFC 8914 §3). Which upstream it was is not for a client.
const upstreamEDESource = "upstream"

// attributed returns reply, the reply of an upstream, with every extended DNS error that it has
// marked as that of an upstream
func attributed(reply *dns.Msg) *dns.Msg {
	opt := reply.IsEdns0()
	if opt == nil {
		return reply
	}

	for _, option := range opt.Option {
		ede, ok := option.(*dns.EDNS0_EDE)

		switch {
		case !ok:
		case ede.ExtraText == "":
			ede.ExtraText = upstreamEDESource
		default:
			ede.ExtraText = upstreamEDESource + ": " + ede.ExtraText
		}
	}

	return reply
}

// A EDEResolver is responsible for adding the reason for the response as EDNS0 option
type EDEResolver struct {
	configurable[*config.EDE]
	NextResolver
	typed
}

// NewEDEResolver creates new resolver instance which adds the reason for
// the response as EDNS0 option to the response if it is enabled in the configuration
func NewEDEResolver(cfg config.EDE) *EDEResolver {
	return &EDEResolver{
		configurable: withConfig(&cfg),
		typed:        withType("extended_error_code"),
	}
}

// Resolve adds the reason as EDNS0 option to the response of the next resolver
// if it is enabled in the configuration
func (r *EDEResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if !r.cfg.Enable {
		return r.next.Resolve(ctx, request)
	}

	resp, err := r.next.Resolve(ctx, request)
	if err != nil {
		return nil, err
	}

	r.addExtraReasoning(resp)

	return resp, nil
}

// addExtraReasoning adds the reason for the response as EDNS0 option
func (r *EDEResolver) addExtraReasoning(res *model.Response) {
	infocode := res.RType.ToExtendedErrorCode()

	if infocode == dns.ExtendedErrorCodeOther {
		// dns.ExtendedErrorCodeOther seams broken in some clients
		return
	}

	// The DNSSEC resolver gives its SERVFAIL the extended error that says why validation failed,
	// which the response type does not tell
	if res.RType == model.ResponseTypeBOGUS && util.GetEdns0Option[*dns.EDNS0_EDE](res.Res) != nil {
		return
	}

	// An upstream's failure reply keeps the extended errors that it came with and gets none from
	// its response type, which tells where an answer came from, not why a query failed.
	if isFailure(res) && mayPassOnUpstreamReply(res.RType) {
		return
	}

	edeOption := new(dns.EDNS0_EDE)
	edeOption.InfoCode = infocode
	edeOption.ExtraText = truncateText(res.Reason, maxEDETextLength)

	util.SetEdns0Option(res.Res, edeOption)
}

// mayPassOnUpstreamReply reports whether a response of type rType can be the reply of an
// upstream that a resolver passes on: that of a default or a conditional upstream. An alias that
// ends in such a reply has its type.
func mayPassOnUpstreamReply(rType model.ResponseType) bool {
	return rType == model.ResponseTypeRESOLVED || rType == model.ResponseTypeCONDITIONAL
}

// truncateText limits s to at most maxLen bytes, cutting on a UTF-8 rune
// boundary so it never emits an invalid (partial) rune.
func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}

	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}

	return s[:cut]
}
