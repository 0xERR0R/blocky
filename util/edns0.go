package util

import (
	"fmt"
	"slices"

	"github.com/miekg/dns"
)

// EDNS0Option is an interface for all EDNS0 options as type constraint for generics.
type EDNS0Option interface {
	*dns.EDNS0_SUBNET | *dns.EDNS0_EDE | *dns.EDNS0_LOCAL | *dns.EDNS0_NSID | *dns.EDNS0_COOKIE | *dns.EDNS0_UL |
		*dns.EDNS0_PADDING
	Option() uint16
}

// RemoveEdns0Record removes the OPT record from the Extra section of the given message.
// If the OPT record is removed, true will be returned.
func RemoveEdns0Record(msg *dns.Msg) bool {
	if msg == nil || msg.IsEdns0() == nil {
		return false
	}

	for i, rr := range msg.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			msg.Extra = slices.Delete(msg.Extra, i, i+1)

			return true
		}
	}

	return false
}

// The EDNS0 option codes of the IANA registry that have an RFC and no name in miekg/dns
const (
	edns0Chain          = 13
	Edns0KeyTag         = 14
	edns0MQTypeQuery    = 20
	edns0MQTypeResponse = 21
)

// HasEdns0OptionRFC reports whether the EDNS0 option with the given code has an RFC, which
// then says what a resolver does with it: the codes 1 to 3, 5 to 15 and 18 to 21 of the IANA
// registry "DNS EDNS0 Option Codes (OPT)".
func HasEdns0OptionRFC(code uint16) bool {
	switch code {
	case dns.EDNS0LLQ, dns.EDNS0UL, dns.EDNS0NSID, dns.EDNS0DAU, dns.EDNS0DHU, dns.EDNS0N3U, dns.EDNS0SUBNET,
		dns.EDNS0EXPIRE, dns.EDNS0COOKIE, dns.EDNS0TCPKEEPALIVE, dns.EDNS0PADDING, edns0Chain, Edns0KeyTag,
		dns.EDNS0EDE, dns.EDNS0REPORTING, dns.EDNS0ZONEVERSION, edns0MQTypeQuery, edns0MQTypeResponse:
		return true
	}

	return false
}

// ForwardsEdns0QueryOption reports whether the RFC of the EDNS0 option with the given code has
// a resolver send a client's option on with a query of type qtype: DAU, DHU and N3U (RFC 6975
// §4.2) and, with a DNSKEY query, the key tag (RFC 8145 §4.2).
func ForwardsEdns0QueryOption(code, qtype uint16) bool {
	switch code {
	case dns.EDNS0DAU, dns.EDNS0DHU, dns.EDNS0N3U:
		return true
	case Edns0KeyTag:
		return qtype == dns.TypeDNSKEY
	}

	return false
}

// ForwardsEdns0ReplyOption reports whether the RFC of the EDNS0 option with the given code lets
// a resolver pass the information of a server's reply on to its client: extended DNS errors
// (RFC 8914 §3).
func ForwardsEdns0ReplyOption(code uint16) bool {
	return code == dns.EDNS0EDE
}

// KeepEdns0Options removes from the OPT record of the given message every option whose code
// keep does not report. The OPT record itself is kept.
func KeepEdns0Options(msg *dns.Msg, keep func(code uint16) bool) {
	if msg == nil {
		return
	}

	opt := msg.IsEdns0()
	if opt == nil {
		return
	}

	opt.Option = slices.DeleteFunc(opt.Option, func(o dns.EDNS0) bool { return !keep(o.Option()) })
}

// PadEdns0 adds the EDNS Padding option to msg, a message with an OPT record: its length becomes
// the next multiple of block, or limit if that is less. A message that has "fewer than 4 octets
// left" for the option is not padded (RFC 8467, appendix A.1).
func PadEdns0(msg *dns.Msg, block, limit int) {
	// an option is its code, its length and its data: the first two are 4 octets
	const optionHeader = 4

	opt, length := msg.IsEdns0(), msg.Len()+optionHeader
	if opt == nil || length > limit {
		return
	}

	padding := (block - length%block) % block

	opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, min(padding, limit-length))})
}

// Edns0PaddingLimit returns the length that a padded message may have at most, the query of its
// exchange being query: the payload size of the query (RFC 7830 §4), or the 65535 octets of a
// message if sizeIgnored says that the transport ignores it: DoH (RFC 8484 §6), DoQ (RFC 9250 §4.6).
func Edns0PaddingLimit(query *dns.Msg, sizeIgnored bool) int {
	if sizeIgnored {
		return dns.MaxMsgSize
	}

	var payloadSize uint16
	if opt := query.IsEdns0(); opt != nil {
		payloadSize = opt.UDPSize()
	}

	// "Values lower than 512 MUST be treated as equal to 512" (RFC 6891 §6.2.3)
	return max(int(payloadSize), dns.MinMsgSize)
}

// GetEdns0Option returns the option with the given code from the OPT record in the
// Extra section of the given message.
// If the option is not found, nil will be returned.
func GetEdns0Option[T EDNS0Option](msg *dns.Msg) T {
	if msg == nil {
		return nil
	}

	opt := msg.IsEdns0()
	if opt == nil {
		return nil
	}

	var t T

	for _, o := range opt.Option {
		if o.Option() == t.Option() {
			t, ok := o.(T)
			if !ok {
				panic(fmt.Errorf("dns option with code %d is not of type %T", t.Option(), t))
			}

			return t
		}
	}

	return nil
}

// RemoveEdns0Option removes the option according to the given type from the OPT record
// in the Extra section of the given message.
// If there are no more options in the OPT record, the OPT record will be removed.
// If the option is successfully removed, true will be returned.
func RemoveEdns0Option[T EDNS0Option](msg *dns.Msg) bool {
	return removeEdns0Option[T](msg, true)
}

// RemoveEdns0OptionKeepRecord removes the option according to the given type from the OPT record
// in the Extra section of the given message, keeping the OPT record itself even when it becomes
// empty: on a request its header still carries the DO bit and the UDP buffer size the client
// advertised, and a response to an EDNS0 query must have one (RFC 6891 section 6.1.1).
// If the option is successfully removed, true will be returned.
func RemoveEdns0OptionKeepRecord[T EDNS0Option](msg *dns.Msg) bool {
	return removeEdns0Option[T](msg, false)
}

func removeEdns0Option[T EDNS0Option](msg *dns.Msg, dropEmptyRecord bool) bool {
	if msg == nil {
		return false
	}

	opt := msg.IsEdns0()
	if opt == nil {
		return false
	}

	var t T

	// every option of the type: what is left of several would be the one that came later
	before := len(opt.Option)
	opt.Option = slices.DeleteFunc(opt.Option, func(o dns.EDNS0) bool { return o.Option() == t.Option() })
	res := len(opt.Option) < before

	if dropEmptyRecord && len(opt.Option) == 0 {
		RemoveEdns0Record(msg)
	}

	return res
}

// edns0Record returns the OPT record of msg, which gets one if it has none
func edns0Record(msg *dns.Msg) *dns.OPT {
	optRecord := msg.IsEdns0()

	if optRecord == nil {
		optRecord = new(dns.OPT)
		optRecord.Hdr.Name = "."
		optRecord.Hdr.Rrtype = dns.TypeOPT
		msg.Extra = append(msg.Extra, optRecord)
	}

	return optRecord
}

// AddEdns0Option adds the given option to the OPT record of the given message, beside every
// option that the record has, also one of its code: a message may have more than one extended
// DNS error (RFC 8914 §3). If the option is added, true will be returned.
func AddEdns0Option(msg *dns.Msg, opt dns.EDNS0) bool {
	if msg == nil || opt == nil {
		return false
	}

	optRecord := edns0Record(msg)
	optRecord.Option = append(slices.Clip(optRecord.Option), opt)

	return true
}

// SetEdns0Option adds the given option to the OPT record in the Extra section of the
// given message.
// If the option already exists, it will be replaced.
// If the option is successfully set, true will be returned.
func SetEdns0Option(msg *dns.Msg, opt dns.EDNS0) bool {
	if msg == nil || opt == nil {
		return false
	}

	optRecord := edns0Record(msg)

	newOpts := make([]dns.EDNS0, 0, len(optRecord.Option)+1)

	for _, o := range optRecord.Option {
		if o.Option() != opt.Option() {
			newOpts = append(newOpts, o)
		}
	}

	newOpts = append(newOpts, opt)
	optRecord.Option = newOpts

	return true
}

// HasMultipleOptRecords reports whether msg has more than one OPT record, which no message may
// have (RFC 6891 §6.1.1).
func HasMultipleOptRecords(msg *dns.Msg) bool {
	count := 0

	for _, rr := range msg.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			count++
		}
	}

	return count > 1
}

// HasMultipleEdns0Options reports whether the OPT record of msg has more than one option of the
// type T. Which of them a reader takes would depend on their order, which "is not defined"
// (RFC 6891 §6.1.2).
func HasMultipleEdns0Options[T EDNS0Option](msg *dns.Msg) bool {
	opt := msg.IsEdns0()
	if opt == nil {
		return false
	}

	var t T

	count := 0

	for _, o := range opt.Option {
		if o.Option() == t.Option() {
			count++
		}
	}

	return count > 1
}

// HasUnsupportedEdns0Version reports whether msg has an OPT record of another EDNS version than
// 0, which is the one that blocky implements (RFC 6891 §6.1.3).
func HasUnsupportedEdns0Version(msg *dns.Msg) bool {
	opt := msg.IsEdns0()

	return opt != nil && opt.Version() != 0
}
