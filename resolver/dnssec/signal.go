package dnssec

import (
	"encoding/binary"
	"maps"
	"slices"

	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
)

const (
	// nsec3SHA1 is SHA-1 in the registry of NSEC3 hash algorithms (RFC 5155 §11), its one entry;
	// miekg/dns names the number as a DS digest type only (dns.SHA1)
	nsec3SHA1 uint8 = 1

	// keyTagLength is the number of octets of a key tag in its EDNS0 option (RFC 8145 §4.1)
	keyTagLength = 2
)

// AddSignals adds what the validator signals for itself to the options that query, a client's
// query on its way to an upstream, came with: to each DAU, DHU and N3U list what it supports (RFC
// 6975 §4.2.1), and to the key tag list of a DNSKEY query its own for the zone (see addKeyTags).
func (v *Validator) AddSignals(query *dns.Msg) {
	opt := query.IsEdns0()
	if opt == nil || len(query.Question) == 0 {
		return
	}

	for _, option := range opt.Option {
		switch o := option.(type) {
		case *dns.EDNS0_DAU:
			o.AlgCode = withSupported(o.AlgCode, slices.Sorted(maps.Keys(dns.AlgorithmToString)), v.isSupportedAlgorithm)
		case *dns.EDNS0_DHU:
			o.AlgCode = withSupported(o.AlgCode, slices.Sorted(maps.Keys(dns.HashToString)), isSupportedDigest)
		case *dns.EDNS0_N3U:
			o.AlgCode = withSupported(o.AlgCode, []uint8{nsec3SHA1}, func(uint8) bool { return true })
		}
	}

	if question := query.Question[0]; question.Qtype == dns.TypeDNSKEY {
		v.addKeyTags(opt, question.Name)
	}
}

// withSupported returns list with those codes of known added that are supported and not in it
func withSupported(list, known []uint8, supported func(code uint8) bool) []uint8 {
	for _, code := range known {
		if supported(code) && !slices.Contains(list, code) {
			list = append(list, code)
		}
	}

	return list
}

// addKeyTags gives opt, where it has a key tag list of the client, the validator's own list as a
// second option if none is the same (RFC 8145 §4.2.2.1): the key tags of its trust anchors for
// zone, which it validates the reply with. For a zone without a trust anchor it has none.
func (v *Validator) addKeyTags(opt *dns.OPT, zone string) {
	var own []byte
	for _, anchor := range v.trustAnchors.GetTrustAnchors(zone) {
		own = binary.BigEndian.AppendUint16(own, anchor.Key.KeyTag())
	}

	sent, same := false, false

	for _, option := range opt.Option {
		if list, ok := option.(*dns.EDNS0_LOCAL); ok && list.Code == util.Edns0KeyTag {
			sent = true
			same = same || slices.Equal(keyTags(list.Data), keyTags(own))
		}
	}

	if sent && !same && len(own) > 0 {
		opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: util.Edns0KeyTag, Data: own})
	}
}

// keyTags returns the key tags in the data of a key tag option, sorted and each once
func keyTags(data []byte) []uint16 {
	tags := make([]uint16, 0, len(data)/keyTagLength)
	for ; len(data) >= keyTagLength; data = data[keyTagLength:] {
		tags = append(tags, binary.BigEndian.Uint16(data))
	}

	slices.Sort(tags)

	return slices.Compact(tags)
}
