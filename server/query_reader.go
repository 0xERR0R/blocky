package server

import (
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/0xERR0R/blocky/resolver"
	"github.com/miekg/dns"
)

// The header of a DNS message (RFC 1035 §4.1.1): the ID, two octets of flags, the first with
// the QR bit and the opcode and the second with the four bits of the RCODE, and the counts of
// the four sections.
const (
	dnsHeaderLength = 12
	flagsOffset     = 2
	countsOffset    = 4
	responseBit     = 0x80
	headerRcodeBits = 0xF
)

// The sections of a DNS message, in the order of their counts in the header.
const (
	questionSection = iota
	answerSection
	authoritySection
	additionalSection
)

// What a question has after its name, the type and the class, and what an OPT record has after
// its name and its type: the class and the TTL (RFC 6891 §6.1.2). At the root and without
// options the record is that, the name, the type and the length of no data. An option has its
// code and its length before its data.
const (
	questionFixedLength = 4
	optClassTTLLength   = 6
	optRecordLength     = 1 + 2 + optClassTTLLength + 2
	optionHeaderLength  = 4
)

// errRecordsMissing says that a message ends before the records that its header announces.
var errRecordsMissing = errors.New("dns: fewer records than the header announces")

// queryReader is the reader of a DNS listener: what it read goes to the DNS library as handOn
// returns it. The listeners read from a TCP or a UDP connection, never from another kind of
// packet connection.
type queryReader struct {
	dns.Reader
}

func (r queryReader) ReadTCP(conn net.Conn, timeout time.Duration) ([]byte, error) {
	msg, err := r.Reader.ReadTCP(conn, timeout)

	return handOn(msg), err
}

func (r queryReader) ReadUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, *dns.SessionUDP, error) {
	msg, session, err := r.Reader.ReadUDP(conn, timeout)

	return handOn(msg), session, err
}

// handOn returns msg as a DNS listener hands it on: of a message that cannot be read, what could
// be read goes on (byHeader), and the resolver chain refuses it below the rate limiter (NOTIMP
// for another opcode, RFC 8906 §3.1.4). The DNS library would answer it itself, outside the limit.
func handOn(msg []byte) []byte {
	if len(msg) < dnsHeaderLength || msg[flagsOffset]&responseBit != 0 {
		return msg
	}

	unpacked := new(dns.Msg)
	if unpackWhole(msg, unpacked) == nil {
		return msg
	}

	// it packs: the DNS library unpacked the header, the questions and the names that it holds
	handed, _ := byHeader(msg, unpacked).Pack()

	return handed
}

// byHeader returns what goes on of msg, a message that cannot be read, of which the DNS library
// made unpacked: the header, the questions that the library read and the OPT records that can
// be found (optRecords). The chain refuses that as it would msg if it could be read, and the
// refusal has the first question, as the library's had, and for an OPT record the server's (RFC
// 6891 §7).
func byHeader(msg []byte, unpacked *dns.Msg) *dns.Msg {
	header := unpacked.MsgHdr
	// as msg has it: the DNS library adds the extended RCODE of an OPT record that it unpacks
	header.Rcode &= headerRcodeBits

	handed := &dns.Msg{MsgHdr: header}

	// Over UDP no reply is longer than what it answers: the refusal has the first question and,
	// for an OPT record, the server's without options. So nothing goes on that msg has no room
	// for: a name with compression pointers is longer as the library unpacks it.
	room := len(msg) - (&dns.Msg{Question: unpacked.Question[:min(len(unpacked.Question), 1)]}).Len()
	if room < 0 {
		return handed
	}

	handed.Question = unpacked.Question

	if room >= optRecordLength {
		handed.Extra = optRecords(msg)
	}

	// What the chain would answer, a query with one question, goes on with that twice, which it
	// refuses: "QDCOUNT > 1 MUST be treated as an incorrectly formatted message" (RFC 9619 §4).
	if len(handed.Question) == 1 && !resolver.Refuses(handed) {
		handed.Question = []dns.Question{handed.Question[0], handed.Question[0]}
	}

	return handed
}

// unpackWhole unpacks msg into unpacked. It fails also where the DNS library does not: for a
// message that ends before the records that its header announces, whose counts the library cuts
// to what is there.
func unpackWhole(msg []byte, unpacked *dns.Msg) error {
	if err := unpacked.Unpack(msg); err != nil {
		return err
	}

	sections := [...]int{
		questionSection:   len(unpacked.Question),
		answerSection:     len(unpacked.Answer),
		authoritySection:  len(unpacked.Ns),
		additionalSection: len(unpacked.Extra),
	}
	for section, records := range sections {
		if records < announced(msg, section) {
			return errRecordsMissing
		}
	}

	return nil
}

// announced returns the number of records that the header of msg announces for section.
func announced(msg []byte, section int) int {
	return int(binary.BigEndian.Uint16(msg[countsOffset+2*section:]))
}

// optRecords returns the OPT records of msg that can be found, as optAt reads them. One is found
// when what comes before it unpacks: the data of an OPT record, the options, need not
// (RFC 6891 §7). Of several, which the chain refuses, the server reads the last.
func optRecords(msg []byte) []dns.RR {
	off := dnsHeaderLength

	for range announced(msg, questionSection) {
		var err error
		if _, off, err = dns.UnpackDomainName(msg, off); err != nil {
			return nil
		}

		off += questionFixedLength
	}

	// an OPT record is an additional record: one of those after the answer and authority records
	before := announced(msg, answerSection) + announced(msg, authoritySection)

	var found []dns.RR

	for i := range before + announced(msg, additionalSection) {
		if i >= before {
			if opt, end := optAt(msg, off); opt != nil {
				found, off = append(found, opt), end

				continue
			}
		}

		_, next, err := dns.UnpackRR(msg, off)
		if err != nil || next == off {
			break
		}

		off = next
	}

	return found
}

// optAt returns the OPT record that begins at off of msg, and where it ends, or nil when none
// does: a record of the type OPT under any name, as the DNS library finds it. Of its options it
// has the Padding option alone, without the data of it (hasPadding). An octet of the class and
// the TTL that msg ends before is 0.
func optAt(msg []byte, off int) (opt *dns.OPT, end int) {
	name, off, err := dns.UnpackDomainName(msg, off)
	if err != nil {
		return nil, 0
	}

	record := msg[min(off, len(msg)):]
	if len(record) < 2 || binary.BigEndian.Uint16(record) != dns.TypeOPT {
		return nil, 0
	}

	var classTTL [optClassTTLLength]byte

	copy(classTTL[:], record[2:])

	opt = &dns.OPT{Hdr: dns.RR_Header{
		Name:   name,
		Rrtype: dns.TypeOPT,
		Class:  binary.BigEndian.Uint16(classTTL[:]),
		Ttl:    binary.BigEndian.Uint32(classTTL[2:]),
	}}

	// its data: after their length, as many octets as that says or as msg has
	data := off + 2 + optClassTTLLength + 2
	if data > len(msg) {
		return opt, len(msg)
	}

	end = min(data+int(binary.BigEndian.Uint16(msg[data-2:])), len(msg))
	if hasPadding(msg[data:end]) {
		opt.Option = []dns.EDNS0{new(dns.EDNS0_PADDING)}
	}

	return opt, end
}

// hasPadding reports whether options, the data of an OPT record, have a Padding option that can
// be read: one that ends within them, after options that do. "Responders MUST pad DNS responses
// when the respective DNS query included the 'Padding' option" (RFC 7830 §4).
func hasPadding(options []byte) bool {
	for len(options) >= optionHeaderLength {
		length := optionHeaderLength + int(binary.BigEndian.Uint16(options[2:]))
		if length > len(options) {
			break
		}

		if binary.BigEndian.Uint16(options) == dns.EDNS0PADDING {
			return true
		}

		options = options[length:]
	}

	return false
}
