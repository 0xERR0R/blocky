package server

import (
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/miekg/dns"
)

// The header of a DNS message (RFC 1035 §4.1.1): the ID, two octets of flags, the first with
// the QR bit and the opcode, and the counts of the four sections.
const (
	dnsHeaderLength = 12
	flagsOffset     = 2
	countsOffset    = 4
	responseBit     = 0x80
)

// The sections of a DNS message, in the order of their counts in the header.
const (
	questionSection = iota
	answerSection
	authoritySection
	additionalSection
)

// What a question has after its name, the type and the class, and what an OPT record has after
// its name and its type: the class and the TTL (RFC 6891 §6.1.2).
const (
	questionFixedLength = 4
	optClassTTLLength   = 6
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

// handOn returns msg as a DNS listener hands it on: a message that cannot be read goes on by its
// header alone, and the resolver chain refuses it below the rate limiter (NOTIMP for another
// opcode, RFC 8906 §3.1.4). The DNS library would answer it itself, outside the limit.
func handOn(msg []byte) []byte {
	if len(msg) < dnsHeaderLength || msg[flagsOffset]&responseBit != 0 {
		return msg
	}

	if unpackWhole(msg, new(dns.Msg)) == nil {
		return msg
	}

	opt := optRecord(msg)

	// the header without the sections that it announces
	clear(msg[countsOffset:dnsHeaderLength])
	msg = msg[:dnsHeaderLength]

	if opt != nil {
		// and the OPT record without its options: the refusal has one then (RFC 6891 §7)
		msg[dnsHeaderLength-1] = 1
		msg = append(msg, 0, 0, byte(dns.TypeOPT))
		msg = binary.BigEndian.AppendUint16(msg, opt.Hdr.Class)
		msg = binary.BigEndian.AppendUint32(msg, opt.Hdr.Ttl)
		msg = append(msg, 0, 0)
	}

	return msg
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

// optRecord returns the OPT record of msg without its options, or nil when none can be found. It
// is found when what comes before it unpacks: its own data, the options, need not (RFC 6891 §7).
func optRecord(msg []byte) *dns.OPT {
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

	for i := range before + announced(msg, additionalSection) {
		if i >= before {
			if opt := optAt(msg, off); opt != nil {
				return opt
			}
		}

		_, next, err := dns.UnpackRR(msg, off)
		if err != nil || next == off {
			return nil
		}

		off = next
	}

	return nil
}

// optAt returns the OPT record that begins at off of msg, without its options, or nil when none
// does: a record of the type OPT under any name, as the DNS library finds it. An octet of the
// class and the TTL that msg ends before is 0.
func optAt(msg []byte, off int) *dns.OPT {
	_, off, err := dns.UnpackDomainName(msg, off)
	if err != nil {
		return nil
	}

	record := msg[min(off, len(msg)):]
	if len(record) < 2 || binary.BigEndian.Uint16(record) != dns.TypeOPT {
		return nil
	}

	var classTTL [optClassTTLLength]byte

	copy(classTTL[:], record[2:])

	return &dns.OPT{Hdr: dns.RR_Header{
		Name:   ".",
		Rrtype: dns.TypeOPT,
		Class:  binary.BigEndian.Uint16(classTTL[:]),
		Ttl:    binary.BigEndian.Uint32(classTTL[2:]),
	}}
}
