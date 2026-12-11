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
	opcodeShift     = 3
	opcodeMask      = 0xF
)

// The sections of a DNS message, in the order of their counts in the header.
const (
	questionSection = iota
	answerSection
	authoritySection
	additionalSection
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

// handOn returns msg as a DNS listener hands it on. A message without the records that its header
// announces goes on by its header alone, and so does one with another opcode that does not unpack
// (RFC 8906 §3.1.4): for the refusal of the resolver chain, where the DNS library has another.
func handOn(msg []byte) []byte {
	if len(msg) < dnsHeaderLength || msg[flagsOffset]&responseBit != 0 {
		return msg
	}

	err := unpackWhole(msg, new(dns.Msg))
	if err == nil {
		return msg
	}

	// a query that does not unpack stays the DNS library's to answer, with FORMERR
	if msg[flagsOffset]>>opcodeShift&opcodeMask == dns.OpcodeQuery && !errors.Is(err, errRecordsMissing) {
		return msg
	}

	// the header without the sections that it announces
	clear(msg[countsOffset:dnsHeaderLength])

	return msg[:dnsHeaderLength]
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
