package server

import (
	"encoding/binary"
	"slices"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("What a DNS listener hands on", func() {
	const (
		// the RD bit, and where the opcode starts, in the first octet of the flags
		recursionDesired = 0x01
		opcodeBit        = 3

		// the question for the A record of www.example.net
		question = "\x03www\x07example\x03net\x00\x00\x01\x00\x01"
	)

	// header returns the header of a message with opcode that announces one question
	header := func(opcode int) []byte {
		return []byte{0x12, 0x34, byte(opcode<<opcodeBit) | recursionDesired, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	}

	// whole returns a message with opcode and its question
	whole := func(opcode int) []byte {
		return append(header(opcode), question...)
	}

	// cut returns a message with opcode whose question ends in the middle
	cut := func(opcode int) []byte {
		return append(header(opcode), question[:3]...)
	}

	// announcing returns the message with opcode and its question, whose header announces the
	// given numbers of answer, authority and additional records, of which it has none
	announcing := func(opcode int, answers, authorities, additionals uint16) []byte {
		msg := whole(opcode)
		for i, count := range []uint16{answers, authorities, additionals} {
			binary.BigEndian.PutUint16(msg[countsOffset+2*(i+1):], count)
		}

		return msg
	}

	// response returns msg as a response
	response := func(msg []byte) []byte {
		msg[flagsOffset] |= responseBit

		return msg
	}

	DescribeTable("is the message as it came",
		func(msg []byte) {
			Expect(handOn(slices.Clone(msg))).Should(Equal(msg))
		},
		Entry("a query", whole(dns.OpcodeQuery)),
		Entry("a message with another opcode that unpacks", whole(dns.OpcodeUpdate)),
		Entry("a query with bytes after its question that its header does not announce",
			append(whole(dns.OpcodeQuery), 0, 0, byte(dns.TypeOPT), 4, 208, 0, 0, 0, 0, 0, 0)),
		Entry("a response, which gets no reply", response(cut(dns.OpcodeUpdate))),
		Entry("less than a header, which gets no reply", header(dns.OpcodeUpdate)[:dnsHeaderLength-1]),
		Entry("nothing", []byte{}),
	)

	// expectHeaderAlone unpacks what is handed on of msg, which has opcode
	expectHeaderAlone := func(msg []byte, opcode int) {
		GinkgoHelper()

		handed := new(dns.Msg)
		Expect(handed.Unpack(handOn(msg))).Should(Succeed())

		Expect(handed.Id).Should(Equal(uint16(0x1234)))
		Expect(handed.Opcode).Should(Equal(opcode))
		Expect(handed.Response).Should(BeFalse())
		Expect(handed.RecursionDesired).Should(BeTrue())
		Expect(handed.Question).Should(BeEmpty())
		Expect(handed.Answer).Should(BeEmpty())
		Expect(handed.Ns).Should(BeEmpty())
		Expect(handed.Extra).Should(BeEmpty())
	}

	// The DNS library would answer it itself, outside the rate limit. Of another opcode "there is
	// no requirement that anything other than the DNS header match" (RFC 8906 §3.1.4).
	DescribeTable("is the header alone, with empty sections, of a message that can't be unpacked",
		func(opcode int) {
			expectHeaderAlone(cut(opcode), opcode)
		},
		Entry("QUERY", dns.OpcodeQuery),
		Entry("UPDATE", dns.OpcodeUpdate),
		Entry("STATUS", dns.OpcodeStatus),
		Entry("NOTIFY", dns.OpcodeNotify),
		Entry("an opcode that is not assigned", 15),
	)

	// The DNS library unpacks such a message to the records that are there: the query would be
	// answered, where a listener that goes by the header's counts refuses it.
	DescribeTable("is the header alone of a message that ends before the records that its header announces",
		func(msg []byte, opcode int) {
			Expect(new(dns.Msg).Unpack(msg)).Should(Succeed())

			expectHeaderAlone(msg, opcode)
		},
		Entry("65535 answer records", announcing(dns.OpcodeQuery, 65535, 0, 0), dns.OpcodeQuery),
		Entry("two authority records", announcing(dns.OpcodeQuery, 0, 2, 0), dns.OpcodeQuery),
		Entry("three additional records", announcing(dns.OpcodeQuery, 0, 0, 3), dns.OpcodeQuery),
		Entry("one additional record, which a query may have", announcing(dns.OpcodeQuery, 0, 0, 1), dns.OpcodeQuery),
		Entry("a question, of which there is none", header(dns.OpcodeQuery), dns.OpcodeQuery),
		Entry("an answer record, with another opcode", announcing(dns.OpcodeUpdate, 1, 0, 0), dns.OpcodeUpdate),
	)

	// opt returns an OPT record for a payload size of 1232 with the DO bit, which announces
	// length octets of data and has data
	opt := func(length byte, data ...byte) []byte {
		return append([]byte{0, 0, byte(dns.TypeOPT), 0x04, 0xD0, 0, 0, 0x80, 0, 0, length}, data...)
	}

	// an A record for the root name, and one that announces more data than it has
	address := []byte{0, 0, byte(dns.TypeA), 0, dns.ClassINET, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1}
	overrun := []byte{0, 0, byte(dns.TypeA), 0, dns.ClassINET, 0, 0, 0, 60, 0, 100}

	// with returns the message with opcode and its question, and records after it, of which the
	// header announces the given numbers as answer and as additional records
	with := func(opcode int, answers, additionals uint16, records ...[]byte) []byte {
		msg := announcing(opcode, answers, 0, additionals)
		for _, record := range records {
			msg = append(msg, record...)
		}

		return msg
	}

	// "If there is a problem with processing the OPT record itself, [...] a FORMERR MUST be
	// returned. If this occurs, the response MUST include an OPT record" (RFC 6891 §7).
	DescribeTable("is the header with the OPT record, without its options, of a message that can't be unpacked",
		func(msg []byte, opcode int, size uint16, do bool) {
			Expect(new(dns.Msg).Unpack(slices.Clone(msg))).ShouldNot(Succeed())

			handed := new(dns.Msg)
			Expect(handed.Unpack(handOn(msg))).Should(Succeed())

			Expect(handed.Id).Should(Equal(uint16(0x1234)))
			Expect(handed.Opcode).Should(Equal(opcode))
			Expect(handed.Question).Should(BeEmpty())
			Expect(handed.Answer).Should(BeEmpty())
			Expect(handed.Ns).Should(BeEmpty())
			Expect(handed.Extra).Should(HaveLen(1))
			Expect(handed.IsEdns0()).ShouldNot(BeNil())
			Expect(handed.IsEdns0().UDPSize()).Should(Equal(size))
			Expect(handed.IsEdns0().Do()).Should(Equal(do))
			Expect(handed.IsEdns0().Option).Should(BeEmpty())
		},
		Entry("an ECS option of a family that is none",
			with(dns.OpcodeQuery, 0, 1, opt(8, 0, dns.EDNS0SUBNET, 0, 4, 0, 7, 0, 0)), dns.OpcodeQuery, uint16(1232), true),
		Entry("an ECS option with a prefix that is longer than an address",
			with(dns.OpcodeQuery, 0, 1, opt(11, 0, dns.EDNS0SUBNET, 0, 7, 0, 1, 99, 0, 192, 0, 2)),
			dns.OpcodeQuery, uint16(1232), true),
		Entry("an option that announces more data than the record has",
			with(dns.OpcodeQuery, 0, 1, opt(4, 0, dns.EDNS0COOKIE, 0, 255)), dns.OpcodeQuery, uint16(1232), true),
		Entry("a record that announces more data than the message has",
			with(dns.OpcodeQuery, 0, 1, opt(100)), dns.OpcodeQuery, uint16(1232), true),
		Entry("a record that ends after its type, without a payload size and flags",
			with(dns.OpcodeQuery, 0, 1, opt(0)[:3]), dns.OpcodeQuery, uint16(0), false),
		Entry("after a record that unpacks",
			with(dns.OpcodeQuery, 0, 2, address, opt(100)), dns.OpcodeQuery, uint16(1232), true),
		Entry("before a record that can't be unpacked",
			with(dns.OpcodeQuery, 0, 2, opt(0), overrun), dns.OpcodeQuery, uint16(1232), true),
		Entry("under another opcode",
			with(dns.OpcodeUpdate, 0, 1, opt(100)), dns.OpcodeUpdate, uint16(1232), true),
		Entry("an OPT record at another name than the root, as the DNS library finds it",
			with(dns.OpcodeQuery, 0, 1, append([]byte{1, 'x'}, opt(8, 0, dns.EDNS0SUBNET, 0, 4, 0, 7, 0, 0)...)),
			dns.OpcodeQuery, uint16(1232), true),
		Entry("without a question",
			append([]byte{0x12, 0x34, recursionDesired, 0, 0, 0, 0, 0, 0, 0, 0, 1}, opt(100)...),
			dns.OpcodeQuery, uint16(1232), true),
	)

	It("is the header with the OPT record of a message that ends before a record that it announces after it", func() {
		handed := new(dns.Msg)
		Expect(handed.Unpack(handOn(with(dns.OpcodeQuery, 0, 3, opt(0))))).Should(Succeed())

		Expect(handed.Question).Should(BeEmpty())
		Expect(handed.Extra).Should(HaveLen(1))
		Expect(handed.IsEdns0().UDPSize()).Should(Equal(uint16(1232)))
		Expect(handed.IsEdns0().Do()).Should(BeTrue())
	})

	// a query with an OPT record at the name "x." that unpacks
	misnamed := with(dns.OpcodeQuery, 0, 1, append([]byte{1, 'x'}, opt(0)...))

	// The name of an OPT record is for the resolver chain to judge, with the other faults of one.
	It("is still the message as it came when its OPT record has another name than the root and unpacks", func() {
		msg := slices.Clone(misnamed)

		unpacked := new(dns.Msg)
		Expect(unpacked.Unpack(slices.Clone(msg))).Should(Succeed())
		Expect(unpacked.IsEdns0().Hdr.Name).Should(Equal("x."))

		Expect(handOn(slices.Clone(msg))).Should(Equal(msg))
	})

	// a query with an additional record of the type OPT whose name points to itself
	selfNamed := with(dns.OpcodeQuery, 0, 1)
	selfNamed = append(selfNamed, 0xC0, byte(len(selfNamed)))
	selfNamed = append(selfNamed, opt(100)[1:]...)

	DescribeTable("is the header alone when no OPT record can be found",
		func(msg []byte) {
			expectHeaderAlone(msg, dns.OpcodeQuery)
		},
		Entry("after a record that can't be unpacked", with(dns.OpcodeQuery, 0, 2, overrun, opt(0))),
		Entry("in a message that ends inside its question and announces no record",
			append(header(dns.OpcodeQuery), question[:len(question)-3]...)),
		Entry("in an answer record of the type OPT", with(dns.OpcodeQuery, 1, 0, opt(100))),
		Entry("at a name that can't be unpacked, one that points to itself", selfNamed),
		Entry("after a question whose name can't be unpacked, one that points to itself",
			slices.Concat([]byte{0x12, 0x34, recursionDesired, 0, 0, 1, 0, 0, 0, 0, 0, 1},
				[]byte{0xC0, dnsHeaderLength, 0, byte(dns.TypeA), 0, dns.ClassINET}, opt(0))),
		Entry("after two questions in the header and one in the message",
			func() []byte {
				msg := with(dns.OpcodeQuery, 0, 1, opt(0))
				msg[countsOffset+1] = 2

				return msg
			}()),
	)
})
