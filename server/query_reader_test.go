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
		Entry("a query that can't be unpacked, which the DNS library answers", cut(dns.OpcodeQuery)),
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

	// "there is no requirement that anything other than the DNS header match" (RFC 8906 §3.1.4)
	DescribeTable("is the header alone, with empty sections, of a message that can't be unpacked",
		func(opcode int) {
			expectHeaderAlone(cut(opcode), opcode)
		},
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
})
