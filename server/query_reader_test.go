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

	// handedOn unpacks what is handed on of msg, which has opcode, and expects the header of msg
	// and no answer or authority record in it
	handedOn := func(msg []byte, opcode int) *dns.Msg {
		GinkgoHelper()

		handed := new(dns.Msg)
		Expect(handed.Unpack(handOn(msg))).Should(Succeed())

		Expect(handed.Id).Should(Equal(uint16(0x1234)))
		Expect(handed.Opcode).Should(Equal(opcode))
		Expect(handed.Response).Should(BeFalse())
		Expect(handed.RecursionDesired).Should(BeTrue())
		Expect(handed.Answer).Should(BeEmpty())
		Expect(handed.Ns).Should(BeEmpty())

		return handed
	}

	expectHeaderAlone := func(msg []byte, opcode int) {
		GinkgoHelper()

		handed := handedOn(msg, opcode)
		Expect(handed.Question).Should(BeEmpty())
		Expect(handed.Extra).Should(BeEmpty())
	}

	// the question above, as the DNS library unpacks it
	asked := dns.Question{Name: "www.example.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	// The chain would answer a query with one question, so that goes on twice: "QDCOUNT > 1 MUST
	// be treated as an incorrectly formatted message" (RFC 9619 §4). Under another opcode the
	// chain answers NOTIMP whatever follows, and the question goes on as it is.
	questions := func(opcode int) []dns.Question {
		if opcode == dns.OpcodeQuery {
			return []dns.Question{asked, asked}
		}

		return []dns.Question{asked}
	}

	// The DNS library would answer it itself, outside the rate limit. Of another opcode "there is
	// no requirement that anything other than the DNS header match" (RFC 8906 §3.1.4).
	DescribeTable("is the header alone, with empty sections, of a message whose question can't be unpacked",
		func(opcode int) {
			expectHeaderAlone(cut(opcode), opcode)
		},
		Entry("QUERY", dns.OpcodeQuery),
		Entry("UPDATE", dns.OpcodeUpdate),
		Entry("STATUS", dns.OpcodeStatus),
		Entry("NOTIFY", dns.OpcodeNotify),
		Entry("an opcode that is not assigned", 15),
	)

	DescribeTable("is the header alone of a query without a question that can be read",
		func(msg []byte) {
			expectHeaderAlone(msg, dns.OpcodeQuery)
		},
		Entry("a question in the header, of which there is none", header(dns.OpcodeQuery)),
		Entry("a question that ends inside its type", append(header(dns.OpcodeQuery), question[:len(question)-3]...)),
		Entry("a question whose name points to itself, before an OPT record",
			slices.Concat([]byte{0x12, 0x34, recursionDesired, 0, 0, 1, 0, 0, 0, 0, 0, 1},
				[]byte{0xC0, dnsHeaderLength, 0, byte(dns.TypeA), 0, dns.ClassINET},
				[]byte{0, 0, byte(dns.TypeOPT), 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0})),
	)

	// The DNS library unpacks such a message to the records that are there: the query would be
	// answered, where a listener that goes by the header's counts refuses it. The library's own
	// FORMERR for a message that it does not unpack has the question that it read.
	DescribeTable("is the header with the question of a message that ends before the records that its header announces",
		func(msg []byte, opcode int) {
			Expect(new(dns.Msg).Unpack(msg)).Should(Succeed())

			handed := handedOn(msg, opcode)
			Expect(handed.Question).Should(Equal(questions(opcode)))
			Expect(handed.Extra).Should(BeEmpty())
		},
		Entry("65535 answer records", announcing(dns.OpcodeQuery, 65535, 0, 0), dns.OpcodeQuery),
		Entry("two authority records", announcing(dns.OpcodeQuery, 0, 2, 0), dns.OpcodeQuery),
		Entry("three additional records", announcing(dns.OpcodeQuery, 0, 0, 3), dns.OpcodeQuery),
		Entry("one additional record, which a query may have", announcing(dns.OpcodeQuery, 0, 0, 1), dns.OpcodeQuery),
		Entry("an answer record, with another opcode", announcing(dns.OpcodeUpdate, 1, 0, 0), dns.OpcodeUpdate),
	)

	// opt returns an OPT record for a payload size of 1232 with the DO bit, which announces
	// length octets of data and has data
	opt := func(length byte, data ...byte) []byte {
		return append([]byte{0, 0, byte(dns.TypeOPT), 0x04, 0xD0, 0, 0, 0x80, 0, 0, length}, data...)
	}

	// small returns an OPT record for a payload size of 512 without the DO bit
	small := func(length byte, data ...byte) []byte {
		return append([]byte{0, 0, byte(dns.TypeOPT), 0x02, 0x00, 0, 0, 0, 0, 0, length}, data...)
	}

	// the Padding option with six octets of data
	padding := []byte{0, dns.EDNS0PADDING, 0, 6, 0, 0, 0, 0, 0, 0}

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
	// returned. If this occurs, the response MUST include an OPT record", and "The minimal
	// response MUST be the DNS header, question section, and an OPT record" (RFC 6891 §7).
	DescribeTable("is the header with the question and the OPT record, without its options, of a message that can't be unpacked",
		func(msg []byte, opcode int) {
			Expect(new(dns.Msg).Unpack(slices.Clone(msg))).ShouldNot(Succeed())

			handed := handedOn(msg, opcode)
			Expect(handed.Question).Should(Equal(questions(opcode)))
			Expect(handed.Extra).Should(HaveLen(1))
			Expect(handed.IsEdns0()).ShouldNot(BeNil())
			Expect(handed.IsEdns0().UDPSize()).Should(Equal(uint16(1232)))
			Expect(handed.IsEdns0().Do()).Should(BeTrue())
			Expect(handed.IsEdns0().Option).Should(BeEmpty())
		},
		Entry("an ECS option of a family that is none",
			with(dns.OpcodeQuery, 0, 1, opt(8, 0, dns.EDNS0SUBNET, 0, 4, 0, 7, 0, 0)), dns.OpcodeQuery),
		Entry("an ECS option with a prefix that is longer than an address",
			with(dns.OpcodeQuery, 0, 1, opt(11, 0, dns.EDNS0SUBNET, 0, 7, 0, 1, 99, 0, 192, 0, 2)), dns.OpcodeQuery),
		Entry("an option that announces more data than the record has",
			with(dns.OpcodeQuery, 0, 1, opt(4, 0, dns.EDNS0COOKIE, 0, 255)), dns.OpcodeQuery),
		Entry("a record that announces more data than the message has",
			with(dns.OpcodeQuery, 0, 1, opt(100)), dns.OpcodeQuery),
		Entry("after a record that unpacks",
			with(dns.OpcodeQuery, 0, 2, address, opt(100)), dns.OpcodeQuery),
		Entry("before a record that can't be unpacked",
			with(dns.OpcodeQuery, 0, 2, opt(0), overrun), dns.OpcodeQuery),
		Entry("under another opcode",
			with(dns.OpcodeUpdate, 0, 1, opt(100)), dns.OpcodeUpdate),
		Entry("a Padding option after an option that announces more data than the record has, which can't be read",
			with(dns.OpcodeQuery, 0, 1, opt(14, slices.Concat([]byte{0, dns.EDNS0COOKIE, 0, 255}, padding)...)),
			dns.OpcodeQuery),
		Entry("a Padding option that announces more data than the record has, which is none",
			with(dns.OpcodeQuery, 0, 1, opt(4, 0, dns.EDNS0PADDING, 0, 255)), dns.OpcodeQuery),
	)

	// versioned returns the OPT record above in the EDNS version given
	versioned := func(version, length byte, data ...byte) []byte {
		record := opt(length, data...)
		record[6] = version

		return record
	}

	// an ECS option of a family that is none, which the DNS library does not unpack
	noFamily := []byte{0, dns.EDNS0SUBNET, 0, 4, 0, 7, 0, 0}

	// "If a responder does not implement the VERSION level of the request, then it MUST respond
	// with RCODE=BADVERS" (RFC 6891 §6.1.3), which the chain does for a query with one question
	// and one OPT record at the root. So the question goes on once.
	DescribeTable("is the header with the question, once, and the OPT record of a query in an EDNS version above 0",
		func(msg []byte, version uint8) {
			handed := handedOn(msg, dns.OpcodeQuery)
			Expect(handed.Question).Should(Equal([]dns.Question{asked}))
			Expect(handed.Extra).Should(HaveLen(1))
			Expect(handed.IsEdns0().Hdr.Name).Should(Equal("."))
			Expect(handed.IsEdns0().Version()).Should(Equal(version))
			Expect(handed.IsEdns0().Do()).Should(BeTrue())
			Expect(handed.IsEdns0().Option).Should(BeEmpty())
		},
		Entry("an ECS option of a family that is none",
			with(dns.OpcodeQuery, 0, 1, versioned(1, 8, noFamily...)), uint8(1)),
		Entry("a record that announces more data than the message has",
			with(dns.OpcodeQuery, 0, 1, versioned(1, 100)), uint8(1)),
		Entry("before a record that the header announces and the message does not have",
			with(dns.OpcodeQuery, 0, 3, versioned(1, 0)), uint8(1)),
		Entry("a record that ends inside the length of its data, behind a record that unpacks",
			with(dns.OpcodeQuery, 0, 2, address, versioned(1, 0)[:10]), uint8(1)),
		Entry("the version 255",
			with(dns.OpcodeQuery, 0, 1, versioned(255, 8, noFamily...)), uint8(255)),
	)

	// What the chain refuses before it looks at the version goes on as it is too, so that a
	// message gets the same refusal whether it can be read or not.
	It("is the header with the question, once, and the OPT record under its name where that is not the root", func() {
		msg := with(dns.OpcodeQuery, 0, 1, append([]byte{1, 'x'}, versioned(1, 8, noFamily...)...))

		handed := handedOn(msg, dns.OpcodeQuery)
		Expect(handed.Question).Should(Equal([]dns.Question{asked}))
		Expect(handed.Extra).Should(HaveLen(1))
		Expect(handed.IsEdns0().Hdr.Name).Should(Equal("x."))
		Expect(handed.IsEdns0().Version()).Should(Equal(uint8(1)))
	})

	It("is the header with the question, once, and every OPT record that can be found", func() {
		msg := with(dns.OpcodeQuery, 0, 2, opt(8, noFamily...), versioned(1, 0))

		handed := handedOn(msg, dns.OpcodeQuery)
		Expect(handed.Question).Should(Equal([]dns.Question{asked}))
		Expect(handed.Extra).Should(HaveLen(2))
		Expect(handed.Extra[0].(*dns.OPT).Version()).Should(BeZero())
		Expect(handed.Extra[1].(*dns.OPT).Version()).Should(Equal(uint8(1)))
	})

	// expectPadding expects opt, an OPT record that is handed on, to have the Padding option
	// alone, without data
	expectPadding := func(opt *dns.OPT) {
		GinkgoHelper()

		Expect(opt.Option).Should(HaveLen(1))
		Expect(opt.Option[0].Option()).Should(BeEquivalentTo(dns.EDNS0PADDING))
		Expect(opt.Option[0].(*dns.EDNS0_PADDING).Padding).Should(BeEmpty())
	}

	// "Responders MUST pad DNS responses when the respective DNS query included the 'Padding'
	// option" (RFC 7830 §4). The refusal is padded when what is handed on has the option.
	DescribeTable("is the header with the question and the OPT record with its Padding option, without the data of it",
		func(msg []byte, want []dns.Question, version uint8) {
			handed := handedOn(msg, dns.OpcodeQuery)
			Expect(handed.Question).Should(Equal(want))
			Expect(handed.Extra).Should(HaveLen(1))
			Expect(handed.IsEdns0().UDPSize()).Should(Equal(uint16(1232)))
			Expect(handed.IsEdns0().Do()).Should(BeTrue())
			Expect(handed.IsEdns0().Version()).Should(Equal(version))
			expectPadding(handed.IsEdns0())
		},
		Entry("before an option that can't be unpacked",
			with(dns.OpcodeQuery, 0, 1, opt(18, slices.Concat(padding, noFamily)...)), questions(dns.OpcodeQuery), uint8(0)),
		Entry("after an option that can't be unpacked",
			with(dns.OpcodeQuery, 0, 1, opt(18, slices.Concat(noFamily, padding)...)), questions(dns.OpcodeQuery), uint8(0)),
		Entry("before an option that announces more data than the record has",
			with(dns.OpcodeQuery, 0, 1, opt(14, slices.Concat(padding, []byte{0, dns.EDNS0COOKIE, 0, 255})...)),
			questions(dns.OpcodeQuery), uint8(0)),
		Entry("in a record that announces more data than the message has",
			with(dns.OpcodeQuery, 0, 1, opt(100, padding...)), questions(dns.OpcodeQuery), uint8(0)),
		Entry("in a message that ends before a record that it announces after its OPT record",
			with(dns.OpcodeQuery, 0, 3, opt(10, padding...)), questions(dns.OpcodeQuery), uint8(0)),
		Entry("in an EDNS version above 0, with the question once",
			with(dns.OpcodeQuery, 0, 1, versioned(1, 18, slices.Concat(padding, noFamily)...)),
			[]dns.Question{asked}, uint8(1)),
	)

	// The server reads the last OPT record of a message, as the DNS library returns it: the
	// Padding option of that one counts, in a query that can be read and in one that cannot.
	It("is every OPT record with its Padding option, of which the server reads the last", func() {
		first := handedOn(with(dns.OpcodeQuery, 0, 2, opt(10, padding...), small(8, noFamily...)), dns.OpcodeQuery)
		Expect(first.Extra).Should(HaveLen(2))
		expectPadding(first.Extra[0].(*dns.OPT))
		Expect(first.IsEdns0().Option).Should(BeEmpty())
		Expect(first.IsEdns0().UDPSize()).Should(Equal(uint16(512)))
		Expect(first.IsEdns0().Do()).Should(BeFalse())

		last := handedOn(with(dns.OpcodeQuery, 0, 2, small(8, noFamily...), opt(10, padding...)), dns.OpcodeQuery)
		Expect(last.Extra).Should(HaveLen(2))
		Expect(last.Extra[0].(*dns.OPT).Option).Should(BeEmpty())
		expectPadding(last.IsEdns0())
		Expect(last.IsEdns0().UDPSize()).Should(Equal(uint16(1232)))
		Expect(last.IsEdns0().Do()).Should(BeTrue())
	})

	It("is the header with every question that the DNS library reads, whatever the version of the OPT record", func() {
		msg := slices.Concat(whole(dns.OpcodeQuery), []byte(question), versioned(1, 8, noFamily...))
		msg[countsOffset+1], msg[dnsHeaderLength-1] = 2, 1

		handed := handedOn(msg, dns.OpcodeQuery)
		Expect(handed.Question).Should(Equal([]dns.Question{asked, asked}))
		Expect(handed.Extra).Should(HaveLen(1))
		Expect(handed.IsEdns0().Version()).Should(Equal(uint8(1)))
	})

	It("is the header with the OPT record alone of a message that has no question", func() {
		msg := append([]byte{0x12, 0x34, recursionDesired, 0, 0, 0, 0, 0, 0, 0, 0, 1}, opt(100)...)

		handed := handedOn(msg, dns.OpcodeQuery)
		Expect(handed.Question).Should(BeEmpty())
		Expect(handed.Extra).Should(HaveLen(1))
		Expect(handed.IsEdns0().UDPSize()).Should(Equal(uint16(1232)))
		Expect(handed.IsEdns0().Do()).Should(BeTrue())
	})

	It("is the header with the question and the OPT record of a message that ends before a record that it announces after it", func() {
		handed := handedOn(with(dns.OpcodeQuery, 0, 3, opt(0)), dns.OpcodeQuery)
		Expect(handed.Question).Should(Equal(questions(dns.OpcodeQuery)))
		Expect(handed.Extra).Should(HaveLen(1))
		Expect(handed.IsEdns0().UDPSize()).Should(Equal(uint16(1232)))
		Expect(handed.IsEdns0().Do()).Should(BeTrue())
	})

	// a query with an additional record of the type OPT whose name points to itself
	selfNamed := with(dns.OpcodeQuery, 0, 1)
	selfNamed = append(selfNamed, 0xC0, byte(len(selfNamed)))
	selfNamed = append(selfNamed, opt(100)[1:]...)

	// The refusal then has the question and no OPT record, as the DNS library's had.
	DescribeTable("is the header with the question, without an OPT record, when none can be found",
		func(msg []byte) {
			handed := handedOn(msg, dns.OpcodeQuery)
			Expect(handed.Question).Should(Equal(questions(dns.OpcodeQuery)))
			Expect(handed.Extra).Should(BeEmpty())
		},
		Entry("after a record that can't be unpacked", with(dns.OpcodeQuery, 0, 2, overrun, opt(0))),
		Entry("in an answer record of the type OPT", with(dns.OpcodeQuery, 1, 0, opt(100))),
		Entry("at a name that can't be unpacked, one that points to itself", selfNamed),
	)

	// The refusal has the question and, with an OPT record, a whole one. Over UDP it is not to be
	// longer than the message, so the OPT record does not go on where the message has no room.
	DescribeTable("is the header with the question, without the OPT record, when the refusal with one would be longer than the message",
		func(msg []byte) {
			handed := handedOn(msg, dns.OpcodeQuery)
			Expect(handed.Question).Should(Equal(questions(dns.OpcodeQuery)))
			Expect(handed.Extra).Should(BeEmpty())
		},
		Entry("an OPT record that ends after its type", with(dns.OpcodeQuery, 0, 1, opt(0)[:3])),
		Entry("an OPT record that ends inside the length of its data", with(dns.OpcodeQuery, 0, 1, opt(0)[:10])),
	)

	It("is the header with the question, without the OPT record, when the name of the question is a pointer into that record", func() {
		// the question shares the octets of the OPT record, so the message is shorter than both
		msg := slices.Concat([]byte{0x12, 0x34, recursionDesired, 0, 0, 1, 0, 0, 0, 0, 0, 3},
			[]byte{0xC0, dnsHeaderLength + 6 + 3, 0, byte(dns.TypeA), 0, dns.ClassINET},
			[]byte{0, 0, byte(dns.TypeOPT), 3, 'a', 'b', 'c', 0, 0, 0, 0})

		shared := dns.Question{Name: "abc.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

		handed := handedOn(msg, dns.OpcodeQuery)
		Expect(handed.Question).Should(Equal([]dns.Question{shared, shared}))
		Expect(handed.Extra).Should(BeEmpty())
	})

	It("is the header alone when the refusal with the question would be longer than the message", func() {
		// the name is a label of five octets and a pointer into it, where they read as two labels:
		// eight octets in the message, eleven as the DNS library unpacks it
		msg := slices.Concat([]byte{0x12, 0x34, recursionDesired, 0, 0, 1, 0, 0, 0, 0, 0, 1},
			[]byte{5, 1, 'x', 1, 'y', 0, 0xC0, dnsHeaderLength + 1, 0, byte(dns.TypeA), 0, dns.ClassINET})

		unpacked := new(dns.Msg)
		Expect(unpacked.Unpack(slices.Clone(msg))).Should(Succeed())
		Expect(unpacked.Question).Should(HaveLen(1))
		Expect(unpacked.Len()).Should(BeNumerically(">", len(msg)))

		expectHeaderAlone(msg, dns.OpcodeQuery)
	})

	It("is the header with the questions that the DNS library reads where the header announces two and the message has one", func() {
		// the library reads the first octets of the OPT record as the second question
		msg := with(dns.OpcodeQuery, 0, 1, opt(0))
		msg[countsOffset+1] = 2

		handed := handedOn(msg, dns.OpcodeQuery)
		Expect(handed.Question).Should(Equal([]dns.Question{asked, {Name: ".", Qtype: dns.TypeOPT, Qclass: 1232}}))
		Expect(handed.Extra).Should(BeEmpty())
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
})
