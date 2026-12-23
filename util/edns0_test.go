package util

import (
	"net"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	exampleDomain = "example.com"
	testTxt       = "test"
)

var _ = Describe("EDNS0 utils", func() {
	var baseMsg *dns.Msg

	BeforeEach(func() {
		baseMsg = new(dns.Msg)
		txt := new(dns.TXT)
		txt.Hdr.Name = exampleDomain + "."
		txt.Hdr.Rrtype = dns.TypeTXT
		txt.Txt = []string{testTxt}
		baseMsg.Extra = append(baseMsg.Extra, txt)
	})

	Describe("RemoveEdns0Record", func() {
		When("OPT record is present", func() {
			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})

			It("should remove it", func() {
				Expect(RemoveEdns0Record(baseMsg)).Should(BeTrue())

				Expect(baseMsg.IsEdns0()).Should(BeNil())
			})
		})

		When("OPT record is not present", func() {
			It("should do nothing ", func() {
				Expect(RemoveEdns0Record(baseMsg)).Should(BeFalse())
			})
		})

		When("Extra is nil", func() {
			BeforeEach(func() {
				baseMsg.Extra = nil
			})

			It("should do nothing", func() {
				Expect(RemoveEdns0Record(baseMsg)).Should(BeFalse())
			})
		})

		When("message is nil", func() {
			It("should do nothing", func() {
				Expect(RemoveEdns0Record(nil)).Should(BeFalse())
			})
		})
	})

	Describe("GetEdns0Option", func() {
		When("Option is present", func() {
			var eso *dns.EDNS0_SUBNET

			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				eso = new(dns.EDNS0_SUBNET)
				eso.Code = dns.EDNS0SUBNET
				eso.Address = net.ParseIP("192.168.0.0")
				eso.Family = 1
				eso.SourceNetmask = 24
				opt.Option = append(opt.Option, eso)
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})

			It("should return it", func() {
				Expect(GetEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(Equal(eso))
			})
		})

		When("Option is not present", func() {
			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.Option = append(opt.Option, new(dns.EDNS0_EDE))
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})

			It("should return nil", func() {
				Expect(GetEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(BeNil())
			})
		})

		When("Extra is nil", func() {
			BeforeEach(func() {
				baseMsg.Extra = nil
			})

			It("should return nil", func() {
				Expect(GetEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(BeNil())
			})
		})

		When("message is nil", func() {
			It("should return nil", func() {
				Expect(GetEdns0Option[*dns.EDNS0_SUBNET](nil)).Should(BeNil())
			})
		})
	})

	Describe("RemoveEdns0Option", func() {
		When("Option is present", func() {
			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				eso := new(dns.EDNS0_SUBNET)
				eso.Code = dns.EDNS0SUBNET
				opt.Option = append(opt.Option, eso)
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})

			It("should remove it", func() {
				Expect(RemoveEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(BeTrue())

				Expect(baseMsg).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
			})
		})

		When("Option is present more than once", func() {
			It("should remove every one of them, and no other option", func() {
				baseMsg.SetEdns0(1232, false)
				baseMsg.IsEdns0().Option = []dns.EDNS0{
					&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1},
					new(dns.EDNS0_EDE),
					&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 2},
				}

				Expect(RemoveEdns0OptionKeepRecord[*dns.EDNS0_SUBNET](baseMsg)).Should(BeTrue())

				Expect(baseMsg).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
				Expect(baseMsg.IsEdns0().Option).Should(HaveLen(1))
			})
		})

		When("Option is not present", func() {
			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.Option = append(opt.Option, new(dns.EDNS0_EDE))
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})
			It("should return false", func() {
				Expect(RemoveEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(BeFalse())
			})
		})

		When("Extra is nil", func() {
			BeforeEach(func() {
				baseMsg.Extra = nil
			})

			It("should return false", func() {
				Expect(RemoveEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(BeFalse())
			})
		})

		When("message is nil", func() {
			It("should return false", func() {
				Expect(RemoveEdns0Option[*dns.EDNS0_SUBNET](nil)).Should(BeFalse())
			})
		})
	})

	Describe("RemoveEdns0OptionKeepRecord", func() {
		When("the removed option is the only one in the OPT record", func() {
			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.SetUDPSize(1232)
				opt.SetDo(true)
				opt.Option = append(opt.Option, new(dns.EDNS0_COOKIE))
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})

			It("should keep the OPT record with its UDP size and DO bit", func() {
				Expect(RemoveEdns0OptionKeepRecord[*dns.EDNS0_COOKIE](baseMsg)).Should(BeTrue())

				Expect(baseMsg).ShouldNot(HaveEdnsOption(dns.EDNS0COOKIE))

				opt := baseMsg.IsEdns0()
				Expect(opt).ShouldNot(BeNil())
				Expect(opt.UDPSize()).Should(BeNumerically("==", 1232))
				Expect(opt.Do()).Should(BeTrue())
			})
		})

		When("other options are present", func() {
			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.Option = append(opt.Option, new(dns.EDNS0_COOKIE), new(dns.EDNS0_SUBNET))
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})

			It("should remove only the given option", func() {
				Expect(RemoveEdns0OptionKeepRecord[*dns.EDNS0_COOKIE](baseMsg)).Should(BeTrue())

				Expect(baseMsg).ShouldNot(HaveEdnsOption(dns.EDNS0COOKIE))
				Expect(baseMsg).Should(HaveEdnsOption(dns.EDNS0SUBNET))
			})
		})

		When("Option is not present", func() {
			BeforeEach(func() {
				opt := new(dns.OPT)
				opt.Hdr.Name = "."
				opt.Hdr.Rrtype = dns.TypeOPT
				opt.Option = append(opt.Option, new(dns.EDNS0_EDE))
				baseMsg.Extra = append(baseMsg.Extra, opt)
			})

			It("should return false and keep the OPT record", func() {
				Expect(RemoveEdns0OptionKeepRecord[*dns.EDNS0_COOKIE](baseMsg)).Should(BeFalse())

				Expect(baseMsg.IsEdns0()).ShouldNot(BeNil())
			})
		})

		When("Extra is nil", func() {
			BeforeEach(func() {
				baseMsg.Extra = nil
			})

			It("should return false", func() {
				Expect(RemoveEdns0OptionKeepRecord[*dns.EDNS0_COOKIE](baseMsg)).Should(BeFalse())
			})
		})

		When("message is nil", func() {
			It("should return false", func() {
				Expect(RemoveEdns0OptionKeepRecord[*dns.EDNS0_COOKIE](nil)).Should(BeFalse())
			})
		})
	})

	Describe("KeepEdns0Options", func() {
		// option returns an option with the given code
		option := func(code uint16) dns.EDNS0 {
			return &dns.EDNS0_LOCAL{Code: code, Data: []byte{1}}
		}

		It("removes every option that is not to be kept, and keeps the record with the others", func() {
			subnet, local := new(dns.EDNS0_SUBNET), option(dns.EDNS0LOCALSTART)

			baseMsg.SetEdns0(1232, true)
			baseMsg.IsEdns0().Option = []dns.EDNS0{
				new(dns.EDNS0_COOKIE), subnet, new(dns.EDNS0_TCP_KEEPALIVE), local, new(dns.EDNS0_PADDING),
			}

			KeepEdns0Options(baseMsg, func(code uint16) bool {
				return code == dns.EDNS0SUBNET || code == dns.EDNS0LOCALSTART
			})

			opt := baseMsg.IsEdns0()
			Expect(opt).ShouldNot(BeNil())
			Expect(opt.Option).Should(Equal([]dns.EDNS0{subnet, local}))
			Expect(opt.UDPSize()).Should(BeNumerically("==", 1232))
			Expect(opt.Do()).Should(BeTrue())
		})

		It("keeps the record when none of its options is kept", func() {
			baseMsg.SetEdns0(1232, false)
			baseMsg.IsEdns0().Option = []dns.EDNS0{new(dns.EDNS0_PADDING)}

			KeepEdns0Options(baseMsg, func(uint16) bool { return false })

			Expect(baseMsg.IsEdns0()).ShouldNot(BeNil())
			Expect(baseMsg.IsEdns0().Option).Should(BeEmpty())
		})

		It("leaves a message without an OPT record, and no message, as they are", func() {
			msg := new(dns.Msg)

			KeepEdns0Options(msg, func(uint16) bool { return false })
			Expect(msg.Extra).Should(BeEmpty())

			Expect(func() { KeepEdns0Options(nil, func(uint16) bool { return false }) }).ShouldNot(Panic())
		})
	})

	// The options of the IANA registry "DNS EDNS0 Option Codes (OPT)": which of them an RFC
	// speaks of, and which of those go further than the host that a message is sent to.
	DescribeTable("what the RFC of an EDNS0 option says of sending it on",
		func(code uint16, hasRFC, withQuery, withDNSKEYQuery, withReply bool) {
			Expect(HasEdns0OptionRFC(code)).Should(Equal(hasRFC))
			Expect(ForwardsEdns0QueryOption(code, dns.TypeA)).Should(Equal(withQuery))
			Expect(ForwardsEdns0QueryOption(code, dns.TypeDNSKEY)).Should(Equal(withDNSKEYQuery))
			Expect(ForwardsEdns0ReplyOption(code)).Should(Equal(withReply))
		},
		Entry("LLQ, 1 (RFC 8764)", uint16(1), true, false, false, false),
		Entry("Update Lease, 2 (RFC 9664)", uint16(2), true, false, false, false),
		Entry("NSID, 3 (RFC 5001)", uint16(3), true, false, false, false),
		Entry("the reserved 4", uint16(4), false, false, false, false),
		Entry("DAU, 5 (RFC 6975)", uint16(5), true, true, true, false),
		Entry("DHU, 6 (RFC 6975)", uint16(6), true, true, true, false),
		Entry("N3U, 7 (RFC 6975)", uint16(7), true, true, true, false),
		Entry("edns-client-subnet, 8 (RFC 7871), which the ecs settings decide", uint16(8), true, false, false, false),
		Entry("EXPIRE, 9 (RFC 7314)", uint16(9), true, false, false, false),
		Entry("COOKIE, 10 (RFC 7873)", uint16(10), true, false, false, false),
		Entry("edns-tcp-keepalive, 11 (RFC 7828)", uint16(11), true, false, false, false),
		Entry("Padding, 12 (RFC 7830)", uint16(12), true, false, false, false),
		Entry("CHAIN, 13 (RFC 7901)", uint16(13), true, false, false, false),
		Entry("edns-key-tag, 14 (RFC 8145)", uint16(14), true, false, true, false),
		Entry("Extended DNS Error, 15 (RFC 8914)", uint16(15), true, false, false, true),
		Entry("EDNS-Client-Tag, 16 (a draft)", uint16(16), false, false, false, false),
		Entry("EDNS-Server-Tag, 17 (a draft)", uint16(17), false, false, false, false),
		Entry("Report-Channel, 18 (RFC 9567)", uint16(18), true, false, false, false),
		Entry("ZONEVERSION, 19 (RFC 9660)", uint16(19), true, false, false, false),
		Entry("MQTYPE-Query, 20 (RFC 10029)", uint16(20), true, false, false, false),
		Entry("MQTYPE-Response, 21 (RFC 10029)", uint16(21), true, false, false, false),
		Entry("FILTERING-CONTACT, 23 (a draft)", uint16(23), false, false, false, false),
		Entry("Structured DNS Error, 26 (a draft)", uint16(26), false, false, false, false),
		Entry("an unassigned code, 27", uint16(27), false, false, false, false),
		Entry("Umbrella Ident, 20292 (a vendor's)", uint16(20292), false, false, false, false),
		Entry("DeviceID, 26946 (a vendor's)", uint16(26946), false, false, false, false),
		Entry("an option for local use, 65001", uint16(65001), false, false, false, false),
	)

	Describe("PadEdns0", func() {
		// message returns a message with an OPT record that is as long on the wire as given: the
		// header, the OPT record and an option that fills the rest
		message := func(length int) *dns.Msg {
			msg := new(dns.Msg)
			msg.SetEdns0(1232, false)
			msg.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: make([]byte, length-12-11-4)}}

			return msg
		}

		DescribeTable("adds the Padding option to a message",
			func(length, block, limit, padded, options int) {
				msg := message(length)

				PadEdns0(msg, block, limit)

				packed, err := msg.Pack()
				Expect(err).Should(Succeed())
				Expect(packed).Should(HaveLen(padded))
				Expect(msg.IsEdns0().Option).Should(HaveLen(1 + options))
			},
			Entry("up to the next multiple of the block length", 100, 128, 1232, 128, 1),
			Entry("without data when the option alone fills the block", 124, 128, 1232, 128, 1),
			Entry("up to the multiple after the next when the option does not fit before it", 125, 128, 1232, 256, 1),
			Entry("up to the limit when the next multiple is beyond it", 300, 128, 350, 350, 1),
			Entry("not at all when the option does not fit within the limit", 347, 128, 350, 347, 0),
		)

		It("pads with zeros", func() {
			msg := message(100)

			PadEdns0(msg, 128, 1232)

			Expect(msg.IsEdns0().Option[1]).Should(Equal(&dns.EDNS0_PADDING{Padding: make([]byte, 128-100-4)}))
		})

		It("leaves a message without an OPT record as it is", func() {
			msg := new(dns.Msg)

			PadEdns0(msg, 128, 1232)

			Expect(msg.Extra).Should(BeEmpty())
		})
	})

	// RFC 7830 section 4 bounds a padded message by the payload size of the query; RFC 8484
	// section 6 and RFC 9250 section 4.6 have DoH and DoQ ignore that size
	DescribeTable("Edns0PaddingLimit: the length that a padded message may have at most",
		func(payloadSize int, sizeIgnored bool, limit int) {
			query := new(dns.Msg)
			if payloadSize >= 0 {
				query.SetEdns0(uint16(payloadSize), false)
			}

			Expect(Edns0PaddingLimit(query, sizeIgnored)).Should(Equal(limit))
		},
		Entry("is the payload size of the query", 1232, false, 1232),
		// RFC 6891 section 6.2.3: "Values lower than 512 MUST be treated as equal to 512"
		Entry("is 512 octets for a query with a smaller size", 0, false, 512),
		Entry("is 512 octets for a query without an OPT record", -1, false, 512),
		Entry("is the 65535 octets of a message where the transport ignores that size", 1232, true, 65535),
	)

	Describe("AddEdns0Option", func() {
		var first, second *dns.EDNS0_EDE

		BeforeEach(func() {
			first = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeStaleAnswer}
			second = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeForgedAnswer}
		})

		It("should give a message without an OPT record one with the option", func() {
			Expect(AddEdns0Option(baseMsg, first)).Should(BeTrue())

			Expect(baseMsg.IsEdns0().Option).Should(Equal([]dns.EDNS0{first}))
		})

		It("should add the option after one of its code, which stays", func() {
			Expect(AddEdns0Option(baseMsg, first)).Should(BeTrue())
			Expect(AddEdns0Option(baseMsg, second)).Should(BeTrue())

			Expect(baseMsg.IsEdns0().Option).Should(Equal([]dns.EDNS0{first, second}))
		})

		It("should leave a slice that shares the options of the record as it is", func() {
			shared := make([]dns.EDNS0, 1, 2)
			shared[0] = first
			baseMsg.SetEdns0(4096, false)
			baseMsg.IsEdns0().Option = shared

			Expect(AddEdns0Option(baseMsg, second)).Should(BeTrue())

			Expect(shared[:2]).Should(Equal([]dns.EDNS0{first, nil}))
		})

		It("should return false for a nil message and for a nil option", func() {
			Expect(AddEdns0Option(nil, first)).Should(BeFalse())
			Expect(AddEdns0Option(baseMsg, nil)).Should(BeFalse())
			Expect(baseMsg.IsEdns0()).Should(BeNil())
		})
	})

	Describe("SetEdns0Option", func() {
		When("Option is not present", func() {
			var eso *dns.EDNS0_SUBNET

			BeforeEach(func() {
				Expect(baseMsg).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
				Expect(SetEdns0Option(baseMsg, new(dns.EDNS0_EDE))).Should(BeTrue())

				eso = new(dns.EDNS0_SUBNET)
				eso.Code = dns.EDNS0SUBNET
			})

			It("should add the option", func() {
				Expect(SetEdns0Option(baseMsg, eso)).Should(BeTrue())

				Expect(baseMsg).Should(HaveEdnsOption(dns.EDNS0SUBNET))
			})
		})

		When("Option is present", func() {
			var (
				eso  *dns.EDNS0_SUBNET
				eso2 *dns.EDNS0_SUBNET
			)

			BeforeEach(func() {
				eso = new(dns.EDNS0_SUBNET)
				eso.Code = dns.EDNS0SUBNET
				eso.Address = net.ParseIP("1.1.1.1")
				eso.Family = 1
				eso.SourceNetmask = 32

				eso2 = new(dns.EDNS0_SUBNET)
				eso2.Code = dns.EDNS0SUBNET
				eso2.Address = net.ParseIP("2.2.2.2")
				eso2.Family = 1
				eso2.SourceNetmask = 32

				Expect(SetEdns0Option(baseMsg, eso)).Should(BeTrue())
			})

			It("should replace it", func() {
				Expect(GetEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(Equal(eso))
				Expect(SetEdns0Option(baseMsg, eso2)).Should(BeTrue())
				Expect(GetEdns0Option[*dns.EDNS0_SUBNET](baseMsg)).Should(Equal(eso2))
			})
		})

		When("message is nil", func() {
			It("should return false", func() {
				Expect(SetEdns0Option(nil, new(dns.EDNS0_SUBNET))).Should(BeFalse())
			})
		})

		When("option is nil", func() {
			It("should do nothing if option is nil", func() {
				Expect(SetEdns0Option(baseMsg, nil)).Should(BeFalse())
			})
		})
	})

	Describe("HasMultipleOptRecords", func() {
		It("should be true only for more than one OPT record", func() {
			msg := new(dns.Msg)
			Expect(HasMultipleOptRecords(msg)).Should(BeFalse())

			msg.SetEdns0(1232, false)
			msg.Extra = append(msg.Extra, &dns.TXT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT}})
			Expect(HasMultipleOptRecords(msg)).Should(BeFalse())

			msg.Extra = append(msg.Extra, dns.Copy(msg.IsEdns0()))
			Expect(HasMultipleOptRecords(msg)).Should(BeTrue())
		})
	})

	Describe("HasMultipleEdns0Options", func() {
		It("should be true only for more than one option of the type in the OPT record", func() {
			msg := new(dns.Msg)
			Expect(HasMultipleEdns0Options[*dns.EDNS0_SUBNET](msg)).Should(BeFalse())

			msg.SetEdns0(1232, false)
			msg.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0).To4()},
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeOther},
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeFiltered},
			}
			Expect(HasMultipleEdns0Options[*dns.EDNS0_SUBNET](msg)).Should(BeFalse())
			Expect(HasMultipleEdns0Options[*dns.EDNS0_EDE](msg)).Should(BeTrue())

			msg.IsEdns0().Option = append(msg.IsEdns0().Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 2})
			Expect(HasMultipleEdns0Options[*dns.EDNS0_SUBNET](msg)).Should(BeTrue())
		})
	})

	Describe("HasUnsupportedEdns0Version", func() {
		It("should be true only for an OPT record of another version than 0", func() {
			msg := new(dns.Msg)
			Expect(HasUnsupportedEdns0Version(msg)).Should(BeFalse())

			msg.SetEdns0(1232, false)
			Expect(HasUnsupportedEdns0Version(msg)).Should(BeFalse())

			msg.IsEdns0().SetVersion(1)
			Expect(HasUnsupportedEdns0Version(msg)).Should(BeTrue())
		})
	})
})
