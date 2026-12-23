package dnssec

import (
	"encoding/binary"

	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("What the validator signals in a client's query", func() {
	var sut *Validator

	BeforeEach(func(specCtx SpecContext) {
		trustStore, err := NewTrustAnchorStore(nil)
		Expect(err).Should(Succeed())

		logger, _ := log.NewMockEntry()

		sut = NewValidator(specCtx, trustStore, logger, &mockResolver{}, 1, 10, 150, 30, 3600)
	})

	keyTagList := func(tags ...uint16) dns.EDNS0 {
		list := &dns.EDNS0_LOCAL{Code: util.Edns0KeyTag}
		for _, tag := range tags {
			list.Data = binary.BigEndian.AppendUint16(list.Data, tag)
		}

		return list
	}

	queryWith := func(name string, qtype uint16, options ...dns.EDNS0) *dns.Msg {
		query := new(dns.Msg).SetQuestion(name, qtype)
		query.SetEdns0(4096, true)
		query.IsEdns0().Option = options

		return query
	}

	// RFC 6975 section 4.2.1: a resolver that validates sends a client's DAU, DHU and N3U
	// options on with the union of the client's list and its own
	It("adds what the validator supports to each list of a client's query, and leaves other options", func() {
		subnet := new(dns.EDNS0_SUBNET)
		query := queryWith("example.com.", dns.TypeA,
			&dns.EDNS0_DAU{Code: dns.EDNS0DAU, AlgCode: []uint8{dns.RSASHA256, dns.ED448}},
			subnet,
			&dns.EDNS0_DHU{Code: dns.EDNS0DHU, AlgCode: []uint8{dns.SHA256}},
			&dns.EDNS0_N3U{Code: dns.EDNS0N3U},
		)

		sut.AddSignals(query)

		Expect(query.IsEdns0().Option).Should(Equal([]dns.EDNS0{
			&dns.EDNS0_DAU{Code: dns.EDNS0DAU, AlgCode: []uint8{
				dns.RSASHA256, dns.ED448,
				dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519,
			}},
			subnet,
			&dns.EDNS0_DHU{Code: dns.EDNS0DHU, AlgCode: []uint8{dns.SHA256, dns.SHA1, dns.SHA384}},
			&dns.EDNS0_N3U{Code: dns.EDNS0N3U, AlgCode: []uint8{nsec3SHA1}},
		}))
	})

	It("leaves a query without an OPT record as it is", func() {
		query := new(dns.Msg).SetQuestion(".", dns.TypeDNSKEY)

		sut.AddSignals(query)

		Expect(query.Extra).Should(BeEmpty())
	})

	// RFC 8145 section 4.2.2.1: a validating resolver that gets a query with another key tag
	// list than its own sends both on, each in an option of its own
	DescribeTable("the key tag list of a client's query",
		func(name string, qtype uint16, sent, expected []dns.EDNS0) {
			query := queryWith(name, qtype, sent...)

			sut.AddSignals(query)

			Expect(query.IsEdns0().Option).Should(Equal(expected))
		},
		Entry("another list than that of the root's trust anchors: both go on",
			".", dns.TypeDNSKEY,
			[]dns.EDNS0{keyTagList(ksk2017Tag, 12345)},
			[]dns.EDNS0{keyTagList(ksk2017Tag, 12345), keyTagList(ksk2017Tag, ksk2024Tag)}),
		Entry("the validator's own list in another order: one list goes on",
			".", dns.TypeDNSKEY,
			[]dns.EDNS0{keyTagList(ksk2024Tag, ksk2017Tag)},
			[]dns.EDNS0{keyTagList(ksk2024Tag, ksk2017Tag)}),
		Entry("two lists, the second one the validator's own: no third goes on",
			".", dns.TypeDNSKEY,
			[]dns.EDNS0{keyTagList(12345), keyTagList(ksk2017Tag, ksk2024Tag)},
			[]dns.EDNS0{keyTagList(12345), keyTagList(ksk2017Tag, ksk2024Tag)}),
		Entry("a zone without a trust anchor: the client's list alone",
			"example.com.", dns.TypeDNSKEY,
			[]dns.EDNS0{keyTagList(12345)},
			[]dns.EDNS0{keyTagList(12345)}),
		Entry("a DNSKEY query without a list: none is added",
			".", dns.TypeDNSKEY,
			[]dns.EDNS0{&dns.EDNS0_LOCAL{Code: 65001, Data: []byte{0x4f, 0x66}}},
			[]dns.EDNS0{&dns.EDNS0_LOCAL{Code: 65001, Data: []byte{0x4f, 0x66}}}),
		Entry("a query of another type: its list is left alone",
			".", dns.TypeNS,
			[]dns.EDNS0{keyTagList(12345)},
			[]dns.EDNS0{keyTagList(12345)}),
	)
})
