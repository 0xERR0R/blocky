package config

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("EDNS", func() {
	var cfg EDNS

	suiteBeforeEach()

	BeforeEach(func() {
		cfg = EDNS{ForwardOptions: []uint16{20292, 65001}}
	})

	Describe("IsEnabled", func() {
		It("is true when an option is named, and false for the zero value", func() {
			var zero EDNS

			Expect(cfg.IsEnabled()).Should(BeTrue())
			Expect(zero.IsEnabled()).Should(BeFalse())
		})
	})

	Describe("LogConfig", func() {
		It("logs the options", func() {
			cfg.LogConfig(logger)

			Expect(hook.Messages).Should(ContainElement(ContainSubstring("forward options = [20292 65001]")))
		})
	})

	Describe("Forwards", func() {
		It("reports the options that are named, and no other", func() {
			Expect(cfg.Forwards(20292)).Should(BeTrue())
			Expect(cfg.Forwards(65001)).Should(BeTrue())
			Expect(cfg.Forwards(65002)).Should(BeFalse())
		})
	})

	Describe("validate", func() {
		// 16 and 26 are options of drafts, 20292 and 26946 a vendor's, 65001 is one for local use
		DescribeTable("takes the options that have no RFC, and refuses one that has",
			func(code uint16) {
				cfg.ForwardOptions = []uint16{16, 26, 20292, 26946, 65001}
				Expect(cfg.validate()).Should(Succeed())

				cfg.ForwardOptions = append(cfg.ForwardOptions, code)
				Expect(cfg.validate()).Should(MatchError(ContainSubstring("handled as its RFC says")))
			},
			Entry("NSID, which is not transitive (RFC 5001)", uint16(3)),
			Entry("the client subnet, which the ecs settings decide (RFC 7871)", uint16(8)),
			Entry("a DNS Cookie, which is between two hosts (RFC 7873)", uint16(10)),
			Entry("the TCP keepalive timeout of one connection (RFC 7828)", uint16(11)),
			Entry("the padding of one message (RFC 7830)", uint16(12)),
			Entry("extended DNS errors, which pass on already (RFC 8914)", uint16(15)),
		)

		// the IANA registry has both as reserved (RFC 6891), and no option under either
		DescribeTable("refuses a code that is reserved",
			func(code uint16) {
				cfg.ForwardOptions = []uint16{65001, code}
				Expect(cfg.validate()).Should(MatchError(ContainSubstring("is reserved")))
			},
			Entry("0", uint16(0)),
			Entry("65535", uint16(65535)),
		)

		It("refuses a code that is named twice", func() {
			cfg.ForwardOptions = []uint16{65001, 20292, 65001}
			Expect(cfg.validate()).Should(MatchError("edns.forwardOptions contains duplicate option 65001"))
		})
	})
})
