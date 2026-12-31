package e2e

import (
	"context"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/testcontainers/testcontainers-go"
)

var _ = Describe("DNS transport", func() {
	var blocky, mokka testcontainers.Container

	BeforeEach(func(ctx context.Context) {
		e2eNet := getRandomNetwork(ctx)
		var err error
		mokka, err = createDNSMokkaContainer(ctx, "moka", e2eNet,
			`A udp.example.com/NOERROR("A 1.2.3.4 300")`,
			`A tcp.example.com/NOERROR("A 5.6.7.8 300")`,
			`A blocked.example.com/NOERROR("A 9.9.9.9 300")`,
			`A missing.example.com/NXDOMAIN()`,
		)
		Expect(err).Should(Succeed())

		conf := createTempFile(dedent(`
			upstreams:
			  groups:
			    default: [moka]
			blocking:
			  denylists:
			    ads:
			      - |
			        blocked.example.com
			  clientGroupsBlock:
			    default: [ads]
			`))
		req := buildBlockyContainerRequest(conf)
		req.ExposedPorts = append(req.ExposedPorts, "53/udp")
		blocky, err = startContainerWithNetwork(ctx, req, "blocky", e2eNet)
		Expect(err).Should(Succeed())
	})

	query := func(ctx context.Context, transport, domain string, rcode int) *dns.Msg {
		GinkgoHelper()
		resp, err := doDNSRequestWithTransport(ctx, blocky, util.NewMsgWithQuestion(domain, A), transport)
		Expect(err).Should(Succeed(), "%s query for %s", transport, domain)
		Expect(resp.Rcode).Should(Equal(rcode))
		Expect(resp.Truncated).Should(BeFalse())

		return resp
	}

	It("returns blocked and nonexistent names over UDP", func(ctx context.Context) {
		Expect(query(ctx, "udp", "blocked.example.com.", dns.RcodeSuccess)).
			Should(BeDNSRecord("blocked.example.com.", A, "0.0.0.0"))
		Expect(query(ctx, "udp", "missing.example.com.", dns.RcodeNameError).Answer).Should(BeEmpty())
	})

	It("shares cached answers between UDP and TCP in both directions", func(ctx context.Context) {
		const (
			udpName = "udp.example.com."
			tcpName = "tcp.example.com."
		)

		By("warming a different name over each transport")
		Expect(query(ctx, "udp", udpName, dns.RcodeSuccess)).Should(BeDNSRecord(udpName, A, "1.2.3.4"))
		Expect(query(ctx, "tcp", tcpName, dns.RcodeSuccess)).Should(BeDNSRecord(tcpName, A, "5.6.7.8"))
		Expect(mokka.Terminate(ctx)).Should(Succeed())

		By("querying each name over the other transport while the upstream is offline")
		Expect(query(ctx, "tcp", udpName, dns.RcodeSuccess)).Should(BeDNSRecord(udpName, A, "1.2.3.4"))
		Expect(query(ctx, "udp", tcpName, dns.RcodeSuccess)).Should(BeDNSRecord(tcpName, A, "5.6.7.8"))
	})
})
