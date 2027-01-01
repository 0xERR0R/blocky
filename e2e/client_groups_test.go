package e2e

import (
	"context"
	"net"

	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/testcontainers/testcontainers-go"
)

func expectClientAnswer(ctx context.Context, blocky testcontainers.Container, client, domain, want string) {
	GinkgoHelper()
	msg := util.NewMsgWithQuestion(domain, A)
	addECSOption(msg, net.ParseIP(client))
	Expect(doDNSRequest(ctx, blocky, msg)).Should(SatisfyAll(
		HaveField("Rcode", Equal(dns.RcodeSuccess)),
		HaveField("Answer", HaveLen(1)),
		BeDNSRecord(domain, A, want),
	), "client %s", client)
}

var _ = Describe("Client-specific blocking", func() {
	const (
		games   = "games.example.com."
		ads     = "ads.example.com."
		blocked = "0.0.0.0"
	)

	var blocky, mokka testcontainers.Container

	BeforeEach(func(ctx context.Context) {
		e2eNet := getRandomNetwork(ctx)
		var err error
		mokka, err = createDNSMokkaContainer(ctx, "moka", e2eNet,
			`A games.example.com/NOERROR("A 1.2.3.4 300")`,
			`A ads.example.com/NOERROR("A 5.6.7.8 300")`,
		)
		Expect(err).Should(Succeed())

		blocky, err = createBlockyContainerFromString(ctx, e2eNet, dedent(`
			upstreams:
			  groups:
			    default: [moka]
			ecs:
			  useAsClient: true
			  ipv4Mask: 32
			clientLookup:
			  clients:
			    kids-tablet: [10.0.0.20]
			    parent-laptop: [10.0.0.30]
			blocking:
			  denylists:
			    games:
			      - |
			        games.example.com
			    ads:
			      - |
			        ads.example.com
			  allowlists:
			    exceptions:
			      - |
			        games.example.com
			  clientGroupsBlock:
			    default: [ads]
			    10.0.0.10: [games]
			    10.0.1.0/24: [games]
			    kids-tablet: [games, ads]
			    parent-*: [games, exceptions]
			`))
		Expect(err).Should(Succeed())
	})

	It("selects exact IP and subnet policies instead of the default", func(ctx context.Context) {
		By("matching an exact IP and an address inside the subnet")
		for _, client := range []string{"10.0.0.10", "10.0.1.42"} {
			expectClientAnswer(ctx, blocky, client, games, blocked)
			expectClientAnswer(ctx, blocky, client, ads, "5.6.7.8")
		}

		By("applying the default to an unmatched address outside the subnet")
		expectClientAnswer(ctx, blocky, "10.0.0.11", games, "1.2.3.4")
		expectClientAnswer(ctx, blocky, "10.0.0.11", ads, blocked)
	})

	It("limits an allowlist exception to clients matching the wildcard name", func(ctx context.Context) {
		By("applying both denylists to the exact client name")
		expectClientAnswer(ctx, blocky, "10.0.0.20", games, blocked)
		expectClientAnswer(ctx, blocky, "10.0.0.20", ads, blocked)

		By("applying the exception and excluding the default ads policy for the parent")
		expectClientAnswer(ctx, blocky, "10.0.0.30", games, "1.2.3.4")
		expectClientAnswer(ctx, blocky, "10.0.0.30", ads, "5.6.7.8")
	})

	It("enforces each client's policy even when the answer is cached", func(ctx context.Context) {
		expectClientAnswer(ctx, blocky, "10.0.0.11", games, "1.2.3.4")
		Expect(mokka.Terminate(ctx)).Should(Succeed())

		expectClientAnswer(ctx, blocky, "10.0.0.10", games, blocked)
		expectClientAnswer(ctx, blocky, "10.0.0.11", games, "1.2.3.4")
	})
})

var _ = Describe("Client-specific upstreams", func() {
	It("keeps cached answers for the same name separate by upstream group", func(ctx context.Context) {
		const (
			domain        = "split.example.com."
			matchedClient = "10.0.0.10"
			defaultClient = "10.0.0.11"
		)

		e2eNet := getRandomNetwork(ctx)
		special, err := createDNSMokkaContainer(ctx, "special", e2eNet,
			`A split.example.com/NOERROR("A 1.1.1.1 300")`)
		Expect(err).Should(Succeed())
		fallback, err := createDNSMokkaContainer(ctx, "fallback", e2eNet,
			`A split.example.com/NOERROR("A 2.2.2.2 300")`)
		Expect(err).Should(Succeed())

		blocky, err := createBlockyContainerFromString(ctx, e2eNet, dedent(`
			upstreams:
			  groups:
			    default: [fallback]
			    10.0.0.10: [special]
			ecs:
			  useAsClient: true
			  ipv4Mask: 32
			`))
		Expect(err).Should(Succeed())

		By("resolving the same question through the matched and default upstreams")
		expectClientAnswer(ctx, blocky, matchedClient, domain, "1.1.1.1")
		expectClientAnswer(ctx, blocky, defaultClient, domain, "2.2.2.2")

		By("serving both answers from cache with neither upstream available")
		Expect(special.Terminate(ctx)).Should(Succeed())
		Expect(fallback.Terminate(ctx)).Should(Succeed())
		expectClientAnswer(ctx, blocky, matchedClient, domain, "1.1.1.1")
		expectClientAnswer(ctx, blocky, defaultClient, domain, "2.2.2.2")

		By("sharing the default group's cached answer with a new client")
		expectClientAnswer(ctx, blocky, "10.0.0.12", domain, "2.2.2.2")
	})
})

var _ = Describe("Client-specific custom DNS", func() {
	It("falls back to global DNS or upstream without merging client mappings", func(ctx context.Context) {
		const (
			printer = "printer.example.com."
			portal  = "portal.example.com."
		)

		e2eNet := getRandomNetwork(ctx)
		mokka, err := createDNSMokkaContainer(ctx, "moka", e2eNet,
			`A portal.example.com/NOERROR("A 1.2.3.4 300")`)
		Expect(err).Should(Succeed())

		blocky, err := createBlockyContainerFromString(ctx, e2eNet, dedent(`
			upstreams:
			  groups:
			    default: [moka]
			ecs:
			  useAsClient: true
			  ipv4Mask: 32
			clientLookup:
			  clients:
			    laptop: [10.0.1.20]
			customDNS:
			  mapping:
			    printer.example.com: 192.168.0.1
			  clientMapping:
			    10.0.1.0/24:
			      printer.example.com: 192.168.1.1
			      portal.example.com: 192.168.1.2
			    laptop:
			      portal.example.com: 192.168.2.2
			    10.0.1.30: {}
			`))
		Expect(err).Should(Succeed())

		By("resolving global and upstream answers for an unmatched client")
		expectClientAnswer(ctx, blocky, "10.0.0.10", printer, "192.168.0.1")
		expectClientAnswer(ctx, blocky, "10.0.0.10", portal, "1.2.3.4")
		Expect(mokka.Terminate(ctx)).Should(Succeed())

		By("overriding both the global mapping and the cached upstream answer for the subnet")
		expectClientAnswer(ctx, blocky, "10.0.1.10", printer, "192.168.1.1")
		expectClientAnswer(ctx, blocky, "10.0.1.10", portal, "192.168.1.2")

		By("selecting the named client's mapping without inheriting the subnet's printer")
		expectClientAnswer(ctx, blocky, "10.0.1.20", portal, "192.168.2.2")
		expectClientAnswer(ctx, blocky, "10.0.1.20", printer, "192.168.0.1")

		By("exempting one IP from the subnet with an empty mapping")
		expectClientAnswer(ctx, blocky, "10.0.1.30", printer, "192.168.0.1")
		expectClientAnswer(ctx, blocky, "10.0.1.30", portal, "1.2.3.4")
	})
})
