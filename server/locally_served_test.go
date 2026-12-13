package server

import (
	"context"
	"net"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Server answering a locally-served zone", func() {
	// answering returns an upstream that answers every query with an address
	answering := func() config.Upstream {
		return resolver.NewMockUDPUpstreamServer().WithAnswerRR("example.org. 300 IN A 192.0.2.1").Start()
	}

	// soaOwners returns the owners of the SOA records in the authority section of r
	soaOwners := func(r *dns.Msg) []string {
		var owners []string

		for _, rr := range r.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				owners = append(owners, soa.Hdr.Name)
			}
		}

		return owners
	}

	It("answers a name above one that a custom DNS rewrite makes visible with NODATA, and then that name",
		func(ctx context.Context) {
			cfg := testConfig(answering())
			cfg.CustomDNS.Rewrite = map[string]string{"lab.home.arpa": "internal.example"}
			cfg.CustomDNS.Mapping = config.CustomDNSMapping{
				"nas.floor.internal.example": {&dns.A{A: net.ParseIP("192.168.178.5")}},
			}

			send := serveUDP(ctx, cfg)

			parent := send(util.NewMsgWithQuestion("floor.lab.home.arpa.", A))
			Expect(parent.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(parent.Answer).Should(BeEmpty())
			Expect(soaOwners(parent)).Should(Equal([]string{"home.arpa."}))

			child := send(util.NewMsgWithQuestion("nas.floor.lab.home.arpa.", A))
			Expect(child.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(child.Answer).Should(HaveExactElements(BeDNSRecord("nas.floor.lab.home.arpa.", A, "192.168.178.5")))
		})
})
