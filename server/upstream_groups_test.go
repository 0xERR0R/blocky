package server

import (
	"context"
	"net"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/creasty/defaults"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Upstream groups", func() {
	It("answers a client from the cache with what the upstreams of its own group answered", func(ctx context.Context) {
		const name = "example.com."

		answering := func(address string) []config.Upstream {
			return []config.Upstream{resolver.NewMockUDPUpstreamServer().WithAnswerRR(name + " 300 IN A " + address).Start()}
		}

		var cfg config.Config
		Expect(defaults.Set(&cfg)).Should(Succeed())
		cfg.Ports.DNS = nil
		cfg.Upstreams.Groups = config.UpstreamGroups{
			"default":   answering("192.0.2.1"),
			"192.0.2.7": answering("192.0.2.2"),
			"192.0.2.8": answering("192.0.2.3"),
		}

		srv, err := NewServer(ctx, &cfg)
		Expect(err).Should(Succeed())
		DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

		for _, kept := range []model.ResponseType{model.ResponseTypeRESOLVED, model.ResponseTypeCACHED} {
			for client, address := range map[string]string{
				"198.51.100.7": "192.0.2.1", "192.0.2.7": "192.0.2.2", "192.0.2.8": "192.0.2.3",
			} {
				Expect(srv.queryResolver.Resolve(ctx, &model.Request{
					ClientIP: net.ParseIP(client),
					Req:      util.NewMsgWithQuestion(name, A),
					Protocol: model.RequestProtocolUDP,
				})).Should(SatisfyAll(BeDNSRecord(name, A, address), HaveResponseType(kept)), client)
			}
		}
	})
})
