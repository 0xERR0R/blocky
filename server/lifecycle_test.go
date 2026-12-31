package server

import (
	"context"
	"maps"
	"net"
	"net/http"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

var _ = Describe("Server lifecycle logs", Label("issue-2425"), func() {
	var (
		ctx    context.Context
		cancel context.CancelFunc
		hook   *test.Hook
	)

	BeforeEach(func() {
		l := log.Log()
		level, hooks := l.GetLevel(), maps.Clone(l.Hooks)
		hook = test.NewLocal(l)
		DeferCleanup(func() {
			l.ReplaceHooks(hooks)
			l.SetLevel(level)
		})

		ctx, cancel = context.WithCancel(context.Background())
		DeferCleanup(cancel)
	})

	messages := func() []string {
		var result []string
		for _, entry := range hook.AllEntries() {
			if entry.Data["prefix"] == "server" {
				result = append(result, entry.Message)
			}
		}

		return result
	}

	startDNS := func(address string) *Server {
		GinkgoHelper()

		cfg := testConfig()
		cfg.Ports.DNS = config.ListenConfig{address}
		listeners, err := createServers(ctx, cfg, nil)
		Expect(err).Should(Succeed())
		for _, listener := range listeners {
			listener.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				_ = w.WriteMsg(new(dns.Msg).SetReply(q))
			})
		}

		srv := &Server{dnsServers: listeners}
		srv.Start(ctx, make(chan error, len(listeners)))
		DeferCleanup(func() { _ = srv.Stop(context.Background()) })

		return srv
	}

	// A reply proves that the corresponding startup callback has returned,
	// even when all listener diagnostics are filtered out.
	awaitReply := func(network, address string) {
		GinkgoHelper()

		client := &dns.Client{Net: network, Timeout: 200 * time.Millisecond}
		q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
		Eventually(func() error {
			_, _, err := client.ExchangeContext(ctx, q, address)

			return err
		}, "3s").Should(Succeed())
	}

	DescribeTable("logs each transition once in order", func(level logrus.Level) {
		log.Log().SetLevel(level)
		address := freeDNSAddress(ctx)
		srv := startDNS(address)
		awaitReply("udp", address)
		awaitReply("tcp", address)
		Expect(log.Log().GetLevel()).To(Equal(level))
		logger().Info("ordinary info")

		Expect(srv.Stop(ctx)).To(Succeed())
		Expect(srv.Stop(ctx)).To(MatchError("server already stopped"))
		Expect(log.Log().GetLevel()).To(Equal(level))

		if level == logrus.InfoLevel {
			got := messages()
			Expect(got).To(HaveLen(5))
			Expect(got[:2]).To(ConsistOf(
				"UDP server is up and running on address "+address,
				"TCP server is up and running on address "+address,
			))
			Expect(got[2:]).To(Equal([]string{"Server started", "ordinary info", "Stopping server"}))
		} else {
			Expect(messages()).To(Equal([]string{"Server started", "Stopping server"}))
		}
	},
		Entry("at Warn", logrus.WarnLevel),
		Entry("at Error", logrus.ErrorLevel),
		Entry("at Info", logrus.InfoLevel),
	)

	It("does not announce readiness when cancelled during a TCP bind retry", func() {
		log.Log().SetLevel(logrus.WarnLevel)
		address := freeDNSAddress(ctx)
		blocker, err := net.Listen("tcp", address)
		Expect(err).To(Succeed())
		DeferCleanup(blocker.Close)

		srv := startDNS(address)
		awaitReply("udp", address)
		Eventually(messages, "3s").Should(ContainElement(HavePrefix("could not bind tcp listener")))
		cancel()
		Expect(srv.Stop(context.Background())).To(Succeed())
		Expect(messages()).NotTo(ContainElement("Server started"))
		Expect(messages()).To(ContainElement("Stopping server"))
	})

	It("announces an HTTP-only launch and logs only the first stop", func() {
		log.Log().SetLevel(logrus.ErrorLevel)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		Expect(err).To(Succeed())
		srv := &Server{servers: map[net.Listener]*httpServer{
			listener: newHTTPServer("http", http.NotFoundHandler(), testConfig()),
		}}
		errCh := make(chan error, 1)
		srv.Start(ctx, errCh)
		Expect(srv.Stop(ctx)).To(Succeed())
		Expect(srv.Stop(ctx)).To(Succeed())
		cancel()
		Eventually(errCh, "3s").Should(Receive(MatchError(http.ErrServerClosed)))
		Expect(messages()).To(Equal([]string{"Server started", "Stopping server"}))
	})
})
