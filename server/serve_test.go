package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/util"
	"github.com/creasty/defaults"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// testConfig returns the default configuration of a server with group as its default upstreams
func testConfig(group ...config.Upstream) *config.Config {
	GinkgoHelper()

	var cfg config.Config
	Expect(defaults.Set(&cfg)).Should(Succeed())
	cfg.Upstreams.Groups = map[string][]config.Upstream{"default": group}

	return &cfg
}

// freeDNSAddress returns an address of 127.0.0.1 whose port is free for UDP and for TCP at this
// moment, as a DNS listener needs it. The system is asked for the port: a fixed one in the range
// that outgoing connections get theirs from may be held by a connection of the suite's own, also
// for a minute after that was closed, and binding it fails then.
func freeDNSAddress(ctx context.Context) string {
	GinkgoHelper()

	const attempts = 10

	for range attempts {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		Expect(err).Should(Succeed())

		address := udp.LocalAddr().String()

		tcp, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", address)
		Expect(udp.Close()).Should(Succeed())

		if err == nil {
			Expect(tcp.Close()).Should(Succeed())

			return address
		}
	}

	Fail("no port of 127.0.0.1 is free for both UDP and TCP")

	return ""
}

// serveUDP starts a server with cfg that listens on 127.0.0.1 only, and stops it when the spec
// ends. What it returns sends a query to the UDP listener of the server and returns what comes
// back for it, read as it comes: a client that matches the ID or the question of a reply, as
// that of miekg/dns does, would wait for another one and hide what the server sent.
func serveUDP(ctx context.Context, cfg *config.Config) func(q *dns.Msg) *dns.Msg {
	GinkgoHelper()

	address := freeDNSAddress(ctx)
	cfg.Ports.DNS = config.ListenConfig{address}

	srv, err := NewServer(ctx, cfg)
	Expect(err).Should(Succeed())

	// Start does not wait for the listeners, and Stop must not be called before it has returned
	srv.Start(ctx, make(chan error, 10))
	DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

	send := func(q *dns.Msg) (*dns.Msg, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "udp", address)
		if err != nil {
			return nil, err
		}
		defer conn.Close()

		raw, err := q.Pack()
		if err != nil {
			return nil, err
		}

		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return nil, err
		}

		if _, err := conn.Write(raw); err != nil {
			return nil, err
		}

		out := make([]byte, dns.MaxMsgSize)

		n, err := conn.Read(out)
		if err != nil {
			return nil, err
		}

		r := new(dns.Msg)

		return r, r.Unpack(out[:n])
	}

	// The listener is up once the server answers: with its own reply to the health check name,
	// not with what another socket that holds the port for a moment makes of the query.
	probe := util.NewMsgWithQuestion("healthcheck.blocky.", dns.Type(dns.TypeA))

	Eventually(func(g Gomega) {
		r, err := send(probe)
		g.Expect(err).Should(Succeed())
		g.Expect(r.Id).Should(Equal(probe.Id))
		g.Expect(r.Question).Should(Equal(probe.Question))
		g.Expect(r.Rcode).Should(Equal(dns.RcodeSuccess))
		g.Expect(r.Truncated).Should(BeFalse())
		g.Expect(r.Answer).Should(BeEmpty())
	}, "5s").Should(Succeed())

	return func(q *dns.Msg) *dns.Msg {
		GinkgoHelper()

		r, err := send(q)
		Expect(err).Should(Succeed())

		return r
	}
}

// asker asks a server for a query from an address, without a socket
type asker = func(context.Context, *Server, net.IP, *dns.Msg) *dns.Msg

// overDNS returns what a DNS listener hands a query from the address to, without the socket
func overDNS(_ context.Context, srv *Server, from net.IP, q *dns.Msg) *dns.Msg {
	w := &benchResponseWriter{client: &net.UDPAddr{IP: from, Port: 40000}}
	srv.dnsServers[0].Handler.ServeDNS(w, q)

	return w.response
}

// overDoH returns the reply to a query from the address over DoH, and nil for a response without
// a DNS message
func overDoH(ctx context.Context, srv *Server, from net.IP, q *dns.Msg) *dns.Msg {
	GinkgoHelper()

	raw, err := q.Pack()
	Expect(err).Should(Succeed())

	post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(raw))
	post.Header.Set(contentTypeHeader, dnsContentType)
	post.RemoteAddr = net.JoinHostPort(from.String(), "40000")

	answer := httptest.NewRecorder()
	srv.dohPostRequestHandler(answer, post)

	if answer.Header().Get(contentTypeHeader) != dnsContentType {
		return nil
	}

	r := new(dns.Msg)
	Expect(r.Unpack(answer.Body.Bytes())).Should(Succeed())

	return r
}

// recordingWriter keeps the reply that the server writes to a client of a DNS listener. With a
// connection state it is the writer of a DNS over TLS connection.
type recordingWriter struct {
	reply *dns.Msg
	state *tls.ConnectionState
}

func (w *recordingWriter) WriteMsg(m *dns.Msg) error {
	w.reply = m

	return nil
}

func (w *recordingWriter) ConnectionState() *tls.ConnectionState {
	return w.state
}
