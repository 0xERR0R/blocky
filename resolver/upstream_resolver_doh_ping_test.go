package resolver

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/0xERR0R/blocky/config"

	"github.com/miekg/dns"
	. "github.com/onsi/gomega"
)

// silencedConn drops what is written to it once silenced, without an error: a path
// that went away, as after a change of the WAN address.
type silencedConn struct {
	net.Conn

	silenced atomic.Bool
}

func (c *silencedConn) Write(b []byte) (int, error) {
	if c.silenced.Load() {
		return len(b), nil
	}

	return c.Conn.Write(b)
}

// pipeListener accepts the server side of the in-memory connections it dials.
// Unlike sockets, these let synctest advance its clock.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	dialed []*silencedConn
}

func (l *pipeListener) dial(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	l.conns <- server

	conn := &silencedConn{Conn: client}
	l.dialed = append(l.dialed, conn)

	return conn, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })

	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestDoHPing(t *testing.T) {
	// the certificate only: the test server has a socket, which synctest cannot wait for
	tlsServer := httptest.NewTLSServer(nil)
	t.Cleanup(tlsServer.Close)

	// initializes http.DefaultTransport, as its first use does: the client must speak
	// HTTP/2 even when it copies a transport already in use
	http.DefaultClient.CloseIdleConnections()

	for _, tc := range []struct {
		name          string
		silence       bool
		expectedConns int
	}{
		{"keeps a connection that answers", false, 1},
		{"replaces a silent connection", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := NewWithT(t)

				listener := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
				server := &http.Server{
					TLSConfig: tlsServer.TLS.Clone(),
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.ProtoMajor != 2 {
							http.Error(w, "expected HTTP/2", http.StatusHTTPVersionNotSupported)

							return
						}

						query, _ := io.ReadAll(r.Body)

						w.Header().Set("Content-Type", dnsContentType)
						_, _ = w.Write(query)
					}),
				}
				server.TLSConfig.NextProtos = []string{"h2"}

				go func() { _ = server.ServeTLS(listener, "", "") }()
				defer server.Close()

				sut, ok := createUpstreamClient(newUpstreamConfig(
					config.Upstream{Net: config.NetProtocolHttps, Host: "example.com", Port: 443, Path: "/dns-query"},
					defaultUpstreamsConfig,
				)).(*httpUpstreamClient)
				g.Expect(ok).Should(BeTrue())
				defer sut.Close()

				transport, ok := sut.client.Transport.(*http.Transport)
				g.Expect(ok).Should(BeTrue())

				transport.Proxy = nil
				transport.DialContext = listener.dial
				transport.TLSClientConfig.InsecureSkipVerify = true

				query := func() error {
					ctx, cancel := context.WithTimeout(t.Context(), defaultUpstreamsConfig.Timeout.ToDuration())
					defer cancel()

					_, _, err := sut.callExternal(ctx, new(dns.Msg).SetQuestion("example.com.", dns.TypeA),
						"https://example.com/dns-query", nil)

					return err
				}

				g.Expect(query()).Should(Succeed())
				listener.dialed[0].silenced.Store(tc.silence)

				time.Sleep(dohPingInterval + dohPingTimeout + time.Second)

				g.Expect(query()).Should(Succeed())
				g.Expect(listener.dialed).Should(HaveLen(tc.expectedConns))
			})
		})
	}
}
