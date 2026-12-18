package resolver

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// lostConnServer is a DoQ server that answers every query. Several of them
// behind a lostConnRelay stand in for the instances behind one address.
func startLostConnServer(t *testing.T, resetKey *quic.StatelessResetKey) *net.UDPAddr {
	t.Helper()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}

	tr := &quic.Transport{Conn: udpConn, StatelessResetKey: resetKey}

	ln, err := tr.Listen(&tls.Config{
		Certificates: []tls.Certificate{generateSelfSignedCert()},
		NextProtos:   []string{"doq"},
	}, &quic.Config{MaxIdleTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { ln.Close(); tr.Close(); udpConn.Close() })

	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}

			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}

					go answerLostConnStream(stream)
				}
			}()
		}
	}()

	return udpConn.LocalAddr().(*net.UDPAddr)
}

func answerLostConnStream(stream *quic.Stream) {
	defer stream.Close()

	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return
	}

	b := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(stream, b); err != nil {
		return
	}

	q := new(dns.Msg)
	if err := q.Unpack(b); err != nil {
		return
	}

	a := new(dns.Msg)
	a.SetReply(q)

	p, err := a.Pack()
	if err != nil {
		return
	}

	out := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(out, uint16(len(p)))
	copy(out[2:], p)
	_, _ = stream.Write(out)
}

// lostConnRelay forwards UDP between one client and the current backend.
// Switching the backend sends the client's packets to a server that doesn't
// know its connection, as happens when the instance holding it restarts or a
// load balancer moves the flow. From the client's view the server went silent.
type lostConnRelay struct {
	front *net.UDPConn

	mu     sync.Mutex
	client *net.UDPAddr
	back   *net.UDPConn
}

func startLostConnRelay(t *testing.T, backend *net.UDPAddr) *lostConnRelay {
	t.Helper()

	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}

	r := &lostConnRelay{front: front}
	t.Cleanup(func() {
		front.Close()
		r.mu.Lock()
		if r.back != nil {
			r.back.Close()
		}
		r.mu.Unlock()
	})

	r.switchTo(t, backend)

	go func() {
		buf := make([]byte, 65535)

		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}

			r.mu.Lock()
			r.client = from
			back := r.back
			r.mu.Unlock()

			_, _ = back.Write(buf[:n])
		}
	}()

	return r
}

func (r *lostConnRelay) switchTo(t *testing.T, backend *net.UDPAddr) {
	t.Helper()

	back, err := net.DialUDP("udp4", nil, backend)
	if err != nil {
		t.Fatal(err)
	}

	r.mu.Lock()
	old := r.back
	r.back = back
	r.mu.Unlock()

	if old != nil {
		old.Close()
	}

	go func() {
		buf := make([]byte, 65535)

		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}

			r.mu.Lock()
			client := r.client
			r.mu.Unlock()

			if client != nil {
				_, _ = r.front.WriteToUDP(buf[:n], client)
			}
		}
	}()
}

func newLostConnClient() *quicUpstreamClient {
	return newQuicUpstreamClient(&tls.Config{InsecureSkipVerify: true}, config.QUICConfig{
		MaxIdleTimeout:  config.Duration(30 * time.Second),
		KeepAlivePeriod: config.Duration(15 * time.Second),
	})
}

func lostConnQuery(c *quicUpstreamClient, addr string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	_, _, err := c.callExternal(ctx, q, addr)

	return err
}

// A server that loses a connection without telling the client, and sends no
// stateless resets, never answers on it again. One attempt times out on it.
// The next one must use a new connection rather than wait for the same until
// quic-go's idle timeout ends it.
func TestQUICReplacesSilentConnection(t *testing.T) {
	const timeout = 500 * time.Millisecond

	relay := startLostConnRelay(t, startLostConnServer(t, nil))
	addr := relay.front.LocalAddr().String()
	c := newLostConnClient()
	t.Cleanup(func() { _ = c.Close() })

	if err := lostConnQuery(c, addr, timeout); err != nil {
		t.Fatalf("first query: %v", err)
	}

	relay.switchTo(t, startLostConnServer(t, nil))

	if err := lostConnQuery(c, addr, timeout); err == nil {
		t.Fatal("the query on the lost connection can't be answered, but it was")
	}

	start := time.Now()
	if err := lostConnQuery(c, addr, timeout); err != nil {
		t.Fatalf("the next query must go to a new connection: %v", err)
	}

	if d := time.Since(start); d >= timeout {
		t.Fatalf("the next query took %s", d)
	}
}

// A server that loses a connection and answers with a stateless reset tells
// the client right away. The query that got the reset must be sent again on a
// new connection instead of failing.
func TestQUICRetriesAfterStatelessReset(t *testing.T) {
	var key quic.StatelessResetKey
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}

	relay := startLostConnRelay(t, startLostConnServer(t, &key))
	addr := relay.front.LocalAddr().String()
	c := newLostConnClient()
	t.Cleanup(func() { _ = c.Close() })

	if err := lostConnQuery(c, addr, 2*time.Second); err != nil {
		t.Fatalf("first query: %v", err)
	}

	// The new instance shares the reset key, like all instances behind an
	// address should.
	relay.switchTo(t, startLostConnServer(t, &key))

	start := time.Now()
	if err := lostConnQuery(c, addr, 2*time.Second); err != nil {
		t.Fatalf("the query must be retried on a new connection: %v", err)
	}

	if d := time.Since(start); d >= time.Second {
		t.Fatalf("the retried query took %s", d)
	}
}

// Replacing a silent connection closes it under the other queries still on it.
// Those that have time left must be sent again on a new connection rather than
// fail.
func TestQUICRetriesQueriesOnReplacedConnection(t *testing.T) {
	const timeout = time.Second

	relay := startLostConnRelay(t, startLostConnServer(t, nil))
	addr := relay.front.LocalAddr().String()
	c := newLostConnClient()
	t.Cleanup(func() { _ = c.Close() })

	if err := lostConnQuery(c, addr, timeout); err != nil {
		t.Fatalf("first query: %v", err)
	}

	relay.switchTo(t, startLostConnServer(t, nil))

	// The first query times out on the lost connection and replaces it. The
	// later ones are still waiting on it at that point.
	first := make(chan error, 1)

	go func() { first <- lostConnQuery(c, addr, timeout) }()

	time.Sleep(timeout / 2)

	var wg sync.WaitGroup

	for range 5 {
		wg.Go(func() {
			if err := lostConnQuery(c, addr, timeout); err != nil {
				t.Errorf("a query on the replaced connection must be retried: %v", err)
			}
		})
	}

	if err := <-first; err == nil {
		t.Error("the query on the lost connection can't be answered, but it was")
	}

	wg.Wait()
}
