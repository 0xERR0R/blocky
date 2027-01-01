package resolver

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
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

	if q, err := readLostConnQuery(stream); err == nil {
		writeLostConnAnswer(stream, q)
	}
}

func readLostConnQuery(stream *quic.Stream) (*dns.Msg, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, err
	}

	b := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(stream, b); err != nil {
		return nil, err
	}

	q := new(dns.Msg)
	if err := q.Unpack(b); err != nil {
		return nil, err
	}

	return q, nil
}

func writeLostConnAnswer(stream *quic.Stream, q *dns.Msg) {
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

			// Serialize forwarding with switchTo: even a completed Read from
			// the old backend must not send a packet after the switch.
			r.mu.Lock()
			if r.back == back && r.client != nil {
				_, _ = r.front.WriteToUDP(buf[:n], r.client)
			}
			r.mu.Unlock()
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

// Packets forwarded before the switch may still be queued at the client.
// Even one late ACK during the query would correctly prevent eviction.
func waitForLostConnSilence(t *testing.T, conn *quic.Conn) {
	t.Helper()

	limit := time.After(2 * time.Second)
	for {
		received := conn.ConnectionStats().PacketsReceived
		select {
		case <-time.After(quicSilentMinWait):
			if conn.ConnectionStats().PacketsReceived == received {
				return
			}
		case <-limit:
			t.Fatal("the old connection kept receiving packets after the backend switch")
		}
	}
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

	c.mu.Lock()
	first := c.conn
	c.mu.Unlock()
	if first == nil || first.Context().Err() != nil {
		t.Fatal("first query did not leave a live connection")
	}

	relay.switchTo(t, startLostConnServer(t, nil))
	waitForLostConnSilence(t, first)

	before := first.ConnectionStats()
	if err := lostConnQuery(c, addr, timeout); !isTimeout(err) {
		t.Fatalf("expected a timeout on the silent connection, got %v", err)
	}

	c.mu.Lock()
	evicted := c.conn == nil
	c.mu.Unlock()
	if !evicted || first.Context().Err() == nil {
		after := first.ConnectionStats()
		t.Fatalf("silent connection not evicted and closed: received %d -> %d packets, RTT %s",
			before.PacketsReceived, after.PacketsReceived, after.SmoothedRTT)
	}

	if err := lostConnQuery(c, addr, timeout); err != nil {
		t.Fatalf("the next query must go to a new connection: %v", err)
	}

	c.mu.Lock()
	next := c.conn
	c.mu.Unlock()
	if next == nil || next == first {
		t.Fatal("the next query did not establish a new connection")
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

const (
	// countingQueryQueue is how many query notifications countingServer buffers.
	countingQueryQueue = 16
	// closeTestWait bounds the waits in TestQUICNoReplayAfterClose.
	closeTestWait = 3 * time.Second
	// closeTestSettle is how long a redial after Close would get to show up.
	closeTestSettle = 200 * time.Millisecond
)

// countingServer is a DoQ server that counts the connections and queries it
// gets. With hold, it keeps every answer back until the test ends.
type countingServer struct {
	conns    atomic.Int32
	queries  atomic.Int32
	gotQuery chan struct{}
}

func startCountingServer(t *testing.T, hold bool) (*countingServer, string) {
	t.Helper()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}

	tr := &quic.Transport{Conn: udpConn}

	ln, err := tr.Listen(&tls.Config{
		Certificates: []tls.Certificate{generateSelfSignedCert()},
		NextProtos:   []string{"doq"},
	}, &quic.Config{MaxIdleTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { ln.Close(); tr.Close(); udpConn.Close() })

	// Registered after the listener's cleanup, so it runs first and lets held
	// answers go before the listener closes.
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	s := &countingServer{gotQuery: make(chan struct{}, countingQueryQueue)}

	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}

			s.conns.Add(1)

			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}

					go s.answer(stream, hold, release)
				}
			}()
		}
	}()

	return s, udpConn.LocalAddr().String()
}

func (s *countingServer) answer(stream *quic.Stream, hold bool, release <-chan struct{}) {
	defer stream.Close()

	q, err := readLostConnQuery(stream)
	if err != nil {
		return
	}

	s.queries.Add(1)

	select {
	case s.gotQuery <- struct{}{}:
	default:
	}

	if hold {
		<-release
	}

	writeLostConnAnswer(stream, q)
}

// Close ends the client on purpose. A query waiting on the connection must
// fail instead of being sent again on a new one, and no query after Close may
// dial a new connection.
func TestQUICNoReplayAfterClose(t *testing.T) {
	srv, addr := startCountingServer(t, true)
	c := newLostConnClient()

	done := make(chan error, 1)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	// The query has no deadline, so nothing but Close can end it while the
	// test runs. t.Context() is cancelled when the test ends.
	go func() {
		_, _, err := c.callExternal(t.Context(), q, addr)
		done <- err
	}()

	select {
	case <-srv.gotQuery:
	case <-time.After(closeTestWait):
		t.Fatal("the server got no query")
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Close must interrupt the query, not leave it to its timeout.
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the query on the closed client can't be answered, but it was")
		}
	case <-time.After(closeTestWait):
		t.Fatal("Close did not interrupt the query")
	}

	if err := lostConnQuery(c, addr, time.Second); err == nil {
		t.Fatal("a query after Close must fail")
	}

	time.Sleep(closeTestSettle)

	if n := srv.conns.Load(); n != 1 {
		t.Errorf("the server got %d connections, want 1: the client dialled again after Close", n)
	}

	if n := srv.queries.Load(); n != 1 {
		t.Errorf("the server got the query %d times, want 1: it was sent again after Close", n)
	}
}

// A query whose caller has already given up says nothing about the
// connection. It must fail without closing the connection, and the next
// query must use the same one.
func TestQUICCancelledQueryKeepsConnection(t *testing.T) {
	srv, addr := startCountingServer(t, false)
	c := newLostConnClient()
	t.Cleanup(func() { _ = c.Close() })

	if err := lostConnQuery(c, addr, 2*time.Second); err != nil {
		t.Fatalf("first query: %v", err)
	}

	c.mu.Lock()
	first := c.conn
	c.mu.Unlock()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	if _, _, err := c.callExternal(ctx, q, addr); !errors.Is(err, context.Canceled) {
		t.Fatalf("a query with a cancelled context must fail with context.Canceled, got: %v", err)
	}

	if err := lostConnQuery(c, addr, 2*time.Second); err != nil {
		t.Fatalf("the query after the cancelled one: %v", err)
	}

	c.mu.Lock()
	same := c.conn == first
	c.mu.Unlock()

	if !same || srv.conns.Load() != 1 {
		t.Fatalf("the cancelled query replaced the connection (%d connections)", srv.conns.Load())
	}
}
