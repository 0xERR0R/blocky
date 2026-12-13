package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync/atomic"

	"github.com/0xERR0R/blocky/config"
	"github.com/miekg/dns"
	"github.com/onsi/ginkgo/v2"
	"github.com/quic-go/quic-go"
)

// MockDoQUpstreamServer is a mock DNS-over-QUIC server for testing.
type MockDoQUpstreamServer struct {
	callCount atomic.Int32
	connCount atomic.Int32
	listener  *quic.Listener
	transport *quic.Transport
	udpConn   *net.UDPConn
	answerFn  func(request *dns.Msg) (response *dns.Msg)

	// replyFn returns the message that is sent as it is, if it is set: what answerFn returns
	// is made the reply to the request first (see mockReply)
	replyFn func(request *dns.Msg) *dns.Msg
}

func NewMockDoQUpstreamServer() *MockDoQUpstreamServer {
	srv := &MockDoQUpstreamServer{}
	ginkgo.DeferCleanup(srv.Close)

	return srv
}

func (t *MockDoQUpstreamServer) WithAnswerRR(answers ...string) *MockDoQUpstreamServer {
	t.answerFn = rrAnswerFn(answers...)

	return t
}

func (t *MockDoQUpstreamServer) WithAnswerError(errorCode int) *MockDoQUpstreamServer {
	t.answerFn = errorAnswerFn(errorCode)

	return t
}

// WithReply makes the server send what fn returns as it is, so that a reply can be one that
// does not fit its query.
func (t *MockDoQUpstreamServer) WithReply(fn func(request *dns.Msg) *dns.Msg) *MockDoQUpstreamServer {
	t.replyFn = fn

	return t
}

func (t *MockDoQUpstreamServer) reply(request *dns.Msg) *dns.Msg {
	if t.replyFn != nil {
		return t.replyFn(request)
	}

	return mockReply(request, t.answerFn(request))
}

func (t *MockDoQUpstreamServer) GetCallCount() int {
	return int(t.callCount.Load())
}

// GetConnCount returns the number of QUIC connections accepted by the server.
func (t *MockDoQUpstreamServer) GetConnCount() int {
	return int(t.connCount.Load())
}

func (t *MockDoQUpstreamServer) Close() {
	if t.listener != nil {
		_ = t.listener.Close()
	}

	if t.transport != nil {
		_ = t.transport.Close()
	}

	if t.udpConn != nil {
		_ = t.udpConn.Close()
	}
}

func generateSelfSignedCert() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	panicOnError("can't generate key", err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{localhostName},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	panicOnError("can't create certificate", err)

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}
}

func (t *MockDoQUpstreamServer) Start() config.Upstream {
	cert := generateSelfSignedCert()

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
	}

	udpAddr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	panicOnError("can't resolve address", err)

	udpConn, err := net.ListenUDP("udp4", udpAddr)
	panicOnError("can't create UDP socket", err)

	t.udpConn = udpConn

	tr := &quic.Transport{Conn: udpConn}
	t.transport = tr

	listener, err := tr.Listen(tlsConfig, &quic.Config{})
	panicOnError("can't create QUIC listener", err)

	t.listener = listener

	go t.serve()

	addr := udpConn.LocalAddr().(*net.UDPAddr) //nolint:forcetypeassert // LocalAddr on a UDP conn is always *net.UDPAddr
	port, err := config.ConvertPort(strconv.Itoa(addr.Port))
	panicOnError("can't convert port", err)

	return config.Upstream{Net: config.NetProtocolQuic, Host: loopbackIPv4Str, Port: port}
}

func (t *MockDoQUpstreamServer) serve() {
	for {
		conn, err := t.listener.Accept(context.Background())
		if err != nil {
			return
		}

		t.connCount.Add(1)

		go t.handleConn(conn)
	}
}

func (t *MockDoQUpstreamServer) handleConn(conn *quic.Conn) {
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}

		go func() {
			defer ginkgo.GinkgoRecover()
			t.handleStream(stream)
		}()
	}
}

func (t *MockDoQUpstreamServer) handleStream(stream *quic.Stream) {
	defer stream.Close()

	data, err := io.ReadAll(stream)
	if err != nil || len(data) < 2 {
		return
	}

	msgLen := binary.BigEndian.Uint16(data[:2])
	if int(msgLen) != len(data)-2 {
		return
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(data[2:]); err != nil {
		return
	}

	// RFC 9250 §4.2: DNS Message ID MUST be 0
	if msg.Id != 0 {
		ginkgo.Fail(fmt.Sprintf("DoQ request must have ID=0, got %d", msg.Id))

		return
	}

	t.callCount.Add(1)

	response := t.reply(msg)

	packed, err := response.Pack()
	panicOnError("can't serialize message", err)

	buf := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(buf, uint16(len(packed))) //nolint:gosec // DNS messages are bounded well below 64 KiB
	copy(buf[2:], packed)

	_, _ = stream.Write(buf)
}
