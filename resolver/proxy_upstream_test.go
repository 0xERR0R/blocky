package resolver

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/pires/go-proxyproto"
)

var _ = Describe("PROXY protocol v2 toward upstreams", Label("proxyProtocol"), func() {
	var (
		ctx      context.Context
		cancelFn context.CancelFunc
	)

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)
	})

	Describe("v2 stream header", func() {
		var ln net.Listener

		BeforeEach(func() {
			var err error

			ln, err = net.Listen("tcp", "127.0.0.1:0")
			Expect(err).Should(Succeed())
			DeferCleanup(ln.Close)
		})

		dial := func() net.Conn {
			conn, err := net.Dial("tcp", ln.Addr().String())
			Expect(err).Should(Succeed())
			DeferCleanup(conn.Close)

			return conn
		}

		It("names the client on the dialed connection's family", func() {
			conn := dial()

			h, err := streamHeader(conn, net.IPv4(192, 168, 178, 44), 51000)
			Expect(err).Should(Succeed())
			Expect(h.Version).Should(Equal(byte(2)))
			Expect(h.Command).Should(Equal(proxyproto.PROXY))
			Expect(h.TransportProtocol).Should(Equal(proxyproto.TCPv4))

			src, ok := h.SourceAddr.(*net.TCPAddr)
			Expect(ok).Should(BeTrue())
			// Equal, not DeepEqual-on-representation: a v4 client rides as plain
			// IPv4 (unwrapped from the 16-byte net.IPv4 form) per streamHeader
			Expect(src.IP.Equal(net.IPv4(192, 168, 178, 44))).Should(BeTrue())
			Expect(src.Port).Should(Equal(51000))
		})

		It("falls back to the real connection when there is no client", func() {
			conn := dial()

			h, err := streamHeader(conn, nil, 51000)
			Expect(err).Should(Succeed())
			Expect(h.SourceAddr.String()).Should(Equal(conn.LocalAddr().String()))
			Expect(h.DestinationAddr.String()).Should(Equal(conn.LocalAddr().String()))
		})

		It("names an IPv4 client toward an IPv6 connection, with a v4 destination", func() {
			ln6, err := net.Listen("tcp", "[::1]:0")
			if err != nil {
				Skip(fmt.Sprintf("no IPv6 loopback in this environment: %s", err))
			}
			DeferCleanup(ln6.Close)

			conn, err := net.Dial("tcp", ln6.Addr().String())
			Expect(err).Should(Succeed())
			DeferCleanup(conn.Close)

			h, err := streamHeader(conn, net.IPv4(192, 168, 178, 44), 51000)
			Expect(err).Should(Succeed())
			Expect(h.TransportProtocol).Should(Equal(proxyproto.TCPv4),
				"the header family follows the client, not the dialed socket")

			src, ok := h.SourceAddr.(*net.TCPAddr)
			Expect(ok).Should(BeTrue())
			Expect(src.IP.Equal(net.IPv4(192, 168, 178, 44))).Should(BeTrue())
			Expect(src.Port).Should(Equal(51000))

			dst, ok := h.DestinationAddr.(*net.TCPAddr)
			Expect(ok).Should(BeTrue())
			Expect(dst.IP.To4()).ShouldNot(BeNil(), "BIND requires the destination to share the source's family")
			Expect(dst.IP.Equal(net.IPv4(127, 0, 0, 1))).Should(BeTrue())
			Expect(dst.Port).Should(Equal(conn.LocalAddr().(*net.TCPAddr).Port),
				"BIND refuses a header whose destination port is 0 — the connection dies before any query")
		})

		It("names an IPv6 client toward an IPv4 connection with a ::1 placeholder destination", func() {
			conn := dial()

			h, err := streamHeader(conn, net.ParseIP("fd00::44"), 5342)
			Expect(err).Should(Succeed())
			Expect(h.TransportProtocol).Should(Equal(proxyproto.TCPv6))

			src, ok := h.SourceAddr.(*net.TCPAddr)
			Expect(ok).Should(BeTrue())
			Expect(src.IP.Equal(net.ParseIP("fd00::44"))).Should(BeTrue())
			Expect(src.Port).Should(Equal(5342))

			dst, ok := h.DestinationAddr.(*net.TCPAddr)
			Expect(ok).Should(BeTrue())
			Expect(dst.IP.Equal(net.IPv6loopback)).Should(BeTrue())
			Expect(dst.Port).Should(Equal(conn.LocalAddr().(*net.TCPAddr).Port))

			// what the upstream sees after the wire: the library round-trip
			// accepts the placeholder and names the client
			var buf bytes.Buffer

			n, err := h.WriteTo(&buf)
			Expect(err).Should(Succeed())

			rt, err := proxyproto.Read(bufio.NewReader(bytes.NewReader(buf.Bytes()[:n])))
			Expect(err).Should(Succeed())
			Expect(rt.SourceAddr.String()).Should(Equal("[fd00::44]:5342"))
			Expect(rt.DestinationAddr.String()).Should(
				Equal(fmt.Sprintf("[::1]:%d", conn.LocalAddr().(*net.TCPAddr).Port)))
		})

		It("writes a v4-mapped IPv6 client as plain IPv4", func() {
			conn := dial()

			// a client that arrived over an IPv6 socket and was mapped; port 0
			// means unknown and must ride through as-is
			h, err := streamHeader(conn, net.ParseIP("::ffff:192.168.178.44"), 0)
			Expect(err).Should(Succeed())
			Expect(h.TransportProtocol).Should(Equal(proxyproto.TCPv4))

			src, ok := h.SourceAddr.(*net.TCPAddr)
			Expect(ok).Should(BeTrue())
			Expect(src.IP).Should(HaveLen(net.IPv4len),
				"mapped client must ride as plain IPv4, not ::ffff:... (BIND needs match-mapped-addresses for the mapped form)")
			Expect(src.IP.String()).Should(Equal("192.168.178.44"))
			Expect(src.Port).Should(BeZero())
		})
	})

	Describe("querying an upstream with ?proxyProtocol=v2", func() {
		var mock *proxyAwareUpstreamMock

		BeforeEach(func() {
			mock = startProxyAwareUpstream()
		})

		buildCfg := func(m *proxyAwareUpstreamMock) upstreamConfig {
			up, err := config.ParseUpstream(
				fmt.Sprintf("tcp+udp:127.0.0.1:%d?proxyProtocol=v2", m.port),
			)
			Expect(err).Should(Succeed())

			return newUpstreamConfig(up, config.Upstreams{Timeout: config.Duration(5 * time.Second)})
		}

		queryRequest := func() *model.Request {
			return &model.Request{
				ClientIP:   net.IPv4(192, 168, 178, 44),
				ClientPort: 51000,
				Protocol:   model.RequestProtocolUDP,
				Req:        util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeA)),
			}
		}

		It("refuses a message that does not fit into the frame", func() {
			big := util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeA))
			big.SetEdns0(4096, false)
			// a private EDNS option can push the packed message past the frame
			// without Pack seeing anything wrong with it
			big.IsEdns0().Option = append(big.IsEdns0().Option,
				&dns.EDNS0_LOCAL{Code: 65001, Data: bytes.Repeat([]byte("x"), 65520)})

			packed, err := big.Pack()
			Expect(err).Should(Succeed())
			Expect(len(packed)).Should(BeNumerically(">", dns.MaxMsgSize),
				"the probe message must overflow the 16-bit frame length")

			_, _, err = upstreamProxyHeader{}.exchangeTCP(ctx, big, mock.address(), queryRequest())
			Expect(err).Should(MatchError(ContainSubstring("exceeds the DNS maximum")))
		})

		It("is TCP-only: nothing reaches UDP, and the stream header names the client", func() {
			cfg := buildCfg(mock)
			client := createUpstreamClient(cfg)

			req := queryRequest()
			resp, _, err := client.callExternal(ctx, req.Req, mock.address(), req)
			Expect(err).Should(Succeed())
			Expect(resp.Response).Should(BeTrue())

			// the header the TCP server parsed back with the proxyproto library
			// names the client, not blocky — what split-horizon answers key on
			h := mock.waitForHeader("example.com.")
			Expect(h.Version).Should(Equal(byte(2)))
			Expect(h.SourceAddr.String()).Should(Equal("192.168.178.44:51000"))
			Expect(mock.tcpCalls()).Should(Equal(1))

			// no UDP leg at all: measured on BIND 9.20, PROXY-tagged UDP is
			// silent in every header form, so a datagram could only time out —
			// the exchange above must not have sent one, ever
			Consistently(mock.udpCalls, "250ms", "50ms").Should(BeZero())
		})

		It("strips a PROXY v2 header the upstream echoes back on the reply", func() {
			cfg := buildCfg(mock)
			client := createUpstreamClient(cfg)

			// the reply now arrives as v2 header + DNS frame: reading the
			// first two bytes as the message length would see 0x0d0a, chew
			// through the header as DNS data, and hang until the deadline —
			// the header must be detected and skipped instead
			mock.setEcho(true)

			req := queryRequest()
			resp, _, err := client.callExternal(ctx, req.Req, mock.address(), req)
			Expect(err).Should(Succeed())
			Expect(resp.Response).Should(BeTrue())
			Expect(resp.Rcode).Should(Equal(dns.RcodeSuccess))
			Expect(resp.Question).Should(HaveLen(1))
			Expect(resp.Question[0].Name).Should(Equal("example.com."))
		})

		It("describes blocky's own socket when the query has no client", func() {
			cfg := buildCfg(mock)
			client := createUpstreamClient(cfg)

			req := queryRequest()
			req.ClientIP = nil
			req.ClientPort = 0

			resp, _, err := client.callExternal(ctx, req.Req, mock.address(), req)
			Expect(err).Should(Succeed())
			Expect(resp.Response).Should(BeTrue())

			header := mock.waitForHeader("example.com.")
			Expect(header.SourceAddr.String()).Should(ContainSubstring("127.0.0.1"))
			Expect(header.SourceAddr.String()).NotTo(Equal("192.168.178.44:51000"))
		})

		It("keeps the client identity across conditional forwarding", func() {
			up, err := config.ParseUpstream(
				fmt.Sprintf("tcp+udp:127.0.0.1:%d?proxyProtocol=v2", mock.port),
			)
			Expect(err).Should(Succeed())

			condCfg := config.ConditionalUpstream{
				Mapping: config.ConditionalUpstreamMapping{
					Upstreams: map[string][]config.Upstream{"vtechnet.org": {up}},
				},
			}

			sut, err := NewConditionalUpstreamResolver(ctx, condCfg, defaultUpstreamsConfig, systemResolverBootstrap)
			Expect(err).Should(Succeed())

			req := queryRequest()
			req.Req = util.NewMsgWithQuestion("host.vtechnet.org.", dns.Type(dns.TypeA))

			resp, err := sut.Resolve(ctx, req)
			Expect(err).Should(Succeed())
			Expect(resp.Res.Response).Should(BeTrue())

			// the connection the authoritative server accepted names the client,
			// not blocky — the property split-horizon answers depend on
			header := mock.waitForHeader("host.vtechnet.org.")
			Expect(header.SourceAddr.String()).Should(Equal("192.168.178.44:51000"))
		})
	})
})

// proxyAwareUpstreamMock is a test upstream on one address over both UDP and
// TCP. The TCP server parses the PROXY protocol v2 stream header with the
// proxyproto library and records it by the question of the query that follows
// it. The UDP server only counts datagrams and never answers: it stands in
// for what BIND 9.20 does with PROXY-tagged UDP — silence — and the tests
// assert a proxy-enabled upstream never reaches it in the first place.
type proxyAwareUpstreamMock struct {
	udp  *net.UDPConn
	tcp  net.Listener
	port uint16

	mu   sync.Mutex
	hdrs map[string]*proxyproto.Header // recorded by question name, from the TCP stream
	echo bool                          // when set, the TCP server echoes the v2 header back before each reply
	nUDP int
	nTCP int
}

func startProxyAwareUpstream() *proxyAwareUpstreamMock {
	udpConn, tcpLn, port := listenUDPAndTCP(net.ParseIP("127.0.0.1"))

	m := &proxyAwareUpstreamMock{
		udp:  udpConn,
		tcp:  tcpLn,
		port: uint16(port),
		hdrs: make(map[string]*proxyproto.Header),
	}

	go m.serveUDP()
	go m.serveTCP()
	DeferCleanup(m.close)

	return m
}

func (m *proxyAwareUpstreamMock) address() string {
	return m.udp.LocalAddr().String()
}

func (m *proxyAwareUpstreamMock) udpCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.nUDP
}

func (m *proxyAwareUpstreamMock) tcpCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.nTCP
}

func (m *proxyAwareUpstreamMock) setEcho(on bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.echo = on
}

func (m *proxyAwareUpstreamMock) waitForHeader(question string) *proxyproto.Header {
	var header *proxyproto.Header

	Eventually(func(g Gomega) {
		m.mu.Lock()
		defer m.mu.Unlock()

		h, ok := m.hdrs[question]
		g.Expect(ok).Should(BeTrue(), "no header recorded for "+question)
		header = h
	}, "5s", "50ms").Should(Succeed())

	return header
}

func (m *proxyAwareUpstreamMock) close() {
	_ = m.udp.Close()
	_ = m.tcp.Close()
}

func (m *proxyAwareUpstreamMock) serveUDP() {
	buf := make([]byte, 64*1024)

	for {
		_, _, err := m.udp.ReadFrom(buf)
		if err != nil {
			return
		}

		// counted only: a proxy-enabled upstream must never send one, and a
		// server that inspects PROXY-tagged datagrams drops them unanswered
		m.mu.Lock()
		m.nUDP++
		m.mu.Unlock()
	}
}

func (m *proxyAwareUpstreamMock) serveTCP() {
	for {
		conn, err := m.tcp.Accept()
		if err != nil {
			return
		}

		go m.serveTCPConn(conn)
	}
}

func (m *proxyAwareUpstreamMock) serveTCPConn(conn net.Conn) {
	defer conn.Close()

	// never outlive the suite: a desync here must fail the connection, not hang ginkgo
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	h, err := readV2StreamHeaderForTest(conn)
	if err != nil {
		return
	}

	dc := &dns.Conn{Conn: conn}

	for {
		query, err := dc.ReadMsg()
		if err != nil {
			return
		}

		reply := new(dns.Msg)
		reply.SetReply(query)

		m.mu.Lock()
		echo := m.echo
		m.nTCP++

		if len(query.Question) > 0 {
			m.hdrs[query.Question[0].Name] = h
		}

		m.mu.Unlock()

		// some upstreams that act on the header echo it back on the reply;
		// write it straight onto the stream, ahead of the framed DNS message
		if echo {
			if _, err := h.WriteTo(conn); err != nil {
				return
			}
		}

		if err := dc.WriteMsg(reply); err != nil {
			return
		}
	}
}

// readV2StreamHeaderForTest reads exactly the v2 header from the stream — no
// more, or it would swallow the DNS query that follows — and parses it with
// the proxyproto library.
func readV2StreamHeaderForTest(conn net.Conn) (*proxyproto.Header, error) {
	fixed := make([]byte, 16)
	if _, err := io.ReadFull(conn, fixed); err != nil {
		return nil, err
	}

	body := make([]byte, int(fixed[14])<<8|int(fixed[15]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}

	on := make([]byte, 0, len(fixed)+len(body))
	on = append(on, fixed...)
	on = append(on, body...)

	return proxyproto.Read(bufio.NewReader(bytes.NewReader(on)))
}
