package querylog

import (
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	dnstap "github.com/dnstap/golang-dnstap"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/proto"
)

func dnstapDropCount() float64 {
	return testutil.ToFloat64(dnstapFramesDropped)
}

func bufferFullLogMessages(hook *log.MockLoggerHook) []string {
	var msgs []string
	for _, msg := range hook.Messages {
		if strings.Contains(msg, "dnstap frame buffer") {
			msgs = append(msgs, msg)
		}
	}

	return msgs
}

var _ = Describe("DnstapWriter", func() {
	Describe("requestProtocol", func() {
		DescribeTable("maps the transport of a request to the dnstap socket protocol",
			func(protocol model.RequestProtocol, expected dnstap.SocketProtocol) {
				got, err := requestProtocol(protocol)
				Expect(err).ShouldNot(HaveOccurred())
				Expect(got).Should(Equal(expected))
			},
			Entry("UDP stays UDP", model.RequestProtocolUDP, dnstap.SocketProtocol_UDP),
			Entry("TCP stays TCP", model.RequestProtocolTCP, dnstap.SocketProtocol_TCP),
			Entry("DNS over TLS reports DOT", model.RequestProtocolTLS, dnstap.SocketProtocol_DOT),
			Entry("plaintext HTTP is reported as DOH", model.RequestProtocolHTTP, dnstap.SocketProtocol_DOH),
			Entry("DoH over HTTPS reports DOH", model.RequestProtocolHTTPS, dnstap.SocketProtocol_DOH),
			Entry("DoH over HTTP/3 reports DOH", model.RequestProtocolHTTP3, dnstap.SocketProtocol_DOH),
			Entry("synthetic API queries fall back to TCP", model.RequestProtocolAPI, dnstap.SocketProtocol_TCP),
		)
	})

	Describe("parseDnstapTarget", func() {
		It("parses unix: prefix", func() {
			addr, err := parseDnstapTarget("unix:/var/run/dnstap.sock")
			Expect(err).Should(Succeed())
			Expect(addr.Network()).Should(Equal("unix"))
			Expect(addr.String()).Should(Equal("/var/run/dnstap.sock"))
		})

		It("parses bare unix path", func() {
			addr, err := parseDnstapTarget("/var/run/dnstap.sock")
			Expect(err).Should(Succeed())
			Expect(addr.Network()).Should(Equal("unix"))
			Expect(addr.String()).Should(Equal("/var/run/dnstap.sock"))
		})

		It("parses tcp:// target", func() {
			addr, err := parseDnstapTarget("tcp://127.0.0.1:6000")
			Expect(err).Should(Succeed())
			Expect(addr.Network()).Should(Equal("tcp"))
			Expect(addr.String()).Should(Equal("127.0.0.1:6000"))
		})

		It("rejects invalid target", func() {
			_, err := parseDnstapTarget("not-a-valid-target")
			Expect(err).Should(HaveOccurred())
		})

		It("rejects a bare tcp:// target with no host/port", func() {
			_, err := parseDnstapTarget("tcp://")
			Expect(err).Should(HaveOccurred())
		})

		It("rejects a tcp:// target with no port", func() {
			_, err := parseDnstapTarget("tcp://127.0.0.1")
			Expect(err).Should(HaveOccurred())
		})

		It("rejects a bare unix: target with no path", func() {
			_, err := parseDnstapTarget("unix:")
			Expect(err).Should(HaveOccurred())
		})

		It("rejects a relative unix socket path", func() {
			_, err := parseDnstapTarget("unix:relative/dnstap.sock")
			Expect(err).Should(HaveOccurred())
		})
	})

	DescribeTable("isPowerOfTen (drop-log throttle)",
		func(n uint64, expected bool) {
			Expect(isPowerOfTen(n)).Should(Equal(expected))
		},
		Entry("0 does not log", uint64(0), false),
		Entry("1 logs (first drop)", uint64(1), true),
		Entry("9 does not log", uint64(9), false),
		Entry("10 logs", uint64(10), true),
		Entry("11 does not log", uint64(11), false),
		Entry("50 does not log", uint64(50), false),
		Entry("100 logs", uint64(100), true),
		Entry("1000 logs", uint64(1000), true),
		Entry("1024 does not log", uint64(1024), false),
	)

	DescribeTable("marshalDnstapFrame",
		func(clientNames []string, expectedExtra string, protocol model.RequestProtocol, expectedSocketProtocol dnstap.SocketProtocol) {
			query := new(dns.Msg)
			query.SetQuestion("example.com.", dns.TypeA)
			queryWire, err := query.Pack()
			Expect(err).Should(Succeed())

			response := new(dns.Msg)
			response.SetReply(query)
			responseWire, err := response.Pack()
			Expect(err).Should(Succeed())

			queryTime := time.Unix(1_700_000_000, 123)
			responseTime := queryTime.Add(5 * time.Millisecond)

			frame, err := marshalDnstapFrame(&LogEntry{
				ClientIP:       "192.168.1.1",
				ClientNames:    clientNames,
				SocketProtocol: protocol,
				QueryWire:      queryWire,
				ResponseWire:   responseWire,
				QueryTime:      queryTime,
				ResponseTime:   responseTime,
			}, "blocky-test")
			Expect(err).Should(Succeed())

			var dt dnstap.Dnstap
			Expect(proto.Unmarshal(frame, &dt)).Should(Succeed())
			Expect(dt.GetType()).Should(Equal(dnstap.Dnstap_MESSAGE))
			Expect(string(dt.GetIdentity())).Should(Equal("blocky-test"))
			Expect(dt.GetMessage().GetType()).Should(Equal(dnstap.Message_CLIENT_RESPONSE))
			Expect(dt.GetMessage().GetQueryMessage()).Should(Equal(queryWire))
			Expect(dt.GetMessage().GetResponseMessage()).Should(Equal(responseWire))
			Expect(dt.GetMessage().GetSocketFamily()).Should(Equal(dnstap.SocketFamily_INET))
			Expect(dt.GetMessage().GetSocketProtocol()).Should(Equal(expectedSocketProtocol))
			Expect(net.IP(dt.GetMessage().GetQueryAddress()).String()).Should(Equal("192.168.1.1"))
			Expect(dt.GetMessage().GetQueryTimeSec()).Should(Equal(uint64(1_700_000_000)))
			Expect(dt.GetMessage().GetQueryTimeNsec()).Should(Equal(uint32(123)))

			if expectedExtra == "" {
				Expect(dt.GetExtra()).Should(BeNil())
			} else {
				Expect(string(dt.GetExtra())).Should(MatchJSON(expectedExtra))
			}
		},
		Entry("with no client names",
			nil,
			"",
			model.RequestProtocolUDP,
			dnstap.SocketProtocol_UDP),
		Entry("with one client name",
			[]string{"client1.example"},
			`{"clientNames":["client1.example"]}`,
			model.RequestProtocolUDP,
			dnstap.SocketProtocol_UDP),
		Entry("with multiple client names",
			[]string{"client1.example", "client2.example"},
			`{"clientNames":["client1.example","client2.example"]}`,
			model.RequestProtocolUDP,
			dnstap.SocketProtocol_UDP),
		Entry("DNS over TLS marshals as DOT",
			nil,
			"",
			model.RequestProtocolTLS,
			dnstap.SocketProtocol_DOT),
		Entry("DoH over HTTPS marshals as DOH",
			nil,
			"",
			model.RequestProtocolHTTPS,
			dnstap.SocketProtocol_DOH),
		Entry("DoH over plaintext HTTP marshals as DOH",
			nil,
			"",
			model.RequestProtocolHTTP,
			dnstap.SocketProtocol_DOH),
		Entry("DoH over HTTP/3 marshals as DOH",
			nil,
			"",
			model.RequestProtocolHTTP3,
			dnstap.SocketProtocol_DOH),
		Entry("synthetic API queries marshal as TCP",
			nil,
			"",
			model.RequestProtocolAPI,
			dnstap.SocketProtocol_TCP),
	)

	Describe("NewDnstapWriter", func() {
		It("creates a writer for a unix target", func() {
			sockPath := filepath.Join(GinkgoT().TempDir(), "dnstap.sock")
			writer, err := NewDnstapWriter("unix:"+sockPath, time.Millisecond, "test-instance")
			Expect(err).Should(Succeed())
			Expect(writer).ShouldNot(BeNil())
			Expect(writer.Close()).Should(Succeed())
		})
	})

	Describe("Write", func() {
		var (
			queryWire    []byte
			responseWire []byte
		)

		BeforeEach(func() {
			query := new(dns.Msg)
			query.SetQuestion("example.com.", dns.TypeA)

			var err error
			queryWire, err = query.Pack()
			Expect(err).Should(Succeed())

			response := new(dns.Msg)
			response.SetReply(query)
			responseWire, err = response.Pack()
			Expect(err).Should(Succeed())
		})

		DescribeTable("delivers a CLIENT_RESPONSE frame to a listening unix socket",
			func(protocol model.RequestProtocol, expectedSocketProtocol dnstap.SocketProtocol) {
				sockPath := filepath.Join(GinkgoT().TempDir(), "dnstap.sock")

				listener, err := net.Listen("unix", sockPath)
				Expect(err).Should(Succeed())
				DeferCleanup(listener.Close)

				// golang-dnstap also uses the flush interval as the Frame Streams
				// handshake deadline. Allow time to schedule the reader under -race.
				writer, err := NewDnstapWriter("unix:"+sockPath, 250*time.Millisecond, "test-instance")
				Expect(err).Should(Succeed())
				DeferCleanup(func() { Expect(writer.Close()).Should(Succeed()) })

				writer.Write(&LogEntry{
					ClientIP:       "192.168.1.1",
					SocketProtocol: protocol,
					QueryWire:      queryWire,
					ResponseWire:   responseWire,
					QueryTime:      time.Unix(1_700_000_000, 0),
					ResponseTime:   time.Unix(1_700_000_000, 0),
				})

				conn, err := listener.Accept()
				Expect(err).Should(Succeed())
				DeferCleanup(conn.Close)

				Expect(conn.SetReadDeadline(time.Now().Add(5 * time.Second))).Should(Succeed())

				reader, err := dnstap.NewReader(conn, &dnstap.ReaderOptions{Bidirectional: true})
				Expect(err).Should(Succeed())

				buf := make([]byte, dnstap.MaxPayloadSize)
				n, err := reader.ReadFrame(buf)
				Expect(err).Should(Succeed())

				var dt dnstap.Dnstap
				Expect(proto.Unmarshal(buf[:n], &dt)).Should(Succeed())
				Expect(dt.GetMessage().GetType()).Should(Equal(dnstap.Message_CLIENT_RESPONSE))
				Expect(dt.GetMessage().GetQueryMessage()).Should(Equal(queryWire))
				Expect(dt.GetMessage().GetSocketProtocol()).Should(Equal(expectedSocketProtocol))

				// Consume STOP so the bidirectional reader sends FINISH.
				Expect(writer.Close()).Should(Succeed())
				_, err = reader.ReadFrame(buf)
				Expect(err).Should(MatchError(io.EOF))
			},
			Entry("UDP", model.RequestProtocolUDP, dnstap.SocketProtocol_UDP),
			Entry("DNS over TLS", model.RequestProtocolTLS, dnstap.SocketProtocol_DOT),
			Entry("DoH over HTTPS", model.RequestProtocolHTTPS, dnstap.SocketProtocol_DOH),
			Entry("DoH over plaintext HTTP", model.RequestProtocolHTTP, dnstap.SocketProtocol_DOH),
			Entry("DoH over HTTP/3", model.RequestProtocolHTTP3, dnstap.SocketProtocol_DOH),
			Entry("synthetic API query", model.RequestProtocolAPI, dnstap.SocketProtocol_TCP),
		)

		It("does not block the caller when the collector is unreachable", func() {
			// No listener at this path: the run goroutine's WriteFrame blocks on a
			// failing dial, but Write must keep returning promptly and start dropping
			// once the buffer fills, never stalling the caller (the resolver's single
			// writeLog goroutine that must stay responsive to ctx cancellation).
			sockPath := filepath.Join(GinkgoT().TempDir(), "dnstap.sock")
			writer, err := NewDnstapWriter("unix:"+sockPath, time.Millisecond, "test-instance")
			Expect(err).Should(Succeed())

			DeferCleanup(func() {
				Expect(writer.Close()).Should(Succeed())
			})

			entry := &LogEntry{
				ClientIP:       "192.168.1.1",
				SocketProtocol: model.RequestProtocolUDP,
				QueryWire:      queryWire,
				ResponseWire:   responseWire,
				QueryTime:      time.Unix(1_700_000_000, 0),
				ResponseTime:   time.Unix(1_700_000_000, 0),
			}

			done := make(chan struct{})

			go func() {
				defer close(done)
				// Push well past the buffer capacity; with a blocked writer this would
				// hang forever if Write were not non-blocking.
				for range dnstapFrameChanCap + 100 {
					writer.Write(entry)
				}
			}()

			Eventually(done, "5s").Should(BeClosed())

			Expect(writer.dropped.Load()).Should(Equal(uint64(99)))
		})

		It("increments the prometheus counter on each dropped frame", func() {
			sockPath := filepath.Join(GinkgoT().TempDir(), "dnstap.sock")
			writer, err := NewDnstapWriter("unix:"+sockPath, time.Millisecond, "test-instance")
			Expect(err).Should(Succeed())
			DeferCleanup(func() { _ = writer.Close() })
			entry := &LogEntry{
				ClientIP:       "192.168.1.1",
				SocketProtocol: model.RequestProtocolUDP,
				QueryWire:      queryWire,
				ResponseWire:   responseWire,
				QueryTime:      time.Unix(1_700_000_000, 0),
				ResponseTime:   time.Unix(1_700_000_000, 0),
			}
			const dropCount = 50
			before := dnstapDropCount()
			for writer.dropped.Load() < dropCount {
				writer.Write(entry)
			}
			after := dnstapDropCount()
			Expect(after - before).Should(BeNumerically("==", dropCount))
			Expect(writer.dropped.Load()).Should(Equal(uint64(dropCount)))
		})
		It("logs buffer-full warnings only at power-of-ten drop milestones", func() {
			sockPath := filepath.Join(GinkgoT().TempDir(), "dnstap.sock")
			writer, err := NewDnstapWriter("unix:"+sockPath, time.Millisecond, "test-instance")
			Expect(err).Should(Succeed())
			DeferCleanup(func() { _ = writer.Close() })
			mockLogger, hook := log.NewMockEntry()
			writer.logger = mockLogger
			entry := &LogEntry{
				ClientIP:       "192.168.1.1",
				SocketProtocol: model.RequestProtocolUDP,
				QueryWire:      queryWire,
				ResponseWire:   responseWire,
				QueryTime:      time.Unix(1_700_000_000, 0),
				ResponseTime:   time.Unix(1_700_000_000, 0),
			}
			const dropCount = 100
			for writer.dropped.Load() < dropCount {
				writer.Write(entry)
			}
			Expect(writer.dropped.Load()).Should(Equal(uint64(dropCount)))
			msgs := bufferFullLogMessages(hook)
			Expect(msgs).Should(HaveLen(3))
			Expect(msgs[0]).Should(ContainSubstring("dropped 1 frame"))
			Expect(msgs[1]).Should(ContainSubstring("dropped 10 frame"))
			Expect(msgs[2]).Should(ContainSubstring("dropped 100 frame"))
		})
		It("ignores Write after Close without panicking", func() {
			sockPath := filepath.Join(GinkgoT().TempDir(), "dnstap.sock")
			writer, err := NewDnstapWriter("unix:"+sockPath, time.Millisecond, "test-instance")
			Expect(err).Should(Succeed())
			Expect(writer.Close()).Should(Succeed())
			Expect(writer.Close()).Should(Succeed()) // idempotent
			entry := &LogEntry{
				ClientIP:       "192.168.1.1",
				SocketProtocol: model.RequestProtocolUDP,
				QueryWire:      queryWire,
				ResponseWire:   responseWire,
				QueryTime:      time.Unix(1_700_000_000, 0),
				ResponseTime:   time.Unix(1_700_000_000, 0),
			}
			Expect(func() { writer.Write(entry) }).ShouldNot(Panic())
		})

		It("never reaches the writer from Close concurrently with the run goroutine", func() {
			// Regression guard for the documented invariant "run is the only goroutine
			// that touches d.writer". The dnstap socketWriter is not safe for concurrent
			// WriteFrame/Close, so Close must only signal shutdown and let run close the
			// writer. gateWriter writes an unguarded field from both calls, so if Close
			// reaches the writer while run is mid-WriteFrame, -race fails this test.
			fw := newGateWriter()
			d := &DnstapWriter{
				writer: fw,
				logger: log.PrefixedLog("test"),
				frames: make(chan []byte, 1),
			}

			go d.run()

			// Park the run goroutine inside WriteFrame so it is actively using the writer.
			d.frames <- []byte{0x01}
			Eventually(fw.entered).Should(BeClosed())

			closeReturned := make(chan struct{})
			go func() {
				defer close(closeReturned)
				Expect(d.Close()).Should(Succeed())
			}()

			// Release the parked WriteFrame: it touches the writer's field here, which
			// races any Close that wrongly reaches the writer from the other goroutine.
			close(fw.release)

			Eventually(closeReturned).Should(BeClosed())
			Eventually(fw.closed.Load).Should(BeTrue())
		})
	})
})

// gateWriter is a dnstap.Writer test double whose WriteFrame and Close both write an
// unguarded field. run owns WriteFrame; if Close is invoked from a different goroutine
// while run is mid-WriteFrame, the race detector flags the concurrent access. The
// entered/release channels let a test park run inside WriteFrame.
type gateWriter struct {
	frame   []byte // intentionally unguarded: -race catches a concurrent Close
	entered chan struct{}
	release chan struct{}
	enter   sync.Once
	closed  atomic.Bool
}

func newGateWriter() *gateWriter {
	return &gateWriter{entered: make(chan struct{}), release: make(chan struct{})}
}

func (w *gateWriter) WriteFrame(p []byte) (int, error) {
	w.enter.Do(func() { close(w.entered) })
	<-w.release
	w.frame = p

	return len(p), nil
}

func (w *gateWriter) Close() error {
	w.frame = nil
	w.closed.Store(true)

	return nil
}
