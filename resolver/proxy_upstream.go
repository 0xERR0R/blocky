package resolver

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
	"github.com/pires/go-proxyproto"
)

// PROXY protocol v2 on the upstream (client) side: an upstream configured with
// the `?proxyProtocol=v2` parameter gets, on every connection Blocky opens
// toward it, a header naming the client the query came from. A split-horizon
// authoritative server (e.g. BIND9 views) then answers for the real client
// instead of for Blocky's address.
//
// Such an upstream is queried over TCP only, using the v2 stream form: the
// header is framing a server parses at the start of a connection, and a server
// that processes it does not parse it on UDP datagrams — measured against
// BIND 9.20, a UDP query carrying a v2 header, in the stream form or in the
// "MPD" datagram form, is silently dropped — so there is no datagram form and
// a UDP attempt toward such an upstream could only ever time out (see
// callExternal in upstream_resolver.go). Encrypted and multiplexed upstreams
// (DoT, DoH, DoQ) are refused at config parse time: one connection there
// carries many clients, which no single header can describe.

// upstreamProxyHeader writes the v2 stream headers for one proxy-enabled
// upstream. It carries no state: each header names the client of the query
// that caused the connection.
type upstreamProxyHeader struct{}

// streamHeader builds the v2 stream header for a just-dialed conn. src is the
// client the query came from; when the query has no client socket (Blocky's
// own bootstrap or upstream-test queries), or the client's address family
// cannot ride on the dialed socket, the header truthfully describes the real
// connection instead. The destination is Blocky's side of the connection,
// which is what an upstream has to have seen as the peer of the original
// connection at most; the client address is the half that matters to
// split-horizon answers.
func streamHeader(conn net.Conn, clientIP net.IP, clientPort uint16) (*proxyproto.Header, error) {
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, fmt.Errorf("can't build a PROXY v2 header for a %s connection", conn.LocalAddr().Network())
	}

	src, dst := local, local

	if clientIP != nil && sameFamily(clientIP, local.IP) {
		src = &net.TCPAddr{IP: clientIP, Port: int(clientPort)}
	}

	family := proxyproto.TCPv4
	if src.IP.To4() == nil {
		family = proxyproto.TCPv6
	}

	return &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: family,
		SourceAddr:        src,
		DestinationAddr:   dst,
	}, nil
}

// writeStreamHeader writes h as the first bytes of conn, bounded by the
// context deadline when it has one: a black-holed upstream must fail the
// exchange, not hang it.
func writeStreamHeader(ctx context.Context, conn net.Conn, h *proxyproto.Header) error {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return err
		}

		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}

	_, err := h.WriteTo(conn)

	return err
}

func sameFamily(a, b net.IP) bool {
	return (a.To4() != nil) == (b.To4() != nil)
}

// exchangeTCP opens one TCP connection to addr, writes the v2 stream header,
// performs a single length-framed DNS exchange, and closes it: a proxy-enabled
// upstream is queried over TCP only, and one query per connection keeps each
// header honest — every header names the client of the query its own
// connection carries.
func (p upstreamProxyHeader) exchangeTCP(
	ctx context.Context, msg *dns.Msg, addr string, request *model.Request,
) (*dns.Msg, time.Duration, error) {
	dialer := net.Dialer{}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, err
	}

	defer conn.Close()

	header, err := streamHeader(conn, request.ClientIP, request.ClientPort)
	if err != nil {
		return nil, 0, err
	}

	if err := writeStreamHeader(ctx, conn, header); err != nil {
		return nil, 0, fmt.Errorf("can't write PROXY v2 header: %w", err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, 0, err
		}
	}

	packed, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}

	query := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(query, uint16(len(packed))) //nolint:gosec // a DNS message fits in 16 bits
	copy(query[2:], packed)

	start := time.Now()

	if _, err := conn.Write(query); err != nil {
		return nil, 0, err
	}

	reply, err := readFramedListen(conn)
	if err != nil {
		return nil, 0, err
	}

	response := new(dns.Msg)
	if err := response.Unpack(reply); err != nil {
		return nil, 0, fmt.Errorf("can't unpack message: %w", err)
	}

	return response, time.Since(start), nil
}

// readFramedListen reads one 2-byte-length-prefixed DNS message.
func readFramedListen(conn net.Conn) ([]byte, error) {
	frame := make([]byte, 2)
	if _, err := io.ReadFull(conn, frame); err != nil {
		return nil, err
	}

	msg := make([]byte, binary.BigEndian.Uint16(frame))
	if _, err := io.ReadFull(conn, msg); err != nil {
		return nil, err
	}

	return msg, nil
}
