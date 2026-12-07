package resolver

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/util"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"

	"github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
	"github.com/onsi/ginkgo/v2"
	"github.com/stretchr/testify/mock"
)

type mockResolver struct {
	mock.Mock
	NextResolver

	ResolveFn  func(ctx context.Context, req *model.Request) (*model.Response, error)
	ResponseFn func(req *dns.Msg) *dns.Msg
	AnswerFn   func(qType dns.Type, qName string) (*dns.Msg, error)
}

// Type implements `Resolver`.
func (r *mockResolver) Type() string {
	return "mock"
}

// IsEnabled implements `config.Configurable`.
func (r *mockResolver) IsEnabled() bool {
	args := r.Called()

	return args.Get(0).(bool)
}

// LogConfig implements `config.Configurable`.
func (r *mockResolver) LogConfig(*logrus.Entry) {
	r.Called()
}

func (r *mockResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	args := r.Called(req)

	if r.ResolveFn != nil {
		return r.ResolveFn(ctx, req)
	}

	if r.ResponseFn != nil {
		return &model.Response{
			Res:    r.ResponseFn(req.Req),
			Reason: "",
			RType:  model.ResponseTypeRESOLVED,
		}, nil
	}

	if r.AnswerFn != nil {
		for _, question := range req.Req.Question {
			answer, err := r.AnswerFn(dns.Type(question.Qtype), question.Name)
			if err != nil {
				return nil, fmt.Errorf("AnswerFn error: %w", err)
			}

			if answer != nil {
				return &model.Response{
					Res:    answer,
					Reason: "",
					RType:  model.ResponseTypeRESOLVED,
				}, nil
			}
		}

		response := new(dns.Msg)
		response.SetRcode(req.Req, dns.RcodeBadName)

		return &model.Response{
			Res:    response,
			Reason: "",
			RType:  model.ResponseTypeRESOLVED,
		}, nil
	}

	resp, ok := args.Get(0).(*model.Response)
	if ok {
		return resp, args.Error(1)
	}

	return nil, args.Error(1)
}

var (
	autoAnswerIPv4 = net.IPv4(127, 0, 0, 1)
	autoAnswerIPv6 = net.IPv6loopback
)

// autoAnswer provides a valid fake answer.
//
// To be used as a value for `mockResolver.AnswerFn`.
func autoAnswer(qType dns.Type, qName string) (*dns.Msg, error) {
	var ip net.IP

	switch uint16(qType) {
	case dns.TypeA:
		ip = autoAnswerIPv4
	case dns.TypeAAAA:
		ip = autoAnswerIPv6
	default:
		return nil, fmt.Errorf("autoAnswer not implemented for qType=%s", dns.TypeToString[uint16(qType)])
	}

	return util.NewMsgWithAnswer(qName, 60, qType, ip.String())
}

// newTestBootstrap creates a test Bootstrap
func newTestBootstrap(ctx context.Context, response *dns.Msg) *Bootstrap {
	const cfgTxt = `
upstream: https://mock
ips:
  - 0.0.0.0
`

	bootstrapUpstream := &mockResolver{}

	var bCfg config.BootstrapDNS
	err := yaml.UnmarshalStrict([]byte(cfgTxt), &bCfg)
	panicOnError("test bootstrap config is broken, did you change the struct?", err)

	b, err := NewBootstrap(ctx, &config.Config{BootstrapDNS: bCfg})
	panicOnError("can't create bootstrap", err)

	b.resolver = bootstrapUpstream

	if response != nil {
		bootstrapUpstream.
			On("Resolve", mock.Anything).
			Return(&model.Response{Res: response}, nil)
	}

	return b
}

// newTestDOHUpstream creates a test DoH Upstream
func newTestDOHUpstream(fn func(request *dns.Msg) (response *dns.Msg),
	reqFn ...func(w http.ResponseWriter),
) config.Upstream {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)

		panicOnError("can't read request: ", err)

		msg := new(dns.Msg)
		err = msg.Unpack(body)
		panicOnError("can't deserialize message: ", err)

		response := fn(msg)
		response.SetReply(msg)

		b, err := response.Pack()

		panicOnError("can't serialize message: ", err)

		w.Header().Set("Content-Type", "application/dns-message")

		for _, f := range reqFn {
			if f != nil {
				f(w)
			}
		}

		_, err = w.Write(b)

		panicOnError("can't write response: ", err)
	}))

	upstream, err := config.ParseUpstream(server.URL)

	panicOnError("can't resolve address: ", err)

	return upstream
}

// newTestDOHUpstreamReplying creates a test DoH upstream that sends what reply returns as it
// is, so that a reply can be one that does not fit its query
func newTestDOHUpstreamReplying(reply func(request *dns.Msg) *dns.Msg) config.Upstream {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		panicOnError("can't read request: ", err)

		msg := new(dns.Msg)
		panicOnError("can't deserialize message: ", msg.Unpack(body))

		b, err := reply(msg).Pack()
		panicOnError("can't serialize message: ", err)

		w.Header().Set("Content-Type", "application/dns-message")

		_, err = w.Write(b)
		panicOnError("can't write response: ", err)
	}))
	ginkgo.DeferCleanup(server.Close)

	upstream, err := config.ParseUpstream(server.URL)
	panicOnError("can't resolve address: ", err)

	return upstream
}

type mockDialer struct {
	mock.Mock
}

func newMockDialer() *mockDialer {
	return &mockDialer{}
}

func (d *mockDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.Called(ctx, network, addr)

	return aMockConn, nil
}

// funcDialer is a dialer whose behaviour is defined by a function, so tests can
// simulate per-address dial outcomes (e.g. one address family being unreachable).
type funcDialer struct {
	fn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d funcDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.fn(ctx, network, addr)
}

var aMockConn = &mockConn{}

type mockConn struct{}

func (c *mockConn) Read([]byte) (n int, err error) {
	panic("not implemented")
}

func (c *mockConn) Write([]byte) (n int, err error) {
	panic("not implemented")
}

func (c *mockConn) Close() error {
	panic("not implemented")
}

func (c *mockConn) LocalAddr() net.Addr {
	panic("not implemented")
}

func (c *mockConn) RemoteAddr() net.Addr {
	panic("not implemented")
}

func (c *mockConn) SetDeadline(time.Time) error {
	panic("not implemented")
}

func (c *mockConn) SetReadDeadline(time.Time) error {
	panic("not implemented")
}

func (c *mockConn) SetWriteDeadline(time.Time) error {
	panic("not implemented")
}

// newRecordingResolver returns a resolver that answers every query with the given
// record, and a pointer to the question name it was last asked for. Use it to
// assert which name a resolver hands down the chain.
func newRecordingResolver(qType dns.Type, address string) (*mockResolver, *string) {
	var seen string

	m := &mockResolver{}
	m.On("Resolve", mock.Anything).Return(&model.Response{Res: new(dns.Msg)}, nil)
	m.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
		seen = req.Req.Question[0].Name

		resp, err := util.NewMsgWithAnswer(seen, 250, qType, address)
		if err != nil {
			return nil, err
		}

		return &model.Response{Res: resp, RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
	}

	return m, &seen
}

// NewBrokenUDPUpstreamServer returns a started upstream that answers every query with
// data the client cannot parse, so resolving via it always fails. Unlike starting a
// server and closing it, the port stays bound, so the OS cannot hand it to someone else
// and turn the "broken" upstream into a working one.
func NewBrokenUDPUpstreamServer() config.Upstream {
	return NewMockUDPUpstreamServer().
		WithAnswerFn(func(*dns.Msg) *dns.Msg { return nil }).
		Start()
}
