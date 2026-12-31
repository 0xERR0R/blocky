package server

import (
	"bytes"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xERR0R/blocky/config"
	"github.com/miekg/dns"
)

func TestDirectHTTPQueryUsesPeerIdentity(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/dns-query", nil)
	r.RemoteAddr = "192.0.2.10:443"
	r.Header.Set("Forwarded", "for=192.0.2.11")
	_, query := newRequestFromHTTP(t.Context(), r, new(dns.Msg).SetQuestion("example.", dns.TypeA))
	if got := query.ClientIP.String(); got != "192.0.2.10" {
		t.Fatalf("resolver got client IP %s, want peer 192.0.2.10", got)
	}
}

func TestDirectHTTPQueryKeepsSocketPort(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/dns-query", nil)
	r.RemoteAddr = "192.0.2.10:53100"
	_, query := newRequestFromHTTP(t.Context(), r, new(dns.Msg).SetQuestion("example.", dns.TypeA))
	if got := query.ClientIP.String(); got != "192.0.2.10" {
		t.Fatalf("resolver got client IP %s, want peer 192.0.2.10", got)
	}
	if query.ClientPort != 53100 {
		t.Fatalf("resolver got client port %d, want socket port 53100", query.ClientPort)
	}
}

func TestForwardedHTTPQueryHasNoClientPort(t *testing.T) {
	proxy := &net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(32, 32)}

	for _, header := range []struct {
		name  string
		value string
	}{{"X-Forwarded-For", "192.0.2.21"}, {"Forwarded", "for=192.0.2.21"}} {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/dns-query", nil)
		r.RemoteAddr = "192.0.2.10:443"
		r.Header.Set(header.name, header.value)
		_, query := newRequestFromHTTP(t.Context(), r, new(dns.Msg).SetQuestion("example.", dns.TypeA), proxy)
		if got := query.ClientIP.String(); got != "192.0.2.21" {
			t.Fatalf("with %s: resolver got client IP %s, want forwarded 192.0.2.21", header.name, got)
		}
		if query.ClientPort != 0 {
			t.Fatalf("with %s: resolver got client port %d, want 0: the proxy peer's port must not be used", header.name, query.ClientPort)
		}
	}
}

func TestDoHRateLimitBehindTrustedProxy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	const fixture = `trustedProxies: [192.0.2.10]
rateLimit: {enable: true, rate: 1, burst: 1}
upstreams: {groups: {default: [127.0.0.1]}}
customDNS: {mapping: {example.test: 192.0.2.100}}
ports: {dns: 0}
`
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path, true)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := new(dns.Msg).SetQuestion("example.test.", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"192.0.2.21", "192.0.2.22"} {
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/dns-query", bytes.NewReader(msg))
		req.RemoteAddr = "192.0.2.10:443"
		req.Header.Set(contentTypeHeader, dnsContentType)
		req.Header.Set("X-Forwarded-For", client)
		w := httptest.NewRecorder()
		srv.dohPostRequestHandler(w, req)
		var answer dns.Msg
		if err := answer.Unpack(w.Body.Bytes()); err != nil || len(answer.Answer) != 1 {
			t.Fatalf("client %s did not get its own allowance: %v, %v", client, answer.Answer, err)
		}
	}
}
