package server

import (
	"bytes"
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
