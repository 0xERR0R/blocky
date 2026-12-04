package util

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

//nolint:gochecknoglobals
var baseTransport *http.Transport

//nolint:gochecknoinits
func init() {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		panic(fmt.Errorf(
			"unsupported Go version: http.DefaultTransport is not of type *http.Transport: it is a %T",
			http.DefaultTransport,
		))
	}

	baseTransport = base
}

// DefaultHTTPTransport returns a new Transport with the same defaults as net/http.
func DefaultHTTPTransport() *http.Transport {
	return &http.Transport{
		DialContext:            baseTransport.DialContext,
		DialTLSContext:         baseTransport.DialTLSContext,
		DisableCompression:     baseTransport.DisableCompression,
		DisableKeepAlives:      baseTransport.DisableKeepAlives,
		ExpectContinueTimeout:  baseTransport.ExpectContinueTimeout,
		ForceAttemptHTTP2:      baseTransport.ForceAttemptHTTP2,
		GetProxyConnectHeader:  baseTransport.GetProxyConnectHeader,
		IdleConnTimeout:        baseTransport.IdleConnTimeout,
		MaxConnsPerHost:        baseTransport.MaxConnsPerHost,
		MaxIdleConns:           baseTransport.MaxIdleConns,
		MaxIdleConnsPerHost:    baseTransport.MaxIdleConnsPerHost,
		MaxResponseHeaderBytes: baseTransport.MaxResponseHeaderBytes,
		OnProxyConnectResponse: baseTransport.OnProxyConnectResponse,
		Proxy:                  baseTransport.Proxy,
		ProxyConnectHeader:     baseTransport.ProxyConnectHeader,
		ReadBufferSize:         baseTransport.ReadBufferSize,
		ResponseHeaderTimeout:  baseTransport.ResponseHeaderTimeout,
		TLSClientConfig:        baseTransport.TLSClientConfig,
		TLSHandshakeTimeout:    baseTransport.TLSHandshakeTimeout,
		TLSNextProto:           baseTransport.TLSNextProto,
		WriteBufferSize:        baseTransport.WriteBufferSize,
	}
}

// forwardedHop extracts one unambiguous for= address. Reject unsupported quoted
// syntax rather than interpreting a delimiter embedded in a quoted parameter.
func forwardedHop(element string) net.IP {
	var ip net.IP
	for param := range strings.SplitSeq(element, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || key == "" || value == "" || strings.ContainsAny(key, "\"\\ \t") {
			return nil
		}
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		if strings.ContainsAny(value, "\"\\") {
			return nil
		}
		if !strings.EqualFold(key, "for") {
			continue
		}
		if ip != nil {
			return nil
		}
		if ap, err := netip.ParseAddrPort(value); err == nil {
			value = ap.Addr().String()
		} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
			value = value[1 : len(value)-1]
		}
		ip = net.ParseIP(value)
		if ip == nil {
			return nil
		}
	}

	return ip
}

func forwardingChain(values []string, forwarded bool) []net.IP {
	var chain []net.IP
	for _, line := range values {
		for item := range strings.SplitSeq(line, ",") {
			item = strings.TrimSpace(item)
			var ip net.IP
			if forwarded {
				ip = forwardedHop(item)
			} else {
				ip = net.ParseIP(item)
			}
			if ip == nil {
				return nil
			}
			chain = append(chain, ip)
		}
	}

	return chain
}

// HTTPClientIP walks the forwarding chain only as far as the configured proxies vouch for it.
func HTTPClientIP(r *http.Request, trusted ...*net.IPNet) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	isTrusted := func(ip net.IP) bool {
		return slices.ContainsFunc(trusted, func(n *net.IPNet) bool { return n.Contains(ip) })
	}
	if peer == nil || !isTrusted(peer) {
		return peer
	}
	var chain []net.IP
	for _, name := range []string{"Forwarded", "X-Forwarded-For"} {
		if values := r.Header.Values(name); len(values) > 0 {
			hops := forwardingChain(values, name == "Forwarded")
			if hops == nil || (chain != nil && !slices.EqualFunc(chain, hops, net.IP.Equal)) {
				return peer
			}
			chain = hops
		}
	}
	ip := peer
	for _, hop := range slices.Backward(chain) {
		ip = hop
		if !isTrusted(ip) {
			break
		}
	}

	return ip
}
