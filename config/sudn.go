package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// SUDN configuration for Special Use Domain Names
type SUDN struct {
	// These are "recommended for private use" but not mandatory.
	// If a user wishes to use one, it will most likely be via conditional
	// upstream or custom DNS, which come before SUDN in the resolver chain.
	// Thus defaulting to `true` and returning NXDOMAIN here should not conflict.
	RFC6762AppendixG bool `default:"true" yaml:"rfc6762-appendixG"`
	// Set to false to completely disable Special Use Domain Name blocking (not recommended for remote upstreams).
	Enable bool `default:"true" yaml:"enable"`
	// Announce Blocky's own DoT and DoH service to clients that ask for `_dns.resolver.arpa.` (RFC 9462).
	DesignatedResolver DesignatedResolver `yaml:"designatedResolver"`
}

// DesignatedResolver is the encrypted DNS service announced by Discovery of Designated Resolvers (RFC 9462).
type DesignatedResolver struct {
	// Host name of the service, nothing is announced if empty.
	Name string `yaml:"name"`
	// IP addresses at which clients reach the service; if empty, clients look up the name.
	IPs []netip.Addr `yaml:"ips"`
	// Port that clients use for DoT, if it is not the first port of ports.tls.
	DoTPort uint16 `yaml:"dotPort"`
	// Port that clients use for DoH, if it is not the first port of ports.https.
	DoHPort uint16 `yaml:"dohPort"`

	// Taken from `ports` and `http3` by validate.
	DoHPath string   `yaml:"-"`
	DoHALPN []string `yaml:"-"`
}

// IsEnabled implements `config.Configurable`.
func (c *SUDN) IsEnabled() bool {
	return c.Enable
}

// LogConfig implements `config.Configurable`.
func (c *SUDN) LogConfig(logger *logrus.Entry) {
	logger.Debugf("rfc6762-appendixG = %v", c.RFC6762AppendixG)

	if d := c.DesignatedResolver; d.Name != "" {
		logger.Infof("designated resolver = %s, IPs: %v, DoT port: %d, DoH port: %d", d.Name, d.IPs, d.DoTPort, d.DoHPort)
	}
}

func (c *SUDN) validate(logger *logrus.Entry, ports *Ports, http3 *HTTP3) error {
	if err := c.DesignatedResolver.validate(ports, http3); err != nil {
		return fmt.Errorf("specialUseDomains.designatedResolver: %w", err)
	}

	if !c.Enable && c.DesignatedResolver.Name != "" {
		logger.Warn("specialUseDomains.designatedResolver has no effect when specialUseDomains.enable is false")
	}

	return nil
}

// validate checks the settings and takes those that are not set from the listeners: a port that is
// still 0 afterwards has no service to announce.
func (c *DesignatedResolver) validate(ports *Ports, http3 *HTTP3) error {
	if c.Name == "" {
		if len(c.IPs) > 0 || c.DoTPort != 0 || c.DoHPort != 0 {
			return errors.New("name is required")
		}

		return nil
	}

	name := strings.TrimSuffix(c.Name, ".")
	if _, valid := dns.IsDomainName(name); !valid || net.ParseIP(name) != nil || !validDomain.MatchString(name) {
		return fmt.Errorf("name %q must be a host name, not an IP address or a wildcard", c.Name)
	}

	for _, ip := range c.IPs {
		if !ip.IsValid() || ip.IsUnspecified() {
			return fmt.Errorf("ips: %q is not an address that clients can connect to", ip)
		}
	}

	if c.DoTPort == 0 {
		c.DoTPort = firstPort(ports.TLS)
	}

	if c.DoHPort == 0 {
		c.DoHPort = firstPort(ports.HTTPS)
	}

	if c.DoTPort == 0 && c.DoHPort == 0 {
		return errors.New("nothing to announce, set ports.tls, ports.https, dotPort or dohPort")
	}

	c.DoHPath = ports.DOHPath
	c.DoHALPN = []string{"h2"}

	// the same conditions as for the HTTP/3 listener
	if http3.Enable && len(ports.HTTPS) > 0 && !ports.ProxyProtocol.Has(ProxyProtocolTypeHttps) {
		c.DoHALPN = append(c.DoHALPN, "h3")
	}

	return nil
}

// firstPort returns the first port number in listen, or 0 if there is none.
func firstPort(listen ListenConfig) uint16 {
	for _, addr := range listen {
		if port, ok := extractPort(addr); ok && port != 0 {
			return port
		}
	}

	return 0
}
