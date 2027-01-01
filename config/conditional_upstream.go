package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"
)

// ConditionalUpstream conditional upstream configuration
type ConditionalUpstream struct {
	RewriterConfig `yaml:",inline"`

	// Domain-to-upstream mappings; queries for each domain are forwarded to its configured resolver(s).
	Mapping ConditionalUpstreamMapping `yaml:"mapping"`
	// Per-client domain-to-upstream mappings, keyed by client name (wildcards allowed), IP or CIDR
	// (several separated by commas). Only the client's most specific entry applies, in addition to
	// mapping: the most specific domain wins, and on the same domain the client's entry.
	ClientMapping map[string]ConditionalUpstreamMapping `yaml:"clientMapping"`
}

// ConditionalUpstreamMapping mapping for conditional configuration
type ConditionalUpstreamMapping struct {
	Upstreams map[string][]Upstream
}

// IsEnabled implements `config.Configurable`.
func (c *ConditionalUpstream) IsEnabled() bool {
	return len(c.Mapping.Upstreams) != 0 || len(c.ClientMapping) != 0
}

// LogConfig implements `config.Configurable`.
func (c *ConditionalUpstream) LogConfig(logger *logrus.Entry) {
	for key, val := range c.Mapping.Upstreams {
		logger.Infof("%s = %v", key, val)
	}

	if len(c.ClientMapping) == 0 {
		return
	}

	logger.Info("clientMapping:")

	for _, client := range slices.Sorted(maps.Keys(c.ClientMapping)) {
		logger.Infof("  %s:", client)

		upstreams := c.ClientMapping[client].Upstreams
		for _, key := range slices.Sorted(maps.Keys(upstreams)) {
			logger.Infof("    %s = %v", key, upstreams[key])
		}
	}
}

func (c *ConditionalUpstream) validate() error {
	return validateClientMapping("conditional.clientMapping", maps.Keys(c.ClientMapping))
}

// UnmarshalYAML implements `yaml.Unmarshaler`.
func (c *ConditionalUpstreamMapping) UnmarshalYAML(unmarshal func(any) error) error {
	var input map[string]string
	if err := unmarshal(&input); err != nil {
		return err
	}

	result := make(map[string][]Upstream, len(input))

	for k, v := range input {
		var upstreams []Upstream

		for part := range strings.SplitSeq(v, ",") {
			upstream, err := ParseUpstream(strings.TrimSpace(part))
			if err != nil {
				return fmt.Errorf("can't convert upstream '%s': %w", strings.TrimSpace(part), err)
			}

			upstreams = append(upstreams, upstream)
		}

		result[k] = upstreams
	}

	c.Upstreams = result

	return nil
}
