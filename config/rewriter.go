package config

import (
	"fmt"

	"github.com/0xERR0R/blocky/util"
	"github.com/sirupsen/logrus"
)

// RewriterConfig custom DNS configuration
type RewriterConfig struct {
	// Domain rewrite rules applied before resolution; keys are rewritten to their values.
	Rewrite map[string]string `yaml:"rewrite"`
	// If true, the original query is sent upstream when the mapped resolver returns an empty answer.
	// Only has an effect together with Rewrite.
	FallbackUpstream bool `default:"false" yaml:"fallbackUpstream"`
}

// NormalizeRewrites puts keys and targets in the same form as query names.
func (c *RewriterConfig) NormalizeRewrites() error {
	if len(c.Rewrite) == 0 {
		return nil
	}

	normalized := make(map[string]string, len(c.Rewrite))
	for key, target := range c.Rewrite {
		key = util.ExtractDomainOnly(key)
		target = util.ExtractDomainOnly(target)
		if previous, ok := normalized[key]; ok && previous != target {
			return fmt.Errorf("conflicting targets for %q", key)
		}

		normalized[key] = target
	}
	c.Rewrite = normalized

	return nil
}

// IsEnabled implements `config.Configurable`.
func (c *RewriterConfig) IsEnabled() bool {
	return len(c.Rewrite) != 0
}

// LogConfig implements `config.Configurable`.
func (c *RewriterConfig) LogConfig(logger *logrus.Entry) {
	logger.Infof("fallbackUpstream = %t", c.FallbackUpstream)

	logger.Info("rules:")

	for key, val := range c.Rewrite {
		logger.Infof("  %s = %s", key, val)
	}
}
