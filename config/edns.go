package config

import (
	"fmt"
	"math"
	"slices"

	"github.com/0xERR0R/blocky/util"

	"github.com/sirupsen/logrus"
)

// EDNS is the configuration of the EDNS options that pass between a client and an upstream
type EDNS struct {
	// Codes of EDNS options without an RFC that go to an upstream with a client's query, and back to the client
	// with the upstream's answer to it.
	ForwardOptions []uint16 `yaml:"forwardOptions"`
}

// IsEnabled implements `config.Configurable`.
func (c *EDNS) IsEnabled() bool {
	return len(c.ForwardOptions) != 0
}

// LogConfig implements `config.Configurable`.
func (c *EDNS) LogConfig(logger *logrus.Entry) {
	logger.Infof("forward options = %v", c.ForwardOptions)
}

// Forwards reports whether the option with the given code is one of ForwardOptions
func (c *EDNS) Forwards(code uint16) bool {
	return slices.Contains(c.ForwardOptions, code)
}

// validate returns an error if ForwardOptions names an option that has an RFC, as what happens to
// such an option is what its RFC says, a code that the IANA registry reserves, or a code twice
func (c *EDNS) validate() error {
	for i, code := range c.ForwardOptions {
		switch {
		case code == 0 || code == math.MaxUint16:
			return fmt.Errorf("edns.forwardOptions: %d is reserved and is no option", code)
		case util.HasEdns0OptionRFC(code):
			return fmt.Errorf("edns.forwardOptions: option %d is handled as its RFC says and cannot be named", code)
		case slices.Contains(c.ForwardOptions[:i], code):
			return fmt.Errorf("edns.forwardOptions contains duplicate option %d", code)
		}
	}

	return nil
}
