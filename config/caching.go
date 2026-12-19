package config

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// Caching configuration for domain caching
type Caching struct {
	// Minimum TTL for cached entries; if the response TTL is smaller, this value is used instead.
	// Not used for a response whose answer or authority section has DNSSEC signatures (RRSIG records):
	// such a response is cached for no longer than the smallest TTL of the records of these two sections.
	MinCachingTime Duration `yaml:"minTime"`
	// Maximum TTL for cached entries. If <0, caching is disabled. If 0, the response TTL is used.
	MaxCachingTime Duration `yaml:"maxTime"`
	// TTL for negative responses (NXDOMAIN / empty). Use -1 to disable caching of negative results.
	// The limit that minTime describes for a response with DNSSEC signatures applies to a negative result too.
	CacheTimeNegative Duration `default:"30m" yaml:"cacheTimeNegative"`
	// Time for which a query whose resolution failed is not asked again: from 1s to 5m. For a failure
	// that follows another the time doubles, up to one minute, or up to this time if it is longer.
	// A value outside of 1s to 5m is not valid: the default is used, with a warning.
	CacheTimeFailure Duration `default:"1s" examples:"1s,30s,5m" yaml:"cacheTimeFailure"`
	// Maximum number of cache entries (soft limit). 0 means unlimited.
	MaxItemsCount int `yaml:"maxItemsCount"`
	// If true, blocky preloads DNS results for frequently queried names before they expire.
	Prefetching bool `yaml:"prefetching"`
	// Time window used to track query frequency for prefetch eligibility.
	PrefetchExpires Duration `default:"2h" yaml:"prefetchExpires"`
	// Minimum number of queries within prefetchExpires required to trigger prefetching.
	PrefetchThreshold int `default:"5" yaml:"prefetchThreshold"`
	// Maximum number of domains tracked for prefetching (soft limit). 0 means unlimited.
	PrefetchMaxItemsCount int `yaml:"prefetchMaxItemsCount"`
	// Regex list of domains that are never cached.
	Exclude []string `yaml:"exclude"`
}

// IsEnabled implements `config.Configurable`.
func (c *Caching) IsEnabled() bool {
	return c.MaxCachingTime.IsAtLeastZero()
}

// LogConfig implements `config.Configurable`.
func (c *Caching) LogConfig(logger *logrus.Entry) {
	logger.Infof("minTime = %s", c.MinCachingTime)
	logger.Infof("maxTime = %s", c.MaxCachingTime)
	logger.Infof("cacheTimeNegative = %s", c.CacheTimeNegative)
	logger.Infof("cacheTimeFailure = %s", c.CacheTimeFailure)
	logger.Infof("exclude:")
	for _, val := range c.Exclude {
		logger.Infof("- %v", val)
	}

	if c.Prefetching {
		logger.Infof("prefetching:")
		logger.Infof("  expires   = %s", c.PrefetchExpires)
		logger.Infof("  threshold = %d", c.PrefetchThreshold)
		logger.Infof("  maxItems  = %d", c.PrefetchMaxItemsCount)
	} else {
		logger.Debug("prefetching: disabled")
	}
}

// The bounds of caching.cacheTimeFailure: "Resolvers MUST cache resolution failures for at least 1
// second", and "resolution failures MUST NOT be cached for longer than 5 minutes" (RFC 9520 §3.2).
const (
	minCacheTimeFailure = Duration(time.Second)
	maxCacheTimeFailure = Duration(5 * time.Minute)
)

// validate rejects an exclude entry the caching resolver could not compile when it starts. It sets a time for a
// failed query that is not valid to its default, with a warning: the cache of resolution failures is no option
// (RFC 9520 §3.2: "Resolvers MUST implement a cache for resolution failures"), so no value of its time turns it off.
func (c *Caching) validate(logger *logrus.Entry) error {
	if c.CacheTimeFailure < minCacheTimeFailure || c.CacheTimeFailure > maxCacheTimeFailure {
		defaults := mustDefault[Caching]()

		logger.Warnf("caching.cacheTimeFailure is not between %s and %s, setting to %s",
			minCacheTimeFailure, maxCacheTimeFailure, defaults.CacheTimeFailure)
		c.CacheTimeFailure = defaults.CacheTimeFailure
	}

	_, err := c.CompileExclude()

	return err
}

// CompileExclude compiles the exclude entries, each a regex between slashes. It
// returns an error for the first one it cannot compile.
func (c *Caching) CompileExclude() ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, 0, len(c.Exclude))

	for _, entry := range c.Exclude {
		pattern, opened := strings.CutPrefix(entry, "/")
		pattern, closed := strings.CutSuffix(pattern, "/")

		if !opened || !closed {
			return nil, fmt.Errorf("cache exclusion configuration '%s' fail because of missing slashes", entry)
		}

		re, err := regexp.Compile(strings.TrimSpace(pattern))
		if err != nil {
			return nil, fmt.Errorf("cache exclusion configuration '%s' fail because '%w'", entry, err)
		}

		compiled = append(compiled, re)
	}

	return compiled, nil
}

func (c *Caching) EnablePrefetch() {
	const day = Duration(24 * time.Hour)

	if !c.IsEnabled() {
		// make sure resolver gets enabled
		c.MaxCachingTime = day
	}

	c.Prefetching = true
	c.PrefetchThreshold = 0
}
