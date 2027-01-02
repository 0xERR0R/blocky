package config

import (
	"time"

	"github.com/creasty/defaults"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("CachingConfig", func() {
	var cfg Caching

	suiteBeforeEach()

	BeforeEach(func() {
		cfg = Caching{
			MaxCachingTime: Duration(time.Hour),
		}
	})

	Describe("IsEnabled", func() {
		It("should be true by default", func() {
			cfg := Caching{}
			Expect(defaults.Set(&cfg)).Should(Succeed())

			Expect(cfg.IsEnabled()).Should(BeTrue())
		})

		When("the config is disabled", func() {
			BeforeEach(func() {
				cfg = Caching{
					MaxCachingTime: Duration(time.Hour * -1),
				}
			})
			It("should be false", func() {
				Expect(cfg.IsEnabled()).Should(BeFalse())
			})
		})

		When("the config is enabled", func() {
			It("should be true", func() {
				Expect(cfg.IsEnabled()).Should(BeTrue())
			})
		})

		When("the config is disabled", func() {
			It("should be false", func() {
				cfg := Caching{
					MaxCachingTime: Duration(-1),
				}

				Expect(cfg.IsEnabled()).Should(BeFalse())
			})
		})
	})

	Describe("validate", func() {
		DescribeTable("keeps a time for a failed query that is within 1s and 5m",
			func(configured time.Duration) {
				cfg.CacheTimeFailure = Duration(configured)

				Expect(cfg.validate(logger)).Should(Succeed())

				Expect(cfg.CacheTimeFailure).Should(Equal(Duration(configured)))
				Expect(hook.Messages).ShouldNot(ContainElement(ContainSubstring("cacheTimeFailure")))
			},
			Entry("1s, the least", time.Second),
			Entry("30s", 30*time.Second),
			Entry("5m, the most", 5*time.Minute),
		)

		DescribeTable("sets a time for a failed query that is not valid to the default, with a warning",
			func(configured time.Duration) {
				cfg.CacheTimeFailure = Duration(configured)

				Expect(cfg.validate(logger)).Should(Succeed())

				Expect(cfg.CacheTimeFailure).Should(Equal(Duration(time.Second)))
				Expect(hook.Messages).Should(ContainElement(ContainSubstring("caching.cacheTimeFailure is not between 1 second and 5 minutes")))
			},
			Entry("0, which turns nothing off", time.Duration(0)),
			Entry("-1", -time.Minute),
			Entry("less than a second", 500*time.Millisecond),
			Entry("more than five minutes", time.Hour),
		)
	})

	Describe("LogConfig", func() {
		When("prefetching is enabled", func() {
			BeforeEach(func() {
				cfg = Caching{
					Prefetching: true,
				}
			})

			It("should return configuration", func() {
				cfg.LogConfig(logger)

				Expect(hook.Calls).ShouldNot(BeEmpty())
				Expect(hook.Messages).Should(ContainElement(ContainSubstring("prefetching:")))
			})
		})
		When("has any settings", func() {
			BeforeEach(func() {
				cfg = Caching{}
			})
			It("should return Exclude", func() {
				cfg.LogConfig(logger)

				Expect(hook.Calls).ShouldNot(BeEmpty())
				Expect(hook.Messages).Should(ContainElement(ContainSubstring("exclude:")))
			})
		})
		When("Exclude any settings", func() {
			BeforeEach(func() {
				cfg = Caching{Exclude: []string{"local"}}
			})
			It("should return Exclude and a list with values in it", func() {
				cfg.LogConfig(logger)

				Expect(hook.Calls).ShouldNot(BeEmpty())
				Expect(hook.Messages).Should(ContainElement(ContainSubstring("exclude:")))
				Expect(hook.Messages).Should(ContainElement(ContainSubstring("- local")))
			})
		})
	})

	Describe("EnablePrefetch", func() {
		When("caching is already enabled", func() {
			BeforeEach(func() {
				cfg = Caching{
					MaxCachingTime: Duration(time.Hour),
				}
			})

			It("should enable prefetching without changing MaxCachingTime", func() {
				cfg.EnablePrefetch()

				Expect(cfg.Prefetching).Should(BeTrue())
				Expect(cfg.PrefetchThreshold).Should(Equal(0))
				Expect(cfg.MaxCachingTime).Should(Equal(Duration(time.Hour)))
			})
		})

		When("caching is disabled", func() {
			BeforeEach(func() {
				cfg = Caching{
					MaxCachingTime: Duration(-1),
				}
			})

			It("should enable caching with 24h MaxCachingTime", func() {
				cfg.EnablePrefetch()

				Expect(cfg.Prefetching).Should(BeTrue())
				Expect(cfg.PrefetchThreshold).Should(Equal(0))
				Expect(cfg.MaxCachingTime).Should(Equal(Duration(24 * time.Hour)))
			})
		})
	})

	Describe("Exclude", func() {
		It("should be empty by default", func() {
			cfg := Caching{}
			Expect(defaults.Set(&cfg)).Should(Succeed())

			Expect(cfg.Exclude).Should(BeEmpty())
		})

		DescribeTable("accepts what Go compiles",
			func(exclude ...string) {
				cfg.Exclude = exclude

				compiled, err := cfg.CompileExclude()
				Expect(err).Should(Succeed())
				Expect(compiled).Should(HaveLen(len(exclude)))
				Expect(cfg.validate(logger)).Should(Succeed())
			},
			Entry("no entries"),
			Entry("several entries", "/lan$/", `/^.*\.host\.com$/`),
			Entry("surrounding spaces, which are trimmed", "/ lan$ /"),
			Entry("an empty pattern", "//"),
		)

		DescribeTable("rejects the rest, naming the entry",
			func(entry, reason string) {
				cfg.Exclude = []string{"/lan$/", entry}

				Expect(cfg.validate(logger)).Should(MatchError(SatisfyAll(
					ContainSubstring("'"+entry+"'"),
					ContainSubstring(reason),
				)))
			},
			Entry("an invalid regex", "/[]/", "missing closing ]"),
			Entry("a lookahead", "/(?=x)a/", "invalid or unsupported Perl syntax"),
			Entry("no slashes", "lan", "missing slashes"),
			Entry("a single slash", "/", "missing slashes"),
			Entry("an empty entry", "", "missing slashes"),
		)

		It("is checked with caching disabled too, as the resolver compiles it regardless", func() {
			cfg.MaxCachingTime = Duration(-1)
			cfg.Exclude = []string{"/[]/"}

			Expect(cfg.IsEnabled()).Should(BeFalse())
			Expect(cfg.validate(logger)).Should(HaveOccurred())
		})
	})
})
