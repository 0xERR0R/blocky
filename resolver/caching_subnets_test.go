package resolver

import (
	"time"

	"github.com/0xERR0R/blocky/cache"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// reloadingCache is a cache that reloads entries, as the prefetching cache does
type reloadingCache struct {
	cache.ExpiringCache[[]byte]

	publish func(key string, val *[]byte, ttl time.Duration)
}

func (c *reloadingCache) SetReloadPublisher(publish func(key string, val *[]byte, ttl time.Duration)) {
	c.publish = publish
}

var _ = Describe("subnetCache", func() {
	// The Redis cache asks the cache below it for this (cache.ReloadPublishable): without it the
	// entries that prefetching reloads would no longer reach the other instances
	It("passes the publisher of reloaded entries on to a cache below that reloads", func() {
		var published []string

		below := &reloadingCache{}
		(&subnetCache{ExpiringCache: below}).SetReloadPublisher(func(key string, _ *[]byte, _ time.Duration) {
			published = append(published, key)
		})

		Expect(below.publish).ShouldNot(BeNil())
		below.publish("key", nil, time.Second)
		Expect(published).Should(Equal([]string{"key"}))
	})

	It("takes it above a cache that does not reload, too", func() {
		Expect(func() {
			(&subnetCache{ExpiringCache: &putRecorder{}}).SetReloadPublisher(func(string, *[]byte, time.Duration) {})
		}).ShouldNot(Panic())
	})
})
