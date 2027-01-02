package resolver

import (
	"context"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/0xERR0R/blocky/cache"
	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/alicebob/miniredis/v2"
	"github.com/creasty/defaults"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	goredis "github.com/redis/go-redis/v9"
)

var _ = Describe("CachingResolver with upstream groups", func() {
	// not the name that an upstream is asked for when it starts
	const name = "www.example.com."

	var (
		ctx       context.Context
		sutConfig config.Caching
		sutECS    config.ECS

		lock  sync.Mutex
		asked map[string]int
	)

	BeforeEach(func() {
		var cancel context.CancelFunc

		ctx, cancel = context.WithCancel(context.Background())
		DeferCleanup(cancel)

		sutConfig, sutECS = config.Caching{}, config.ECS{}
		Expect(defaults.Set(&sutConfig)).Should(Succeed())

		asked = make(map[string]int)
	})

	// upstream starts an upstream that answers a query for name with address, for every client
	// subnet, or without a record and with rcode if address is empty
	upstream := func(address string, rcode int) config.Upstream {
		return NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			res := new(dns.Msg)
			res.Rcode = rcode

			if address != "" {
				var err error

				res, err = util.NewMsgWithAnswer(request.Question[0].Name, 300, A, address)
				Expect(err).Should(Succeed())
			}

			if subnet := util.GetEdns0Option[*dns.EDNS0_SUBNET](request); subnet != nil {
				util.SetEdns0Option(res, withScope(subnet, 0))
			}

			if request.Question[0].Name == name {
				lock.Lock()
				defer lock.Unlock()

				asked[address]++
			}

			return res
		}).Start()
	}

	answering := func(address string) []config.Upstream {
		return []config.Upstream{upstream(address, dns.RcodeSuccess)}
	}

	queriesTo := func(address string) int {
		lock.Lock()
		defer lock.Unlock()

		return asked[address]
	}

	// instance returns a cache above the upstream groups, as a server puts them together
	instance := func(ctx context.Context, groups config.UpstreamGroups, decorator CacheDecorator) *CachingResolver {
		upstreams := defaultUpstreamsConfig
		upstreams.Groups = groups

		tree, err := NewUpstreamTreeResolver(ctx, upstreams, systemResolverBootstrap)
		Expect(err).Should(Succeed())

		below := NewECSResolver(sutECS)
		below.Next(tree)

		sut, err := NewCachingResolver(ctx, sutConfig, config.DNSSEC{}, sutECS, upstreams, tree, decorator)
		Expect(err).Should(Succeed())
		sut.Next(below)

		return sut
	}

	// The clients: the printer is of the default group, whose upstreams answer 192.0.2.1. The other
	// groups are for the laptop, and the upstreams of its group answer 192.0.2.2.
	printer := func() *Request { return newRequestWithClient(name, A, "198.51.100.7", "printer") }
	laptop := func() *Request { return newRequestWithClient(name, A, "192.0.2.7", "laptop") }

	own := func(request *Request) string {
		if request.ClientNames[0] == "laptop" {
			return "192.0.2.2"
		}

		return "192.0.2.1"
	}

	fromUpstream := func(address string) types.GomegaMatcher {
		return SatisfyAll(BeDNSRecord(name, A, address), HaveResponseType(ResponseTypeRESOLVED))
	}
	fromCache := func(address string) types.GomegaMatcher {
		return SatisfyAll(BeDNSRecord(name, A, address), HaveResponseType(ResponseTypeCACHED))
	}

	// either client asks first
	inBothOrders := func(spec func(first, second func() *Request)) {
		spec(printer, laptop)
		spec(laptop, printer)
	}

	DescribeTable("gives a client what the upstreams of its own group answered",
		func(groups ...string) {
			inBothOrders(func(first, second func() *Request) {
				upstreams := config.UpstreamGroups{upstreamDefaultCfgName: answering("192.0.2.1")}
				for i, group := range groups {
					upstreams[group] = answering([]string{"192.0.2.2", "192.0.2.3"}[i])
				}

				sut := instance(ctx, upstreams, nil)

				for _, request := range []*Request{first(), second()} {
					Expect(sut.Resolve(ctx, request)).Should(fromUpstream(own(request)))
				}

				for _, request := range []*Request{first(), second()} {
					Expect(sut.Resolve(ctx, request)).Should(fromCache(own(request)))
				}
			})
		},
		Entry("of a group of its name", "laptop"),
		Entry("of a group of its address", "192.0.2.7"),
		Entry("of a group of its subnet", "192.0.2.0/24"),
		Entry("of a group of a name with a wildcard", "lap*"),
		Entry("of the first of the groups that it matches", "lap*", "laptop"),
	)

	DescribeTable("keeps for the clients of a group alone that its upstreams have no record",
		func(rcode int) {
			inBothOrders(func(first, second func() *Request) {
				sut := instance(ctx, config.UpstreamGroups{
					upstreamDefaultCfgName: {upstream("", rcode)},
					"laptop":               answering("192.0.2.2"),
				}, nil)

				for _, kept := range []ResponseType{ResponseTypeRESOLVED, ResponseTypeCACHED} {
					for _, request := range []*Request{first(), second()} {
						answer := SatisfyAll(HaveNoAnswer(), HaveReturnCode(rcode))
						if own(request) == "192.0.2.2" {
							answer = BeDNSRecord(name, A, "192.0.2.2")
						}

						Expect(sut.Resolve(ctx, request)).Should(SatisfyAll(answer, HaveResponseType(kept)))
					}
				}
			})
		},
		Entry("the name", dns.RcodeNameError),
		Entry("the type", dns.RcodeSuccess),
	)

	It("asks the upstreams once for the clients of all the groups that have them", func() {
		shared := answering("192.0.2.1")
		sut := instance(ctx, config.UpstreamGroups{
			upstreamDefaultCfgName: shared,
			"laptop":               shared,
			"192.0.2.0/24":         answering("192.0.2.3"),
		}, nil)

		Expect(sut.Resolve(ctx, printer())).Should(fromUpstream("192.0.2.1"))
		Expect(sut.Resolve(ctx, laptop())).Should(fromCache("192.0.2.1"))
		Expect(queriesTo("192.0.2.1")).Should(Equal(1))
	})

	It("keeps the answers for client subnets for each group", func() {
		sutECS = config.ECS{Forward: true, SendUnroutable: true}
		sut := instance(ctx, config.UpstreamGroups{
			upstreamDefaultCfgName: answering("192.0.2.1"),
			"laptop":               answering("192.0.2.2"),
		}, nil)

		from := func(request *Request, subnet string) *Request {
			request.Req.SetEdns0(dns.DefaultMsgSize, false)
			util.SetEdns0Option(request.Req,
				newEdnsSubnetOption(net.ParseIP(subnet).To4(), ecsFamilyIPv4, config.ECSv4Mask(24)))

			return request
		}

		// the answer of either upstream is one for every subnet
		Expect(sut.Resolve(ctx, from(laptop(), "203.0.113.0"))).Should(fromUpstream("192.0.2.2"))
		Expect(sut.Resolve(ctx, from(laptop(), "198.51.100.0"))).Should(fromCache("192.0.2.2"))
		Expect(sut.Resolve(ctx, from(printer(), "203.0.113.0"))).Should(fromUpstream("192.0.2.1"))
		Expect(sut.Resolve(ctx, from(printer(), "198.51.100.0"))).Should(fromCache("192.0.2.1"))
	})

	It("empties the answers of every group when it is flushed", func() {
		sut := instance(ctx, config.UpstreamGroups{
			upstreamDefaultCfgName: answering("192.0.2.1"),
			"laptop":               answering("192.0.2.2"),
		}, nil)

		for range 2 {
			Expect(sut.Resolve(ctx, printer())).Should(fromUpstream("192.0.2.1"))
			Expect(sut.Resolve(ctx, laptop())).Should(fromUpstream("192.0.2.2"))

			sut.FlushCaches(ctx)
		}
	})

	It("chooses the group of a request once, for the cache and for the upstreams", func() {
		logger, hook := log.NewMockEntry()
		ctx, _ = log.NewCtx(ctx, logger)

		sut := instance(ctx, config.UpstreamGroups{
			upstreamDefaultCfgName: answering("192.0.2.1"),
			"lap*":                 answering("192.0.2.2"),
			"laptop":               answering("192.0.2.3"),
		}, nil)

		request := laptop()

		Expect(sut.Resolve(ctx, request)).Should(fromUpstream("192.0.2.2"))
		Expect(request.UpstreamGroup).Should(Equal("lap*"))
		Expect(slices.DeleteFunc(hook.Messages, func(message string) bool {
			return message != "client matches multiple groups"
		})).Should(HaveLen(1))
	})

	Describe("with Redis", func() {
		const channel = "test_sync"

		var server *miniredis.Miniredis

		BeforeEach(func() {
			var err error

			server, err = miniredis.Run()
			Expect(err).Should(Succeed())
			DeferCleanup(server.Close)
		})

		// share returns the Redis cache of an instance that runs until ctx is done
		share := func(ctx context.Context) CacheDecorator {
			client := goredis.NewClient(&goredis.Options{Addr: server.Addr()})
			DeferCleanup(client.Close)

			return func(inner cache.ExpiringCache[[]byte]) (cache.ExpiringCache[[]byte], error) {
				return cache.NewRedisExpiringByteCache(ctx, inner, client,
					cache.RedisOptions[[]byte]{Prefix: "test:", Channel: channel})
			}
		}

		// has waits until sut has count entries: its own, and those that the other instance sent
		has := func(sut *CachingResolver, count int) {
			Eventually(sut.resultCache.TotalCount).WithTimeout(3 * time.Second).Should(Equal(count))
		}

		DescribeTable("shares with another instance what the same upstreams answered, and nothing else",
			func(group, other string, same bool) {
				shared := answering("192.0.2.2")

				theirs := answering("192.0.2.3")
				if same {
					theirs = shared
				}

				here := instance(ctx, config.UpstreamGroups{upstreamDefaultCfgName: answering("192.0.2.1"), group: shared},
					share(ctx))
				there := instance(ctx, config.UpstreamGroups{upstreamDefaultCfgName: answering("192.0.2.4"), other: theirs},
					share(ctx))

				Eventually(func() int {
					return server.PubSubNumSub(channel)[channel]
				}).WithTimeout(3 * time.Second).Should(Equal(2))

				Expect(here.Resolve(ctx, laptop())).Should(fromUpstream("192.0.2.2"))
				Expect(here.Resolve(ctx, printer())).Should(fromUpstream("192.0.2.1"))
				has(there, 2)

				if same {
					Expect(there.Resolve(ctx, laptop())).Should(fromCache("192.0.2.2"))
				} else {
					Expect(there.Resolve(ctx, laptop())).Should(fromUpstream("192.0.2.3"))
				}

				// each instance has a default group of its own upstreams
				Expect(there.Resolve(ctx, printer())).Should(fromUpstream("192.0.2.4"))

				if same {
					has(here, 3)
				} else {
					has(here, 4)
				}

				Expect(here.Resolve(ctx, laptop())).Should(fromCache("192.0.2.2"))
				Expect(here.Resolve(ctx, printer())).Should(fromCache("192.0.2.1"))
			},
			Entry("a group of the same name with other upstreams", "laptop", "laptop", false),
			Entry("a group of another name with the same upstreams", "laptop", "192.0.2.0/24", true),
			Entry("a group of the same name with the same upstreams", "laptop", "laptop", true),
		)

		DescribeTable("after a restart, gives what Redis has of the same upstreams alone",
			func(same bool) {
				before := answering("192.0.2.1")

				after := answering("192.0.2.2")
				if same {
					after = before
				}

				running, stop := context.WithCancel(ctx)
				DeferCleanup(stop)

				sut := instance(running, config.UpstreamGroups{upstreamDefaultCfgName: before}, share(running))
				Expect(sut.Resolve(running, printer())).Should(fromUpstream("192.0.2.1"))
				Eventually(server.Keys).WithTimeout(3 * time.Second).Should(HaveLen(1))

				stop()

				sut = instance(ctx, config.UpstreamGroups{upstreamDefaultCfgName: after}, share(ctx))
				Expect(sut.resultCache.TotalCount()).Should(Equal(1))

				if same {
					Expect(sut.Resolve(ctx, printer())).Should(fromCache("192.0.2.1"))
				} else {
					Expect(sut.Resolve(ctx, printer())).Should(fromUpstream("192.0.2.2"))
				}
			},
			Entry("with the upstreams of before", true),
			Entry("with other upstreams", false),
		)

		It("neither gives nor reloads what an older version kept", func() {
			const older = "\x00\x01www.example.com"

			kept, err := util.NewMsgWithAnswer(name, 300, A, "192.0.2.9")
			Expect(err).Should(Succeed())

			packed, err := kept.Pack()
			Expect(err).Should(Succeed())
			Expect(server.Set("test:"+older, string(packed))).Should(Succeed())
			server.SetTTL("test:"+older, time.Hour)

			sutConfig.Prefetching = true
			sut := instance(ctx, config.UpstreamGroups{upstreamDefaultCfgName: answering("192.0.2.1")}, share(ctx))
			Expect(sut.resultCache.TotalCount()).Should(Equal(1))

			val, ttl := sut.reloadCacheEntry(ctx, older)
			Expect(val).Should(BeNil())
			Expect(ttl).Should(BeZero())
			Expect(queriesTo("192.0.2.1")).Should(BeZero())

			Expect(sut.Resolve(ctx, printer())).Should(fromUpstream("192.0.2.1"))
		})
	})
})
