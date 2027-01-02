package resolver

import (
	"context"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("ConditionalUpstreamResolver clientMapping", Label("conditionalResolver"), func() {
	const (
		// the default client, outside every clientMapping entry
		other = "10.1.1.1"

		globalIP   = "192.0.2.1"
		subnetIP   = "192.0.2.2"
		longerIP   = "192.0.2.3"
		laptopIP   = "192.0.2.4"
		upstreamIP = "203.0.113.1"
	)

	var (
		sut *ConditionalUpstreamResolver
		m   *mockResolver
		cfg config.ConditionalUpstream

		ctx context.Context
	)

	// answering returns an upstream that answers every query with ip
	answering := func(ip string) []config.Upstream {
		upstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			response, _ := util.NewMsgWithAnswer(request.Question[0].Name, 300, A, ip)

			return response
		})

		return []config.Upstream{upstream.Start()}
	}

	// noAnswer returns an upstream that answers every query with NODATA
	noAnswer := func() []config.Upstream {
		upstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			return new(dns.Msg).SetReply(request)
		})

		return []config.Upstream{upstream.Start()}
	}

	mapping := func(upstreams map[string][]config.Upstream) config.ConditionalUpstreamMapping {
		return config.ConditionalUpstreamMapping{Upstreams: upstreams}
	}

	BeforeEach(func() {
		var cancelFn context.CancelFunc

		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		global, subnet := answering(globalIP), answering(subnetIP)

		cfg = config.ConditionalUpstream{
			Mapping: mapping(map[string][]config.Upstream{
				"printer.home.example": global,
				"corp.example":         global,
				"shared.example":       global,
				".":                    global,
			}),
			ClientMapping: map[string]config.ConditionalUpstreamMapping{
				"192.168.68.0/22": mapping(map[string][]config.Upstream{
					"Home.example":     subnet,
					"vpn.corp.example": subnet,
					"shared.example":   subnet,
				}),
				"192.168.68.0/24": mapping(map[string][]config.Upstream{"home.example": answering(longerIP)}),
				"Laptop, phone*": mapping(map[string][]config.Upstream{
					"home.example": answering(laptopIP),
					".":            subnet,
				}),
				"192.168.70.9": {},
			},
		}
	})

	JustBeforeEach(func() {
		var err error

		sut, err = NewConditionalUpstreamResolver(ctx, cfg, defaultUpstreamsConfig, systemResolverBootstrap)
		Expect(err).Should(Succeed())

		m = &mockResolver{
			AnswerFn: func(qType dns.Type, qName string) (*dns.Msg, error) {
				return util.NewMsgWithAnswer(qName, 300, qType, upstreamIP)
			},
		}
		m.On("Resolve", mock.Anything)
		sut.Next(m)
	})

	var first Resolver

	JustBeforeEach(func() { first = sut })

	resolve := func(question, ip string, names ...string) (*Response, error) {
		return first.Resolve(ctx, newRequestWithClient(question, A, ip, names...))
	}

	conditional := func(question, answer string) OmegaMatcher {
		return SatisfyAll(BeDNSRecord(question, A, answer), HaveResponseType(ResponseTypeCONDITIONAL))
	}

	fromUpstream := func(question string, rType ResponseType) OmegaMatcher {
		return SatisfyAll(BeDNSRecord(question, A, upstreamIP), HaveResponseType(rType))
	}

	DescribeTable("asks the upstream of the client's most specific entry",
		func(ip string, names []string, answer string) {
			Expect(resolve("nas.home.example.", ip, names...)).Should(conditional("nas.home.example.", answer))
			m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
		},
		Entry("the only matching CIDR", "192.168.69.1", nil, subnetIP),
		Entry("the longest of two matching CIDRs", "192.168.68.9", nil, longerIP),
		Entry("a client name over a CIDR", "192.168.68.9", []string{"laptop"}, laptopIP),
		Entry("a client name with a wildcard", other, []string{"Phone-1"}, laptopIP),
	)

	It("leaves a domain that only other clients have mapped to the next resolver", func() {
		Expect(resolve("nas.home.example.", other)).Should(fromUpstream("nas.home.example.", ResponseTypeRESOLVED))
		// an empty entry, for an address in 192.168.68.0/22
		Expect(resolve("nas.home.example.", "192.168.70.9")).
			Should(fromUpstream("nas.home.example.", ResponseTypeRESOLVED))
	})

	It("treats a request without a client as one of a client without an entry", func() {
		Expect(first.Resolve(ctx, newRequest("nas.home.example.", A))).
			Should(fromUpstream("nas.home.example.", ResponseTypeRESOLVED))
	})

	DescribeTable("applies mapping in addition to the client's entry",
		func(question, ip, answer string) {
			Expect(resolve(question, ip)).Should(conditional(question, answer))
			m.AssertNotCalled(GinkgoT(), "Resolve", mock.Anything)
		},
		Entry("a more specific domain of mapping", "printer.home.example.", "192.168.69.1", globalIP),
		Entry("a more specific domain of the entry", "x.vpn.corp.example.", "192.168.69.1", subnetIP),
		Entry("its parent, in mapping only", "mail.corp.example.", "192.168.69.1", globalIP),
		Entry("the same domain in both", "shared.example.", "192.168.69.1", subnetIP),
		Entry("the same domain in both, for a client without an entry", "shared.example.", other, globalIP),
		Entry("a client with an empty entry", "shared.example.", "192.168.70.9", globalIP),
		Entry("an unqualified name", "test.", "192.168.69.1", globalIP),
	)

	It("asks the client's upstream for an unqualified name", func() {
		Expect(resolve("test.", other, "laptop")).Should(conditional("test.", subnetIP))
	})

	When("entries map a domain to the same upstreams", func() {
		BeforeEach(func() {
			cfg.ClientMapping["10.2.0.0/16"] = mapping(map[string][]config.Upstream{
				"shared.example": cfg.Mapping.Upstreams["shared.example"],
				"corp.example":   answering(laptopIP),
			})
		})

		It("creates one resolver for it", func() {
			view := sut.viewOf(newRequestWithClient("shared.example.", A, "10.2.0.1"))

			Expect(view.mapping["shared.example"].resolver).
				Should(BeIdenticalTo(sut.global.mapping["shared.example"].resolver))
			Expect(view.mapping["corp.example"].resolver).
				ShouldNot(BeIdenticalTo(sut.global.mapping["corp.example"].resolver))
		})
	})

	When("clientMapping is the only configuration", func() {
		BeforeEach(func() { cfg.Mapping = config.ConditionalUpstreamMapping{} })

		It("is enabled and maps for the client", func() {
			Expect(sut.IsEnabled()).Should(BeTrue())
			Expect(resolve("nas.home.example.", "192.168.69.1")).Should(conditional("nas.home.example.", subnetIP))
			Expect(resolve("shared.example.", other)).Should(fromUpstream("shared.example.", ResponseTypeRESOLVED))
		})
	})

	When("the mapped domain is in arpa", func() {
		BeforeEach(func() {
			cfg.ClientMapping["192.168.68.0/22"].Upstreams["1.168.192.in-addr.arpa"] = answering(subnetIP)
		})

		DescribeTable("marks its ancestor as an existing name for the client only",
			func(ip string, exists bool) {
				_, err := resolve("168.192.in-addr.arpa.", ip)
				Expect(err).Should(Succeed())
				Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(Equal(exists))
			},
			Entry("a client with the entry", "192.168.69.1", true),
			Entry("another client", other, false),
		)
	})

	Describe("below the cache", func() {
		const client = "192.168.69.1"

		JustBeforeEach(func() {
			cachingCfg, err := config.WithDefaults[config.Caching]()
			Expect(err).Should(Succeed())

			caching, err := NewCachingResolver(ctx, cachingCfg, config.DNSSEC{}, config.ECS{}, config.Upstreams{}, nil, nil, nil)
			Expect(err).Should(Succeed())

			chain := Chain(caching, sut, m)
			sut.ShareClientMapping(chain)
			first = chain
		})

		It("doesn't answer a client from what is kept for clients without the mapping", func() {
			Expect(resolve("nas.home.example.", other)).Should(fromUpstream("nas.home.example.", ResponseTypeRESOLVED))
			Expect(resolve("nas.home.example.", client)).Should(conditional("nas.home.example.", subnetIP))
			// which stays in the cache for them
			Expect(resolve("nas.home.example.", other)).Should(fromUpstream("nas.home.example.", ResponseTypeCACHED))
			m.AssertNumberOfCalls(GinkgoT(), "Resolve", 1)
		})

		It("still answers a client with an entry from the cache for other names", func() {
			Expect(resolve("example.org.", other)).Should(fromUpstream("example.org.", ResponseTypeRESOLVED))
			Expect(resolve("example.org.", client)).Should(fromUpstream("example.org.", ResponseTypeCACHED))
		})

		When("a rewrite leads to the client's domain", func() {
			BeforeEach(func() {
				cfg.Rewrite = map[string]string{"example.com": "home.example"}
				cfg.FallbackUpstream = true
			})

			It("doesn't answer a client from what is kept for the original name", func() {
				Expect(resolve("nas.example.com.", other)).Should(fromUpstream("nas.example.com.", ResponseTypeRESOLVED))
				Expect(resolve("nas.example.com.", client)).Should(conditional("nas.example.com.", subnetIP))
			})
		})

		When("a rewrite to the root leads to the client's domain", func() {
			BeforeEach(func() {
				cfg.Rewrite = map[string]string{"example.com": ""}
				delete(cfg.Mapping.Upstreams, ".")
			})

			It("doesn't answer a client from what is kept for the original name", func() {
				Expect(resolve("nas.example.com.", other)).Should(fromUpstream("nas.example.com.", ResponseTypeRESOLVED))
				Expect(resolve("nas.example.com.", other, "laptop")).Should(conditional("nas.example.com.", subnetIP))
			})
		})

		When("the client's domain ends in an escaped dot", func() {
			BeforeEach(func() {
				cfg.ClientMapping["192.168.68.0/22"].Upstreams[`printer\.`] = answering(subnetIP)
			})

			It("doesn't answer a client from what is kept for clients without the mapping", func() {
				Expect(resolve(`printer\..`, other)).Should(fromUpstream(`printer\..`, ResponseTypeRESOLVED))
				Expect(resolve(`printer\..`, client)).Should(conditional(`printer\..`, subnetIP))
			})
		})

		When("the client's upstream has no answer and the query falls back", func() {
			BeforeEach(func() {
				cfg.Rewrite = map[string]string{"example.com": "shared.example"}
				cfg.FallbackUpstream = true
				cfg.ClientMapping["192.168.68.0/22"].Upstreams["shared.example"] = noAnswer()
			})

			It("doesn't keep the fallback's answer for clients whose own upstream has one", func() {
				Expect(resolve("nas.example.com.", client)).Should(fromUpstream("nas.example.com.", ResponseTypeRESOLVED))
				Expect(resolve("nas.example.com.", other)).Should(conditional("nas.example.com.", globalIP))
			})
		})
	})

	Describe("below a cache that reloads answers by client subnet", func() {
		const (
			// has an empty entry, and the address of its /24 is in 192.168.68.0/22, which has one
			guest   = "192.168.70.9"
			guestIP = "203.0.113.2"
		)

		var (
			caching  *CachingResolver
			internal *MockUDPUpstreamServer
		)

		BeforeEach(func() {
			internal = NewMockUDPUpstreamServer().WithAnswerRR("nas.home.example. 300 IN A " + subnetIP)
			cfg.ClientMapping["192.168.68.0/22"].Upstreams["Home.example"] = []config.Upstream{internal.Start()}
		})

		JustBeforeEach(func() {
			upstreamsCfg := defaultUpstreamsConfig
			upstreamsCfg.Groups = config.UpstreamGroups{
				upstreamDefaultCfgName: answering(upstreamIP),
				guest:                  answering(guestIP),
			}

			tree, err := NewUpstreamTreeResolver(ctx, upstreamsCfg, systemResolverBootstrap)
			Expect(err).Should(Succeed())

			cachingCfg, err := config.WithDefaults[config.Caching]()
			Expect(err).Should(Succeed())

			ecsCfg := config.ECS{IPv4Mask: 24}

			caching, err = NewCachingResolver(ctx, cachingCfg, config.DNSSEC{}, ecsCfg, upstreamsCfg, tree, nil, nil)
			Expect(err).Should(Succeed())

			chain := Chain(caching, sut, NewECSResolver(ecsCfg), tree)
			sut.ShareClientMapping(chain)
			first = chain
		})

		// reload does for the answer that guest got what prefetching does
		reload := func(question string) *[]byte {
			request := newRequestWithClient(question, A, guest)
			key := cacheKey(caching.views[guest], request.Req.Question[0],
				subnetName(upstreamOption(&caching.ecs, request)))

			kept, _ := caching.resultCache.Get(key)
			Expect(kept).ShouldNot(BeNil())

			val, _ := caching.reloadCacheEntry(ctx, key)

			return val
		}

		It("doesn't ask the upstream that the address of the subnet has mapped", func() {
			// the upstream is also asked when it starts
			asked := internal.GetCallCount()

			Expect(resolve("nas.home.example.", guest)).Should(BeDNSRecord("nas.home.example.", A, guestIP))
			Expect(reload("nas.home.example.")).Should(BeNil())
			Expect(internal.GetCallCount()).Should(Equal(asked))
		})

		It("still asks the upstream group of the answer for other names", func() {
			Expect(resolve("example.org.", guest)).Should(BeDNSRecord("example.org.", A, guestIP))

			val := reload("example.org.")
			Expect(val).ShouldNot(BeNil())

			msg := new(dns.Msg)
			Expect(msg.Unpack(*val)).Should(Succeed())
			Expect(msg).Should(BeDNSRecord("example.org.", A, guestIP))
		})
	})

	Describe("below the cache of resolution failures", func() {
		const client = "192.168.69.1"

		JustBeforeEach(func() {
			chain := Chain(NewFailureCacheResolver(newFailures(), m), sut, m)
			sut.ShareClientMapping(chain)
			first = chain
		})

		It("doesn't refuse a client's query for a failure of the upstream that others ask", func() {
			m.ResolveFn = func(_ context.Context, request *Request) (*Response, error) {
				return &Response{Res: new(dns.Msg).SetRcode(request.Req, dns.RcodeServerFailure), RType: ResponseTypeRESOLVED}, nil
			}

			Expect(resolve("nas.home.example.", other)).Should(HaveReturnCode(dns.RcodeServerFailure))
			// refused from the cache of failures
			Expect(resolve("nas.home.example.", other)).Should(HaveResponseType(ResponseTypeCACHED))
			m.AssertNumberOfCalls(GinkgoT(), "Resolve", 1)

			Expect(resolve("nas.home.example.", client)).Should(conditional("nas.home.example.", subnetIP))
		})

		When("the client's upstream fails", func() {
			var failing *MockUDPUpstreamServer

			BeforeEach(func() {
				failing = NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
					return new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
				})
				cfg.ClientMapping["192.168.68.0/22"].Upstreams["Home.example"] = []config.Upstream{failing.Start()}
			})

			It("doesn't refuse the query of others for the failure, nor the client's own next one", func() {
				Expect(resolve("nas.home.example.", client)).Should(HaveReturnCode(dns.RcodeServerFailure))
				Expect(resolve("nas.home.example.", other)).Should(fromUpstream("nas.home.example.", ResponseTypeRESOLVED))

				asked := failing.GetCallCount()
				Expect(resolve("nas.home.example.", client)).Should(HaveReturnCode(dns.RcodeServerFailure))
				Expect(failing.GetCallCount()).Should(BeNumerically(">", asked))
			})
		})
	})

	Describe("below DNSSEC validation", func() {
		JustBeforeEach(func() {
			// the root is signed with another key: every answer of the general upstream is bogus
			dnssecResolver, err := NewDNSSECResolver(ctx, config.DNSSEC{
				Validate:           true,
				MaxChainDepth:      10,
				MaxUpstreamQueries: 30,
			}, newFailures(), m)
			Expect(err).Should(Succeed())

			chain := Chain(dnssecResolver, sut, m)
			sut.ShareClientMapping(chain)
			first = chain
		})

		It("doesn't refuse a client's query for a failure of the upstream that others ask", func() {
			Expect(resolve("nas.home.example.", other)).Should(HaveReturnCode(dns.RcodeServerFailure))
			calls := len(m.Calls)
			// refused from the cache of failures
			Expect(resolve("nas.home.example.", other)).Should(HaveReturnCode(dns.RcodeServerFailure))
			Expect(m.Calls).Should(HaveLen(calls))

			Expect(resolve("nas.home.example.", "192.168.69.1")).Should(conditional("nas.home.example.", subnetIP))
		})

		When("the client's upstream has no answer and the query falls back", func() {
			BeforeEach(func() {
				cfg.Rewrite = map[string]string{"example.com": "shared.example"}
				cfg.FallbackUpstream = true
				cfg.ClientMapping["192.168.68.0/22"].Upstreams["shared.example"] = noAnswer()
			})

			It("doesn't refuse the query of others for the failure", func() {
				Expect(resolve("nas.example.com.", "192.168.69.1")).Should(HaveReturnCode(dns.RcodeServerFailure))
				Expect(resolve("nas.example.com.", other)).Should(conditional("nas.example.com.", globalIP))
			})
		})
	})
})
