package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/creasty/defaults"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

// Put holds failure for key until ttl is over
func (e *failureEntries) Put(key failureID, failure *resolutionFailure, ttl time.Duration) {
	e.lock.Lock()
	defer e.lock.Unlock()

	e.put(key, failure, time.Now().Add(ttl))
}

// A query whose resolution failed is not asked again at once (RFC 9520 §3.2): the failure of the
// upstreams is kept where the query would go out, whatever protocol the upstream is asked over,
// and with and without validation.
var _ = Describe("A resolution failure", func() {
	why := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeProhibited, ExtraText: "not for you"}
	// what a client is told of it: the error, with its source in the text (RFC 8914 section 3)
	told := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeProhibited, ExtraText: "upstream: not for you"}

	// refusing answers a query with REFUSED and an extended DNS error
	refusing := func(request *dns.Msg) *dns.Msg {
		reply := new(dns.Msg).SetRcode(request, dns.RcodeRefused)
		util.SetEdns0Option(reply, why)

		return reply
	}

	// an upstream that answers every query as answer does, the resolver for it and how often it
	// was asked
	type upstream = func(answer func(request *dns.Msg) *dns.Msg) (resolver *UpstreamResolver, asked func() int)

	upstreams := defaultUpstreamsConfig
	upstreams.Timeout = config.Duration(timeout)

	resolverFor := func(upstream config.Upstream) *UpstreamResolver {
		return newUpstreamResolverUnchecked(newUpstreamConfig(upstream, upstreams), systemResolverBootstrap)
	}

	// connecting is resolverFor an upstream that answers at once over a transport that sets a
	// connection up first. A try has the time of the configuration's default, not the suite's,
	// which a handshake takes more than on a busy machine. It ends with its reply, so a spec
	// that passes is no slower, and one that fails waits for three tries.
	connecting := func(upstream config.Upstream) *UpstreamResolver {
		patient := upstreams
		patient.Timeout = config.Duration(2 * time.Second)

		return newUpstreamResolverUnchecked(newUpstreamConfig(upstream, patient), systemResolverBootstrap)
	}

	overUDP := func(answer func(*dns.Msg) *dns.Msg) (*UpstreamResolver, func() int) {
		server := NewMockUDPUpstreamServer().WithAnswerFn(answer)

		return resolverFor(server.Start()), server.GetCallCount
	}

	overHTTPS := func(answer func(*dns.Msg) *dns.Msg) (*UpstreamResolver, func() int) {
		var asked atomic.Int32

		resolver := connecting(newTestDOHUpstreamReplying(func(request *dns.Msg) *dns.Msg {
			asked.Add(1)

			return answer(request)
		}))
		resolver.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
			TLSClientConfig.InsecureSkipVerify = true

		return resolver, func() int { return int(asked.Load()) }
	}

	overQUIC := func(answer func(*dns.Msg) *dns.Msg) (*UpstreamResolver, func() int) {
		server := NewMockDoQUpstreamServer().WithReply(answer)

		resolver := connecting(server.Start())
		resolver.upstreamClient.(*quicUpstreamClient).tlsConfig.InsecureSkipVerify = true

		return resolver, server.GetCallCount
	}

	// keeping returns the resolvers that keep resolution failures, above next, and their cache:
	// the DNSSEC resolver, which validates with the trust anchors of the root zone if validate
	// is set, and below it the resolver that removes or forwards the client subnet and the one
	// that keeps the failures of the upstreams
	keeping := func(
		ctx context.Context, validate bool, next Resolver, settings ...config.Configurable,
	) (ChainedResolver, *FailureCache) {
		GinkgoHelper()

		kept := config.Caching{CacheTimeFailure: config.Duration(time.Second)}
		ecs := config.ECS{}

		for _, setting := range settings {
			switch setting := setting.(type) {
			case *config.Caching:
				kept = *setting
			case *config.ECS:
				ecs = *setting
			}
		}

		failures := NewFailureCache(kept, ecs)

		validator, err := NewDNSSECResolver(ctx, config.DNSSEC{Validate: validate}, failures, next)
		Expect(err).Should(Succeed())

		return Chain(validator, NewECSResolver(ecs), NewFailureCacheResolver(failures, next), next), failures
	}

	// query returns a query of a client, with EDNS: its reply can have an extended DNS error
	query := func() *Request {
		request := newRequest("example.com.", A)
		request.Req.SetEdns0(1232, false)

		return request
	}

	// keyOf names the query in the cache as it goes out: with validation it asks for the
	// signatures, with the payload size of the DNSSEC resolver
	keyOf := func(validate bool) failureID {
		asked := query()

		if validate {
			asked.Req.IsEdns0().SetDo(true)
			asked.Req.IsEdns0().SetUDPSize(ednsUDPSize)
		}

		return failureKey(failureOfUpstreams, "", asked.Req, nil)
	}

	// later lets the time pass until the refusal of the query has just ended: the cache holds
	// its failure for failureMemory more, so that the next failure counts as one that follows
	later := func(failures *FailureCache, validate bool) {
		GinkgoHelper()

		failure, left := failures.entries[failureOfUpstreams].Get(keyOf(validate))
		Expect(failure).ShouldNot(BeNil())
		Expect(left).Should(BeNumerically(">", failureMemory))

		failures.entries[failureOfUpstreams].Put(keyOf(validate), failure, failureMemory)
	}

	DescribeTable("that is a failure reply is asked for once while it is kept, and again after that",
		func(ctx context.Context, failing upstream, validate bool) {
			resolver, asked := failing(refusing)
			sut, failures := keeping(ctx, validate, resolver)

			for n := range 3 {
				request := query()
				request.Req.Id = dns.Id()

				resp, err := sut.Resolve(ctx, request)
				Expect(err).Should(Succeed())
				Expect(resp).Should(HaveReturnCode(dns.RcodeRefused))
				Expect(resp.Res.Id).Should(Equal(request.Req.Id))
				Expect(util.GetEdns0Option[*dns.EDNS0_EDE](resp.Res)).Should(Equal(told))

				// the first is the reply of the upstream, the others come from blocky's memory
				if n == 0 {
					Expect(resp.RType).Should(Equal(ResponseTypeRESOLVED))
				} else {
					Expect(resp.RType).Should(Equal(ResponseTypeCACHED))
					Expect(resp.Reason).Should(Equal("CACHED FAILURE"))
				}
			}

			Expect(asked()).Should(Equal(1))

			later(failures, validate)

			Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
			Expect(asked()).Should(Equal(2))
		},
		Entry("over UDP", overUDP, false),
		Entry("over HTTPS", overHTTPS, false),
		Entry("over QUIC", overQUIC, false),
		Entry("over UDP, with validation", overUDP, true),
		Entry("over HTTPS, with validation", overHTTPS, true),
		Entry("over QUIC, with validation", overQUIC, true),
	)

	It("that is a failure reply over TLS is asked for once while it is kept", func(ctx context.Context) {
		server := NewMockDoTUpstreamServer().WithAnswerError(dns.RcodeRefused)

		resolver := connecting(server.Start())
		client, ok := resolver.upstreamClient.(*dnsUpstreamClient)
		Expect(ok).Should(BeTrue())
		client.tcpClient.TLSConfig.InsecureSkipVerify = true
		DeferCleanup(client.Close)

		sut, _ := keeping(ctx, false, resolver)

		for range 3 {
			Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
		}

		Expect(server.GetCallCount()).Should(Equal(1))
	})

	It("that is no reply is tried once while it is kept, and again after that", func(ctx context.Context) {
		resolver, asked := overUDP(func(*dns.Msg) *dns.Msg { return nil })
		sut, failures := keeping(ctx, false, resolver)

		_, err := sut.Resolve(ctx, query())
		Expect(err).Should(HaveOccurred())

		tries := asked()
		Expect(tries).Should(BeNumerically(">", 0))

		// what the client gets is the error of the query that failed, at once
		start := time.Now()

		_, again := sut.Resolve(ctx, query())
		Expect(again).Should(MatchError(ContainSubstring("not tried again yet: " + err.Error())))
		Expect(time.Since(start)).Should(BeNumerically("<", timeout))
		Expect(asked()).Should(Equal(tries))

		later(failures, false)

		_, err = sut.Resolve(ctx, query())
		Expect(err).Should(HaveOccurred())
		Expect(asked()).Should(BeNumerically(">", tries))
	})

	It("that is no reply of an upstream that stays silent is waited for once while it is kept", func(ctx context.Context) {
		// the answer comes when the query has been given up
		server := NewMockUDPUpstreamServer().WithAnswerRR("example.com. 300 IN A 192.0.2.1").WithDelay(4 * timeout)
		sut, _ := keeping(ctx, false, resolverFor(server.Start()))

		start := time.Now()

		_, err := sut.Resolve(ctx, query())
		Expect(err).Should(HaveOccurred())
		Expect(time.Since(start)).Should(BeNumerically(">=", timeout))

		tries := server.GetCallCount()
		Expect(tries).Should(BeNumerically(">", 0))

		start = time.Now()

		_, again := sut.Resolve(ctx, query())
		Expect(again).Should(MatchError(ContainSubstring("not tried again yet: " + err.Error())))
		Expect(time.Since(start)).Should(BeNumerically("<", timeout))
		Expect(server.GetCallCount()).Should(Equal(tries))
	})

	It("ends when the upstream has an answer after the time for which it is kept", func(ctx context.Context) {
		var recovered atomic.Bool

		resolver, asked := overUDP(func(request *dns.Msg) *dns.Msg {
			if recovered.Load() {
				return rrAnswerFn("example.com. 300 IN A 192.0.2.1")(request)
			}

			return refusing(request)
		})
		sut, failures := keeping(ctx, false, resolver)

		Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))

		// The name stays failed for the time that is left, although its upstream answers again
		recovered.Store(true)
		Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
		Expect(asked()).Should(Equal(1))

		later(failures, false)

		Expect(sut.Resolve(ctx, query())).Should(BeDNSRecord("example.com.", A, "192.0.2.1"))
		Expect(asked()).Should(Equal(2))
		Expect(keptFailures(failures)).Should(BeZero(), "the row of failures has ended")
	})

	// A reply that is truncated over UDP is asked for again over TCP. If that fails, or the reply
	// over TCP is truncated too, the query got no reply: a truncated one is one to ignore
	// (RFC 2181 §9), whatever it holds of an answer.
	DescribeTable("that is a truncated reply over UDP which TCP does not complete is kept, follows the one before, and ends with an answer",
		func(ctx context.Context, overTCP bool, told string) {
			var truncated atomic.Bool

			truncated.Store(true)

			answer := func(request *dns.Msg) *dns.Msg {
				reply := replyWithRR(request, "example.com. 300 IN A 192.0.2.1")
				reply.Truncated = truncated.Load()

				return reply
			}
			server := newMockTCPUDPUpstreamServer(answer, answer)

			var resolver *UpstreamResolver
			if overTCP {
				resolver = connecting(server.Start())
			} else {
				resolver = resolverFor(server.StartUDPOnly()) // TCP connections are refused
			}

			sut, failures := keeping(ctx, false, resolver)

			for n, kept := range []time.Duration{time.Second, 2 * time.Second} {
				_, err := sut.Resolve(ctx, query())
				Expect(err).Should(MatchError(ContainSubstring(told)))
				Expect(server.UDPCallCount()).Should(Equal(n + 1))

				// within the time of the failure the query is not asked again
				_, again := sut.Resolve(ctx, query())
				Expect(again).Should(MatchError(ContainSubstring("not tried again yet: " + err.Error())))
				Expect(server.UDPCallCount()).Should(Equal(n + 1))

				// the second failure follows the first: a truncated reply ends no row of failures
				failure, _ := failures.entries[failureOfUpstreams].Get(keyOf(false))
				Expect(failure.refused).Should(Equal(kept))

				later(failures, false)
			}

			// after that time the upstream is asked again, and its answer ends the row
			truncated.Store(false)

			Expect(sut.Resolve(ctx, query())).Should(BeDNSRecord("example.com.", A, "192.0.2.1"))
			Expect(server.UDPCallCount()).Should(Equal(3))
			Expect(keptFailures(failures)).Should(BeZero(), "the row of failures has ended")
		},
		Entry("when TCP gives no reply", false, "UDP response is truncated and TCP fallback failed"),
		Entry("when the reply over TCP is truncated too", true, "sent a truncated reply"),
	)

	// An upstream whose reply is truncated where it cannot be asked again for has given none: the
	// group has the answer of another upstream, and the query has not failed.
	DescribeTable("that is a truncated reply of one upstream is none when another upstream of the group answers",
		func(ctx context.Context, strategy config.UpstreamStrategy) {
			truncated := func(request *dns.Msg) *dns.Msg {
				reply := replyWithRR(request, "example.com. 300 IN A 192.0.2.1")
				reply.Truncated = true

				return reply
			}
			truncating := newMockTCPUDPUpstreamServer(truncated, truncated)

			// the other upstream answers when the truncated reply over TCP is on its way, or when it
			// has waited for that in vain: the truncated reply is the first of the two wherever both
			// upstreams are asked at once
			answering := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
				for range 100 {
					if truncating.TCPCallCount() > 0 {
						break
					}

					time.Sleep(time.Millisecond)
				}

				time.Sleep(timeout)

				return replyWithRR(request, "example.com. 300 IN A 192.0.2.2")
			})

			cfg := upstreams
			cfg.Strategy = strategy

			group, resolvers := config.NewUpstreamGroup("test", cfg, nil),
				[]Resolver{connecting(truncating.Start()), connecting(answering.Start())}

			var next Resolver = newParallelBestResolver(group, resolvers)
			if strategy == config.UpstreamStrategyStrict {
				next = newStrictResolver(group, resolvers)
			}

			sut, failures := keeping(ctx, false, next)

			// random asks one of the two first: the query is sent until the truncating one was asked
			for tries := 0; truncating.TCPCallCount() == 0; tries++ {
				Expect(tries).Should(BeNumerically("<", 100))
				Expect(sut.Resolve(ctx, query())).Should(BeDNSRecord("example.com.", A, "192.0.2.2"))
			}

			Expect(keptFailures(failures)).Should(BeZero())
		},
		Entry("with parallel_best", config.UpstreamStrategyParallelBest),
		Entry("with strict", config.UpstreamStrategyStrict),
		Entry("with random", config.UpstreamStrategyRandom),
	)

	It("does not stand in front of an answer that the cache of answers has", func(ctx context.Context) {
		var recovered atomic.Bool

		resolver, asked := overUDP(func(request *dns.Msg) *dns.Msg {
			if recovered.Load() {
				return rrAnswerFn("example.com. 300 IN A 192.0.2.1")(request)
			}

			return refusing(request)
		})

		cachingCfg := config.Caching{}
		Expect(defaults.Set(&cachingCfg)).Should(Succeed())

		failures := NewFailureCache(cachingCfg, config.ECS{})
		answers, err := NewCachingResolver(ctx, cachingCfg, config.DNSSEC{}, config.ECS{}, config.Upstreams{}, nil, nil, nil)
		Expect(err).Should(Succeed())

		sut := Chain(answers, NewFailureCacheResolver(failures, resolver), resolver)

		Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
		Expect(asked()).Should(Equal(1))

		// A query that asks the upstream for more, the signatures, is another one to the cache of
		// failures: it is asked, and its answer goes to the cache of answers
		recovered.Store(true)

		signed := query()
		signed.Req.IsEdns0().SetDo(true)
		Expect(sut.Resolve(ctx, signed)).Should(BeDNSRecord("example.com.", A, "192.0.2.1"))
		Expect(asked()).Should(Equal(2))

		// The query whose failure is kept gets that answer, and is not asked
		resp, err := sut.Resolve(ctx, query())
		Expect(err).Should(Succeed())
		Expect(resp).Should(SatisfyAll(BeDNSRecord("example.com.", A, "192.0.2.1"), HaveResponseType(ResponseTypeCACHED)))
		Expect(asked()).Should(Equal(2))
	})

	DescribeTable("goes when the cache of answers is flushed: its query is asked again",
		func(ctx context.Context, answersKept bool) {
			resolver, asked := overUDP(refusing)

			cachingCfg := config.Caching{}
			Expect(defaults.Set(&cachingCfg)).Should(Succeed())

			if !answersKept {
				cachingCfg.MaxCachingTime = -1
			}

			failures := NewFailureCache(cachingCfg, config.ECS{})
			answers, err := NewCachingResolver(ctx, cachingCfg, config.DNSSEC{}, config.ECS{}, config.Upstreams{}, nil, failures, nil)
			Expect(err).Should(Succeed())

			sut := Chain(answers, NewFailureCacheResolver(failures, resolver), resolver)

			for range 2 {
				Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
			}

			Expect(asked()).Should(Equal(1))

			// a validation failure and the failure of a lookup of the validator are kept in the same
			// cache, and go with it
			failures.keep(failureKey(failureOfValidation, "", query().Req, nil), failures.asking(), nil,
				&resolutionFailure{err: errors.New("bogus")}, time.Time{})
			failures.keep(failureKey(failureOfLookups, "", query().Req, nil), failures.asking(), nil,
				&resolutionFailure{err: errors.New("no keys")}, time.Time{})
			Expect(keptFailures(failures)).Should(Equal(3))

			answers.FlushCaches(ctx)

			Expect(keptFailures(failures)).Should(BeZero())
			Expect(failures.holdsNone(failureOfUpstreams)).Should(BeTrue())
			Expect(failures.holdsNone(failureOfValidation)).Should(BeTrue())
			Expect(failures.holdsNone(failureOfLookups)).Should(BeTrue())

			resp, err := sut.Resolve(ctx, query())
			Expect(err).Should(Succeed())
			Expect(resp).Should(SatisfyAll(HaveReturnCode(dns.RcodeRefused), HaveResponseType(ResponseTypeRESOLVED)))
			Expect(asked()).Should(Equal(2))

			// and it is kept again from there
			Expect(sut.Resolve(ctx, query())).Should(HaveResponseType(ResponseTypeCACHED))
			Expect(asked()).Should(Equal(2))
		},
		Entry("with the cache of answers", true),
		Entry("with the cache of answers off", false),
	)

	// After a flush nothing that was decided or asked before it shapes a reply: the failures that
	// were kept are gone, a query that was on its way leaves none, and none of them is one that a
	// later failure follows. That is so for a query of a client and for a lookup of the validator.
	DescribeTable("is not kept for a query that was on its way when the cache was emptied, and is a first one after it",
		func(ctx context.Context, kind failureKind) {
			var waits atomic.Bool

			asking, answered := make(chan struct{}), make(chan struct{})

			next := &mockResolver{}
			next.On("Resolve", mock.Anything)
			next.ResolveFn = func(context.Context, *Request) (*Response, error) {
				if waits.Swap(false) {
					close(asking)
					<-answered
				}

				return nil, errors.New("no reply")
			}

			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			sut := newFailureCacheResolver(kind, failures, next)
			sut.Next(next)

			key := failureKey(kind, "", query().Req, nil)

			// the failure after the two before it would be kept for four seconds
			for range 2 {
				_, err := sut.Resolve(ctx, query())
				Expect(err).Should(HaveOccurred())

				failure, _ := failures.entries[kind].Get(key)
				failures.entries[kind].Put(key, failure, failureMemory)
			}

			waits.Store(true)

			failed := make(chan error)

			go func() {
				_, err := sut.Resolve(ctx, query())
				failed <- err
			}()

			Eventually(asking).Should(BeClosed())
			failures.Clear()
			close(answered)
			Eventually(failed).Should(Receive(HaveOccurred()))

			Expect(failures.holdsNone(kind)).Should(BeTrue(), "the query was asked before the flush")

			// the next query is asked, and its failure follows none
			_, err := sut.Resolve(ctx, query())
			Expect(err).Should(HaveOccurred())
			next.AssertNumberOfCalls(GinkgoT(), "Resolve", 4)

			failure, _ := failures.entries[kind].Get(key)
			Expect(failure.refused).Should(Equal(time.Second))
		},
		Entry("a query of a client", failureOfUpstreams),
		Entry("a DS or DNSKEY lookup of the validator", failureOfLookups),
	)

	// With a useful response it "is not considered a resolution failure" (RFC 9520 §2), also if that
	// was on its way when the cache was emptied: the query is asked again
	It("is ended by the answer to a query that was on its way when the cache was emptied", func(ctx context.Context) {
		var calls atomic.Int32

		asking, answered := make(chan struct{}), make(chan struct{})

		next := &mockResolver{}
		next.On("Resolve", mock.Anything)
		next.ResolveFn = func(_ context.Context, request *Request) (*Response, error) {
			if calls.Add(1) > 1 {
				return nil, errors.New("no reply")
			}

			close(asking)
			<-answered

			return &Response{Res: new(dns.Msg).SetReply(request.Req), RType: ResponseTypeRESOLVED}, nil
		}

		sut, failures := keeping(ctx, false, next)

		answer := make(chan error)

		go func() {
			_, err := sut.Resolve(ctx, query())
			answer <- err
		}()

		Eventually(asking).Should(BeClosed())
		failures.Clear()

		// the same query fails after the flush, and is kept
		_, err := sut.Resolve(ctx, query())
		Expect(err).Should(HaveOccurred())

		close(answered)
		Eventually(answer).Should(Receive(Succeed()))

		Expect(keptFailures(failures)).Should(BeZero())
	})

	// Two requests for one query are asked at the same time, and one fails while the other is
	// answered. With a useful response it "is not considered a resolution failure" (RFC 9520
	// section 2): of the two, the later stands, whichever request was asked first.
	Describe("beside another request for its query", func() {
		var (
			next  *mockResolver
			calls atomic.Int32
			held  chan struct{}
		)

		noReply := errors.New("no reply")
		answer := func(request *Request) *Response {
			reply := new(dns.Msg).SetReply(request.Req)
			reply.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.IPv4(192, 0, 2, 1),
			}}

			return &Response{Res: reply, RType: ResponseTypeRESOLVED, Reason: "RESOLVED"}
		}

		BeforeEach(func() {
			calls.Store(0)

			held = make(chan struct{})

			next = &mockResolver{}
			next.On("Resolve", mock.Anything)
		})

		// asking starts a request whose query waits in the next resolver, and returns where its
		// result comes when held is closed
		asking := func(ctx context.Context, sut Resolver, waits int32) chan error {
			GinkgoHelper()

			done := make(chan error)

			go func() {
				_, err := sut.Resolve(ctx, query())
				done <- err
			}()

			Eventually(calls.Load).Should(Equal(waits))

			return done
		}

		It("goes when that request, which was asked before it, is answered after it", func(ctx context.Context) {
			next.ResolveFn = func(_ context.Context, request *Request) (*Response, error) {
				switch calls.Add(1) {
				case 1:
					<-held
				case 2:
					return nil, noReply
				}

				return answer(request), nil
			}

			sut, failures := keeping(ctx, false, next)
			answered := asking(ctx, sut, 1)

			_, err := sut.Resolve(ctx, query())
			Expect(err).Should(HaveOccurred())
			Expect(keptFailures(failures)).Should(Equal(1))

			close(held)
			Eventually(answered).Should(Receive(Succeed()))
			Expect(keptFailures(failures)).Should(BeZero())

			// the next request is asked
			Expect(sut.Resolve(ctx, query())).Should(BeDNSRecord("example.com.", A, "192.0.2.1"))
			Expect(calls.Load()).Should(Equal(int32(3)))
		})

		It("is a first one when that request was answered while its own was asked", func(ctx context.Context) {
			next.ResolveFn = func(_ context.Context, request *Request) (*Response, error) {
				switch calls.Add(1) {
				case 2:
					<-held
				case 3:
					return answer(request), nil
				}

				return nil, noReply
			}

			sut, failures := keeping(ctx, false, next)

			// a failure that is remembered: the next one would follow it
			_, err := sut.Resolve(ctx, query())
			Expect(err).Should(HaveOccurred())

			later(failures, false)

			failed := asking(ctx, sut, 2)

			Expect(sut.Resolve(ctx, query())).Should(BeDNSRecord("example.com.", A, "192.0.2.1"))
			Expect(keptFailures(failures)).Should(BeZero(), "the answer has ended the row of failures")

			close(held)
			Eventually(failed).Should(Receive(HaveOccurred()))

			failure, _ := failures.entries[failureOfUpstreams].Get(keyOf(false))
			Expect(failure.refused).Should(Equal(time.Second), "it follows no failure")
		})

		It("is one with a failure of that request which was kept while its own was asked", func(ctx context.Context) {
			next.ResolveFn = func(context.Context, *Request) (*Response, error) {
				if calls.Add(1) == 1 {
					<-held
				}

				return nil, noReply
			}

			sut, failures := keeping(ctx, false, next)
			failed := asking(ctx, sut, 1)

			// meanwhile the query fails twice: its second failure is refused for twice the time
			for range 2 {
				_, err := sut.Resolve(ctx, query())
				Expect(err).Should(HaveOccurred())

				later(failures, false)
			}

			close(held)
			Eventually(failed).Should(Receive(HaveOccurred()))

			failure, _ := failures.entries[failureOfUpstreams].Get(keyOf(false))
			Expect(failure.refused).Should(Equal(2*time.Second), "and not the time of a first failure again")
		})
	})

	DescribeTable("that follows another is kept for twice the time of the last one, up to a minute or to the first time",
		func(ctx context.Context, first time.Duration, seconds []int) {
			resolver, asked := overUDP(refusing)
			sut, failures := keeping(ctx, false, resolver, &config.Caching{CacheTimeFailure: config.Duration(first)})

			for n, kept := range seconds {
				Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
				Expect(asked()).Should(Equal(n + 1))

				failure, left := failures.entries[failureOfUpstreams].Get(keyOf(false))
				Expect(failure.refused).Should(Equal(time.Duration(kept) * time.Second))
				Expect(left).Should(BeNumerically("~", failure.refused+failureMemory, time.Second))

				later(failures, false)
			}
		},
		Entry("from the default of a second", time.Second, []int{1, 2, 4, 8, 16, 32, 60, 60}),
		Entry("from 40 seconds", 40*time.Second, []int{40, 60, 60}),
		Entry("from two minutes, which it stays", 2*time.Minute, []int{120, 120}),
		Entry("from five minutes, the most", 5*time.Minute, []int{300, 300}),
	)

	subnet := func(address string) *dns.EDNS0_SUBNET {
		return &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP(address).To4(),
		}
	}

	DescribeTable("is that of every query that asks the upstreams for the same, and of no other",
		func(ctx context.Context, change func(query *dns.Msg), same bool) {
			resolver, asked := overUDP(refusing)
			sut, _ := keeping(ctx, false, resolver)

			Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
			Expect(asked()).Should(Equal(1))

			other := query()
			change(other.Req)

			Expect(sut.Resolve(ctx, other)).Should(HaveReturnCode(dns.RcodeRefused))

			if same {
				Expect(asked()).Should(Equal(1))
			} else {
				Expect(asked()).Should(Equal(2))
			}
		},
		Entry("the name in another letter case", func(query *dns.Msg) { query.Question[0].Name = "EXAMPLE.com." }, true),
		Entry("the AD flag", func(query *dns.Msg) { query.AuthenticatedData = true }, true),
		// the query goes to an upstream with 1232 octets at least: what it has below that is the same
		Entry("a smaller payload size", func(query *dns.Msg) { query.IsEdns0().SetUDPSize(512) }, true),
		Entry("a larger payload size", func(query *dns.Msg) { query.IsEdns0().SetUDPSize(4096) }, false),
		Entry("another type", func(query *dns.Msg) { query.Question[0].Qtype = dns.TypeAAAA }, false),
		Entry("another class", func(query *dns.Msg) { query.Question[0].Qclass = dns.ClassCHAOS }, false),
		Entry("the CD flag", func(query *dns.Msg) { query.CheckingDisabled = true }, false),
		Entry("the DO flag", func(query *dns.Msg) { query.IsEdns0().SetDo(true) }, false),
		Entry("no RD flag", func(query *dns.Msg) { query.RecursionDesired = false }, false),
		// an upstream sends no extended error to such a query: its failure is not one for a client with EDNS
		Entry("no OPT record", func(query *dns.Msg) { query.Extra = nil }, false),
	)

	It("is that of a query without an OPT record too with validation, which asks every query with one",
		func(ctx context.Context) {
			resolver, asked := overUDP(refusing)
			sut, _ := keeping(ctx, true, resolver)

			Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))
			Expect(asked()).Should(Equal(1))

			plain := query()
			plain.Req.Extra = nil

			Expect(sut.Resolve(ctx, plain)).Should(HaveReturnCode(dns.RcodeRefused))
			Expect(asked()).Should(Equal(1))
		})

	It("is that of a query with a client subnet too when the subnet is not sent on", func(ctx context.Context) {
		resolver, asked := overUDP(refusing)
		sut, _ := keeping(ctx, false, resolver, &config.ECS{UseAsClient: true})

		Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeRefused))

		other := query()
		util.SetEdns0Option(other.Req, subnet("192.0.2.0"))

		Expect(sut.Resolve(ctx, other)).Should(HaveReturnCode(dns.RcodeRefused))
		Expect(asked()).Should(Equal(1))
	})

	It("is that of one client subnet when the subnet is sent on", func(ctx context.Context) {
		// not REFUSED, which an upstream can say of the subnet itself (RFC 7871 §7.3)
		resolver, asked := overUDP(func(request *dns.Msg) *dns.Msg {
			return new(dns.Msg).SetRcode(request, dns.RcodeNotImplemented)
		})
		sut, _ := keeping(ctx, false, resolver, &config.ECS{Forward: true})

		for n, address := range []string{"192.0.2.0", "192.0.2.0", "198.51.100.0", "198.51.100.0"} {
			request := query()
			util.SetEdns0Option(request.Req, subnet(address))

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeNotImplemented))
			Expect(asked()).Should(Equal(n/2 + 1))
		}

		// and a query without a subnet is another one
		Expect(sut.Resolve(ctx, query())).Should(HaveReturnCode(dns.RcodeNotImplemented))
		Expect(asked()).Should(Equal(3))
	})

	It("is that of the upstream group of the client", func(ctx context.Context) {
		first := NewMockUDPUpstreamServer().WithAnswerFn(refusing)
		second := NewMockUDPUpstreamServer().WithAnswerFn(refusing)

		groups := defaultUpstreamsConfig
		groups.Groups = config.UpstreamGroups{
			config.UpstreamDefaultCfgName: {first.Start()},
			"192.0.2.1":                   {second.Start()},
		}

		tree, err := NewUpstreamTreeResolver(ctx, groups, systemResolverBootstrap)
		Expect(err).Should(Succeed())

		failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
		sut := Chain(NewFailureCacheResolver(failures, tree), tree)

		// the upstreams were asked when the groups were made
		asked := func() []int { return []int{first.GetCallCount(), second.GetCallCount()} }
		before := asked()

		for _, client := range []string{"192.0.2.200", "192.0.2.200", "192.0.2.1", "192.0.2.1"} {
			request := query()
			request.ClientIP = net.ParseIP(client)

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeRefused))
		}

		Expect(asked()).Should(Equal([]int{before[0] + 1, before[1] + 1}))
	})

	It("goes for every upstream group, with the answers of every group, when the cache of answers is flushed",
		func(ctx context.Context) {
			// each upstream answers one name with an address of its own, and refuses every other
			answering := func(address string) *MockUDPUpstreamServer {
				return NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
					if request.Question[0].Name == "ok.example.com." {
						return rrAnswerFn("ok.example.com. 300 IN A " + address)(request)
					}

					return refusing(request)
				})
			}

			first, second := answering("192.0.2.1"), answering("192.0.2.2")

			groups := defaultUpstreamsConfig
			groups.Groups = config.UpstreamGroups{
				config.UpstreamDefaultCfgName: {first.Start()},
				"192.0.2.77":                  {second.Start()},
			}

			tree, err := NewUpstreamTreeResolver(ctx, groups, systemResolverBootstrap)
			Expect(err).Should(Succeed())

			cachingCfg := config.Caching{}
			Expect(defaults.Set(&cachingCfg)).Should(Succeed())

			failures := NewFailureCache(cachingCfg, config.ECS{})
			answers, err := NewCachingResolver(ctx, cachingCfg, config.DNSSEC{}, config.ECS{}, groups, tree, failures, nil)
			Expect(err).Should(Succeed())

			sut := Chain(answers, NewFailureCacheResolver(failures, tree), tree)

			// ask asks for a client of each group the name that fails and the name that is answered
			ask := func(from ResponseType) {
				GinkgoHelper()

				for client, address := range map[string]string{"192.0.2.200": "192.0.2.1", "192.0.2.77": "192.0.2.2"} {
					failed := query()
					failed.ClientIP = net.ParseIP(client)

					refused := SatisfyAll(HaveReturnCode(dns.RcodeRefused), HaveResponseType(from))
					answered := SatisfyAll(BeDNSRecord("ok.example.com.", A, address), HaveResponseType(from))

					Expect(sut.Resolve(ctx, failed)).Should(refused, client)
					Expect(sut.Resolve(ctx, newRequestWithClient("ok.example.com.", A, client))).Should(answered, client)
				}
			}

			// the upstreams were asked when the groups were made
			asked := func() []int { return []int{first.GetCallCount(), second.GetCallCount()} }
			before := asked()

			ask(ResponseTypeRESOLVED)
			ask(ResponseTypeCACHED)
			Expect(asked()).Should(Equal([]int{before[0] + 2, before[1] + 2}))

			answers.FlushCaches(ctx)

			ask(ResponseTypeRESOLVED)
			Expect(asked()).Should(Equal([]int{before[0] + 4, before[1] + 4}))
		})

	It("of a query in another form is not that of the query as clients send it", func(ctx context.Context) {
		// an upstream that takes no other EDNS version than 0
		resolver, asked := overUDP(func(request *dns.Msg) *dns.Msg {
			if request.IsEdns0().Version() != 0 {
				return new(dns.Msg).SetRcode(request, dns.RcodeFormatError)
			}

			return rrAnswerFn("example.com. 300 IN A 192.0.2.1")(request)
		})
		sut, _ := keeping(ctx, false, resolver)

		other := func() *Request {
			request := query()
			request.Req.IsEdns0().SetVersion(1)

			return request
		}

		Expect(sut.Resolve(ctx, other())).Should(HaveReturnCode(dns.RcodeFormatError))
		Expect(sut.Resolve(ctx, query())).Should(BeDNSRecord("example.com.", A, "192.0.2.1"))
		Expect(asked()).Should(Equal(2))

		// its own failure is kept
		Expect(sut.Resolve(ctx, other())).Should(HaveReturnCode(dns.RcodeFormatError))
		Expect(asked()).Should(Equal(2))
	})

	// The whole query goes to the upstream, so two queries are one only if all of it is the same
	It("of a query in another form is not that of another query in another form", func(ctx context.Context) {
		resolver, asked := overUDP(refusing)
		sut, _ := keeping(ctx, false, resolver)

		// one record, in the answer section of one query and in the authority section of the other
		with := func(answer bool) *Request {
			request := query()
			records := []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
				Txt: []string{"text"},
			}}

			if answer {
				request.Req.Answer = records
			} else {
				request.Req.Ns = records
			}

			return request
		}

		for range 2 {
			Expect(sut.Resolve(ctx, with(true))).Should(HaveReturnCode(dns.RcodeRefused))
			Expect(sut.Resolve(ctx, with(false))).Should(HaveReturnCode(dns.RcodeRefused))
		}

		Expect(asked()).Should(Equal(2))
	})

	Describe("the resolver that keeps the failures of the upstreams", func() {
		It("follows the conventions of a resolver, is enabled, and logs its times", func(ctx context.Context) {
			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			sut := NewFailureCacheResolver(failures, &mockResolver{})

			expectValidResolverType(sut)
			Expect(sut.IsEnabled()).Should(BeTrue())

			logger, hook := log.NewMockEntry()
			sut.LogConfig(logger)
			Expect(hook.Messages).Should(ContainElement(ContainSubstring("not asked again for 1s, and for up to 1m0s")))
		})

		It("says until when the failure of a query is kept, and the zero time for a query that is asked",
			func(ctx context.Context) {
				next := &mockResolver{}
				next.On("Resolve", mock.Anything)
				next.ResolveFn = func(context.Context, *Request) (*Response, error) { return nil, errors.New("no reply") }

				failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
				sut := newFailureCacheResolver(failureOfLookups, failures, next)
				sut.Next(next)

				Expect(sut.KeptUntil(ctx, query())).Should(BeZero())

				before := time.Now()
				_, err := sut.Resolve(ctx, query())
				Expect(err).Should(HaveOccurred())

				Expect(sut.KeptUntil(ctx, query())).Should(And(
					BeTemporally(">=", before.Add(time.Second)), BeTemporally("<=", time.Now().Add(time.Second)),
				))
				Expect(sut.KeptUntil(ctx, newRequest("other.example.", A))).Should(BeZero())
			})
	})

	Describe("its key", func() {
		named := func(
			kind failureKind, group string, sent *dns.EDNS0_SUBNET, change func(query *dns.Msg),
		) failureID {
			asked := query().Req
			change(asked)

			return failureKey(kind, group, asked, sent)
		}
		unchanged := func(*dns.Msg) {}

		It("is put together from the group, the question and the flags, and is no digest", func() {
			plain := named(failureOfUpstreams, "", nil, unchanged)

			Expect(plain.name).Should(Equal("example.com."))
			Expect(plain.other).Should(BeFalse())
			Expect(plain.form).Should(BeZero())
			Expect(named(failureOfUpstreams, "", nil, unchanged)).Should(Equal(plain))
		})

		It("is made and looked up without an allocation, while the cache holds failures", func() {
			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			held, other, sent := query().Req, util.NewMsgWithQuestion("other.example.", A), subnet("192.0.2.0")

			failures.keep(failureKey(failureOfUpstreams, "", held, nil), failures.asking(), nil,
				&resolutionFailure{err: errors.New("no reply")}, time.Time{})

			for _, asked := range []*dns.Msg{held, other} {
				Expect(testing.AllocsPerRun(100, func() {
					failures.lookup(failureKey(failureOfUpstreams, "", asked, sent))
					failures.lookup(failureKey(failureOfUpstreams, "", asked, nil))
				})).Should(BeZero())
			}

			refused, _ := failures.lookup(failureKey(failureOfUpstreams, "", held, nil))
			Expect(refused).ShouldNot(BeNil())
		})

		It("is another for another upstream group, another kind of failure and another subnet that goes out", func() {
			plain := named(failureOfUpstreams, "", nil, unchanged)

			Expect(named(failureOfUpstreams, "group", nil, unchanged)).ShouldNot(Equal(plain))
			Expect(named(failureOfValidation, "", nil, unchanged)).ShouldNot(Equal(plain))
			Expect(named(failureOfLookups, "", nil, unchanged)).ShouldNot(Equal(plain))

			with := named(failureOfUpstreams, "", subnet("192.0.2.0"), unchanged)
			Expect(with).ShouldNot(Equal(plain))
			Expect(named(failureOfUpstreams, "", subnet("198.51.100.0"), unchanged)).ShouldNot(Equal(with))
		})

		DescribeTable("has the form of a query that is none of a resolver's client",
			func(change func(query *dns.Msg)) {
				plain := named(failureOfUpstreams, "", nil, unchanged)
				other := named(failureOfUpstreams, "", nil, change)

				Expect(other).ShouldNot(Equal(plain))
				Expect(named(failureOfUpstreams, "", nil, change)).Should(Equal(other))
			},
			Entry("another opcode", func(query *dns.Msg) { query.Opcode = dns.OpcodeNotify }),
			Entry("another EDNS version", func(query *dns.Msg) { query.IsEdns0().SetVersion(1) }),
			Entry("an EDNS option that blocky does not know", func(query *dns.Msg) {
				query.IsEdns0().Option = append(query.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1}})
			}),
			Entry("a second question", func(query *dns.Msg) {
				query.Question = append(query.Question, dns.Question{Name: "example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
			}),
			Entry("a record besides the OPT record", func(query *dns.Msg) {
				query.Ns = append(query.Ns, &dns.A{
					Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.IPv4(192, 0, 2, 1),
				})
			}),
			Entry("a flag that a query does not have", func(query *dns.Msg) { query.Truncated = true }),
			Entry("another flag of the OPT record than DO", func(query *dns.Msg) { query.IsEdns0().Hdr.Ttl |= 1 << 14 }),
			Entry("an OPT record with a name", func(query *dns.Msg) { query.IsEdns0().Hdr.Name = "example.org." }),
			Entry("a second client subnet", func(query *dns.Msg) {
				query.IsEdns0().Option = append(query.IsEdns0().Option, subnet("192.0.2.0"), subnet("198.51.100.0"))
			}),
		)

		// Whatever a query has is in its key, but for what is said to make no other query: a field
		// that comes to the header of a query, or that the key leaves out, fails here
		It("has every field of the header of a query in it but the ID and the AD flag, and every field of its OPT record",
			func() {
				plain := named(failureOfUpstreams, "", nil, unchanged)
				header := reflect.TypeFor[dns.MsgHdr]()

				for i := range header.NumField() {
					name := header.Field(i).Name
					other := named(failureOfUpstreams, "", nil, func(query *dns.Msg) {
						switch field := reflect.ValueOf(&query.MsgHdr).Elem().Field(i); {
						case field.Kind() == reflect.Bool:
							field.SetBool(!field.Bool())
						case field.CanInt():
							field.SetInt(field.Int() + 1)
						case field.CanUint():
							field.SetUint(field.Uint() + 1)
						default:
							Fail("the header has a field of another type: " + name)
						}
					})

					same := Not(Equal(plain))
					if name == "Id" || name == "AuthenticatedData" {
						same = Equal(plain)
					}

					Expect(other).Should(same, name)
				}

				// the TTL of an OPT record has its flags, the EDNS version and the upper bits of the RCODE
				for bit := range 32 {
					Expect(named(failureOfUpstreams, "", nil, func(query *dns.Msg) { query.IsEdns0().Hdr.Ttl ^= 1 << bit })).
						ShouldNot(Equal(plain), "bit %d", bit)
				}

				// its class is the payload size, which goes to an upstream as upstreamUDPBufferFloor at
				// least: a query has that one in its key, so every size below it is the same
				sized := func(size uint16) failureID {
					return named(failureOfUpstreams, "", nil, func(query *dns.Msg) { query.IsEdns0().SetUDPSize(size) })
				}

				Expect(plain.size).Should(BeNumerically("==", upstreamUDPBufferFloor))

				for _, size := range []uint16{0, 512, upstreamUDPBufferFloor - 1} {
					Expect(sized(size)).Should(Equal(plain), "size %d", size)
				}

				for _, size := range []uint16{upstreamUDPBufferFloor + 1, 4096, 65535} {
					Expect(sized(size)).ShouldNot(Equal(plain), "size %d", size)
					Expect(sized(size).size).Should(Equal(size))
				}

				without := named(failureOfUpstreams, "", nil, func(query *dns.Msg) { query.Extra = nil })
				Expect(without.size).Should(BeNumerically("==", upstreamUDPBufferFloor))
			})

		// A query in another form is the same as another one only as the same message to the upstream
		It("of a query in another form has the AD flag and the payload size in it, and not the ID", func() {
			other := func(change func(query *dns.Msg)) failureID {
				return named(failureOfUpstreams, "", nil, func(query *dns.Msg) {
					query.IsEdns0().Option = append(query.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1}})
					change(query)
				})
			}

			sent := other(unchanged)
			Expect(sent.other).Should(BeTrue())
			Expect(other(func(query *dns.Msg) { query.AuthenticatedData = true })).ShouldNot(Equal(sent))
			Expect(other(func(query *dns.Msg) { query.IsEdns0().SetUDPSize(4096) })).ShouldNot(Equal(sent))
			Expect(other(func(query *dns.Msg) { query.Id = 4711 })).Should(Equal(sent))
		})

		It("is that of one message in another form, whatever its ID and the case of its name, and of no other", func() {
			text := func() dns.RR {
				return &dns.TXT{
					Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
					Txt: []string{"text"},
				}
			}
			null := func(data string) dns.RR {
				return &dns.NULL{
					Hdr:  dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNULL, Class: dns.ClassINET},
					Data: data,
				}
			}

			keys := []failureID{
				named(failureOfUpstreams, "", nil, func(query *dns.Msg) { query.Answer = []dns.RR{text()} }),
				named(failureOfUpstreams, "", nil, func(query *dns.Msg) { query.Ns = []dns.RR{text()} }),
				named(failureOfUpstreams, "", nil, func(query *dns.Msg) {
					query.Extra = append([]dns.RR{text()}, query.Extra...)
				}),
				// two records, and one that holds what the two are written as
				named(failureOfUpstreams, "", nil, func(query *dns.Msg) { query.Ns = []dns.RR{null("data"), text()} }),
				named(failureOfUpstreams, "", nil, func(query *dns.Msg) {
					query.Ns = []dns.RR{null("data\x00" + text().String())}
				}),
			}

			for i, key := range keys {
				Expect(key.other).Should(BeTrue())

				for _, other := range keys[i+1:] {
					Expect(other).ShouldNot(Equal(key))
				}
			}

			Expect(named(failureOfUpstreams, "", nil, func(query *dns.Msg) {
				query.Id = 4711
				query.Question[0].Name = "EXAMPLE.com."
				query.Answer = []dns.RR{text()}
			})).Should(Equal(keys[0]))
		})

		// RFC 9520 section 3.2: for a query that matches a kept failure, a resolver "MUST NOT send
		// any corresponding outgoing queries". What matches is what goes out: a client subnet that
		// is not sent on is no part of it, as for a query that clients send.
		It("is that of a query in another form as it goes out: with the subnet that is sent, not the client's", func() {
			// an option that is sent on makes the query one in another form
			from := func(client string) func(query *dns.Msg) {
				return func(query *dns.Msg) {
					query.IsEdns0().Option = append(query.IsEdns0().Option,
						&dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1}}, subnet(client))
				}
			}

			// the client's subnet is removed
			removed := named(failureOfValidation, "", nil, from("192.0.2.0"))
			Expect(removed.other).Should(BeTrue())
			Expect(named(failureOfValidation, "", nil, from("198.51.100.0"))).Should(Equal(removed))

			// another one is sent in its place
			sent := subnet("203.0.113.0")
			set := named(failureOfValidation, "", sent, from("192.0.2.0"))
			Expect(named(failureOfValidation, "", sent, from("198.51.100.0"))).Should(Equal(set))
			Expect(set).ShouldNot(Equal(removed))

			// it goes on as it came: two subnets are two queries
			own := func(client string) failureID {
				asked := query().Req
				from(client)(asked)

				return failureKey(failureOfValidation, "", asked, util.GetEdns0Option[*dns.EDNS0_SUBNET](asked))
			}

			Expect(own("192.0.2.0")).ShouldNot(Equal(own("198.51.100.0")))
			Expect(own("192.0.2.0")).Should(Equal(own("192.0.2.0")))
		})

		It("is none for a query in another form that cannot be packed: the cache does not keep it", func(ctx context.Context) {
			// with a record whose name has a label of 64 octets
			unpackable := func() *Request {
				request := query()
				request.Req.Ns = []dns.RR{&dns.TXT{
					Hdr: dns.RR_Header{
						Name: strings.Repeat("a", 64) + ".example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET,
					},
					Txt: []string{"text"},
				}}

				return request
			}

			_, err := unpackable().Req.Pack()
			Expect(err).Should(HaveOccurred())
			Expect(failureKey(failureOfUpstreams, "", unpackable().Req, nil)).Should(BeZero())

			next := &mockResolver{}
			next.On("Resolve", mock.Anything)
			next.ResolveFn = func(context.Context, *Request) (*Response, error) { return nil, errors.New("no reply") }

			sut, failures := keeping(ctx, false, next)

			// the failure of an ordinary query is kept, so every query is looked up
			_, err = sut.Resolve(ctx, query())
			Expect(err).Should(HaveOccurred())

			for range 2 {
				_, err = sut.Resolve(ctx, unpackable())
				Expect(err).Should(HaveOccurred())
			}

			next.AssertNumberOfCalls(GinkgoT(), "Resolve", 3)
			Expect(keptFailures(failures)).Should(Equal(1))
		})

		It("has a bound: the records of a query in another form are in it as a digest", func() {
			with := func(text string) func(query *dns.Msg) {
				return func(query *dns.Msg) {
					query.Ns = append(query.Ns, &dns.TXT{
						Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
						Txt: []string{strings.Repeat(text, 250)},
					})
				}
			}

			one := named(failureOfUpstreams, "", nil, with("a"))

			Expect(one.other).Should(BeTrue())
			Expect(one.name).Should(Equal("example.com."))
			Expect(named(failureOfUpstreams, "", nil, with("b"))).ShouldNot(Equal(one))
		})
	})

	It("is kept as it was: what becomes of the reply on its way to the client does not change it", func(ctx context.Context) {
		resolver, _ := overUDP(refusing)
		sut, _ := keeping(ctx, false, resolver)

		first, err := sut.Resolve(ctx, query())
		Expect(err).Should(Succeed())

		// as the server does for a client without EDNS
		util.RemoveEdns0Record(first.Res)
		first.Res.Rcode = dns.RcodeSuccess

		again, err := sut.Resolve(ctx, query())
		Expect(err).Should(Succeed())
		Expect(again.Res.Rcode).Should(Equal(dns.RcodeRefused))
		Expect(util.GetEdns0Option[*dns.EDNS0_EDE](again.Res)).Should(Equal(told))
	})

	// RFC 9520 section 3.2: "the resolver MUST NOT send any corresponding outgoing queries until
	// after the cache entries expire"
	It("is kept without its extended errors when its reply is longer with them than every client takes",
		func(ctx context.Context) {
			resolver, asked := overUDP(func(request *dns.Msg) *dns.Msg {
				reply := new(dns.Msg).SetRcode(request, dns.RcodeRefused)

				// three: the text of each is 200 octets at most when it comes from an upstream
				for range 3 {
					util.AddEdns0Option(reply, &dns.EDNS0_EDE{
						InfoCode: dns.ExtendedErrorCodeProhibited, ExtraText: strings.Repeat("no ", 63),
					})
				}

				return reply
			})
			sut, failures := keeping(ctx, false, resolver)

			first, err := sut.Resolve(ctx, query())
			Expect(err).Should(Succeed())
			Expect(first.Res.Rcode).Should(Equal(dns.RcodeRefused))
			Expect(first.Res.IsEdns0().Option).Should(HaveLen(3))

			again, err := sut.Resolve(ctx, query())
			Expect(err).Should(Succeed())
			Expect(again.Res.Rcode).Should(Equal(dns.RcodeRefused))
			Expect(again.Res.IsEdns0()).Should(BeNil())

			Expect(asked()).Should(Equal(1))
			Expect(keptFailures(failures)).Should(Equal(1))
		})

	// RFC 9520 section 3.2 has a resolver limit the memory of this cache: an entry holds what it
	// is long, and nothing of the reply, the error or the query that it came from
	It("has a text of its own for an extended error, which comes as the start of a longer one",
		func(ctx context.Context) {
			resolver, _ := overUDP(func(request *dns.Msg) *dns.Msg {
				reply := new(dns.Msg).SetRcode(request, dns.RcodeRefused)
				util.SetEdns0Option(reply, &dns.EDNS0_EDE{
					InfoCode: dns.ExtendedErrorCodeProhibited, ExtraText: strings.Repeat("no ", 100),
				})

				return reply
			})
			sut, failures := keeping(ctx, false, resolver)

			first, err := sut.Resolve(ctx, query())
			Expect(err).Should(Succeed())

			// the upstream resolver cut it, and what it cut off stays with what is left
			came := util.GetEdns0Option[*dns.EDNS0_EDE](first.Res)
			Expect(came.ExtraText).Should(HaveLen(maxEDETextLength))

			failure, _ := failures.entries[failureOfUpstreams].Get(keyOf(false))
			kept := util.GetEdns0Option[*dns.EDNS0_EDE](failure.reply.Res)
			Expect(kept).Should(Equal(came))
			Expect(unsafe.StringData(kept.ExtraText)).ShouldNot(BeIdenticalTo(unsafe.StringData(came.ExtraText)))
		})

	It("has a name of its own, once: that of its key", func(ctx context.Context) {
		resolver, _ := overUDP(refusing)
		sut, failures := keeping(ctx, false, resolver)

		request := query()
		Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeRefused))

		keys := failures.entries[failureOfUpstreams].held.Keys()
		Expect(keys).Should(HaveLen(1))
		Expect(keys[0].name).Should(Equal("example.com."))
		Expect(unsafe.StringData(keys[0].name)).ShouldNot(BeIdenticalTo(unsafe.StringData(request.Req.Question[0].Name)))

		failure, _ := failures.entries[failureOfUpstreams].Get(keys[0])
		Expect(failure.reply.Res.Question).Should(BeEmpty())
	})

	It("has of an error its text, up to a bound, and that a deadline ended the query", func(ctx context.Context) {
		// as long as an upstream makes it, with what that sent
		failed := fmt.Errorf("%s: %w", strings.Repeat("no reply ", 1000), context.DeadlineExceeded)

		next := &mockResolver{}
		next.On("Resolve", mock.Anything)
		next.ResolveFn = func(context.Context, *Request) (*Response, error) { return nil, failed }

		sut, _ := keeping(ctx, false, next)

		_, err := sut.Resolve(ctx, query())
		Expect(err).Should(MatchError(failed))

		_, again := sut.Resolve(ctx, query())
		Expect(again).Should(MatchError(ContainSubstring("not tried again yet: no reply no reply")))
		Expect(again).Should(MatchError(context.DeadlineExceeded))
		Expect(again).ShouldNot(MatchError(failed), "the error itself is not held")
		Expect(len(again.Error())).Should(BeNumerically("<", keptErrorSize+100))

		Expect(newKeptError(errors.New("no reply"))).ShouldNot(MatchError(context.DeadlineExceeded))
	})

	It("is not kept for a query that was given up before it was resolved", func(ctx context.Context) {
		next := &mockResolver{}
		next.On("Resolve", mock.Anything)
		next.ResolveFn = func(context.Context, *Request) (*Response, error) { return nil, context.Canceled }

		sut, failures := keeping(ctx, false, next)

		for range 2 {
			_, err := sut.Resolve(ctx, query())
			Expect(err).Should(MatchError(context.Canceled))
		}

		next.AssertNumberOfCalls(GinkgoT(), "Resolve", 2)
		Expect(keptFailures(failures)).Should(BeZero())
	})
})

// keptFailures is the number of failures of every kind that failures holds
func keptFailures(failures *FailureCache) int {
	kept := 0

	for _, entries := range failures.entries {
		kept += entries.held.Len()
	}

	return kept
}

var _ = Describe("The cache of resolution failures", func() {
	It("has a bound for each kind: failures of the upstreams do not push out a validation failure",
		func(ctx context.Context) {
			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})

			query := func(name string) *dns.Msg { return util.NewMsgWithQuestion(name, dns.Type(dns.TypeA)) }
			failure := func() *resolutionFailure { return &resolutionFailure{err: errors.New("no reply")} }

			validation := failureKey(failureOfValidation, "", query("bogus.example."), nil)
			failures.keep(validation, failures.asking(), nil, failure(), time.Time{})

			for i := range failureCacheSize + 1 {
				name := fmt.Sprintf("n%d.example.", i)
				failures.keep(failureKey(failureOfUpstreams, "", query(name), nil), failures.asking(), nil, failure(), time.Time{})
			}

			Expect(failures.entries[failureOfUpstreams].held.Len()).Should(Equal(failureCacheSize))

			refused, _ := failures.lookup(validation)
			Expect(refused).ShouldNot(BeNil())
		})

	// One rule for every kind of failure, and for both ends of a query (see asking): a failure says
	// how things were when its query was asked, and a flush is the order to ask again
	It("keeps nothing of a query that was asked before it was emptied, whatever the kind of failure",
		func() {
			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			failure := &resolutionFailure{err: errors.New("no reply")}

			for kind := range failures.entries {
				key := failureKey(kind, "", util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeA)), nil)

				// nothing is kept for a query that took nothing of the cache, also before a first flush
				failures.keep(key, asked{}, nil, failure, time.Time{})
				Expect(failures.entries[kind].held.Len()).Should(BeZero())

				before := failures.asking()
				failures.Clear()

				failures.keep(key, before, nil, failure, time.Time{})
				Expect(failures.holdsNone(kind)).Should(BeTrue())

				// the failure of a query that was asked after the flush is kept, until an answer ends it
				failures.keep(key, failures.asking(), nil, failure, time.Time{})

				refused, _ := failures.lookup(key)
				Expect(refused).Should(BeIdenticalTo(failure))

				failures.resolved(key)
				Expect(failures.entries[kind].held.Len()).Should(BeZero())
			}
		})

	// A flush takes a moment, in which the lists are emptied one after another. A query that is
	// asked in that moment is of before the flush too, and nothing is kept while it lasts.
	It("keeps nothing of a query that is asked, or ends, while it is emptied", func() {
		failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
		key := failureKey(failureOfValidation, "", util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeA)), nil)

		// the flush waits at one of the lists
		held := failures.entries[failureOfUpstreams]
		held.lock.Lock()

		flushed := make(chan struct{})

		go func() {
			failures.Clear()
			close(flushed)
		}()

		Eventually(func() bool {
			if !failures.flushing.TryRLock() {
				return true
			}

			failures.flushing.RUnlock()

			return false
		}).Should(BeTrue())

		during := failures.asking()
		kept := make(chan struct{})

		go func() {
			failures.keep(key, during, nil, &resolutionFailure{err: errors.New("no reply")}, time.Time{})
			close(kept)
		}()

		Consistently(kept).ShouldNot(BeClosed())
		held.lock.Unlock()
		Eventually(flushed).Should(BeClosed())
		Eventually(kept).Should(BeClosed())

		Expect(failures.entries[failureOfValidation].held.Len()).Should(BeZero())
	})

	It("lets an entry go whose time is over when it is asked for: it does not stay as one that was asked for last",
		func() {
			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			key := failureKey(failureOfUpstreams, "", util.NewMsgWithQuestion("example.com.", A), nil)

			failures.entries[failureOfUpstreams].Put(key, &resolutionFailure{err: errors.New("no reply")}, -time.Second)
			Expect(keptFailures(failures)).Should(Equal(1))

			refused, last := failures.lookup(key)
			Expect(refused).Should(BeNil())
			Expect(last).Should(BeNil())
			Expect(keptFailures(failures)).Should(BeZero())
		})

	It("counts a failure as the one before the next only while its time lasts", func() {
		failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
		key := failureKey(failureOfUpstreams, "", util.NewMsgWithQuestion("example.com.", A), nil)

		first := &resolutionFailure{err: errors.New("no reply")}
		failures.keep(key, failures.asking(), nil, first, time.Time{})

		// its query was asked while the cache remembered the failure, and fails when that time is over
		failures.entries[failureOfUpstreams].Put(key, first, -time.Second)

		next := &resolutionFailure{err: errors.New("no reply")}
		failures.keep(key, failures.asking(), first, next, time.Time{})
		Expect(next.refused).Should(Equal(time.Second))
	})

	// One failure is answered from for its time, and no longer (RFC 9520 §3.2)
	It("refuses the query of a failure that rests on a kept one until the refusal of that one ends", func() {
		failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
		lookup := failureKey(failureOfLookups, "", util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeDNSKEY)), nil)
		query := failureKey(failureOfValidation, "", util.NewMsgWithQuestion("www.example.com.", A), nil)

		// nothing is kept of the lookup, and then its failure, of which half a minute is left
		Expect(failures.refusedUntil(lookup)).Should(BeZero())

		before := time.Now()
		failures.entries[failureOfLookups].Put(lookup, &resolutionFailure{err: errors.New("no reply")},
			failureMemory+time.Minute/2)

		until := failures.refusedUntil(lookup)
		Expect(until).Should(And(
			BeTemporally(">=", before.Add(time.Minute/2)), BeTemporally("<=", time.Now().Add(time.Minute/2)),
		))

		// a failure that rests on it is a first one of its query, and ends with it
		failure := &resolutionFailure{err: errors.New("no keys")}
		failures.keep(query, failures.asking(), nil, failure, until)
		Expect(failure.refused).Should(Equal(time.Second))

		refused, _ := failures.lookup(query)
		Expect(refused).Should(BeIdenticalTo(failure))
		Expect(failures.refusedUntil(query)).Should(BeTemporally("==", until))

		// the next failure of the query follows it in the query's own row
		next := &resolutionFailure{err: errors.New("no keys")}
		failures.keep(query, failures.asking(), failure, next, until)
		Expect(next.refused).Should(Equal(2 * time.Second))

		// when the refusal of the lookup is over, the cache remembers the failure and refuses nothing
		failures.entries[failureOfLookups].Put(lookup, &resolutionFailure{err: errors.New("no reply")}, failureMemory)
		Expect(failures.refusedUntil(lookup)).Should(BeZero())

		// a query that the cache does not keep is refused until no time
		Expect(failures.refusedUntil(failureID{})).Should(BeZero())
	})

	It("holds none before its first failure and after the time of its last entry: no query needs a key then",
		func() {
			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			key := failureKey(failureOfUpstreams, "", util.NewMsgWithQuestion("example.com.", A), nil)

			Expect(failures.holdsNone(failureOfUpstreams)).Should(BeTrue())

			failures.keep(key, failures.asking(), nil, &resolutionFailure{err: errors.New("no reply")}, time.Time{})
			Expect(failures.holdsNone(failureOfUpstreams)).Should(BeFalse())
			Expect(failures.holdsNone(failureOfValidation)).Should(BeTrue())

			short := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			short.entries[failureOfUpstreams].Put(key, &resolutionFailure{err: errors.New("no reply")}, time.Millisecond)
			Eventually(func() bool { return short.holdsNone(failureOfUpstreams) }, "1s", "5ms").Should(BeTrue())
		})

	Describe("under queries that come at the same time", func() {
		var entries *failureEntries

		named := func(name string) failureID {
			return failureKey(failureOfUpstreams, "", util.NewMsgWithQuestion(name, A), nil)
		}
		failure := func() *resolutionFailure { return &resolutionFailure{err: errors.New("no reply")} }
		asked := func(key failureID) *resolutionFailure {
			got, _ := entries.Get(key)

			return got
		}

		BeforeEach(func() {
			failures := NewFailureCache(config.Caching{CacheTimeFailure: config.Duration(time.Second)}, config.ECS{})
			entries = failures.entries[failureOfUpstreams]
		})

		It("gives no entry whose time is over, and loses none that is put while such a one goes", func() {
			var queries sync.WaitGroup

			for i := range 16 {
				queries.Go(func() {
					defer GinkgoRecover()

					key := named(fmt.Sprintf("n%d.example.", i))

					for range 50 {
						var asking sync.WaitGroup

						over, held := failure(), failure()
						entries.Put(key, over, -time.Second)

						// each of them finds the entry whose time is over, or the one that follows it
						for range 4 {
							asking.Go(func() {
								defer GinkgoRecover()

								for range 4 {
									got, left := entries.Get(key)
									Expect(got).Should(Or(BeNil(), BeIdenticalTo(held)))

									if got != nil {
										Expect(left).Should(BeNumerically(">", 0))
									}
								}
							})
						}

						entries.Put(key, held, time.Minute)
						Expect(asked(key)).Should(BeIdenticalTo(held))

						asking.Wait()
						Expect(asked(key)).Should(BeIdenticalTo(held))

						// an entry ends once, whoever ends it
						for range 2 {
							asking.Go(func() { entries.Remove(key) })
						}

						asking.Wait()
						Expect(asked(key)).Should(BeNil())
					}
				})
			}

			queries.Wait()
			Expect(entries.held.Len()).Should(BeZero())
		})

		It("gives an entry until its time is over and not after it", func() {
			var queries sync.WaitGroup

			for i := range 16 {
				queries.Go(func() {
					defer GinkgoRecover()

					key := named(fmt.Sprintf("n%d.example.", i))
					held := failure()

					entries.Put(key, held, 2*time.Millisecond)
					// the entry is over at this time or before it
					over := time.Now().Add(2 * time.Millisecond)

					for range 4 {
						queries.Go(func() {
							defer GinkgoRecover()

							for gone := false; !gone; {
								before := time.Now()

								got := asked(key)
								if gone = got == nil; !gone {
									Expect(got).Should(BeIdenticalTo(held))
									Expect(before.Before(over)).Should(BeTrue())
								}
							}

							Expect(asked(key)).Should(BeNil())
						})
					}
				})
			}

			queries.Wait()
			Expect(entries.held.Len()).Should(BeZero())
		})

		It("holds no more than its size, and each entry for its own query", func() {
			var (
				queries sync.WaitGroup
				most    atomic.Int64
			)

			held := make([]*resolutionFailure, 4*failureCacheSize)
			for i := range held {
				held[i] = failure()
			}

			for part := range 4 {
				queries.Go(func() {
					defer GinkgoRecover()

					for i := part; i < len(held); i += 4 {
						key := named(fmt.Sprintf("n%d.example.", i))
						entries.Put(key, held[i], time.Minute)

						// pushed out by now, or the one of this query
						Expect(asked(key)).Should(Or(BeNil(), BeIdenticalTo(held[i])))

						entries.lock.Lock()
						most.Store(max(most.Load(), int64(entries.held.Len())))
						entries.lock.Unlock()
					}
				})
			}

			queries.Wait()
			Expect(most.Load()).Should(BeEquivalentTo(failureCacheSize))
			Expect(entries.held.Len()).Should(Equal(failureCacheSize))
		})
	})
})
