package resolver

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

var _ = DescribeTable("isFailure: a response with any RCODE that is no answer is a failure reply",
	func(rcode int, failure bool) {
		res := new(dns.Msg)
		res.Rcode = rcode

		Expect(isFailure(&Response{Res: res})).Should(Equal(failure))
	},
	Entry("NOERROR", dns.RcodeSuccess, false),
	Entry("NXDOMAIN", dns.RcodeNameError, false),
	Entry("YXDOMAIN", dns.RcodeYXDomain, false),
	Entry("SERVFAIL", dns.RcodeServerFailure, true),
	Entry("REFUSED", dns.RcodeRefused, true),
	Entry("NOTIMP", dns.RcodeNotImplemented, true),
	Entry("FORMERR", dns.RcodeFormatError, true),
)

var _ = Describe("failureError", func() {
	It("names the RCODE of the failure reply, and is known as such an error", func() {
		Expect(failureError(dns.RcodeRefused)).Should(MatchError("the upstream answered REFUSED"))
		Expect(failureError(dns.RcodeRefused)).Should(MatchError(errFailureReply))
		Expect(failureError(4000)).Should(MatchError("the upstream answered RCODE 4000"))
	})
})

var _ = Describe("failureFor", func() {
	var (
		query, reply *dns.Msg
		why, whyElse *dns.EDNS0_EDE
	)

	newRR := func(s string) dns.RR {
		rr, err := dns.NewRR(s)
		Expect(err).Should(Succeed())

		return rr
	}

	BeforeEach(func() {
		query = util.NewMsgWithQuestion("Example.com.", dns.Type(dns.TypeA))
		query.CheckingDisabled = true
		query.SetEdns0(1232, true)

		why = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "timeout"}
		whyElse = &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNoReachableAuthority}

		// a reply to another query, with every flag set and every section filled
		reply = new(dns.Msg).SetQuestion("other.example.", dns.TypeAAAA)
		reply.Response = true
		reply.Rcode = dns.RcodeServerFailure
		reply.Authoritative = true
		reply.RecursionAvailable = true
		reply.AuthenticatedData = true
		reply.Answer = []dns.RR{newRR("other.example. 300 IN AAAA 2001:db8::1")}
		reply.Ns = []dns.RR{newRR("example. 300 IN NS ns.example.")}
		reply.Extra = []dns.RR{newRR("ns.example. 300 IN A 192.0.2.53")}
		reply.SetEdns0(4096, true)
		reply.IsEdns0().Option = []dns.EDNS0{why, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6e73"}, whyElse}
	})

	DescribeTable("is a reply to the query with the RCODE of the failure: its ID, its RD and CD flags and its question",
		func(rcode int) {
			reply.Rcode = rcode

			failure := failureFor(query, reply)

			Expect(failure.MsgHdr).Should(Equal(dns.MsgHdr{
				Id: query.Id, Response: true, RecursionDesired: true, CheckingDisabled: true,
				Rcode: rcode,
			}))
			Expect(failure.Question).Should(Equal(query.Question))
		},
		Entry("SERVFAIL", dns.RcodeServerFailure),
		Entry("REFUSED", dns.RcodeRefused),
		Entry("NOTIMP", dns.RcodeNotImplemented),
		Entry("FORMERR", dns.RcodeFormatError),
	)

	It("has the extended DNS errors of the reply, and nothing else of it", func() {
		failure := failureFor(query, reply)

		Expect(failure.Answer).Should(BeEmpty())
		Expect(failure.Ns).Should(BeEmpty())
		Expect(failure.Extra).Should(HaveLen(1))
		Expect(failure.IsEdns0().Option).Should(Equal([]dns.EDNS0{why, whyElse}))
	})

	It("has no OPT record for a reply without an extended DNS error", func() {
		reply.IsEdns0().Option = nil

		Expect(failureFor(query, reply).Extra).Should(BeEmpty())
	})
})

// What follows from the SERVFAIL of an upstream is the same whatever protocol the upstream is
// asked over. The upstreams of these specs answer every query with SERVFAIL, at once.
var _ = Describe("An upstream that answers SERVFAIL", func() {
	const address = "192.0.2.1"

	// failingUpstream starts such an upstream and returns the resolver for it, and how often the
	// upstream was asked
	type failingUpstream = func() (resolver *UpstreamResolver, asked func() int)

	resolverFor := func(upstream config.Upstream) *UpstreamResolver {
		return newUpstreamResolverUnchecked(newUpstreamConfig(upstream, defaultUpstreamsConfig), systemResolverBootstrap)
	}

	overUDP := func() (*UpstreamResolver, func() int) {
		upstream := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeServerFailure)

		return resolverFor(upstream.Start()), upstream.GetCallCount
	}

	overHTTPS := func() (*UpstreamResolver, func() int) {
		var asked atomic.Int32

		servFail := errorAnswerFn(dns.RcodeServerFailure)

		resolver := resolverFor(newTestDOHUpstream(func(request *dns.Msg) *dns.Msg {
			asked.Add(1)

			return servFail(request)
		}))
		resolver.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
			TLSClientConfig.InsecureSkipVerify = true

		return resolver, func() int { return int(asked.Load()) }
	}

	overQUIC := func() (*UpstreamResolver, func() int) {
		upstream := NewMockDoQUpstreamServer().WithAnswerError(dns.RcodeServerFailure)

		resolver := resolverFor(upstream.Start())
		resolver.upstreamClient.(*quicUpstreamClient).tlsConfig.InsecureSkipVerify = true

		return resolver, upstream.GetCallCount
	}

	// answering returns the resolver for an upstream that answers with an address, once wait has
	// returned
	answering := func(wait func()) *UpstreamResolver {
		answer := rrAnswerFn("example.com. 300 IN A " + address)

		return resolverFor(NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
			wait()

			return answer(request)
		}).Start())
	}

	atOnce := func() {}

	group := func(strategy config.UpstreamStrategy) config.UpstreamGroup {
		cfg := defaultUpstreamsConfig
		cfg.Strategy = strategy

		return config.NewUpstreamGroup("test", cfg, nil)
	}

	// The SERVFAIL is a response of the resolver chain, not an error: the counters, the
	// statistics and the query log, which are above the upstream in the chain, take it as one
	It("is accounted for as a response with RCODE SERVFAIL, not as an error", func(ctx context.Context) {
		statistics := NewStatsResolver(ctx, config.Statistics{Enable: true})
		counters := NewMetricsResolver(config.Metrics{Enable: true, EnableClientLabel: true})

		queryLogConfig := config.QueryLog{
			Type:             config.QueryLogTypeConsole,
			CreationAttempts: 1,
			CreationCooldown: config.Duration(time.Millisecond),
		}
		queryLogConfig.SetDefaults()

		queryLog, err := NewQueryLoggingResolver(ctx, queryLogConfig)
		Expect(err).Should(Succeed())

		logged := &ShutdownRecordingWriter{}
		queryLog.writer = logged

		upstream, _ := overUDP()

		resp, err := Chain(statistics, queryLog, counters, upstream).
			Resolve(ctx, newRequestWithClient("example.com.", A, "192.0.2.53", "client"))
		Expect(err).Should(Succeed())
		Expect(resp).Should(SatisfyAll(HaveResponseType(ResponseTypeRESOLVED), HaveReturnCode(dns.RcodeServerFailure)))

		Expect(testutil.ToFloat64(counters.totalErrors)).Should(BeZero())
		Expect(testutil.ToFloat64(counters.totalResponse.WithLabelValues(resp.Reason, "SERVFAIL", "RESOLVED"))).
			Should(BeNumerically("==", 1))
		Expect(testutil.ToFloat64(counters.totalClientResponse.WithLabelValues("client", "RESOLVED"))).
			Should(BeNumerically("==", 1))
		Expect(testutil.ToFloat64(counters.totalClientResponse.WithLabelValues("client", responseTypeErr))).
			Should(BeZero())

		Eventually(func() int { return statistics.Stats().Summary.Queries }).Should(Equal(1))

		counted := statistics.Stats()
		Expect(counted.Summary.Errors).Should(BeZero())
		Expect(counted.ByResponseType).Should(HaveKeyWithValue("RESOLVED", 1))
		Expect(counted.ByResponseCode).Should(HaveKeyWithValue("SERVFAIL", 1))

		// Shutdown writes what the query log has queued
		Expect(queryLog.Shutdown(ctx)).Should(Succeed())
		Expect(logged.entries).Should(HaveLen(1))
		Expect(logged.entries[0]).Should(SatisfyAll(
			HaveField("ResponseType", "RESOLVED"), HaveField("ResponseCode", "SERVFAIL")))
	})

	DescribeTable("counts as a failure of the upstream, which is chosen less often after it",
		func(ctx context.Context, failing failingUpstream) {
			resolver, _ := failing()
			status := newUpstreamResolverStatus(resolver)
			before := time.Now()

			Expect(status.resolve(ctx, newRequest("example.com.", A))).Should(HaveReturnCode(dns.RcodeServerFailure))
			Expect(status.lastErrorTime.Load()).Should(BeTemporally(">=", before))
		},
		Entry("over UDP", overUDP),
		Entry("over HTTPS", overHTTPS),
		Entry("over QUIC", overQUIC),
	)

	DescribeTable("fails the test query that an upstream is checked with at startup",
		func(ctx context.Context, failing failingUpstream) {
			resolver, _ := failing()

			Expect(resolver.testResolve(ctx)).Should(MatchError(ContainSubstring("the upstream answered SERVFAIL")))
		},
		Entry("over UDP", overUDP),
		Entry("over HTTPS", overHTTPS),
		Entry("over QUIC", overQUIC),
	)

	DescribeTable("loses the race of parallel_best against an answer that comes later",
		func(ctx context.Context, failing failingUpstream) {
			resolver, asked := failing()

			// The other upstream of the race answers when the failing one was asked, and then later
			// than a SERVFAIL takes to come back: the SERVFAIL is the first response of the race
			var failedFirst atomic.Bool

			later := func() {
				for range 100 {
					if asked() > 0 {
						failedFirst.Store(true)

						break
					}

					time.Sleep(time.Millisecond)
				}

				time.Sleep(timeout / 2)
			}

			sut := newParallelBestResolver(
				group(config.UpstreamStrategyParallelBest), []Resolver{resolver, answering(later)})

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(BeDNSRecord("example.com.", A, address))
			Expect(failedFirst.Load()).Should(BeTrue(), "the failing upstream answers when it is asked: before the other did")
		},
		Entry("over HTTPS", overHTTPS),
		Entry("over QUIC", overQUIC),
	)

	DescribeTable("makes strict ask the next upstream",
		func(ctx context.Context, failing failingUpstream) {
			resolver, asked := failing()
			sut := newStrictResolver(group(config.UpstreamStrategyStrict), []Resolver{resolver, answering(atOnce)})

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(BeDNSRecord("example.com.", A, address))
			Expect(asked()).Should(BeNumerically(">=", 1))
		},
		Entry("over HTTPS", overHTTPS),
		Entry("over QUIC", overQUIC),
	)

	DescribeTable("makes random ask the other upstream",
		func(ctx context.Context, failing failingUpstream) {
			resolver, asked := failing()
			sut := newParallelBestResolver(group(config.UpstreamStrategyRandom), []Resolver{resolver, answering(atOnce)})

			// random asks one of the two first, each as likely as the other until one has failed:
			// the query is sent until the failing one was asked
			for tries := 0; asked() == 0; tries++ {
				Expect(tries).Should(BeNumerically("<", 100))
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(BeDNSRecord("example.com.", A, address))
			}
		},
		Entry("over HTTPS", overHTTPS),
		Entry("over QUIC", overQUIC),
	)
})

// An RCODE above 15 says that the exchange with the upstream failed, as SERVFAIL says that the
// upstream did.
var _ = Describe("An upstream that answers with an RCODE above 15", func() {
	It("fails the test query that an upstream is checked with at startup", func(ctx context.Context) {
		upstream := NewMockUDPUpstreamServer().WithAnswerFn(func(*dns.Msg) *dns.Msg {
			reply := new(dns.Msg)
			reply.Rcode = dns.RcodeBadVers
			reply.SetEdns0(1232, false)

			return reply
		})
		resolver := newUpstreamResolverUnchecked(
			newUpstreamConfig(upstream.Start(), defaultUpstreamsConfig), systemResolverBootstrap)

		Expect(resolver.testResolve(ctx)).Should(MatchError(ContainSubstring("the upstream answered BADVERS")))
	})
})
