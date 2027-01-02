package resolver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// dohTestURL is the upstream URL for DoH specs that answer at the transport
// layer, where nothing ever dials it.
const dohTestURL = "https://example.com/dns-query"

// replyWithRR builds a reply to req whose answer section holds the single given record.
func replyWithRR(req *dns.Msg, rr string) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)

	parsed, err := dns.NewRR(rr)
	Expect(err).Should(Succeed())
	resp.Answer = []dns.RR{parsed}

	return resp
}

// upstreamFailure returns a reply with which an upstream says that it failed, and why: with an
// extended DNS error, and an option of the upstream's own beside it
func upstreamFailure(rcode int) *dns.Msg {
	failed := new(dns.Msg)
	failed.Rcode = rcode
	failed.SetEdns0(1232, false)
	failed.IsEdns0().Option = []dns.EDNS0{
		&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError},
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6e73"},
	}

	return failed
}

// passedOnFailure returns what an upstream resolver passes on for query when its upstream answered
// with upstreamFailure(rcode): the failure built for the query (see failureFor), with the extended
// DNS error marked as an upstream's (RFC 8914 section 3)
func passedOnFailure(query *dns.Msg, rcode int) *dns.Msg {
	failure := failureFor(query, upstreamFailure(rcode))
	failure.IsEdns0().Option = []dns.EDNS0{
		&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: "upstream"},
	}

	return failure
}

var _ = Describe("UpstreamResolver", Label("upstreamResolver"), func() {
	var (
		sut       *UpstreamResolver
		sutConfig upstreamConfig

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		sutConfig = newUpstreamConfig(config.Upstream{Host: "localhost"}, defaultUpstreamsConfig)
	})

	JustBeforeEach(func() {
		sut = newUpstreamResolverUnchecked(sutConfig, systemResolverBootstrap)
	})

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	Describe("IsEnabled", func() {
		It("is true", func() {
			Expect(sut.IsEnabled()).Should(BeTrue())
		})
	})

	Describe("LogConfig", func() {
		It("should log something", func() {
			logger, hook := log.NewMockEntry()

			sut.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
		})

		When("certificate pinning is configured", func() {
			It("logs the number of pinned hashes", func() {
				logger, hook := log.NewMockEntry()

				cfg := newUpstreamConfig(config.Upstream{
					Net: config.NetProtocolTcpTls, Host: "localhost",
					CertificateFingerprints: []config.CertificateFingerprint{make([]byte, sha256.Size)},
				}, defaultUpstreamsConfig)

				cfg.LogConfig(logger)

				Expect(hook.Calls).ShouldNot(BeEmpty())
			})
		})
	})

	Describe("Using DNS upstream", func() {
		When("Configured DNS resolver can resolve query", func() {
			It("should return answer from DNS upstream", func() {
				mockUpstream := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("example.com.", A, "123.124.122.122"),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveTTL(BeNumerically("==", 123)),
							HaveReason(fmt.Sprintf("RESOLVED (%s)", sutConfig.Upstream))),
					)
			})
		})
		When("Configured DNS resolver can't resolve query", func() {
			It("should return response code from DNS upstream", func() {
				mockUpstream := NewMockUDPUpstreamServer().WithAnswerError(dns.RcodeNameError)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeNameError),
							HaveReason(fmt.Sprintf("RESOLVED (%s)", sutConfig.Upstream))),
					)
			})
		})
		When("Configured DNS resolver fails", func() {
			It("should return error", func() {
				mockUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
					return nil
				})

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
			})
		})
		When("Configured DNS resolver returns a failure reply", func() {
			DescribeTable("should return it as the response, built for the query",
				func(rcode int) {
					mockUpstream := NewMockUDPUpstreamServer().WithAnswerFn(func(*dns.Msg) *dns.Msg {
						return upstreamFailure(rcode)
					})

					sutConfig.Upstream = mockUpstream.Start()
					sut := newUpstreamResolverUnchecked(sutConfig, nil)

					request := newRequest("example.com.", A)
					request.Req.SetEdns0(1232, false)

					resp, err := sut.Resolve(ctx, request)
					Expect(err).Should(Succeed())
					Expect(resp.Res).Should(Equal(passedOnFailure(request.Req, rcode)))
				},
				Entry("SERVFAIL", dns.RcodeServerFailure),
				Entry("REFUSED", dns.RcodeRefused),
				Entry("NOTIMP", dns.RcodeNotImplemented),
				Entry("FORMERR", dns.RcodeFormatError),
			)
		})
		When("Timeout occurs", func() {
			var counter atomic.Int32
			var attemptsWithTimeout atomic.Int32
			BeforeEach(func() {
				resolveFn := func(request *dns.Msg) *dns.Msg {
					// timeout on first x attempts
					if counter.Add(1) <= attemptsWithTimeout.Load() {
						time.Sleep(2 * timeout)
					}

					response, err := util.NewMsgWithAnswer("example.com", 123, A, "123.124.122.122")
					Expect(err).Should(Succeed())

					return response
				}

				mockUpstream := NewMockUDPUpstreamServer().WithAnswerFn(resolveFn)

				sutConfig.Upstream = mockUpstream.Start()
			})

			It("should perform a retry with 3 attempts", func() {
				By("2 attempts with timeout -> should resolve with third attempt", func() {
					counter.Store(0)
					attemptsWithTimeout.Store(2)

					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(
							SatisfyAll(
								BeDNSRecord("example.com.", A, "123.124.122.122"),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
								HaveTTL(BeNumerically("==", 123)),
							))
				})

				By("3 attempts with timeout -> should return error", func() {
					counter.Store(0)
					attemptsWithTimeout.Store(3)
					_, err := sut.Resolve(ctx, newRequest("example.com.", A))
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).Should(ContainSubstring("i/o timeout"))
				})
			})
		})

		When("user request is TCP", func() {
			When("TCP upstream connection fails", func() {
				BeforeEach(func() {
					mockUpstream := NewMockUDPUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

					sutConfig.Upstream = mockUpstream.Start()
				})

				It("should also try with UDP", func() {
					req := newRequest("example.com.", A)
					req.Protocol = RequestProtocolTCP

					Expect(sut.Resolve(ctx, req)).
						Should(
							SatisfyAll(
								BeDNSRecord("example.com.", A, "123.124.122.122"),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
								HaveTTL(BeNumerically("==", 123)),
							))
				})
			})
		})
	})

	Describe("Plain DNS UDP-first with TCP fallback", func() {
		// The suite-wide upstream timeout is tiny (50ms). These specs add small handler delays to
		// make the UDP-vs-TCP ordering deterministic, so raise the timeout comfortably above them.
		const handlerDelay = 30 * time.Millisecond

		BeforeEach(func() {
			sutConfig.Timeout = config.Duration(time.Second)
		})

		When("the UDP answer is clean (not truncated, question matches)", func() {
			It("returns the UDP answer and never dials TCP", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						// Delay UDP so a speculative TCP race (the old behavior) would win if started.
						time.Sleep(handlerDelay)

						return replyWithRR(req, "example.com. 123 IN A 1.2.3.4")
					},
					func(req *dns.Msg) *dns.Msg {
						return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
					},
				)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(BeDNSRecord("example.com.", A, "1.2.3.4"))

				Expect(mockUpstream.UDPCallCount()).Should(Equal(1))
				Expect(mockUpstream.TCPCallCount()).Should(Equal(0))
			})
		})

		When("the UDP answer is truncated", func() {
			It("falls back to TCP and returns the TCP answer", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						resp := new(dns.Msg)
						resp.SetReply(req)
						resp.Truncated = true

						return resp
					},
					func(req *dns.Msg) *dns.Msg {
						return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
					},
				)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(BeDNSRecord("example.com.", A, "5.6.7.8"))

				Expect(mockUpstream.UDPCallCount()).Should(Equal(1))
				Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
			})

			// A truncated reply is one to ignore and ask again for (RFC 2181 §9): what it holds of an
			// answer is not returned
			It("returns an error, and not the truncated UDP answer, when TCP is unreachable", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						resp := replyWithRR(req, "example.com. 123 IN A 1.2.3.4")
						resp.Truncated = true

						return resp
					},
					nil, // TCP connections are refused, the handler is never reached
				)

				sutConfig.Upstream = mockUpstream.StartUDPOnly()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				resp, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(MatchError(ContainSubstring("UDP response is truncated and TCP fallback failed")))
				Expect(resp).Should(BeNil())

				Expect(mockUpstream.UDPCallCount()).Should(Equal(1))
			})

			It("returns the SERVFAIL of the TCP retry, built for the query, and not the truncated UDP answer", func() {
				failed := new(dns.Msg)
				failed.Rcode = dns.RcodeServerFailure

				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						resp := replyWithRR(req, "example.com. 123 IN A 1.2.3.4")
						resp.Truncated = true

						return resp
					},
					func(*dns.Msg) *dns.Msg {
						return util.CopyMsg(failed)
					},
				)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				request := newRequest("example.com.", A)

				resp, err := sut.Resolve(ctx, request)
				Expect(err).Should(Succeed())
				Expect(resp).Should(HaveReturnCode(dns.RcodeServerFailure))
				Expect(resp.Res).Should(Equal(failureFor(request.Req, failed)))

				Expect(mockUpstream.UDPCallCount()).Should(Equal(1))
				Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
			})
		})

		When("the UDP handler simulates a broken upstream (returns nil)", func() {
			It("falls back to TCP and returns the TCP answer", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						return nil // the mock answers with garbage the client can't parse
					},
					func(req *dns.Msg) *dns.Msg {
						return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
					},
				)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(BeDNSRecord("example.com.", A, "5.6.7.8"))

				Expect(mockUpstream.UDPCallCount()).Should(Equal(1))
				Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
			})
		})

		When("the UDP answer is SERVFAIL", func() {
			servFail := func(req *dns.Msg) *dns.Msg {
				resp := new(dns.Msg)
				resp.SetRcode(req, dns.RcodeServerFailure)

				return resp
			}

			It("asks again over TCP and returns the TCP answer", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(servFail, func(req *dns.Msg) *dns.Msg {
					return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
				})

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(BeDNSRecord("example.com.", A, "5.6.7.8"))

				Expect(mockUpstream.UDPCallCount()).Should(Equal(1))
				Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
			})

			It("returns the SERVFAIL as the response when TCP answers SERVFAIL too", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(servFail, servFail)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(SatisfyAll(HaveNoAnswer(), HaveReturnCode(dns.RcodeServerFailure)))

				Expect(mockUpstream.UDPCallCount()).Should(Equal(1))
				Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
			})
		})

		When("UDP is unreachable but TCP works", func() {
			It("falls back to TCP and returns the TCP answer", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					nil, // UDP queries are refused, the handler is never reached
					func(req *dns.Msg) *dns.Msg {
						return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
					},
				)

				sutConfig.Upstream = mockUpstream.StartTCPOnly()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(BeDNSRecord("example.com.", A, "5.6.7.8"))

				Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
			})
		})

		When("the UDP answer's question section doesn't match the request", func() {
			It("treats it as unusable and falls back to TCP", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						resp := new(dns.Msg)
						resp.SetReply(req)
						// A mismatched question section — some buggy/limited upstreams do this over UDP.
						resp.Question = []dns.Question{{
							Name: "wrong.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET,
						}}

						parsed, err := dns.NewRR("wrong.example. 123 IN A 1.2.3.4")
						Expect(err).Should(Succeed())
						resp.Answer = []dns.RR{parsed}

						return resp
					},
					func(req *dns.Msg) *dns.Msg {
						// Delay TCP so the (old) racing UDP answer would win and be returned if it could.
						time.Sleep(handlerDelay)

						return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
					},
				)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(BeDNSRecord("example.com.", A, "5.6.7.8"))

				Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
			})
		})

		When("the UDP answer's question section doesn't match and TCP is unreachable", func() {
			It("returns an error instead of the mismatched answer", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						resp := new(dns.Msg)
						resp.SetReply(req)
						resp.Question = []dns.Question{{
							Name: "wrong.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET,
						}}

						parsed, err := dns.NewRR("wrong.example. 123 IN A 1.2.3.4")
						Expect(err).Should(Succeed())
						resp.Answer = []dns.RR{parsed}

						return resp
					},
					nil, // TCP connections are refused, the handler is never reached
				)

				sutConfig.Upstream = mockUpstream.StartUDPOnly()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
			})

			It("returns that error for a truncated answer too: its question is compared first", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						resp := new(dns.Msg)
						resp.SetReply(req)
						resp.Truncated = true
						resp.Question = []dns.Question{{
							Name: "wrong.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET,
						}}

						return resp
					},
					nil, // TCP connections are refused, the handler is never reached
				)

				sutConfig.Upstream = mockUpstream.StartUDPOnly()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(MatchError(ContainSubstring("question section doesn't match the request")))
			})

			DescribeTable("returns that error for a SERVFAIL too, which is no reply to the query either",
				func(truncated bool) {
					mockUpstream := newMockTCPUDPUpstreamServer(
						func(req *dns.Msg) *dns.Msg {
							resp := new(dns.Msg)
							resp.SetRcode(req, dns.RcodeServerFailure)
							resp.Truncated = truncated
							resp.Question = []dns.Question{{
								Name: "wrong.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET,
							}}

							return resp
						},
						nil, // TCP connections are refused, the handler is never reached
					)

					sutConfig.Upstream = mockUpstream.StartUDPOnly()
					sut := newUpstreamResolverUnchecked(sutConfig, nil)

					_, err := sut.Resolve(ctx, newRequest("example.com.", A))
					Expect(err).Should(MatchError(ContainSubstring("question section doesn't match the request")))
				},
				Entry("one that is not truncated", false),
				Entry("one that is truncated", true),
			)
		})
	})

	Describe("A reply is compared with its query", func() {
		// what makes a reply one that does not fit the query
		otherID := func(reply *dns.Msg) { reply.Id++ }
		ownID := func(reply *dns.Msg) { reply.Id = 4711 }
		otherName := func(reply *dns.Msg) { reply.Question[0].Name = "wrong.example." }
		otherType := func(reply *dns.Msg) { reply.Question[0].Qtype = dns.TypeAAAA }
		noQuestion := func(reply *dns.Msg) { reply.Question = nil }
		noResponse := func(reply *dns.Msg) { reply.Response = false }
		otherOpcode := func(reply *dns.Msg) { reply.Opcode = dns.OpcodeNotify }

		notTheReply := MatchError(ContainSubstring("not the reply to the query"))

		// replyWith answers the address, in a reply that change made another one
		replyWith := func(change func(reply *dns.Msg)) func(request *dns.Msg) *dns.Msg {
			return func(request *dns.Msg) *dns.Msg {
				rr, err := dns.NewRR("example.com. 123 IN A 1.2.3.4")
				panicOnError("can't create RR", err)

				reply := new(dns.Msg).SetReply(request)
				reply.Answer = []dns.RR{rr}
				change(reply)

				return reply
			}
		}

		BeforeEach(func() {
			sutConfig.Timeout = config.Duration(time.Second)
		})

		// over returns the resolver of an upstream that sends what reply returns over transport
		over := func(transport string, reply func(request *dns.Msg) *dns.Msg) *UpstreamResolver {
			switch transport {
			case "DoT":
				sutConfig.Upstream = NewMockDoTUpstreamServer().WithAnswerFn(reply).Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*dnsUpstreamClient).tcpClient.TLSConfig.InsecureSkipVerify = true
				DeferCleanup(sut.upstreamClient.Close)

				return sut
			case "DoH":
				sutConfig.Upstream = newTestDOHUpstreamReplying(reply)
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
					TLSClientConfig.InsecureSkipVerify = true

				return sut
			case "DoQ":
				sutConfig.Upstream = NewMockDoQUpstreamServer().WithReply(reply).Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*quicUpstreamClient).tlsConfig.InsecureSkipVerify = true

				return sut
			}

			// over UDP, and over TCP then: a message over UDP that is no reply is asked for again
			sutConfig.Upstream = newMockTCPUDPUpstreamServer(reply, reply).Start()

			return newUpstreamResolverUnchecked(sutConfig, nil)
		}

		// "When a DNS client receives a reply with TC set, it should ignore that response, and query
		// again, using a mechanism, such as a TCP connection, that will permit larger replies"
		// (RFC 2181 §9). Where there is no such mechanism, the upstream has given no reply: what a
		// truncated one holds is not its answer.
		DescribeTable("a truncated reply that cannot be asked again for is no reply",
			func(transport string) {
				sut := over(transport, replyWith(func(reply *dns.Msg) { reply.Truncated = true }))

				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(MatchError(ContainSubstring("sent a truncated reply")))
			},
			Entry("over TCP, after a truncated reply over UDP", "UDP"),
			Entry("over DoT", "DoT"),
			Entry("over DoH", "DoH"),
			Entry("over DoQ", "DoQ"),
		)

		It("over TCP, after no reply over UDP, a truncated reply is no reply", func() {
			mockUpstream := newMockTCPUDPUpstreamServer(nil, replyWith(func(reply *dns.Msg) { reply.Truncated = true }))
			sutConfig.Upstream = mockUpstream.StartTCPOnly()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)

			_, err := sut.Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(MatchError(ContainSubstring("sent a truncated reply")))
			Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
		})

		It("keeps the SERVFAIL of the UDP reply when the reply over TCP is truncated", func() {
			mockUpstream := newMockTCPUDPUpstreamServer(
				func(request *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(request, dns.RcodeServerFailure) },
				replyWith(func(reply *dns.Msg) { reply.Truncated = true }),
			)
			sutConfig.Upstream = mockUpstream.Start()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)

			response, err := sut.Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(Succeed())
			Expect(response.Res.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(response.Res.Answer).Should(BeEmpty())
			Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
		})

		DescribeTable("over DoH, a message that does not fit the query is no reply",
			func(change func(reply *dns.Msg)) {
				sutConfig.Upstream = newTestDOHUpstreamReplying(replyWith(change))
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
					TLSClientConfig.InsecureSkipVerify = true

				// the DoH client sends the ID 0, whatever ID the query has here
				request := newRequest("example.com.", A)
				request.Req.Id = 4711

				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(notTheReply)
			},
			Entry("under another ID", otherID),
			Entry("under the ID that the query has here, which is not the one it was sent under", ownID),
			Entry("under another name", otherName),
			Entry("under another type", otherType),
			Entry("an answer without a question section", noQuestion),
			Entry("with the QR bit clear", noResponse),
			Entry("with another opcode", otherOpcode),
		)

		It("sends a DoH upstream the ID 0 and takes the reply under it for the reply to the query's own ID", func() {
			var sent atomic.Int32

			sent.Store(-1)

			sutConfig.Upstream = newTestDOHUpstreamReplying(func(request *dns.Msg) *dns.Msg {
				sent.Store(int32(request.Id))

				return replyWith(func(*dns.Msg) {})(request)
			})
			sut := newUpstreamResolverUnchecked(sutConfig, nil)
			sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
				TLSClientConfig.InsecureSkipVerify = true

			request := newRequest("example.com.", A)
			request.Req.Id = 4711

			response, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(sent.Load()).Should(BeZero())
			Expect(response.Res.Id).Should(Equal(uint16(4711)))
			Expect(request.Req.Id).Should(Equal(uint16(4711)), "the query itself keeps its ID")
			Expect(response).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))
		})

		// RFC 7871 §7.3: a reply whose ECS option does not match the family, the source prefix
		// and the address bits of the query's option MUST be dropped. A reply without the option
		// is one for all clients, and a query without it has nothing that could differ.
		Describe("by its client subnet", func() {
			subnet := func(family uint16, address string, prefix, scope uint8) *dns.EDNS0_SUBNET {
				return &dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: prefix, SourceScope: scope,
					Address: net.ParseIP(address),
				}
			}

			// ask sends a query with the option sent to an upstream whose reply has answered
			ask := func(sent, answered *dns.EDNS0_SUBNET) (*Response, error) {
				sutConfig.Upstream = newTestDOHUpstreamReplying(replyWith(func(reply *dns.Msg) {
					if answered != nil {
						util.SetEdns0Option(reply, answered)
					}
				}))
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
					TLSClientConfig.InsecureSkipVerify = true

				request := newRequest("example.com.", A)
				if sent != nil {
					util.SetEdns0Option(request.Req, sent)
				}

				return sut.Resolve(ctx, request)
			}

			DescribeTable("a reply with the option of another subnet is no reply",
				func(sent, answered *dns.EDNS0_SUBNET) {
					_, err := ask(sent, answered)
					Expect(err).Should(notTheReply)
				},
				Entry("another address",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "198.51.100.0", 24, 24)),
				Entry("another address, for every network",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "198.51.100.0", 24, 0)),
				Entry("another source prefix",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "192.0.2.0", 16, 16)),
				Entry("another address family",
					subnet(1, "192.0.2.0", 24, 0), subnet(2, "2001:db8::", 24, 24)),
				Entry("another address family, for a query with a prefix of no bits",
					subnet(1, "0.0.0.0", 0, 0), subnet(2, "2001:db8::", 56, 0)),
				Entry("another source prefix, for a query with a prefix and no address bits",
					subnet(1, "0.0.0.0", 24, 0), subnet(1, "192.0.2.0", 16, 16)),
				Entry("another address family, for a query with a prefix and no address bits",
					subnet(1, "0.0.0.0", 24, 0), subnet(2, "2001:db8::", 24, 24)),
			)

			// The order of the options of an OPT record "is not defined" (RFC 6891 §6.1.2): of two
			// client subnets neither is the one of the reply, nor is either scope
			DescribeTable("a reply with more than one option to a query with the option is no reply",
				func(sent *dns.EDNS0_SUBNET, answered ...dns.EDNS0) {
					sutConfig.Upstream = newTestDOHUpstreamReplying(replyWith(func(reply *dns.Msg) {
						reply.SetEdns0(1232, false)
						reply.IsEdns0().Option = answered
					}))
					sut := newUpstreamResolverUnchecked(sutConfig, nil)
					sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
						TLSClientConfig.InsecureSkipVerify = true

					request := newRequest("example.com.", A)
					request.Req.SetEdns0(1232, false)

					if sent != nil {
						util.SetEdns0Option(request.Req, sent)
					}

					_, err := sut.Resolve(ctx, request)
					Expect(err).Should(notTheReply)
				},
				Entry("that of the query and that of another subnet",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "192.0.2.0", 24, 24), subnet(1, "198.51.100.0", 24, 0)),
				Entry("that of the query with two scopes",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "192.0.2.0", 24, 0), subnet(1, "192.0.2.0", 24, 24)),
				Entry("that of the query twice",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "192.0.2.0", 24, 24), subnet(1, "192.0.2.0", 24, 24)),
			)

			// A query without the option named no subnet that a reply could differ from: no option
			// of its reply is read, over any transport, with an OPT record or without, and the
			// reply is passed on without them
			DescribeTable("a reply with more than one option to a query without the option is taken without them",
				func(overHTTPS, withOPT bool) {
					reply := replyWith(func(reply *dns.Msg) {
						reply.SetEdns0(1232, false)
						reply.IsEdns0().Option = []dns.EDNS0{subnet(1, "192.0.2.0", 24, 24), subnet(1, "198.51.100.0", 24, 0)}
					})

					request := newRequest("example.com.", A)
					if withOPT {
						request.Req.SetEdns0(1232, false)
					}

					if overHTTPS {
						sutConfig.Upstream = newTestDOHUpstreamReplying(reply)
						sut := newUpstreamResolverUnchecked(sutConfig, nil)
						sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
							TLSClientConfig.InsecureSkipVerify = true

						response, err := sut.Resolve(ctx, request)
						Expect(err).Should(Succeed())
						Expect(response).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))
						Expect(response.Res).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
						Expect(response.Res.IsEdns0() != nil).Should(Equal(withOPT))

						return
					}

					// the mock answers over UDP only: a reply that is not taken would be asked for over TCP
					mockUpstream := NewMockUDPUpstreamServer().WithAnswerFn(reply)
					sutConfig.Upstream = mockUpstream.Start()

					response, err := newUpstreamResolverUnchecked(sutConfig, nil).Resolve(ctx, request)
					Expect(err).Should(Succeed())
					Expect(response).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))
					Expect(response.Res).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
					Expect(response.Res.IsEdns0() != nil).Should(Equal(withOPT))
					Expect(mockUpstream.GetCallCount()).Should(Equal(1))
				},
				Entry("over UDP, without an OPT record", false, false),
				Entry("over UDP, with an OPT record", false, true),
				Entry("over DoH, without an OPT record", true, false),
				Entry("over DoH, with an OPT record", true, true),
			)

			DescribeTable("the reply to the query is taken",
				func(sent, answered *dns.EDNS0_SUBNET) {
					Expect(ask(sent, answered)).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))
				},
				Entry("with the option of the query and a scope",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "192.0.2.0", 24, 16)),
				Entry("with the subnet of the query in another spelling of its address",
					subnet(1, "192.0.2.0", 24, 0), subnet(1, "192.0.2.77", 24, 24)),
				Entry("without the option", subnet(1, "192.0.2.0", 24, 0), nil),
				Entry("with an option, to a query without one", nil, subnet(1, "192.0.2.0", 24, 24)),
				Entry("with the subnet that the upstream answered for, to a query with a prefix of no bits",
					subnet(1, "0.0.0.0", 0, 0), subnet(1, "192.0.2.0", 24, 0)),
				// "the FAMILY and ADDRESS fields MUST contain the appropriate non-zero information that
				// the Authoritative Nameserver used to generate the answer"
				Entry("with the address that the upstream answered for, to a query with a prefix and no address bits",
					subnet(1, "0.0.0.0", 24, 0), subnet(1, "192.0.2.0", 24, 24)),
				Entry("with the address that the upstream answered for, to such a query of the IPv6 family",
					subnet(2, "::", 56, 0), subnet(2, "2001:db8::", 56, 56)),
			)
		})

		// "When an OPT RR is included within any DNS message, it MUST be the only OPT RR in that
		// message" (RFC 6891 §6.1.1). A reader takes one of two by their order: such a message is no
		// reply, before a client subnet is read in it and before a record is taken out of it.
		Describe("by its OPT records", func() {
			record := func(address string) *dns.OPT {
				opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
				opt.SetUDPSize(1232)
				opt.Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24, Address: net.ParseIP(address).To4(),
				}}

				return opt
			}

			DescribeTable("a message with two is no reply, whichever of them has the client subnet of the query",
				func(transport string, withOPT, withSubnet bool) {
					for _, subnets := range [][]string{{"192.0.2.0", "198.51.100.0"}, {"198.51.100.0", "192.0.2.0"}} {
						sut := over(transport, replyWith(func(reply *dns.Msg) {
							reply.Extra = []dns.RR{record(subnets[0]), record(subnets[1])}
						}))

						request := newRequest("example.com.", A)
						if withOPT {
							request.Req.SetEdns0(1232, false)
						}

						if withSubnet {
							util.SetEdns0Option(request.Req, &dns.EDNS0_SUBNET{
								Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.0").To4(),
							})
						}

						_, err := sut.Resolve(ctx, request)
						Expect(err).Should(notTheReply)
					}
				},
				Entry("over UDP and TCP, to a query with the client subnet of one of them", "UDP", true, true),
				Entry("over UDP and TCP, to a query with an OPT record and no client subnet", "UDP", true, false),
				Entry("over UDP and TCP, to a query without an OPT record", "UDP", false, false),
				Entry("over DoT, to a query with the client subnet of one of them", "DoT", true, true),
				Entry("over DoT, to a query with an OPT record and no client subnet", "DoT", true, false),
				Entry("over DoT, to a query without an OPT record", "DoT", false, false),
				Entry("over DoH, to a query with the client subnet of one of them", "DoH", true, true),
				Entry("over DoH, to a query with an OPT record and no client subnet", "DoH", true, false),
				Entry("over DoH, to a query without an OPT record", "DoH", false, false),
				Entry("over DoQ, to a query with the client subnet of one of them", "DoQ", true, true),
				Entry("over DoQ, to a query with an OPT record and no client subnet", "DoQ", true, false),
				Entry("over DoQ, to a query without an OPT record", "DoQ", false, false),
			)

			// "The OPT RR MAY be placed anywhere within the additional data section", and in no other:
			// there it is no OPT record of the message to any reader, and it would be kept and passed
			// on with the answer ("OPT RRs MUST NOT be cached, forwarded")
			DescribeTable("a message with one outside its additional section is no reply, with one in it or without",
				func(transport string, inAnswer bool) {
					for _, beside := range []bool{true, false} {
						sut := over(transport, replyWith(func(reply *dns.Msg) {
							if inAnswer {
								reply.Answer = append(reply.Answer, record("198.51.100.0"))
							} else {
								reply.Ns = append(reply.Ns, record("198.51.100.0"))
							}

							if beside {
								reply.Extra = []dns.RR{record("192.0.2.0")}
							}
						}))

						request := newRequest("example.com.", A)
						request.Req.SetEdns0(1232, false)
						util.SetEdns0Option(request.Req, &dns.EDNS0_SUBNET{
							Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.0").To4(),
						})

						_, err := sut.Resolve(ctx, request)
						Expect(err).Should(notTheReply)
					}
				},
				Entry("over UDP and TCP, in the answer section", "UDP", true),
				Entry("over UDP and TCP, in the authority section", "UDP", false),
				Entry("over DoT, in the answer section", "DoT", true),
				Entry("over DoT, in the authority section", "DoT", false),
				Entry("over DoH, in the answer section", "DoH", true),
				Entry("over DoH, in the authority section", "DoH", false),
				Entry("over DoQ, in the answer section", "DoQ", true),
				Entry("over DoQ, in the authority section", "DoQ", false),
			)
		})

		// RFC 7871 §7.1.3: "If the Forwarding Resolver receives a REFUSED response when it sends a
		// query that includes a non-zero ADDRESS, it MUST retry with no ADDRESS."
		Describe("an upstream that refuses a query", func() {
			var (
				got  []string
				lock sync.Mutex
			)

			// ask sends a query with the option sent to an upstream that refuses the queries for
			// which refuses says so, and notes the ECS option of each query that the upstream got
			ask := func(sent *dns.EDNS0_SUBNET, refuses func(*dns.EDNS0_SUBNET) bool) (*Response, error) {
				got = nil

				sutConfig.Upstream = newTestDOHUpstreamReplying(func(request *dns.Msg) *dns.Msg {
					option := util.GetEdns0Option[*dns.EDNS0_SUBNET](request)

					lock.Lock()
					defer lock.Unlock()

					if got = append(got, "none"); option != nil {
						got[len(got)-1] = fmt.Sprintf("%s/%d", option.Address, option.SourceNetmask)
					}

					if refuses(option) {
						// with the option of the query, as 8.8.8.8 refuses
						refusal := new(dns.Msg).SetRcode(request, dns.RcodeRefused)
						if option != nil {
							util.SetEdns0Option(refusal, option)
						}

						return refusal
					}

					return replyWith(func(*dns.Msg) {})(request)
				})
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
					TLSClientConfig.InsecureSkipVerify = true

				request := newRequest("example.com.", A)
				if sent != nil {
					util.SetEdns0Option(request.Req, sent)
				}

				return sut.Resolve(ctx, request)
			}

			withAddress := func(option *dns.EDNS0_SUBNET) bool { return option != nil && option.SourceNetmask > 0 }
			always := func(*dns.EDNS0_SUBNET) bool { return true }

			// RFC 7871 §7.1.2: with a prefix of 0 "FAMILY SHOULD be set to the transport over which the
			// query is sent", and the upstream "MUST NOT add the client's address information to its
			// queries". The upstream here is reached over IPv4.
			DescribeTable("for its client subnet is asked again with no address, and answers for that subnet alone",
				func(family uint16, address string, prefix, scope uint8) {
					sent := &dns.EDNS0_SUBNET{
						Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: prefix, Address: net.ParseIP(address),
					}

					response, err := ask(sent, withAddress)
					Expect(err).Should(Succeed())
					Expect(response).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))
					Expect(got).Should(Equal([]string{fmt.Sprintf("%s/%d", address, prefix), "0.0.0.0/0"}))

					// RFC 7871 §7.3.1: with a scope longer than the prefix, "valid only to answer client
					// queries that specify exactly the same SOURCE PREFIX-LENGTH"
					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](response.Res)).Should(HaveValue(SatisfyAll(
						HaveField("Family", family),
						HaveField("Address", net.ParseIP(address)),
						HaveField("SourceNetmask", prefix),
						HaveField("SourceScope", scope),
					)))
				},
				Entry("the address of one client", uint16(1), "192.0.2.1", uint8(32), uint8(32)),
				Entry("a shorter prefix", uint16(1), "192.0.2.0", uint8(24), uint8(25)),
				Entry("an IPv6 address", uint16(2), "2001:db8::1", uint8(128), uint8(128)),
				Entry("an IPv6 prefix", uint16(2), "2001:db8::", uint8(56), uint8(57)),
			)

			It("gives its failure, for the client's query, when it refuses the query with no address too", func() {
				sent := &dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.0"),
				}

				response, err := ask(sent, always)
				Expect(err).Should(Succeed())
				Expect(response).Should(HaveReturnCode(dns.RcodeRefused))
				Expect(response.Res).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
				Expect(got).Should(Equal([]string{"192.0.2.0/24", "0.0.0.0/0"}))
			})

			DescribeTable("is not asked again for a query that names no address",
				func(sent *dns.EDNS0_SUBNET, asked string) {
					Expect(ask(sent, always)).Should(HaveReturnCode(dns.RcodeRefused))
					Expect(got).Should(Equal([]string{asked}))
				},
				Entry("without the option", nil, "none"),
				Entry("with a prefix of no bits", &dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 0, Address: net.ParseIP("0.0.0.0"),
				}, "0.0.0.0/0"),
			)
		})

		DescribeTable("over DoQ, a message that does not fit the query is no reply",
			func(change func(reply *dns.Msg)) {
				mockUpstream := NewMockDoQUpstreamServer().WithReply(replyWith(change))
				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*quicUpstreamClient).tlsConfig.InsecureSkipVerify = true

				// the DoQ client sends the ID 0, which is the query's 4711 when it comes back: a
				// reply under 1 is under neither
				request := newRequest("example.com.", A)
				request.Req.Id = 4711

				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(notTheReply)
			},
			Entry("under another ID than 0", otherID),
			Entry("under the ID that the query has here, which is not the one it was sent under", ownID),
			Entry("under another name", otherName),
			Entry("an answer without a question section", noQuestion),
		)

		It("takes the reply with the ID 0 that a DoQ upstream sends for the query's own ID", func() {
			mockUpstream := NewMockDoQUpstreamServer().WithReply(replyWith(func(*dns.Msg) {}))
			sutConfig.Upstream = mockUpstream.Start()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)
			sut.upstreamClient.(*quicUpstreamClient).tlsConfig.InsecureSkipVerify = true

			request := newRequest("example.com.", A)
			request.Req.Id = 4711

			response, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(response.Res.Id).Should(Equal(uint16(4711)))
			Expect(response).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))
		})

		It("over TCP, after a UDP message that is not the reply either, such a message is no reply", func() {
			mockUpstream := newMockTCPUDPUpstreamServer(replyWith(otherName), replyWith(otherName))
			sutConfig.Upstream = mockUpstream.Start()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)

			_, err := sut.Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(notTheReply)
			Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
		})

		It("over TCP, after a truncated UDP answer, such a message is no reply, and neither is that answer", func() {
			mockUpstream := newMockTCPUDPUpstreamServer(
				replyWith(func(reply *dns.Msg) { reply.Truncated = true }), replyWith(otherName))
			sutConfig.Upstream = mockUpstream.Start()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)

			_, err := sut.Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(notTheReply)
			Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
		})

		It("takes a SERVFAIL over TCP under another name for no reply either", func() {
			servFailUnderOtherName := func(request *dns.Msg) *dns.Msg {
				reply := new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
				reply.Question[0].Name = "wrong.example."

				return reply
			}

			mockUpstream := newMockTCPUDPUpstreamServer(replyWith(otherName), servFailUnderOtherName)
			sutConfig.Upstream = mockUpstream.Start()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)

			_, err := sut.Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(notTheReply)
			Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
		})

		It("keeps the SERVFAIL of the UDP reply when the message over TCP is not the reply to the query", func() {
			servFail := func(request *dns.Msg) *dns.Msg {
				reply := new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
				util.SetEdns0Option(reply, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError})

				return reply
			}

			mockUpstream := newMockTCPUDPUpstreamServer(servFail, replyWith(otherName))
			sutConfig.Upstream = mockUpstream.Start()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)

			request := newRequest("example.com.", A)
			request.Req.SetEdns0(1232, false)

			response, err := sut.Resolve(ctx, request)
			Expect(err).Should(Succeed())
			Expect(response.Res.Rcode).Should(Equal(dns.RcodeServerFailure))
			Expect(util.GetEdns0Option[*dns.EDNS0_EDE](response.Res)).Should(
				HaveField("InfoCode", dns.ExtendedErrorCodeNetworkError))
			Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
		})

		It("asks again over TCP after a UDP answer without a question section", func() {
			mockUpstream := newMockTCPUDPUpstreamServer(
				replyWith(noQuestion),
				func(req *dns.Msg) *dns.Msg { return replyWithRR(req, "example.com. 123 IN A 5.6.7.8") },
			)
			sutConfig.Upstream = mockUpstream.Start()
			sut := newUpstreamResolverUnchecked(sutConfig, nil)

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(BeDNSRecord("example.com.", A, "5.6.7.8"))
			Expect(mockUpstream.TCPCallCount()).Should(Equal(1))
		})

		It("takes a REFUSED without a question section as the reply", func() {
			sutConfig.Upstream = newTestDOHUpstreamReplying(func(request *dns.Msg) *dns.Msg {
				reply := new(dns.Msg).SetRcode(request, dns.RcodeRefused)
				reply.Question = nil

				return reply
			})
			sut := newUpstreamResolverUnchecked(sutConfig, nil)
			sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
				TLSClientConfig.InsecureSkipVerify = true

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).Should(HaveReturnCode(dns.RcodeRefused))
		})
	})

	// RFC 7871 §7.1.2: "If there is no ADDRESS set, i.e., SOURCE PREFIX-LENGTH is set to 0, then
	// FAMILY SHOULD be set to the transport over which the query is sent."
	Describe("An ECS option with a prefix of no bits", func() {
		DescribeTable("goes to the upstream in the address family of the upstream's address",
			func(family uint16, address net.IP) {
				var got atomic.Pointer[dns.EDNS0_SUBNET]

				sutConfig.Upstream = newTestDOHUpstreamReplying(func(request *dns.Msg) *dns.Msg {
					got.Store(util.GetEdns0Option[*dns.EDNS0_SUBNET](request))

					return replyWithRR(request, "example.com. 123 IN A 1.2.3.4")
				})
				sut := newUpstreamResolverUnchecked(sutConfig, nil)
				sut.upstreamClient.(*httpUpstreamClient).client.Transport.(*http.Transport).
					TLSClientConfig.InsecureSkipVerify = true

				request := newRequest("example.com.", A)
				util.SetEdns0Option(request.Req, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family, Address: address})

				Expect(sut.Resolve(ctx, request)).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))

				// the upstream of this spec is reached over IPv4
				Expect(got.Load()).Should(HaveValue(SatisfyAll(
					HaveField("Family", uint16(1)),
					HaveField("Address", WithTransform(net.IP.String, Equal("0.0.0.0"))),
					HaveField("SourceNetmask", uint8(0)),
				)))
			},
			Entry("one of the IPv6 family", uint16(2), net.IPv6zero),
			Entry("one of the family 0", uint16(0), net.IPv4zero.To4()),
			Entry("one of the IPv4 family", uint16(1), net.IPv4zero.To4()),
		)

		It("is made for the address that the query goes to, and an option with a prefix is not changed", func() {
			query := newRequest("example.com.", A).Req
			util.SetEdns0Option(query, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, Address: net.IPv4zero.To4()})

			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](sentTo(query, net.ParseIP("2001:db8::53")))).Should(Equal(
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 2, Address: net.IPv6zero},
			))
			Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](sentTo(query, net.ParseIP("192.0.2.53")))).Should(Equal(
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, Address: net.IPv4zero.To4()},
			))

			util.SetEdns0Option(query, &dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.0").To4(),
			})
			Expect(sentTo(query, net.ParseIP("2001:db8::53"))).Should(BeIdenticalTo(query))
		})
	})

	Describe("EDNS0 UDP buffer floor for upstream queries", func() {
		When("the client did not request EDNS0", func() {
			It("advertises the buffer floor upstream but returns no OPT to the client", func() {
				var advertised atomic.Int32

				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						if opt := req.IsEdns0(); opt != nil {
							advertised.Store(int32(opt.UDPSize()))
						}

						resp := replyWithRR(req, "example.com. 123 IN A 1.2.3.4")
						resp.SetEdns0(upstreamUDPBufferFloor, false) // a real upstream echoes EDNS0

						return resp
					},
					func(req *dns.Msg) *dns.Msg {
						return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
					},
				)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				req := newRequest("example.com.", A)
				Expect(req.Req.IsEdns0()).Should(BeNil())

				resp, err := sut.Resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))

				Expect(advertised.Load()).Should(BeNumerically(">=", int32(upstreamUDPBufferFloor)))
				Expect(resp.Res.IsEdns0()).Should(BeNil())
			})
		})

		When("the client requests a larger EDNS0 buffer than the floor", func() {
			It("does not lower it to the floor", func() {
				const clientBuffer = 4096

				var advertised atomic.Int32

				mockUpstream := newMockTCPUDPUpstreamServer(
					func(req *dns.Msg) *dns.Msg {
						if opt := req.IsEdns0(); opt != nil {
							advertised.Store(int32(opt.UDPSize()))
						}

						return replyWithRR(req, "example.com. 123 IN A 1.2.3.4")
					},
					func(req *dns.Msg) *dns.Msg {
						return replyWithRR(req, "example.com. 123 IN A 5.6.7.8")
					},
				)

				sutConfig.Upstream = mockUpstream.Start()
				sut := newUpstreamResolverUnchecked(sutConfig, nil)

				req := newRequest("example.com.", A)
				req.Req.SetEdns0(clientBuffer, false)

				Expect(sut.Resolve(ctx, req)).Should(BeDNSRecord("example.com.", A, "1.2.3.4"))
				Expect(advertised.Load()).Should(Equal(int32(clientBuffer)))
			})
		})
	})

	Describe("Using DNS over HTTPS (DoH) upstream", func() {
		var (
			respFn           func(request *dns.Msg) (response *dns.Msg)
			modifyHTTPRespFn func(w http.ResponseWriter)
		)

		BeforeEach(func() {
			respFn = func(_ *dns.Msg) *dns.Msg {
				response, err := util.NewMsgWithAnswer("example.com", 123, A, "123.124.122.122")

				Expect(err).Should(Succeed())

				return response
			}
		})

		transport := func() *http.Transport {
			upstreamClient := sut.upstreamClient.(*httpUpstreamClient)

			return upstreamClient.client.Transport.(*http.Transport)
		}

		JustBeforeEach(func() {
			sutConfig.Upstream = newTestDOHUpstream(respFn, modifyHTTPRespFn)
			sut = newUpstreamResolverUnchecked(sutConfig, nil)

			// use insecure certificates for test DoH upstream
			transport().TLSClientConfig.InsecureSkipVerify = true
		})

		When("a proxy is configured", func() {
			It("should use it", func() {
				proxy := TestHTTPProxy()

				transport().Proxy = proxy.ReqURL

				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())

				upstreamHostPort := net.JoinHostPort(sutConfig.Host, strconv.FormatUint(uint64(sutConfig.Port), 10))
				Expect(proxy.RequestTarget()).Should(Equal(upstreamHostPort))
			})
		})
		When("Configured DoH resolver returns a failure reply", func() {
			var rcode int

			BeforeEach(func() {
				respFn = func(*dns.Msg) *dns.Msg {
					return upstreamFailure(rcode)
				}
			})
			DescribeTable("should return it as the response, built for the query",
				func(failure int) {
					rcode = failure

					request := newRequest("example.com.", A)
					request.Req.SetEdns0(1232, false)

					resp, err := sut.Resolve(ctx, request)
					Expect(err).Should(Succeed())
					Expect(resp.Res).Should(Equal(passedOnFailure(request.Req, rcode)))
				},
				Entry("SERVFAIL", dns.RcodeServerFailure),
				Entry("REFUSED", dns.RcodeRefused),
				Entry("NOTIMP", dns.RcodeNotImplemented),
			)
		})
		When("Configured DoH resolver can resolve query", func() {
			It("should return answer from DNS upstream", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("example.com.", A, "123.124.122.122"),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveTTL(BeNumerically("==", 123)),
							HaveReason(fmt.Sprintf("RESOLVED (%s)", sutConfig.Upstream)),
						))
			})
		})
		When("Configured DoH resolver returns wrong http status code", func() {
			BeforeEach(func() {
				modifyHTTPRespFn = func(w http.ResponseWriter) {
					w.WriteHeader(http.StatusInternalServerError)
				}
			})
			It("should return error", func() {
				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("http return code should be 200, but received 500"))
			})
		})
		When("Configured DoH resolver returns wrong content type", func() {
			BeforeEach(func() {
				modifyHTTPRespFn = func(w http.ResponseWriter) {
					w.Header().Set("Content-Type", "text")
				}
			})
			It("should return error", func() {
				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(
					ContainSubstring("http return content type should be 'application/dns-message', but was 'text'"))
			})
		})
		When("Configured DoH resolver returns a body larger than a DNS message", func() {
			BeforeEach(func() {
				modifyHTTPRespFn = func(w http.ResponseWriter) {
					_, err := w.Write(make([]byte, dns.MaxMsgSize+1))
					Expect(err).Should(Succeed())
				}
			})
			It("should return error", func() {
				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring(
					fmt.Sprintf("response body is larger than %d bytes", dns.MaxMsgSize)))
			})
		})
		When("Configured DoH resolver closes the connection mid-body", func() {
			BeforeEach(func() {
				modifyHTTPRespFn = func(w http.ResponseWriter) {
					// declare more body bytes than the handler writes, so reading the body fails
					w.Header().Set("Content-Length", "4096")
				}
			})
			It("should return error", func() {
				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("can't read response body"))
			})
		})
		When("Configured DoH resolver returns wrong content", func() {
			BeforeEach(func() {
				modifyHTTPRespFn = func(w http.ResponseWriter) {
					_, _ = w.Write([]byte("wrongcontent"))
				}
			})
			It("should return error", func() {
				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("can't unpack message"))
			})
		})
		When("Configured DoH resolver does not respond", func() {
			JustBeforeEach(func() {
				sutConfig.Upstream = config.Upstream{
					Net:  config.NetProtocolHttps,
					Host: "wronghost.example.com",
				}

				sut = newUpstreamResolverUnchecked(sutConfig, systemResolverBootstrap)
			})
			It("should return error", func() {
				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(Or(
					ContainSubstring("no such host"),
					ContainSubstring("i/o timeout"),
					ContainSubstring("Temporary failure in name resolution")))
			})
		})
	})

	Describe("Using DNS over QUIC (DoQ) upstream", func() {
		When("Configured DoQ resolver can resolve query", func() {
			It("should return answer from DoQ upstream", func() {
				mockUpstream := NewMockDoQUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
				upstream := mockUpstream.Start()

				sutConfig.Upstream = upstream
				sut = newUpstreamResolverUnchecked(sutConfig, nil)

				// Override TLS config to skip certificate verification for test server
				quicClient := sut.upstreamClient.(*quicUpstreamClient)
				quicClient.tlsConfig.InsecureSkipVerify = true

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("example.com.", A, "123.124.122.122"),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveTTL(BeNumerically("==", 123)),
						))
			})
		})

		When("DoQ upstream returns error code", func() {
			It("should return error response", func() {
				mockUpstream := NewMockDoQUpstreamServer().WithAnswerError(dns.RcodeServerFailure)
				upstream := mockUpstream.Start()

				sutConfig.Upstream = upstream
				sut = newUpstreamResolverUnchecked(sutConfig, nil)

				quicClient := sut.upstreamClient.(*quicUpstreamClient)
				quicClient.tlsConfig.InsecureSkipVerify = true

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(HaveReturnCode(dns.RcodeServerFailure))
			})
		})

		When("the request message can't be packed", func() {
			It("returns a pack error", func() {
				mockUpstream := NewMockDoQUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")

				sutConfig.Upstream = mockUpstream.Start()
				sut = newUpstreamResolverUnchecked(sutConfig, nil)

				quicClient := sut.upstreamClient.(*quicUpstreamClient)
				quicClient.tlsConfig.InsecureSkipVerify = true

				request := newRequest("example.com.", A)
				request.Req.Question[0].Name = "not-fully-qualified"

				_, err := sut.Resolve(ctx, request)
				Expect(err).Should(MatchError(ContainSubstring("can't pack message")))
			})
		})

		When("DoQ upstream is not reachable", func() {
			It("should return error", func() {
				sutConfig.Upstream = config.Upstream{
					Net:  config.NetProtocolQuic,
					Host: "127.0.0.1",
					Port: 1, // nothing listening here
				}
				sut = newUpstreamResolverUnchecked(sutConfig, systemResolverBootstrap)

				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(HaveOccurred())
			})
		})

		When("Multiple queries are sent", func() {
			It("should reuse the QUIC connection", func() {
				mockUpstream := NewMockDoQUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
				upstream := mockUpstream.Start()

				sutConfig.Upstream = upstream
				sut = newUpstreamResolverUnchecked(sutConfig, nil)

				quicClient := sut.upstreamClient.(*quicUpstreamClient)
				quicClient.tlsConfig.InsecureSkipVerify = true

				for range 3 {
					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(
							SatisfyAll(
								BeDNSRecord("example.com.", A, "123.124.122.122"),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
							))
				}

				Expect(mockUpstream.GetCallCount()).Should(Equal(3))
				// Verify only a single QUIC connection was established (not one per query)
				Expect(mockUpstream.GetConnCount()).Should(Equal(1))
			})
		})
	})

	Describe("Certificate Pinning", Label("certificatePinning"), func() {
		var (
			testCert        *x509.Certificate
			testCertHash    [32]byte
			testCertHashB64 config.CertificateFingerprint
			wrongHash       [32]byte
			wrongHashB64    config.CertificateFingerprint
		)

		BeforeEach(func() {
			// Create a test certificate with TBSCertificate data
			// DNS stamps hash the RawTBSCertificate (To-Be-Signed Certificate), not the full certificate
			tbsData := []byte("test certificate data for pinning validation")
			testCert = &x509.Certificate{
				RawTBSCertificate: tbsData,
			}
			testCertHash = sha256.Sum256(testCert.RawTBSCertificate)
			testCertHashB64 = config.CertificateFingerprint(testCertHash[:])

			wrongHash = sha256.Sum256([]byte("wrong certificate data"))
			wrongHashB64 = config.CertificateFingerprint(wrongHash[:])
		})

		When("Certificate matches pinned hash", func() {
			It("should accept the certificate", func() {
				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{testCertHashB64})
				chains := [][]*x509.Certificate{{testCert}}

				err := verifier(nil, chains)
				Expect(err).ShouldNot(HaveOccurred())
			})
		})

		When("Certificate does not match pinned hash", func() {
			It("should reject the certificate", func() {
				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{wrongHashB64})
				chains := [][]*x509.Certificate{{testCert}}

				err := verifier(nil, chains)
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("certificate pinning failed"))
			})
		})

		When("Certificate chain contains pinned intermediate", func() {
			It("should accept the chain", func() {
				// DNS stamps hash RawTBSCertificate, not the full certificate
				leafCert := &x509.Certificate{RawTBSCertificate: []byte("leaf certificate")}
				intermediateCert := &x509.Certificate{RawTBSCertificate: []byte("intermediate certificate")}
				rootCert := &x509.Certificate{RawTBSCertificate: []byte("root certificate")}

				intermediateHash := sha256.Sum256(intermediateCert.RawTBSCertificate)
				intermediateHashB64 := config.CertificateFingerprint(intermediateHash[:])

				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{intermediateHashB64})
				chains := [][]*x509.Certificate{{leafCert, intermediateCert, rootCert}}

				err := verifier(nil, chains)
				Expect(err).ShouldNot(HaveOccurred())
			})
		})

		When("No verified chains are provided", func() {
			It("should reject", func() {
				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{testCertHashB64})
				chains := [][]*x509.Certificate{}

				err := verifier(nil, chains)
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("no verified certificate chains"))
			})
		})

		When("Pinned hashes contain invalid lengths", func() {
			It("should pre-filter and only use valid hashes", func() {
				invalidHash := config.CertificateFingerprint([]byte("invalid short hash"))
				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{
					invalidHash,     // Invalid (too short)
					testCertHashB64, // Valid (32 bytes)
				})
				chains := [][]*x509.Certificate{{testCert}}

				// Should succeed because the valid hash matches
				err := verifier(nil, chains)
				Expect(err).ShouldNot(HaveOccurred())
			})
		})

		When("Multiple valid hashes are pinned", func() {
			It("should accept if any hash matches", func() {
				// DNS stamps hash RawTBSCertificate
				cert1 := &x509.Certificate{RawTBSCertificate: []byte("certificate 1")}
				cert2 := &x509.Certificate{RawTBSCertificate: []byte("certificate 2")}

				hash1 := sha256.Sum256(cert1.RawTBSCertificate)
				hash2 := sha256.Sum256(cert2.RawTBSCertificate)

				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{
					config.CertificateFingerprint(hash1[:]),
					config.CertificateFingerprint(hash2[:]),
				})

				// Should accept cert1
				chains1 := [][]*x509.Certificate{{cert1}}
				err := verifier(nil, chains1)
				Expect(err).ShouldNot(HaveOccurred())

				// Should also accept cert2
				chains2 := [][]*x509.Certificate{{cert2}}
				err = verifier(nil, chains2)
				Expect(err).ShouldNot(HaveOccurred())
			})
		})

		When("Multiple chains are provided", func() {
			It("should accept if any chain contains a pinned certificate", func() {
				// DNS stamps hash RawTBSCertificate
				cert1 := &x509.Certificate{RawTBSCertificate: []byte("certificate 1")}
				cert2 := &x509.Certificate{RawTBSCertificate: []byte("certificate 2")}

				hash2 := sha256.Sum256(cert2.RawTBSCertificate)
				hash2B64 := config.CertificateFingerprint(hash2[:])

				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{hash2B64})

				// First chain has cert1 (no match), second chain has cert2 (match)
				chains := [][]*x509.Certificate{
					{cert1},
					{cert2},
				}

				err := verifier(nil, chains)
				Expect(err).ShouldNot(HaveOccurred())
			})
		})

		When("Enhanced error messages for pinning failures", func() {
			It("should provide detailed information when pinning fails", func() {
				// Create multiple certificates in a chain
				cert1 := &x509.Certificate{Raw: []byte("certificate 1")}
				cert2 := &x509.Certificate{Raw: []byte("certificate 2")}
				cert3 := &x509.Certificate{Raw: []byte("certificate 3")}

				// Wrong hash that won't match any certificate
				wrongHash := sha256.Sum256([]byte("wrong certificate"))
				wrongHashB64 := config.CertificateFingerprint(wrongHash[:])

				verifier := createCertificatePinningVerifier([]config.CertificateFingerprint{wrongHashB64})

				// Multiple chains with multiple certs
				chains := [][]*x509.Certificate{
					{cert1, cert2},
					{cert1, cert3},
				}

				err := verifier(nil, chains)

				// Should fail with detailed error message
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("certificate pinning failed"))
				// Should mention certificate count
				Expect(err.Error()).Should(ContainSubstring("checked 4 certificates"))
				// Should mention chain count
				Expect(err.Error()).Should(ContainSubstring("across 2 chains"))
				// Should mention pinned hash count
				Expect(err.Error()).Should(ContainSubstring("1 pinned hash"))
				// Should suggest updating DNS stamp
				Expect(err.Error()).Should(ContainSubstring("try updating DNS stamp"))
			})
		})
	})
})

var _ = Describe("UpstreamResolver connection pooling", Label("upstreamResolver", "connPool"), func() {
	var (
		ctx      context.Context
		cancelFn context.CancelFunc
	)

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)
	})

	Describe("TLS session cache (Fix A)", func() {
		It("is enabled for DoT upstreams", func() {
			cfg := newUpstreamConfig(
				config.Upstream{Net: config.NetProtocolTcpTls, Host: "localhost", Port: 853},
				defaultUpstreamsConfig,
			)

			client, ok := createUpstreamClient(cfg).(*dnsUpstreamClient)
			Expect(ok).Should(BeTrue())
			Expect(client.tcpClient.TLSConfig.ClientSessionCache).ShouldNot(BeNil())
		})

		It("is enabled for DoH upstreams", func() {
			cfg := newUpstreamConfig(
				config.Upstream{Net: config.NetProtocolHttps, Host: "localhost", Port: 443, Path: "/dns-query"},
				defaultUpstreamsConfig,
			)

			client, ok := createUpstreamClient(cfg).(*httpUpstreamClient)
			Expect(ok).Should(BeTrue())

			transport, ok := client.client.Transport.(*http.Transport)
			Expect(ok).Should(BeTrue())
			Expect(transport.TLSClientConfig.ClientSessionCache).ShouldNot(BeNil())
		})

		It("is enabled for DoQ upstreams", func() {
			cfg := newUpstreamConfig(
				config.Upstream{Net: config.NetProtocolQuic, Host: "localhost", Port: 853},
				defaultUpstreamsConfig,
			)

			client, ok := createUpstreamClient(cfg).(*quicUpstreamClient)
			Expect(ok).Should(BeTrue())
			Expect(client.tlsConfig.ClientSessionCache).ShouldNot(BeNil())
		})
	})

	Describe("TLS session resumption with certificate pinning (Fix #1)", func() {
		// Go does not invoke VerifyPeerCertificate (our pinning check) on resumed
		// TLS sessions, so resumption must be disabled when a cert is pinned —
		// otherwise pooled re-dials would silently skip the pin.
		pinnedFingerprint := []config.CertificateFingerprint{make([]byte, sha256.Size)}

		It("is disabled for cert-pinned DoT upstreams", func() {
			cfg := newUpstreamConfig(
				config.Upstream{
					Net: config.NetProtocolTcpTls, Host: "localhost", Port: 853,
					CertificateFingerprints: pinnedFingerprint,
				},
				defaultUpstreamsConfig,
			)

			client, ok := createUpstreamClient(cfg).(*dnsUpstreamClient)
			Expect(ok).Should(BeTrue())
			Expect(client.tcpClient.TLSConfig.ClientSessionCache).Should(BeNil())
		})

		It("is disabled for cert-pinned DoH upstreams", func() {
			cfg := newUpstreamConfig(
				config.Upstream{
					Net: config.NetProtocolHttps, Host: "localhost", Port: 443, Path: "/dns-query",
					CertificateFingerprints: pinnedFingerprint,
				},
				defaultUpstreamsConfig,
			)

			client, ok := createUpstreamClient(cfg).(*httpUpstreamClient)
			Expect(ok).Should(BeTrue())

			transport, ok := client.client.Transport.(*http.Transport)
			Expect(ok).Should(BeTrue())
			Expect(transport.TLSClientConfig.ClientSessionCache).Should(BeNil())
		})

		It("is disabled for cert-pinned DoQ upstreams", func() {
			cfg := newUpstreamConfig(
				config.Upstream{
					Net: config.NetProtocolQuic, Host: "localhost", Port: 853,
					CertificateFingerprints: pinnedFingerprint,
				},
				defaultUpstreamsConfig,
			)

			client, ok := createUpstreamClient(cfg).(*quicUpstreamClient)
			Expect(ok).Should(BeTrue())
			Expect(client.tlsConfig.ClientSessionCache).Should(BeNil())
		})
	})

	Describe("MockDoTUpstreamServer misuse (Fix #14)", func() {
		It("panics with a clear message when started without an answer", func() {
			Expect(func() { NewMockDoTUpstreamServer().Start() }).
				Should(PanicWith(ContainSubstring("answer")))
		})
	})

	Describe("callExternal without a pool (Fix #10)", func() {
		It("falls back to the tcp client instead of nil-dereferencing the pool", func() {
			// A connection-oriented client with neither a udp client nor a pool
			// (e.g. a future tcp-only client) must surface an error, not panic.
			client := &dnsUpstreamClient{tcpClient: &dns.Client{Net: transportTCP}}

			_, _, err := client.callExternal(ctx, newRequest("example.com.", A).Req, "127.0.0.1:0")
			Expect(err).Should(HaveOccurred())
		})
	})

	Describe("DoH client request building", func() {
		When("the request message can't be packed", func() {
			It("returns a pack error without sending anything", func() {
				client := &httpUpstreamClient{client: http.DefaultClient, host: "example.com"}

				msg := new(dns.Msg)
				msg.Question = []dns.Question{{
					Name: "not-fully-qualified", Qtype: dns.TypeA, Qclass: dns.ClassINET,
				}}

				_, _, err := client.callExternal(ctx, msg, "https://127.0.0.1:1/dns-query")
				Expect(err).Should(MatchError(ContainSubstring("can't pack message")))
			})
		})

		When("the upstream URL is invalid", func() {
			It("returns a request creation error", func() {
				client := &httpUpstreamClient{client: http.DefaultClient, host: "example.com"}

				_, _, err := client.callExternal(ctx, newRequest("example.com.", A).Req, "ht tp://invalid")
				Expect(err).Should(MatchError(ContainSubstring("can't create the new request")))
			})
		})
	})

	Describe("createUpstreamClient", func() {
		When("a CommonName from a DNS stamp is set", func() {
			It("uses it as the TLS server name instead of the host", func() {
				cfg := newUpstreamConfig(config.Upstream{
					Net: config.NetProtocolTcpTls, Host: "1.2.3.4", Port: 853, CommonName: "dot.example.com",
				}, defaultUpstreamsConfig)

				client, ok := createUpstreamClient(cfg).(*dnsUpstreamClient)
				Expect(ok).Should(BeTrue())
				Expect(client.tcpClient.TLSConfig.ServerName).Should(Equal("dot.example.com"))
			})
		})
	})

	Describe("udpRequestWithBufferFloor", func() {
		When("the request advertises an EDNS0 buffer below the floor", func() {
			It("raises it on a copy, keeping the DO bit and leaving the original untouched", func() {
				msg := util.NewMsgWithQuestion("example.com.", A)
				msg.SetEdns0(512, true)

				raised := udpRequestWithBufferFloor(msg)

				Expect(raised).ShouldNot(BeIdenticalTo(msg))
				Expect(raised.IsEdns0().UDPSize()).Should(Equal(uint16(upstreamUDPBufferFloor)))
				Expect(raised.IsEdns0().Do()).Should(BeTrue())
				Expect(msg.IsEdns0().UDPSize()).Should(Equal(uint16(512)))
			})
		})
	})

	Describe("responseMatchesRequest", func() {
		When("the response has a different number of questions than the request", func() {
			It("doesn't match", func() {
				req := util.NewMsgWithQuestion("example.com.", A)
				resp := util.NewMsgWithQuestion("example.com.", A)
				resp.Question = append(resp.Question, resp.Question[0])

				Expect(responseMatchesRequest(req, resp)).Should(BeFalse())
			})
		})
	})

	Describe("TCP-only upstream client (DoT path)", func() {
		When("the upstream responds with SERVFAIL", func() {
			It("returns the response like the UDP/TCP path", func() {
				mockUpstream := newMockTCPUDPUpstreamServer(
					nil, // a TCP-only client never dials UDP
					func(req *dns.Msg) *dns.Msg {
						resp := new(dns.Msg)
						resp.SetReply(req)
						resp.Rcode = dns.RcodeServerFailure

						return resp
					},
				)
				upstream := mockUpstream.StartTCPOnly()

				client := &dnsUpstreamClient{tcpClient: &dns.Client{Net: transportTCP}}
				url := client.fmtURL(net.ParseIP(upstream.Host), upstream.Port, "")

				resp, _, err := client.callExternal(ctx, newRequest("example.com.", A).Req, url)
				Expect(err).Should(Succeed())
				Expect(resp.Rcode).Should(Equal(dns.RcodeServerFailure))
			})
		})
	})

	Describe("upstreamClient.Close (Fix #9)", func() {
		DescribeTable("closes cleanly for every protocol",
			func(upstream config.Upstream) {
				client := createUpstreamClient(newUpstreamConfig(upstream, defaultUpstreamsConfig))
				Expect(client.Close()).Should(Succeed())
			},
			Entry("tcp+udp", config.Upstream{Net: config.NetProtocolTcpUdp, Host: "localhost", Port: 53}),
			Entry("DoT", config.Upstream{Net: config.NetProtocolTcpTls, Host: "localhost", Port: 853}),
			Entry("DoH", config.Upstream{Net: config.NetProtocolHttps, Host: "localhost", Port: 443, Path: "/dns-query"}),
			Entry("DoQ", config.Upstream{Net: config.NetProtocolQuic, Host: "localhost", Port: 853}),
		)
	})

	Describe("DoT connection reuse (Fix B)", func() {
		// newDoTResolver builds a resolver pointing at the mock server and trusts
		// its self-signed certificate. The pool shares the tcpClient's TLS config,
		// so InsecureSkipVerify applies to pooled dials too.
		newDoTResolverWith := func(upstream config.Upstream, upstreams config.Upstreams) *UpstreamResolver {
			cfg := newUpstreamConfig(upstream, upstreams)
			r := newUpstreamResolverUnchecked(cfg, systemResolverBootstrap)
			client := r.upstreamClient.(*dnsUpstreamClient)
			client.tcpClient.TLSConfig.InsecureSkipVerify = true

			// Close the pool after the spec so idle client connections don't linger.
			DeferCleanup(client.Close)

			return r
		}

		newDoTResolver := func(upstream config.Upstream) *UpstreamResolver {
			return newDoTResolverWith(upstream, defaultUpstreamsConfig)
		}

		It("reuses a single connection across multiple queries", func() {
			mock := NewMockDoTUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
			sut := newDoTResolver(mock.Start())

			for range 3 {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(SatisfyAll(
						BeDNSRecord("example.com.", A, "123.124.122.122"),
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))
			}

			Expect(mock.GetCallCount()).Should(Equal(3))
			// A single connection serves all three queries.
			Expect(mock.GetConnCount()).Should(Equal(1))

			stats := sut.upstreamClient.(*dnsUpstreamClient).pool.stats()
			Expect(stats.dialed).Should(Equal(int64(1)))
		})

		It("pipelines concurrent queries over one connection (#2336)", func() {
			// Replies come back after varying delays, so out of order.
			var n atomic.Int32

			mock := NewMockDoTUpstreamServer().
				WithAnswerRR("example.com 123 IN A 123.124.122.122").
				WithReplyDelay(func(*dns.Msg) time.Duration {
					return time.Duration(n.Add(1)%7) * 5 * time.Millisecond
				})

			// The suite's 50 ms attempt timeout is too short for a burst sharing one
			// TLS dial under -race: a timed-out query is re-sent and skews the count.
			upstreams := defaultUpstreamsConfig
			upstreams.Timeout = config.Duration(2 * time.Second)
			sut := newDoTResolverWith(mock.Start(), upstreams)

			const queries = 50

			errs := make(chan error, queries)

			for range queries {
				go func() {
					defer GinkgoRecover()

					resp, err := sut.Resolve(ctx, newRequest("example.com.", A))
					if err == nil && resp.Res.Rcode != dns.RcodeSuccess {
						err = errors.New(dns.RcodeToString[resp.Res.Rcode])
					}

					errs <- err
				}()
			}

			for range queries {
				Expect(<-errs).Should(Succeed())
			}

			Expect(mock.GetCallCount()).Should(Equal(queries))
			// One dial served the whole burst.
			Expect(mock.GetConnCount()).Should(Equal(1))
			Expect(sut.upstreamClient.(*dnsUpstreamClient).pool.stats().dialed).Should(Equal(int64(1)))
		})

		It("opens another connection only when every connection to the address is full", func() {
			mock := NewMockDoTUpstreamServer().
				WithAnswerRR("example.com 123 IN A 123.124.122.122").
				WithReplyDelay(func(*dns.Msg) time.Duration { return time.Second })

			upstreams := defaultUpstreamsConfig
			upstreams.Timeout = config.Duration(3 * time.Second)
			sut := newDoTResolverWith(mock.Start(), upstreams)
			pool := sut.upstreamClient.(*dnsUpstreamClient).pool
			pool.maxInFlight = 2

			const queries = 5

			errs := make(chan error, queries)

			for range queries {
				go func() {
					defer GinkgoRecover()

					_, err := sut.Resolve(ctx, newRequest("example.com.", A))
					errs <- err
				}()
			}

			for range queries {
				Expect(<-errs).Should(Succeed())
			}

			// Replies take a second, so all five are in flight at once: two per connection.
			Expect(mock.GetConnCount()).Should(Equal(3))
			Expect(pool.stats().dialed).Should(Equal(int64(3)))
		})

		It("transparently recovers when the upstream closed a pooled connection", func() {
			// The server drops the connection after each query, so every query
			// after the first finds the previous connection closed.
			mock := NewMockDoTUpstreamServer().
				WithAnswerRR("example.com 123 IN A 123.124.122.122").
				WithCloseAfter(1)
			sut := newDoTResolver(mock.Start())

			for range 2 {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(SatisfyAll(
						BeDNSRecord("example.com.", A, "123.124.122.122"),
						HaveResponseType(ResponseTypeRESOLVED),
						HaveReturnCode(dns.RcodeSuccess),
					))
			}

			Expect(mock.GetCallCount()).Should(Equal(2))
			// A fresh connection per query because each was closed server-side.
			Expect(mock.GetConnCount()).Should(Equal(2))
			Expect(sut.upstreamClient.(*dnsUpstreamClient).pool.stats().dialed).Should(Equal(int64(2)))
		})

		It("dials a new connection once the old one sat idle past the TTL", func() {
			mock := NewMockDoTUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
			sut := newDoTResolver(mock.Start())
			pool := sut.upstreamClient.(*dnsUpstreamClient).pool

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveReturnCode(dns.RcodeSuccess))

			later := time.Now().Add(connPoolIdleTimeout + time.Second)
			pool.now = func() time.Time { return later }

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveReturnCode(dns.RcodeSuccess))

			Expect(mock.GetConnCount()).Should(Equal(2))
			Expect(pool.stats().dialed).Should(Equal(int64(2)))
			// The idle connection was closed, not just replaced.
			Eventually(mock.openConnCount).Should(Equal(1))
		})

		It("fails every query waiting on a dial that fails, and keeps no connection", func() {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			Expect(err).Should(Succeed())

			port, err := config.ConvertPort(strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
			Expect(err).Should(Succeed())
			Expect(listener.Close()).Should(Succeed())

			sut := newDoTResolver(config.Upstream{Net: config.NetProtocolTcpTls, Host: "127.0.0.1", Port: port})

			const queries = 10

			errs := make(chan error, queries)

			for range queries {
				go func() {
					defer GinkgoRecover()

					_, err := sut.Resolve(ctx, newRequest("example.com.", A))
					errs <- err
				}()
			}

			for range queries {
				Expect(<-errs).Should(HaveOccurred())
			}

			pool := sut.upstreamClient.(*dnsUpstreamClient).pool
			Expect(pool.openCount()).Should(BeZero())
			Expect(pool.stats().dialed).Should(BeZero())
		})

		When("the server closes the connection a query was sent on", func() {
			// Several TLS dials must fit in one attempt, too tight for the suite's 50 ms under -race.
			newResolver := func(mock *MockDoTUpstreamServer) *UpstreamResolver {
				upstreams := defaultUpstreamsConfig
				upstreams.Timeout = config.Duration(2 * time.Second)

				return newDoTResolverWith(mock.Start(), upstreams)
			}

			It("sends the query again on a new connection", func() {
				mock := NewMockDoTUpstreamServer().
					WithAnswerRR("example.com 123 IN A 123.124.122.122").
					WithHangUps(connPoolMaxAttempts - 1)
				sut := newResolver(mock)

				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(SatisfyAll(
						BeDNSRecord("example.com.", A, "123.124.122.122"),
						HaveReturnCode(dns.RcodeSuccess),
					))

				Expect(mock.GetCallCount()).Should(Equal(connPoolMaxAttempts))
				stats := sut.upstreamClient.(*dnsUpstreamClient).pool.stats()
				Expect(stats.dialed).Should(Equal(int64(connPoolMaxAttempts)))
				Expect(stats.retried).Should(Equal(int64(connPoolMaxAttempts - 1)))
			})

			It("gives up after connPoolMaxAttempts attempts", func() {
				mock := NewMockDoTUpstreamServer().
					WithAnswerRR("example.com 123 IN A 123.124.122.122").
					WithHangUps(connPoolMaxAttempts)
				sut := newResolver(mock)

				_, err := sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(MatchError(errConnClosed))

				Expect(mock.GetCallCount()).Should(Equal(connPoolMaxAttempts))
				Expect(sut.upstreamClient.(*dnsUpstreamClient).pool.stats().retried).
					Should(Equal(int64(connPoolMaxAttempts - 1)))
			})
		})

		It("closes pooled connections when the client is closed (Fix #2)", func() {
			mock := NewMockDoTUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
			sut := newDoTResolver(mock.Start())

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveReturnCode(dns.RcodeSuccess))

			client := sut.upstreamClient.(*dnsUpstreamClient)
			Expect(client.pool.openCount()).Should(Equal(1))

			Expect(client.Close()).Should(Succeed())
			Expect(client.pool.openCount()).Should(Equal(0))
		})

		It("does not leak server goroutines when the mock is closed (Fix #5)", func() {
			mock := NewMockDoTUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
			sut := newDoTResolver(mock.Start())

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveReturnCode(dns.RcodeSuccess))

			// The query left a handleConn goroutine serving the accepted connection.
			Eventually(mock.openConnCount).Should(Equal(1))

			mock.Close()

			// Closing the server must close accepted connections too, so handleConn
			// unblocks from ReadMsg and exits instead of leaking.
			Eventually(mock.openConnCount).Should(Equal(0))
		})
	})

	Describe("DoH connection reuse (#2238)", func() {
		// newDoHResolver builds a resolver pointing at the mock server and trusts
		// its self-signed certificate.
		newDoHResolver := func(upstream config.Upstream) *UpstreamResolver {
			cfg := newUpstreamConfig(upstream, defaultUpstreamsConfig)
			r := newUpstreamResolverUnchecked(cfg, systemResolverBootstrap)
			client := r.upstreamClient.(*httpUpstreamClient)
			client.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

			DeferCleanup(client.Close)

			return r
		}

		It("reuses a single connection across multiple queries", func() {
			mock := NewMockDoHUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
			sut := newDoHResolver(mock.Start())

			for range 3 {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(HaveReturnCode(dns.RcodeSuccess))
			}

			Expect(mock.GetCallCount()).Should(Equal(3))
			// A single keep-alive connection serves all three queries.
			Expect(mock.GetConnCount()).Should(Equal(1))
		})

		It("transparently recovers when the upstream closed a pooled connection", func() {
			mock := NewMockDoHUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
			sut := newDoHResolver(mock.Start())

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveReturnCode(dns.RcodeSuccess))

			// The upstream drops the idle connection blocky still has pooled. The
			// next query goes out on it and fails without ever being served.
			mock.KillOpenConns()

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(SatisfyAll(
					BeDNSRecord("example.com.", A, "123.124.122.122"),
					HaveResponseType(ResponseTypeRESOLVED),
					HaveReturnCode(dns.RcodeSuccess),
				))

			// Two queries served, on a fresh connection for the second.
			Expect(mock.GetCallCount()).Should(Equal(2))
			Expect(mock.GetConnCount()).Should(Equal(2))
		})

		It("recovers when every pooled connection was closed", func() {
			// Fill the idle pool with more than one connection, so a single retry
			// could otherwise pick a second dead connection. The barrier keeps both
			// queries in flight at once, so they cannot share one connection.
			mock := NewMockDoHUpstreamServer().
				WithAnswerRR("example.com 123 IN A 123.124.122.122").
				WithConcurrentRequests(2)
			sut := newDoHResolver(mock.Start())

			var wg sync.WaitGroup
			for range 2 {
				wg.Add(1)

				go func() {
					defer GinkgoRecover()
					defer wg.Done()

					Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
						Should(HaveReturnCode(dns.RcodeSuccess))
				}()
			}

			wg.Wait()
			Expect(mock.GetConnCount()).Should(Equal(2))

			mock.KillOpenConns()

			Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
				Should(HaveReturnCode(dns.RcodeSuccess))
		})

		It("gives up instead of retrying forever when the upstream never answers", func() {
			mock := NewMockDoHUpstreamServer().WithAnswerRR("example.com 123 IN A 123.124.122.122")
			sut := newDoHResolver(mock.Start())

			mock.KillAll()

			_, err := sut.Resolve(ctx, newRequest("example.com.", A))
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("can't perform https request"))
		})

		// newStaleConnClient builds a DoH client whose first `stale` requests fail
		// the way a query sent over a connection the upstream closed while it sat
		// in the keep-alive pool does. See stalePooledConnTransport for why the
		// httptest-based mock cannot reach a retry that is itself stale.
		newStaleConnClient := func(stale int32) (*httpUpstreamClient, *stalePooledConnTransport) {
			transport := &stalePooledConnTransport{
				answerFn: rrAnswerFn("example.com 123 IN A 123.124.122.122"),
			}
			transport.staleAttempts.Store(stale)

			return &httpUpstreamClient{
				client:    &http.Client{Transport: transport},
				host:      "example.com",
				userAgent: "test",
			}, transport
		}

		It("retries again when the retry itself lands on a stale pooled connection", func() {
			client, transport := newStaleConnClient(2)

			resp, _, err := client.callExternal(ctx, newRequest("example.com.", A).Req, dohTestURL)
			Expect(err).Should(Succeed())
			Expect(resp.Answer).Should(HaveLen(1))
			Expect(resp.Answer[0].String()).Should(ContainSubstring("123.124.122.122"))

			// Two attempts on stale connections, then a fresh one that is served.
			Expect(transport.GetCallCount()).Should(Equal(3))
		})

		It("gives up once the attempt budget is spent, however many connections are stale", func() {
			client, transport := newStaleConnClient(100)

			_, _, err := client.callExternal(ctx, newRequest("example.com.", A).Req, dohTestURL)
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("can't perform https request"))

			// Bounded: the client stops after its attempt budget rather than
			// working through the pool until something answers.
			Expect(transport.GetCallCount()).Should(Equal(3))
		})
	})

	Describe("DoH Host header (#2335)", func() {
		DescribeTable("sends the upstream's host, with an IPv6 literal in brackets",
			func(upstream, wantHost string) {
				u, err := config.ParseUpstream(upstream)
				Expect(err).Should(Succeed())

				client := createUpstreamClient(newUpstreamConfig(u, defaultUpstreamsConfig)).(*httpUpstreamClient)
				answer := &stalePooledConnTransport{answerFn: rrAnswerFn("example.com 123 IN A 123.124.122.122")}

				var gotHost string

				client.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					gotHost = req.Host

					return answer.RoundTrip(req)
				})

				_, _, err = client.callExternal(ctx, newRequest("example.com.", A).Req, dohTestURL)
				Expect(err).Should(Succeed())
				Expect(gotHost).Should(Equal(wantHost))
			},
			Entry("name", "https://dns.example.com/dns-query", "dns.example.com"),
			Entry("IPv4 address", "https://1.1.1.1/dns-query", "1.1.1.1"),
			Entry("IPv6 address", "https://[2606:4700:4700::1111]/dns-query", "[2606:4700:4700::1111]"),
		)
	})

	Describe("TLS session resumption (Fix A)", func() {
		// The fix configures a ClientSessionCache. We assert the client-side
		// effect we control: a session ticket is cached and then offered on the
		// next dial. (Whether a given upstream completes resumption is up to the
		// server; real DoT resolvers do.)
		It("caches the TLS session and offers it on reconnect", func() {
			// The server drops each connection after 3 queries, so the 4th query
			// must reconnect — by which point the session ticket has been cached.
			mock := NewMockDoTUpstreamServer().
				WithAnswerRR("example.com 123 IN A 123.124.122.122").
				WithCloseAfter(3)
			cfg := newUpstreamConfig(mock.Start(), defaultUpstreamsConfig)
			sut := newUpstreamResolverUnchecked(cfg, systemResolverBootstrap)

			cache := &observingSessionCache{inner: tls.NewLRUClientSessionCache(0)}
			client := sut.upstreamClient.(*dnsUpstreamClient)
			client.tcpClient.TLSConfig.InsecureSkipVerify = true
			client.tcpClient.TLSConfig.ClientSessionCache = cache
			DeferCleanup(client.Close)

			for range 4 {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(HaveReturnCode(dns.RcodeSuccess))
			}

			// A reconnect happened: 3 queries on the first connection, then a fresh one.
			Expect(mock.GetConnCount()).Should(BeNumerically(">=", 2))
			// Fix A: the client cached a session ticket and offered it on the reconnect.
			Expect(cache.puts.Load()).Should(BeNumerically(">=", 1))
			Expect(cache.getHits.Load()).Should(BeNumerically(">=", 1))
		})
	})
})

// observingSessionCache wraps a tls.ClientSessionCache to count non-nil Puts
// (sessions cached) and Get hits (sessions offered on reconnect), so tests can
// assert that TLS session resumption is enabled and exercised.
type observingSessionCache struct {
	inner   tls.ClientSessionCache
	puts    atomic.Int32
	getHits atomic.Int32
}

func (o *observingSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	cs, ok := o.inner.Get(key)
	if ok {
		o.getHits.Add(1)
	}

	return cs, ok
}

func (o *observingSessionCache) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		o.puts.Add(1)
	}

	o.inner.Put(key, cs)
}
