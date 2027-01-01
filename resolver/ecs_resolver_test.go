package resolver

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/util"
	"github.com/creasty/defaults"

	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/model"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("EcsResolver", func() {
	var (
		sut        *ECSResolver
		sutConfig  config.ECS
		m          *mockResolver
		mockAnswer *dns.Msg
		err        error
		origIP     net.IP
		ecsIP      net.IP
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		err = defaults.Set(&sutConfig)
		Expect(err).Should(Succeed())

		// these specs have addresses of the documentation blocks, which go upstream only with this
		sutConfig.SendUnroutable = true

		mockAnswer = new(dns.Msg)
		origIP = net.ParseIP("1.2.3.4").To4()
		ecsIP = net.ParseIP("4.3.2.1").To4()
	})

	JustBeforeEach(func() {
		if m == nil {
			m = &mockResolver{}
			m.On("Resolve", mock.Anything).Return(&Response{
				Res:    mockAnswer,
				RType:  ResponseTypeCUSTOMDNS,
				Reason: "Test",
			}, nil)
		}

		sut = NewECSResolver(sutConfig).(*ECSResolver)
		sut.Next(m)
	})

	When("ECS is disabled", func() {
		BeforeEach(func() {
			sutConfig = config.ECS{}
		})

		Describe("IsEnabled", func() {
			It("is false", func() {
				Expect(sut.IsEnabled()).Should(BeFalse())
			})
		})

		It("removes the option that the client sent, as ecs.forward is off, and keeps the OPT record",
			func(ctx context.Context) {
				request := newRequest("example.com.", A)
				request.ClientIP = origIP

				request.Req.SetEdns0(1232, true)
				addEcsOption(request.Req, ecsIP, 32)

				m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
					Expect(req.Req).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))

					opt := req.Req.IsEdns0()
					Expect(opt).ShouldNot(BeNil())
					Expect(opt.Do()).Should(BeTrue())
					Expect(opt.UDPSize()).Should(BeNumerically("==", 1232))

					return respondWith(mockAnswer), nil
				}

				Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			})

		It("still sends an option with a prefix of no bits on as it is", func(ctx context.Context) {
			request := newRequest("example.com.", A)
			request.ClientIP = origIP

			addEcsOption(request.Req, net.ParseIP("0.0.0.0").To4(), 0)

			m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)).Should(HaveValue(SatisfyAll(
					HaveField("Address", net.ParseIP("0.0.0.0").To4()),
					HaveField("SourceNetmask", uint8(0)),
				)))

				return respondWith(mockAnswer), nil
			}

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
		})
	})

	When("ecs.forward is the only ECS setting", func() {
		BeforeEach(func() {
			sutConfig = config.ECS{Forward: true}
		})

		DescribeTable("sends the option of the client on as it is",
			func(ctx context.Context, address string, prefix uint8) {
				request := newRequest("example.com.", A)
				request.ClientIP = origIP

				addEcsOption(request.Req, net.ParseIP(address).To4(), prefix)

				sent := *util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)

				m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)).Should(HaveValue(Equal(sent)))

					return respondWith(mockAnswer), nil
				}

				Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			},
			Entry("with a prefix of 24 bits", "4.3.2.0", uint8(24)),
			Entry("with a shorter prefix", "4.3.0.0", uint8(16)),
			Entry("with a prefix of no bits", "0.0.0.0", uint8(0)),
		)
	})

	// RFC 7871 §7.1.1: the prefix that goes out is "the shorter of the incoming query's SOURCE
	// PREFIX-LENGTH or the server's maximum", which "SHOULD be shorter than the full address";
	// §11.1 names 24 bits of IPv4 and 56 of IPv6
	DescribeTable("sends at most 24 bits of an IPv4 address and 56 of an IPv6 address on, unless a mask is set for it",
		func(ctx context.Context, ecs config.ECS, option, sent string) {
			ecs.SendUnroutable = true

			sut = NewECSResolver(ecs).(*ECSResolver)
			sut.Next(m)

			request := newRequest("example.com.", A)
			request.ClientIP = origIP
			util.SetEdns0Option(request.Req, subnetOption(option))

			var got *dns.EDNS0_SUBNET

			m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
				got = util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)

				return respondWith(mockAnswer), nil
			}

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			Expect(got).Should(HaveValue(Equal(*subnetOption(sent))))
		},
		Entry("the address of a single IPv4 client", config.ECS{Forward: true}, "4.3.2.1/32", "4.3.2.0/24"),
		Entry("an IPv4 prefix of 25 bits", config.ECS{Forward: true}, "4.3.2.128/25", "4.3.2.0/24"),
		Entry("the address of a single IPv6 client",
			config.ECS{Forward: true}, "2001:db8:1:2ff:3::7/128", "2001:db8:1:200::/56"),
		Entry("an IPv6 prefix of 64 bits", config.ECS{Forward: true}, "2001:db8:1:2ff::/64", "2001:db8:1:200::/56"),
		Entry("an IPv6 prefix of 56 bits, as it is",
			config.ECS{Forward: true}, "2001:db8:1:200::/56", "2001:db8:1:200::/56"),
		Entry("an IPv4-mapped address of the IPv6 family, as the IPv6 address that it is",
			config.ECS{Forward: true}, "::ffff:4.3.0.0/112", "::/56"),
		Entry("an IPv4 address when the only mask is for IPv6",
			config.ECS{Forward: true, IPv6Mask: 128}, "4.3.2.1/32", "4.3.2.0/24"),
		Entry("an IPv6 address when the only mask is for IPv4",
			config.ECS{Forward: true, IPv4Mask: 32}, "2001:db8:1:2ff:3::7/128", "2001:db8:1:200::/56"),
		Entry("the whole IPv4 address with a mask of 32 bits",
			config.ECS{Forward: true, IPv4Mask: 32}, "4.3.2.1/32", "4.3.2.1/32"),
		Entry("the whole IPv6 address with a mask of 128 bits",
			config.ECS{Forward: true, IPv6Mask: 128}, "2001:db8:1:2ff:3::7/128", "2001:db8:1:2ff:3::7/128"),
		Entry("28 bits of an IPv4 address with a mask of 28 bits",
			config.ECS{Forward: true, IPv4Mask: 28}, "4.3.2.129/32", "4.3.2.128/28"),
	)

	When("ECS is enabled", func() {
		BeforeEach(func() {
			sutConfig.UseAsClient = true
		})

		Describe("IsEnabled", func() {
			It("is true", func() {
				Expect(sut.IsEnabled()).Should(BeTrue())
			})
		})

		When("add ECS information", func() {
			BeforeEach(func() {
				sutConfig.IPv4Mask = 32
				sutConfig.IPv6Mask = 128
			})

			It("should add ECS information with subnet 32", func(ctx context.Context) {
				request := newRequest("example.com.", A)
				request.ClientIP = origIP

				m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
					Expect(req.ClientIP).Should(Equal(origIP))
					Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

					return respondWith(mockAnswer), nil
				}

				Expect(sut.Resolve(ctx, request)).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveReason("Test")))
			})

			It("should add ECS information with subnet 128", func(ctx context.Context) {
				request := newRequest("example.com.", AAAA)
				request.ClientIP = net.ParseIP("2001:db8::68")

				m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
					Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

					return respondWith(mockAnswer), nil
				}

				Expect(sut.Resolve(ctx, request)).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveReason("Test")))
			})
		})

		When("forward ECS information", func() {
			BeforeEach(func() {
				sutConfig.IPv4Mask = 32
				sutConfig.IPv6Mask = 128
				sutConfig.Forward = true
			})

			It("should forward ECS information with subnet 32", func(ctx context.Context) {
				request := newRequest("example.com.", A)
				request.ClientIP = origIP

				addEcsOption(request.Req, ecsIP, ecsMaskIPv4)

				m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
					Expect(req.ClientIP).Should(Equal(origIP))
					Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

					so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
					Expect(so.Address).Should(Equal(ecsIP))

					return respondWith(mockAnswer), nil
				}

				Expect(sut.Resolve(ctx, request)).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveReason("Test")))
			})

			When("subnet mask is 24", func() {
				BeforeEach(func() {
					sutConfig.IPv4Mask = 24
				})

				It("should modify ECS information", func(ctx context.Context) {
					request := newRequest("example.com.", A)
					request.ClientIP = origIP

					addEcsOption(request.Req, ecsIP, ecsMaskIPv4)

					m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
						Expect(req.ClientIP).Should(Equal(origIP))
						Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

						so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
						Expect(so.Address).Should(Equal(net.ParseIP("4.3.2.0").To4()))

						return respondWith(mockAnswer), nil
					}

					Expect(sut.Resolve(ctx, request)).
						Should(
							SatisfyAll(
								HaveNoAnswer(),
								HaveResponseType(ResponseTypeRESOLVED),
								HaveReturnCode(dns.RcodeSuccess),
								HaveReason("Test")))
				})
			})

			It("should forward ECS information with subnet 128", func(ctx context.Context) {
				request := newRequest("example.com.", AAAA)
				request.ClientIP = net.ParseIP("2001:db8::68")

				addEcsOption(request.Req, net.ParseIP("2001:db8::68"), 128)

				m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
					Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

					so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
					Expect(so.Address).Should(Equal(net.ParseIP("2001:db8::68")))

					return respondWith(mockAnswer), nil
				}

				Expect(sut.Resolve(ctx, request)).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveReason("Test")))
			})
		})

		When("remove ECS information", func() {
			// no mask configured and forwarding disabled: the option the client sent is dropped
			BeforeEach(func() {
				sutConfig.IPv4Mask = 0
				sutConfig.IPv6Mask = 0
				sutConfig.Forward = false
			})

			It("should keep the OPT record when the subnet was the only option", func(ctx context.Context) {
				request := newRequest("example.com.", A)
				request.ClientIP = origIP

				request.Req.SetEdns0(1232, true)
				addEcsOption(request.Req, ecsIP, 32)

				m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
					Expect(req.Req).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))

					// the OPT record still carries the DO bit and the buffer size the client advertised
					opt := req.Req.IsEdns0()
					Expect(opt).ShouldNot(BeNil())
					Expect(opt.Do()).Should(BeTrue())
					Expect(opt.UDPSize()).Should(BeNumerically("==", 1232))

					return respondWith(mockAnswer), nil
				}

				Expect(sut.Resolve(ctx, request)).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
							HaveReason("Test")))
			})
		})
	})

	When("forwarding is disabled and the query came with a subnet option", func() {
		// upstreamGets returns the subnet option that goes to the upstream for a query from client
		// that carries client's full address as its subnet option, or nil if none goes
		upstreamGets := func(ctx context.Context, client net.IP, family uint16, prefix uint8) *dns.EDNS0_SUBNET {
			var sent *dns.EDNS0_SUBNET

			request := newRequest("example.com.", A)
			request.ClientIP = client

			util.SetEdns0Option(request.Req, &dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: prefix, Address: client,
			})

			m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
				sent = util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)

				return respondWith(mockAnswer), nil
			}

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))

			return sent
		}

		When("the only mask is for IPv6", func() {
			BeforeEach(func() {
				sutConfig = config.ECS{IPv6Mask: 64}
			})

			It("should remove the option of a client with an IPv4 address", func(ctx context.Context) {
				Expect(upstreamGets(ctx, origIP, ecsFamilyIPv4, ecsMaskIPv4)).Should(BeNil())
			})
		})

		When("the only mask is for IPv4", func() {
			BeforeEach(func() {
				sutConfig = config.ECS{IPv4Mask: 24, SendUnroutable: true}
			})

			It("should remove the option of a client with an IPv6 address", func(ctx context.Context) {
				Expect(upstreamGets(ctx, net.ParseIP("2001:db8::68"), ecsFamilyIPv6, ecsMaskIPv6)).Should(BeNil())
			})

			It("should set the subnet of an IPv4 client's address in its place", func(ctx context.Context) {
				Expect(upstreamGets(ctx, origIP, ecsFamilyIPv4, ecsMaskIPv4)).Should(HaveValue(SatisfyAll(
					HaveField("Address", net.ParseIP("1.2.3.0").To4()),
					HaveField("SourceNetmask", uint8(24)),
				)))
			})
		})
	})

	// RFC 7871 §7.1.2: "A SOURCE PREFIX-LENGTH value of 0 means that the Recursive Resolver MUST
	// NOT add the client's address information to its queries."
	DescribeTable("sends an option with a prefix of no bits on, with a scope of 0, and no subnet of the client's address",
		func(ctx context.Context, ecs config.ECS, client string) {
			var sent *dns.EDNS0_SUBNET

			sut = NewECSResolver(ecs).(*ECSResolver)
			sut.Next(m)

			request := newRequest("example.com.", A)
			request.ClientIP = net.ParseIP(client)

			addEcsOption(request.Req, net.ParseIP("0.0.0.0").To4(), 0)
			util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req).SourceScope = 8

			m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
				sent = util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)

				return respondWith(mockAnswer), nil
			}

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			Expect(sent).Should(HaveValue(SatisfyAll(
				HaveField("Family", ecsFamilyIPv4),
				HaveField("Address", net.ParseIP("0.0.0.0").To4()),
				HaveField("SourceNetmask", uint8(0)),
				HaveField("SourceScope", uint8(0)),
			)))
		},
		Entry("without an ECS setting", config.ECS{}, "1.2.3.4"),
		Entry("with a mask for the address family of the client", config.ECS{IPv4Mask: 24}, "1.2.3.4"),
		Entry("with that mask and ecs.forward", config.ECS{IPv4Mask: 24, Forward: true}, "1.2.3.4"),
		Entry("with a mask for the other address family only", config.ECS{IPv6Mask: 56}, "1.2.3.4"),
		Entry("from a client with an IPv6 address, whose mask is set",
			config.ECS{IPv4Mask: 24, IPv6Mask: 56}, "2001:db8:1::7"),
		Entry("with ecs.useAsClient", config.ECS{UseAsClient: true}, "1.2.3.4"),
	)

	When("a mask is set and the query came with a subnet option", func() {
		// sent is the option that goes to the upstream for a query of the client 1.2.3.4 that came
		// with the option address/prefix, or nil if none goes
		var sent *dns.EDNS0_SUBNET

		upstreamGetsFor := func(ctx context.Context, option *dns.EDNS0_SUBNET) *dns.EDNS0_SUBNET {
			request := newRequest("example.com.", A)
			request.ClientIP = origIP

			util.SetEdns0Option(request.Req, option)

			m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
				sent = util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)

				return respondWith(mockAnswer), nil
			}

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))

			return sent
		}

		upstreamGets := func(ctx context.Context, address string, prefix uint8) *dns.EDNS0_SUBNET {
			return upstreamGetsFor(ctx, &dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: ecsFamilyIPv4, SourceNetmask: prefix, Address: net.ParseIP(address).To4(),
			})
		}

		// mapped returns the option of the IPv6 family for the IPv4-mapped address under prefix
		mapped := func(address string, prefix uint8) *dns.EDNS0_SUBNET {
			return &dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: ecsFamilyIPv6, SourceNetmask: prefix, Address: net.ParseIP(address),
			}
		}

		BeforeEach(func() {
			sent = nil
			sutConfig = config.ECS{IPv4Mask: 24, SendUnroutable: true}
		})

		When("ecs.forward is on", func() {
			BeforeEach(func() {
				sutConfig.Forward = true
			})

			It("sends the address of the option under the prefix of the option when that is the shorter one",
				func(ctx context.Context) {
					Expect(upstreamGets(ctx, "4.3.0.0", 16)).Should(HaveValue(SatisfyAll(
						HaveField("Address", net.ParseIP("4.3.0.0").To4()),
						HaveField("SourceNetmask", uint8(16)),
					)))
				})

			It("sends an IPv4-mapped address of the IPv6 family on under the prefix of its option, as an IPv6 subnet",
				func(ctx context.Context) {
					sut.cfg.IPv6Mask = 128

					Expect(upstreamGetsFor(ctx, mapped("::ffff:4.3.0.0", 112))).Should(HaveValue(SatisfyAll(
						HaveField("Family", ecsFamilyIPv6),
						HaveField("Address", net.ParseIP("::ffff:4.3.0.0")),
						HaveField("SourceNetmask", uint8(112)),
					)))
				})
		})

		When("ecs.forward is off", func() {
			It("sends the subnet of the client's address under the prefix of the option when that is the shorter one",
				func(ctx context.Context) {
					Expect(upstreamGets(ctx, "4.3.0.0", 16)).Should(HaveValue(SatisfyAll(
						HaveField("Address", net.ParseIP("1.2.0.0").To4()),
						HaveField("SourceNetmask", uint8(16)),
					)))
				})

			It("sends the subnet of the client's address under the mask when the option is one of the IPv6 family",
				func(ctx context.Context) {
					Expect(upstreamGetsFor(ctx, mapped("::ffff:1.2.0.0", 112))).Should(HaveValue(SatisfyAll(
						HaveField("Family", ecsFamilyIPv4),
						HaveField("Address", net.ParseIP("1.2.3.0").To4()),
						HaveField("SourceNetmask", uint8(24)),
					)))
				})

			It("sends the subnet of the client's address under the mask when the option has the longer prefix",
				func(ctx context.Context) {
					Expect(upstreamGets(ctx, "4.3.2.1", 32)).Should(HaveValue(SatisfyAll(
						HaveField("Address", net.ParseIP("1.2.3.0").To4()),
						HaveField("SourceNetmask", uint8(24)),
					)))
				})

			When("the client has an IPv6 address, and a mask for it is set", func() {
				BeforeEach(func() {
					sutConfig.IPv6Mask = 56
					origIP = net.ParseIP("2001:db8:1::7")
				})

				It("sends its subnet under that mask, which the prefix of an IPv4 option does not bound",
					func(ctx context.Context) {
						Expect(upstreamGets(ctx, "4.3.0.0", 16)).Should(HaveValue(SatisfyAll(
							HaveField("Address", net.ParseIP("2001:db8:1::")),
							HaveField("SourceNetmask", uint8(56)),
						)))
					})
			})
		})
	})

	// RFC 7871 §6, SCOPE PREFIX-LENGTH: "In queries, it MUST be set to 0."
	DescribeTable("sends a client's option on with a scope of 0, whatever scope it came with",
		func(ctx context.Context, ecs config.ECS) {
			var sent *dns.EDNS0_SUBNET

			sut = NewECSResolver(ecs).(*ECSResolver)
			sut.Next(m)

			request := newRequest("example.com.", A)
			request.ClientIP = origIP

			addEcsOption(request.Req, net.ParseIP("4.3.2.0").To4(), 24)
			util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req).SourceScope = 8

			m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
				sent = util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)

				return respondWith(mockAnswer), nil
			}

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			Expect(sent).Should(HaveValue(SatisfyAll(
				HaveField("Address", net.ParseIP("4.3.2.0").To4()),
				HaveField("SourceNetmask", uint8(24)),
				HaveField("SourceScope", uint8(0)),
			)))
		},
		Entry("with ecs.forward", config.ECS{Forward: true}),
		Entry("with ecs.forward and a mask for the other address family", config.ECS{Forward: true, IPv6Mask: 56}),
	)

	// RFC 7871 §6: "FAMILY, 2 octets, indicates the family of the address contained in the option"
	DescribeTable("takes an IPv4-mapped address in an option of the IPv6 family for an IPv6 address",
		func(ctx context.Context, ecs config.ECS, address string, prefix uint8, sentAddress string, sentPrefix uint8) {
			var sent *dns.EDNS0_SUBNET

			ecs.SendUnroutable = true

			sut = NewECSResolver(ecs).(*ECSResolver)
			sut.Next(m)

			request := newRequest("example.com.", A)
			request.ClientIP = net.ParseIP("198.51.100.7")

			util.SetEdns0Option(request.Req, &dns.EDNS0_SUBNET{
				Code: dns.EDNS0SUBNET, Family: ecsFamilyIPv6, SourceNetmask: prefix, Address: net.ParseIP(address),
			})

			m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
				sent = util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)

				return respondWith(mockAnswer), nil
			}

			Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
			Expect(sent).Should(HaveValue(SatisfyAll(
				HaveField("Family", ecsFamilyIPv6),
				HaveField("Address", net.ParseIP(sentAddress)),
				HaveField("SourceNetmask", sentPrefix),
			)))
		},
		Entry("that is sent on: the IPv6 mask sets its subnet", config.ECS{Forward: true, IPv4Mask: 24, IPv6Mask: 56},
			"::ffff:198.51.0.0", uint8(112), "::", uint8(56)),
		Entry("that is sent on with full masks", config.ECS{Forward: true, IPv4Mask: 32, IPv6Mask: 128},
			"::ffff:198.51.100.7", uint8(128), "::ffff:198.51.100.7", uint8(128)),
		Entry("that ecs.useAsClient took for the client's", config.ECS{UseAsClient: true, IPv4Mask: 24, IPv6Mask: 56},
			"::ffff:198.51.100.7", uint8(128), "::", uint8(56)),
	)

	It("sends the query on as a copy, so that a second ask of the request gets the same subnet", func(ctx context.Context) {
		var sent []*dns.EDNS0_SUBNET

		sut = NewECSResolver(
			config.ECS{UseAsClient: true, IPv4Mask: 24, IPv6Mask: 120, SendUnroutable: true},
		).(*ECSResolver)
		sut.Next(m)

		// what ecs.useAsClient made of the request: the client's address is that of its option
		own := &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: ecsFamilyIPv6, SourceNetmask: ecsMaskIPv6, Address: net.ParseIP("::ffff:203.0.113.9"),
		}
		request := newRequest("example.com.", A)
		request.ClientIP = own.Address
		util.SetEdns0Option(request.Req, own)

		m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
			sent = append(sent, util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req))

			return respondWith(mockAnswer), nil
		}

		Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))
		Expect(sut.Resolve(ctx, request)).Should(HaveReturnCode(dns.RcodeSuccess))

		Expect(sent).Should(HaveExactElements(
			HaveValue(SatisfyAll(HaveField("Family", ecsFamilyIPv6), HaveField("SourceNetmask", uint8(120)))),
			HaveValue(SatisfyAll(HaveField("Family", ecsFamilyIPv6), HaveField("SourceNetmask", uint8(120)))),
		))
		Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)).Should(BeIdenticalTo(own))
	})

	DescribeTable("ClientAddress gives the address of a client in its address family",
		func(ecs config.ECS, option *dns.EDNS0_SUBNET, from, client string) {
			Expect(ClientAddress(&ecs, option, net.ParseIP(from)).String()).Should(Equal(client))
		},
		Entry("the IPv4 address that the query came from, in whatever form", config.ECS{}, nil, "::ffff:192.0.2.1", "192.0.2.1"),
		Entry("the IPv6 address that the query came from", config.ECS{}, nil, "2001:db8::1", "2001:db8::1"),
		Entry("the address of the option that ecs.useAsClient takes, in the family of the option",
			config.ECS{UseAsClient: true},
			&dns.EDNS0_SUBNET{Family: ecsFamilyIPv6, SourceNetmask: ecsMaskIPv6, Address: net.ParseIP("::ffff:198.51.100.7")},
			"192.0.2.1", "::ffff:198.51.100.7"),
		Entry("the address that the query came from when ecs.useAsClient is off",
			config.ECS{IPv4Mask: 24},
			&dns.EDNS0_SUBNET{Family: ecsFamilyIPv6, SourceNetmask: ecsMaskIPv6, Address: net.ParseIP("::ffff:198.51.100.7")},
			"192.0.2.1", "192.0.2.1"),
	)

	Context("maskIP", func() {
		It("should mask IPv4", func() {
			ip := net.ParseIP("192.168.10.123")
			mask := config.ECSv4Mask(24)

			mip, err := maskIP(ip, mask)
			Expect(err).Should(Succeed())
			Expect(mip).Should(Equal(net.ParseIP("192.168.10.0").To4()))
		})

		It("should mask an IPv4-mapped address as an IPv6 address with an IPv6 mask", func() {
			mip, err := maskIP(net.ParseIP("::ffff:192.168.10.123"), config.ECSv6Mask(120))
			Expect(err).Should(Succeed())
			Expect(mip).Should(HaveLen(net.IPv6len))
			Expect(mip).Should(Equal(net.ParseIP("::ffff:192.168.10.0")))
		})

		It("should not mask an address that is none of the mask's address family", func() {
			_, err := maskIP(net.ParseIP("2001:db8::1"), config.ECSv4Mask(24))
			Expect(err).Should(HaveOccurred())
		})
	})
})

// addEcsOption adds the subnet information to the request as EDNS0 option
func addEcsOption(req *dns.Msg, ip net.IP, netmask uint8) {
	e := new(dns.EDNS0_SUBNET)
	e.Code = dns.EDNS0SUBNET
	e.SourceScope = ecsSourceScope
	e.Family = ecsFamilyIPv4
	e.SourceNetmask = netmask
	e.Address = ip
	util.SetEdns0Option(req, e)
}

// subnetOption returns the ECS option of a query for the subnet that cidr names, with the
// address family of its address
func subnetOption(cidr string) *dns.EDNS0_SUBNET {
	GinkgoHelper()

	prefix, err := netip.ParsePrefix(cidr)
	Expect(err).Should(Succeed())

	family := ecsFamilyIPv4
	if prefix.Addr().Is6() {
		family = ecsFamilyIPv6
	}

	return &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: uint8(prefix.Bits()), Address: prefix.Addr().AsSlice(),
	}
}

// respondWith creates a new Response with the given request and message
func respondWith(res *dns.Msg) *Response {
	return &Response{Res: res, RType: ResponseTypeRESOLVED, Reason: "Test"}
}

// RFC 7871 §7.3.1 and §7.4: what a reply without an answer holds is tied to no network
var _ = DescribeTable("ReplyScope gives the scope of a reply's option, and 0 for that of a network without an answer",
	func(family uint16, address string, prefix, scope uint8, hasAnswer bool, expected uint8) {
		answered := &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: family, Address: net.ParseIP(address), SourceNetmask: prefix, SourceScope: scope,
		}

		Expect(ReplyScope(answered, hasAnswer)).Should(Equal(expected))
	},
	Entry("an answer for its subnet", uint16(1), "192.0.2.0", uint8(24), uint8(24), true, uint8(24)),
	Entry("an answer for a wider network", uint16(1), "192.0.2.0", uint8(24), uint8(16), true, uint8(16)),
	Entry("an answer for every address", uint16(1), "192.0.2.0", uint8(24), uint8(0), true, uint8(0)),
	Entry("an answer to a prefix of 0", uint16(1), "0.0.0.0", uint8(0), uint8(24), true, uint8(24)),
	Entry("no answer, the scope of the prefix", uint16(1), "192.0.2.0", uint8(24), uint8(24), false, uint8(0)),
	Entry("no answer, a shorter scope", uint16(1), "192.0.2.0", uint8(24), uint8(16), false, uint8(0)),
	Entry("no answer, a shorter scope than one address", uint16(1), "192.0.2.1", uint8(32), uint8(24), false, uint8(0)),
	Entry("no answer, a shorter scope than one IPv6 address", uint16(2), "2001:db8::1", uint8(128), uint8(64), false, uint8(0)),
	Entry("no answer to a prefix of 0, whose scope is of the upstream's network", uint16(1), "0.0.0.0", uint8(0), uint8(24), false, uint8(0)),
	Entry("no answer, a scope above the prefix", uint16(1), "192.0.2.0", uint8(24), uint8(25), false, uint8(25)),
	Entry("no answer, a scope above an IPv6 prefix", uint16(2), "2001:db8::", uint8(56), uint8(57), false, uint8(57)),
	Entry("no answer, the whole of one address", uint16(1), "192.0.2.1", uint8(32), uint8(32), false, uint8(32)),
	Entry("no answer, the whole of one IPv6 address", uint16(2), "2001:db8::1", uint8(128), uint8(128), false, uint8(128)),
)

// RFC 7871 §7.3.1: "valid only to answer client queries that specify exactly the same SOURCE PREFIX-LENGTH"
var _ = DescribeTable("SubnetAloneScope gives the scope of a reply that is for the queries with one subnet alone",
	func(family uint16, address string, prefix, expected uint8) {
		subnet := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family, Address: net.ParseIP(address), SourceNetmask: prefix}

		Expect(SubnetAloneScope(subnet)).Should(Equal(expected))
		// ReplyScope takes it for what it is, and the scope below it for that of a network
		Expect(ReplyScope(withScope(subnet, expected), false)).Should(Equal(expected))
		Expect(ReplyScope(withScope(subnet, max(expected, 1)-1), false)).Should(BeZero())
	},
	Entry("one above an IPv4 prefix", uint16(1), "192.0.2.0", uint8(24), uint8(25)),
	Entry("one above an IPv6 prefix", uint16(2), "2001:db8::", uint8(56), uint8(57)),
	Entry("its own of one IPv4 address", uint16(1), "192.0.2.1", uint8(32), uint8(32)),
	Entry("its own of one IPv6 address", uint16(2), "2001:db8::1", uint8(128), uint8(128)),
	Entry("none of a prefix of 0", uint16(1), "0.0.0.0", uint8(0), uint8(0)),
)

// The cache and the ECS resolver ask for the subnet of every query.
var _ = Describe("upstreamOption", func() {
	It("makes nothing of the client's address when no ECS setting is on", func() {
		cfg := config.ECS{}
		request := newRequest("example.com.", A)
		request.ClientIP = net.ParseIP("192.0.2.1")

		Expect(upstreamOption(&cfg, request)).Should(BeNil())
		Expect(testing.AllocsPerRun(100, func() { upstreamOption(&cfg, request) })).Should(BeZero())
	})
})
