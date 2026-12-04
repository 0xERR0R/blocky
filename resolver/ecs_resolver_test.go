package resolver

import (
	"context"
	"net"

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
		sut            *ECSResolver
		sutConfig      config.ECS
		m              *mockResolver
		mockAnswer     *dns.Msg
		err            error
		origIP         net.IP
		origIPv6       net.IP
		ecsIP          net.IP
		ecsIPMasked    net.IP
		ecsIPv6        net.IP
		clientSubnet   *config.ECSSubnet
		clientSubnetv6 *config.ECSSubnet
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		err = defaults.Set(&sutConfig)
		Expect(err).Should(Succeed())

		mockAnswer = new(dns.Msg)
		origIP = net.ParseIP("1.2.3.4").To4()
		origIPv6 = net.ParseIP("3fff::123").To16()
		ecsIP = net.ParseIP("4.3.2.1").To4()
		ecsIPMasked = net.ParseIP("4.3.2.0").To4()
		ecsIPv6 = net.ParseIP("3fff::123:456").To16()
		clientSubnet = config.MustParseECSSubnet("5.6.7.8/32")
		clientSubnetv6 = config.MustParseECSSubnet("3fff::789/128")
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
		Describe("IsEnabled", func() {
			It("is false", func() {
				Expect(sut.IsEnabled()).Should(BeFalse())
			})
		})
	})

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
						Expect(so.Address).Should(Equal(ecsIPMasked))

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

		When("Chosen ECS client subnet", func() {
			BeforeEach(func() {
				sutConfig.UseAsClient = false
				sutConfig.Forward = false
				sutConfig.IPv4Mask = 0
				sutConfig.IPv6Mask = 0
			})
			Context("IPv4 ECS", func() {
				BeforeEach(func() {
					sutConfig.AddIPv4Subnet = clientSubnet
				})

				It("should set chosen IPv4 client subnet", func(ctx context.Context) {
					request := newRequest("example.com.", A)
					request.ClientIP = origIP

					addEcsOption(request.Req, ecsIP, ecsMaskIPv4)

					m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
						Expect(req.ClientIP).Should(Equal(origIP))
						Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

						so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
						Expect(so.Address).Should(Equal(clientSubnet.IP))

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

			Context("IPv6 ECS", func() {
				BeforeEach(func() {
					sutConfig.AddIPv6Subnet = clientSubnetv6
				})
				It("should set chosen IPv6 client subnet", func(ctx context.Context) {
					request := newRequest("example.com.", AAAA)
					request.ClientIP = origIPv6

					addEcsOption(request.Req, ecsIPv6, 128)

					m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
						Expect(req.ClientIP).Should(Equal(origIPv6))
						Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

						so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
						Expect(so.Address).Should(Equal(clientSubnetv6.IP))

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
			Context("IPv4 and IPv6 ECS", func() {
				BeforeEach(func() {
					sutConfig.AddIPv4Subnet = clientSubnet
					sutConfig.AddIPv6Subnet = clientSubnetv6
				})
				It("should set chosen IPv4 subnet based on existing ECS", func(ctx context.Context) {
					request := newRequest("example.com.", AAAA)
					request.ClientIP = origIPv6

					addEcsOption(request.Req, ecsIP, 32)

					m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
						Expect(req.ClientIP).Should(Equal(origIPv6))
						Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

						so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
						Expect(so.Address).Should(Equal(clientSubnet.IP))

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
				It("should set chosen IPv6 subnet based on client IP", func(ctx context.Context) {
					request := newRequest("example.com.", AAAA)
					request.ClientIP = origIPv6

					m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
						Expect(req.ClientIP).Should(Equal(origIPv6))
						Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

						so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
						Expect(so.Address).Should(Equal(clientSubnetv6.IP))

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
				It("should set chosen IPv4 subnet based on client IP", func(ctx context.Context) {
					request := newRequest("example.com.", AAAA)
					request.ClientIP = origIP

					m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
						Expect(req.ClientIP).Should(Equal(origIP))
						Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

						so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
						Expect(so.Address).Should(Equal(clientSubnet.IP))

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
		When("Chosen ECS client subnet with forwarding preference", func() {
			BeforeEach(func() {
				sutConfig.UseAsClient = false
				sutConfig.Forward = true
				sutConfig.IPv4Mask = 32
				sutConfig.IPv6Mask = 128
			})
			Context("IPv4 ECS", func() {
				BeforeEach(func() {
					sutConfig.AddIPv4Subnet = clientSubnet
				})

				It("should not overwrite existing ECS", func(ctx context.Context) {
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
			})

			Context("IPv6 ECS", func() {
				BeforeEach(func() {
					sutConfig.AddIPv6Subnet = clientSubnetv6
				})
				It("should not overwrite existing ECS", func(ctx context.Context) {
					request := newRequest("example.com.", AAAA)
					request.ClientIP = origIPv6

					addEcsOption(request.Req, ecsIPv6, ecsMaskIPv6)

					m.ResolveFn = func(ctx context.Context, req *Request) (*Response, error) {
						Expect(req.ClientIP).Should(Equal(origIPv6))
						Expect(req.Req).Should(HaveEdnsOption(dns.EDNS0SUBNET))

						so := util.GetEdns0Option[*dns.EDNS0_SUBNET](req.Req)
						Expect(so.Address).Should(Equal(ecsIPv6))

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
	})

	Context("maskIP", func() {
		It("should mask IPv4", func() {
			ip := net.ParseIP("192.168.10.123")
			mask := config.ECSv4Mask(24)

			mip, err := maskIP(ip, mask)
			Expect(err).Should(Succeed())
			Expect(mip).Should(Equal(net.ParseIP("192.168.10.0").To4()))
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

// respondWith creates a new Response with the given request and message
func respondWith(res *dns.Msg) *Response {
	return &Response{Res: res, RType: ResponseTypeRESOLVED, Reason: "Test"}
}
