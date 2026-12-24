package resolver

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/log"
	. "github.com/0xERR0R/blocky/model"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("HostsFileResolver", func() {
	var (
		TTL = uint32(time.Now().Second())

		sut       *HostsFileResolver
		sutConfig config.HostsFile
		m         *mockResolver
		tmpDir    *TmpFolder
		tmpFile   *TmpFile
		err       error
		resp      *Response

		ctx      context.Context
		cancelFn context.CancelFunc
	)

	Describe("Type", func() {
		It("follows conventions", func() {
			expectValidResolverType(sut)
		})
	})

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		tmpDir = NewTmpFolder("HostsFileResolver")
		tmpFile = writeHostFile(tmpDir)

		sutConfig = config.HostsFile{
			Sources:        config.NewBytesSources(tmpFile.Path),
			HostsTTL:       config.Duration(time.Duration(TTL) * time.Second),
			FilterLoopback: true,
			Loading: config.SourceLoading{
				RefreshPeriod:      -1,
				MaxErrorsPerSource: 5,
			},
		}
	})

	JustBeforeEach(func() {
		sut, err = NewHostsFileResolver(ctx, sutConfig, systemResolverBootstrap)
		Expect(err).Should(Succeed())

		m = &mockResolver{}
		m.On("Resolve", mock.Anything).Return(&Response{Res: new(dns.Msg)}, nil)
		sut.Next(m)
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
	})

	Describe("Using hosts file", func() {
		When("Hosts file cannot be located", func() {
			BeforeEach(func() {
				sutConfig = config.HostsFile{
					Sources:  config.NewBytesSources("/this/file/does/not/exist"),
					HostsTTL: config.Duration(time.Duration(TTL) * time.Second),
				}
			})
			It("should not parse any hosts", func() {
				Expect(sut.cfg.Sources).ShouldNot(BeEmpty())
				Expect(sut.hosts.Load().v4.hosts).Should(BeEmpty())
				Expect(sut.hosts.Load().v6.hosts).Should(BeEmpty())
				Expect(sut.hosts.Load().v4.aliases).Should(BeEmpty())
				Expect(sut.hosts.Load().v6.aliases).Should(BeEmpty())
				Expect(sut.hosts.Load().isEmpty()).Should(BeTrue())
			})
			It("should go to next resolver on query", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))
				m.AssertExpectations(GinkgoT())
			})
		})

		When("Hosts file is not set", func() {
			BeforeEach(func() {
				sutConfig.Deprecated.Filepath = new(config.BytesSource)
				sutConfig.Sources = make([]config.BytesSource, 0)
			})
			JustBeforeEach(func() {
				err = sut.loadSources(ctx)
				Expect(err).Should(Succeed())
			})
			It("should go to next resolver on query", func() {
				Expect(sut.Resolve(ctx, newRequest("example.com.", A))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeRESOLVED),
							HaveReturnCode(dns.RcodeSuccess),
						))
				m.AssertExpectations(GinkgoT())
			})
		})

		When("Hosts file can be located", func() {
			It("should parse it successfully", func() {
				Expect(sut).ShouldNot(BeNil())
				Expect(sut.hosts.Load().v4.hosts).Should(HaveLen(5))
				Expect(sut.hosts.Load().v6.hosts).Should(HaveLen(2))
				Expect(sut.hosts.Load().v4.aliases).Should(HaveLen(4))
				Expect(sut.hosts.Load().v6.aliases).Should(HaveLen(2))
			})

			When("filterLoopback is false", func() {
				BeforeEach(func() {
					sutConfig.FilterLoopback = false
				})

				It("should parse it successfully", func() {
					Expect(sut).ShouldNot(BeNil())
					Expect(sut.hosts.Load().v4.hosts).Should(HaveLen(7))
					Expect(sut.hosts.Load().v6.hosts).Should(HaveLen(3))
					Expect(sut.hosts.Load().v4.aliases).Should(HaveLen(5))
					Expect(sut.hosts.Load().v6.aliases).Should(HaveLen(2))
				})
			})
		})

		When("names carry a root dot or need IDNA mapping", func() {
			BeforeEach(func() {
				tmpFile = tmpDir.CreateStringFile("hosts-root-dot.txt",
					"10.0.0.5 rootdot.example.de. münchen.example.de.",
				)

				sutConfig.Sources = config.NewBytesSources(tmpFile.Path)
			})

			It("resolves them the way clients query them", func() {
				for _, name := range []string{"rootdot.example.de.", "xn--mnchen-3ya.example.de."} {
					Expect(sut.Resolve(ctx, newRequest(name, A))).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeHOSTSFILE),
								HaveReturnCode(dns.RcodeSuccess),
								BeDNSRecord(name, A, "10.0.0.5"),
							), name)
				}
			})
		})

		When("names in arpa have ancestors without records of their own", func() {
			BeforeEach(func() {
				tmpFile = tmpDir.CreateStringFile("hosts-arpa.txt",
					"192.168.178.5 NAS.Floor.Home.Arpa",
					"fe80::5 printer.lan",
					"fc00::6 ula.lan",
					"8.8.4.5 public.lan",
					"192.168.179.5 a.home.arpa b.room.home.arpa",
					"192.168.179.6 a.home.arpa",
				)

				sutConfig.Sources = config.NewBytesSources(tmpFile.Path)
			})

			DescribeTable("marks a query for an ancestor as one for a name with local records",
				func(qName string, hasLocalRecords bool) {
					resp, err = sut.Resolve(ctx, newRequest(qName, dns.Type(dns.TypeSOA)))
					Expect(err).Should(Succeed())
					Expect(resp).ShouldNot(HaveResponseType(ResponseTypeHOSTSFILE))
					Expect(m.Calls[0].Arguments.Get(0).(*Request).HasLocalRecords).Should(Equal(hasLocalRecords))
				},
				Entry("of a name in home.arpa.", "floor.home.arpa.", true),
				Entry("of a name in home.arpa., in upper case", "FLOOR.HOME.ARPA.", true),
				Entry("of a reverse name", "178.168.192.in-addr.arpa.", true),
				Entry("of an IPv6 reverse name", "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.", true),
				Entry("of a reverse name outside the special-use zones (fc00::/8)", "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa.", false),
				Entry("the reverse name of an address outside the special-use zones", "5.4.8.8.in-addr.arpa.", false),
				Entry("the reverse name itself", "5.178.168.192.in-addr.arpa.", true),
				Entry("of no name", "other.home.arpa.", false),
				Entry("of no address", "177.168.192.in-addr.arpa.", false),
				Entry("of an alias whose host a later entry replaced", "room.home.arpa.", true),
				Entry("the reverse name of that alias's address", "5.179.168.192.in-addr.arpa.", true),
			)
		})

		When("names are written with upper case letters", func() {
			BeforeEach(func() {
				tmpFile = tmpDir.CreateStringFile("hosts-mixed-case.txt",
					"10.0.0.6 NAS.Home.lan Files.HOME.lan",
					"10.0.0.7 LocalHost",
				)

				sutConfig.Sources = config.NewBytesSources(tmpFile.Path)
			})

			It("resolves them case insensitively", func() {
				for _, name := range []string{"nas.home.lan.", "NAS.home.LAN.", "files.home.lan."} {
					Expect(sut.Resolve(ctx, newRequest(name, A))).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeHOSTSFILE),
								HaveReturnCode(dns.RcodeSuccess),
								BeDNSRecord(name, A, "10.0.0.6"),
							), name)
				}
			})

			It("still filters the loopback name", func() {
				Expect(sut.hosts.Load().v4.hosts).ShouldNot(HaveKey("localhost"))
				Expect(sut.hosts.Load().v4.hosts).ShouldNot(HaveKey("LocalHost"))
			})
		})

		When("Hosts file has too many errors", func() {
			BeforeEach(func() {
				tmpFile = tmpDir.CreateStringFile("hosts-too-many-errors.txt",
					"invalidip localhost",
					"127.0.0.1 localhost", // ok
					"127.0.0.1 # no host",
					"127.0.0.1 invalidhost!",
					"a.b.c.d localhost",
					"127.0.0.x localhost",
					"256.0.0.1 localhost",
				)

				sutConfig.Sources = config.NewBytesSources(tmpFile.Path)
			})

			It("should not be used", func() {
				Expect(sut).ShouldNot(BeNil())
				Expect(sut.cfg.Sources).ShouldNot(BeEmpty())
				Expect(sut.hosts.Load().v4.hosts).Should(BeEmpty())
				Expect(sut.hosts.Load().v6.hosts).Should(BeEmpty())
				Expect(sut.hosts.Load().v4.aliases).Should(BeEmpty())
				Expect(sut.hosts.Load().v6.aliases).Should(BeEmpty())
			})
		})

		It("can be reloaded while it answers queries", func() {
			done := make(chan struct{})

			go func() {
				defer GinkgoRecover()
				defer close(done)

				for range 20 {
					Expect(sut.loadSources(ctx)).Should(Succeed())
				}
			}()

			lookups := make(chan struct{})

			go func() {
				defer GinkgoRecover()
				defer close(lookups)

				for range 200 {
					Expect(sut.LookupReverse(net.ParseIP("10.0.0.2"))).Should(ConsistOf("router3"))
				}
			}()

			for range 200 {
				Expect(sut.Resolve(ctx, newRequest("ipv4host.", A))).
					Should(BeDNSRecord("ipv4host.", A, "192.168.2.1"))
				Expect(sut.Resolve(ctx, newRequest("2.0.0.10.in-addr.arpa.", PTR))).
					Should(BeDNSRecord("2.0.0.10.in-addr.arpa.", PTR, "router3."))
				_, err := sut.Resolve(ctx, newRequest("2.0.0.10.in-addr.arpa.", dns.Type(dns.TypeSOA)))
				Expect(err).Should(Succeed())
			}

			<-done
			<-lookups
		})

		When("IPv4 mapping is defined for a host", func() {
			It("defined ipv4 query should be resolved", func() {
				Expect(sut.Resolve(ctx, newRequest("ipv4host.", A))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeHOSTSFILE),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("ipv4host.", A, "192.168.2.1"),
							HaveTTL(BeNumerically("==", TTL)),
						))
			})
			It("defined ipv4 query for alias should be resolved", func() {
				Expect(sut.Resolve(ctx, newRequest("router2.", A))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeHOSTSFILE),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("router2.", A, "10.0.0.1"),
							HaveTTL(BeNumerically("==", TTL)),
						))
			})
			It("ipv4 query should return NOERROR and empty result", func() {
				Expect(sut.Resolve(ctx, newRequest("does.not.exist.", A))).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveReturnCode(dns.RcodeSuccess),
							HaveResponseType(ResponseTypeRESOLVED),
						))
			})
		})

		When("IPv6 mapping is defined for a host", func() {
			It("defined ipv6 query should be resolved", func() {
				Expect(sut.Resolve(ctx, newRequest("ipv6host.", AAAA))).
					Should(
						SatisfyAll(
							HaveResponseType(ResponseTypeHOSTSFILE),
							HaveReturnCode(dns.RcodeSuccess),
							BeDNSRecord("ipv6host.", AAAA, "faaf:faaf:faaf:faaf::1"),
							HaveTTL(BeNumerically("==", TTL)),
						))
			})
			It("ipv6 query should return NOERROR and empty result", func() {
				Expect(sut.Resolve(ctx, newRequest("does.not.exist.", AAAA))).
					Should(
						SatisfyAll(
							HaveNoAnswer(),
							HaveReturnCode(dns.RcodeSuccess),
							HaveResponseType(ResponseTypeRESOLVED),
						))
			})
		})

		When("the domain is not known", func() {
			It("calls the next resolver", func() {
				resp, err = sut.Resolve(ctx, newRequest("not-in-hostsfile.tld.", A))
				Expect(err).Should(Succeed())
				Expect(resp).ShouldNot(HaveResponseType(ResponseTypeHOSTSFILE))
				m.AssertExpectations(GinkgoT())
			})
		})

		When("the question type is not handled", func() {
			It("calls the next resolver", func() {
				resp, err = sut.Resolve(ctx, newRequest("localhost.", MX))
				Expect(err).Should(Succeed())
				Expect(resp).ShouldNot(HaveResponseType(ResponseTypeHOSTSFILE))
				m.AssertExpectations(GinkgoT())
			})
		})

		When("a known name is asked for a type the hosts file has no record of", func() {
			DescribeTable("calls the next resolver, marking the name as one with local records",
				func(qName string, qType dns.Type, hasLocalRecords bool) {
					resp, err = sut.Resolve(ctx, newRequest(qName, qType))
					Expect(err).Should(Succeed())
					Expect(resp).ShouldNot(HaveResponseType(ResponseTypeHOSTSFILE))
					m.AssertExpectations(GinkgoT())

					request := m.Calls[0].Arguments.Get(0).(*Request)
					Expect(request.HasLocalRecords).Should(Equal(hasLocalRecords))
				},
				Entry("AAAA for an IPv4-only host", "ipv4host.", AAAA, true),
				Entry("AAAA for an alias in upper case", "ROUTER2.", AAAA, true),
				Entry("A for an IPv6-only host", "ipv6host.", A, true),
				Entry("MX for a known host", "ipv4host.", MX, true),
				Entry("SOA for the reverse name of a known address", "1.0.0.10.in-addr.arpa.", dns.Type(dns.TypeSOA), true),
				Entry("AAAA for an unknown name", "does.not.exist.", AAAA, false),
				Entry("SOA for the reverse name of an unknown address", "9.9.9.10.in-addr.arpa.",
					dns.Type(dns.TypeSOA), false),
			)
		})

		When("Reverse DNS request is received", func() {
			It("should resolve the defined domain name", func() {
				By("ipv4 with one hostname", func() {
					Expect(sut.Resolve(ctx, newRequest("2.0.0.10.in-addr.arpa.", PTR))).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeHOSTSFILE),
								HaveReturnCode(dns.RcodeSuccess),
								BeDNSRecord("2.0.0.10.in-addr.arpa.", PTR, "router3."),
								HaveTTL(BeNumerically("==", TTL)),
							))
				})
				By("ipv4 with aliases", func() {
					Expect(sut.Resolve(ctx, newRequest("1.0.0.10.in-addr.arpa.", PTR))).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeHOSTSFILE),
								HaveReturnCode(dns.RcodeSuccess),
								WithTransform(ToAnswer, ContainElements(
									BeDNSRecord("1.0.0.10.in-addr.arpa.", PTR, "router0."),
									BeDNSRecord("1.0.0.10.in-addr.arpa.", PTR, "router1."),
									BeDNSRecord("1.0.0.10.in-addr.arpa.", PTR, "router2."),
								)),
							))
				})
				By("ipv6", func() {
					Expect(sut.Resolve(ctx,
						newRequest("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.f.a.a.f.f.a.a.f.f.a.a.f.f.a.a.f.ip6.arpa.", PTR)),
					).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeHOSTSFILE),
								HaveReturnCode(dns.RcodeSuccess),
								WithTransform(ToAnswer, ContainElements(
									BeDNSRecord("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.f.a.a.f.f.a.a.f.f.a.a.f.f.a.a.f.ip6.arpa.",
										PTR, "ipv6host."),
									BeDNSRecord("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.f.a.a.f.f.a.a.f.f.a.a.f.f.a.a.f.ip6.arpa.",
										PTR, "ipv6host.local.lan."),
								)),
							))
				})
			})

			It("should ignore invalid PTR", func() {
				resp, err = sut.Resolve(ctx, newRequest("2.0.0.10.in-addr.fail.arpa.", PTR))
				Expect(err).Should(Succeed())
				Expect(resp).ShouldNot(HaveResponseType(ResponseTypeHOSTSFILE))
				m.AssertExpectations(GinkgoT())
			})

			When("filterLoopback is true", func() {
				It("calls the next resolver", func() {
					resp, err = sut.Resolve(ctx, newRequest("1.0.0.127.in-addr.arpa.", PTR))
					Expect(err).Should(Succeed())
					Expect(resp).ShouldNot(HaveResponseType(ResponseTypeHOSTSFILE))
					m.AssertExpectations(GinkgoT())
				})
			})

			When("the IP is not known", func() {
				It("calls the next resolver", func() {
					resp, err = sut.Resolve(ctx, newRequest("255.255.255.255.in-addr.arpa.", PTR))
					Expect(err).Should(Succeed())
					Expect(resp).ShouldNot(HaveResponseType(ResponseTypeHOSTSFILE))
					m.AssertExpectations(GinkgoT())
				})
			})

			When("filterLoopback is false", func() {
				BeforeEach(func() {
					sutConfig.FilterLoopback = false
				})

				It("resolve the defined domain name", func() {
					Expect(sut.Resolve(ctx, newRequest("1.1.0.127.in-addr.arpa.", PTR))).
						Should(
							SatisfyAll(
								HaveResponseType(ResponseTypeHOSTSFILE),
								HaveReturnCode(dns.RcodeSuccess),
								WithTransform(ToAnswer, ContainElements(
									BeDNSRecord("1.1.0.127.in-addr.arpa.", PTR, "localhost2."),
									BeDNSRecord("1.1.0.127.in-addr.arpa.", PTR, "localhost2.local.lan."),
								)),
							))
				})
			})
		})
	})

	Describe("LookupReverse", func() {
		It("returns the hostname and its aliases for a known IPv4 address", func() {
			Expect(sut.LookupReverse(net.ParseIP("10.0.0.1"))).
				Should(ConsistOf("router0", "router1", "router2"))
		})

		It("returns the hostname and its aliases for a known IPv6 address", func() {
			Expect(sut.LookupReverse(net.ParseIP("faaf:faaf:faaf:faaf::1"))).
				Should(ConsistOf("ipv6host", "ipv6host.local.lan"))
		})

		When("several lines have the same IP", func() {
			BeforeEach(func() {
				tmpFile = tmpDir.CreateStringFile("hosts-same-ip.txt",
					"192.168.178.10 nas.lan nas",
					"192.168.178.10 media.lan",
					"192.168.178.10 Backup.lan nas",
					"192.168.178.11 media.lan",
				)

				sutConfig.Sources = config.NewBytesSources(tmpFile.Path)
			})

			It("returns the names of all lines", func() {
				Expect(sut.LookupReverse(net.ParseIP("192.168.178.10"))).
					Should(Equal([]string{"nas.lan", "nas", "media.lan", "backup.lan"}))
				Expect(sut.LookupReverse(net.ParseIP("192.168.178.11"))).
					Should(Equal([]string{"media.lan"}))
			})
		})

		When("a block list maps many names to one IP", func() {
			BeforeEach(func() {
				lines := make([]string, 0, 200)
				for i := range 200 {
					lines = append(lines, fmt.Sprintf("0.0.0.0 ads%d.example.com", i))
				}

				tmpFile = tmpDir.CreateStringFile("hosts-block-list.txt", lines...)

				sutConfig.Sources = config.NewBytesSources(tmpFile.Path)
			})

			It("returns the first 100 names", func() {
				names := sut.LookupReverse(net.IPv4zero)
				Expect(names).Should(HaveLen(100))
				Expect(names[0]).Should(Equal("ads0.example.com"))
			})
		})

		It("returns nil for an unknown IP", func() {
			Expect(sut.LookupReverse(net.ParseIP("8.8.8.8"))).Should(BeNil())
		})

		When("filterLoopback is true", func() {
			It("returns nil for a loopback IP", func() {
				Expect(sut.LookupReverse(net.ParseIP("127.0.0.1"))).Should(BeNil())
			})
		})
	})

	Describe("Delegating to next resolver", func() {
		When("no hosts file is provided", func() {
			It("should delegate to next resolver", func() {
				_, err = sut.Resolve(ctx, newRequest("example.com.", A))
				Expect(err).Should(Succeed())
				// delegate was executed
				m.AssertExpectations(GinkgoT())
			})
		})
	})
})

func writeHostFile(tmpDir *TmpFolder) *TmpFile {
	return tmpDir.CreateStringFile("hosts.txt",
		"# Random comment",
		"127.0.0.1               localhost",
		"127.0.1.1               localhost2  localhost2.local.lan",
		"::1                     localhost",
		"# Two empty lines to follow",
		"",
		"",
		"faaf:faaf:faaf:faaf::1  ipv6host    ipv6host.local.lan",
		"192.168.2.1             ipv4host    ipv4host.local.lan",
		"faaf:faaf:faaf:faaf::2  dualhost    dualhost.local.lan",
		"192.168.2.2             dualhost    dualhost.local.lan",
		"10.0.0.1                router0 router1 router2",
		"10.0.0.2                router3     # Another comment",
		"10.0.0.3                router4#comment without a space",
		"10.0.0.4                            # Invalid entry",
		"300.300.300.300         invalid4    # Invalid IPv4",
		"abcd:efgh:ijkl::1       invalid6    # Invalid IPv6",
		"1.2.3.4                 localhost", // localhost name but not localhost IP

		// from https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
		"fe80::1%lo0             localhost", // interface name
	)
}
