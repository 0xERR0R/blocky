package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/docs"
	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/resolver"
	"github.com/0xERR0R/blocky/util"
	"github.com/creasty/defaults"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/mock"
)

const (
	httpBasePort  = 4000
	dnsBasePort   = 5000
	dnsBasePort2  = 55000
	httpsBasePort = 6000
	tlsBasePort   = 8000
)

var (
	mockClientName                                               atomic.Value
	sut                                                          *Server
	err                                                          error
	baseURL                                                      string
	queryURL                                                     string
	googleMockUpstream, fritzboxMockUpstream, clientMockUpstream *resolver.MockUDPUpstreamServer
)

var _ = BeforeSuite(func() {
	mockClientName.Store("")
	baseURL = fmt.Sprintf("http://%s/", GetHostPort("localhost", httpBasePort))
	queryURL = baseURL + "dns-query"
	var upstreamGoogle, upstreamFritzbox, upstreamClient config.Upstream
	ctx, cancelFn := context.WithCancel(context.Background())
	DeferCleanup(cancelFn)
	googleMockUpstream = resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
		if request.Question[0].Name == "error." {
			return nil
		}
		response, err := util.NewMsgWithAnswer(
			util.ExtractDomain(request.Question[0]), 123, A, "123.124.122.122",
		)

		Expect(err).Should(Succeed())

		return response
	})

	fritzboxMockUpstream = resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
		response, err := util.NewMsgWithAnswer(
			util.ExtractDomain(request.Question[0]), 3600, A, "192.168.178.2",
		)

		Expect(err).Should(Succeed())

		return response
	})

	clientMockUpstream = resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) (response *dns.Msg) {
		var clientName string

		if name, ok := mockClientName.Load().(string); ok && name != "" {
			clientName = name
		} else {
			clientName = "localhost"
		}

		response, err := util.NewMsgWithAnswer(
			util.ExtractDomain(request.Question[0]), 3600, dns.Type(dns.TypePTR), clientName,
		)

		Expect(err).Should(Succeed())

		return response
	})

	upstreamClient = clientMockUpstream.Start()
	upstreamFritzbox = fritzboxMockUpstream.Start()
	upstreamGoogle = googleMockUpstream.Start()

	tmpDir := NewTmpFolder("server")
	certPem := writeCertPem(tmpDir)
	keyPem := writeKeyPem(tmpDir)
	doubleclickFile := tmpDir.CreateStringFile("doubleclick.net.txt", "doubleclick.net", "doubleclick.net.cn")
	bildFile := tmpDir.CreateStringFile("www.bild.de.txt", "www.bild.de")
	heiseFile := tmpDir.CreateStringFile("heise.de.txt", "heise.de")
	youtubeFile := tmpDir.CreateStringFile("youtube.com.txt", "youtube.com")

	cfg := &config.Config{
		CustomDNS: config.CustomDNS{
			CustomTTL: config.Duration(3600 * time.Second),
			Mapping: config.CustomDNSMapping{
				"custom.lan": {&dns.A{A: net.ParseIP("192.168.178.55")}},
				"lan.home":   {&dns.A{A: net.ParseIP("192.168.178.56")}},
			},
			ClientMapping: config.CustomDNSClientMapping{
				"clSplit": {"split.blocky-test.org": {&dns.A{A: net.ParseIP("192.168.178.60")}}},
			},
		},
		Conditional: config.ConditionalUpstream{
			Mapping: config.ConditionalUpstreamMapping{
				Upstreams: map[string][]config.Upstream{
					"net.cn":    {upstreamClient},
					"fritz.box": {upstreamFritzbox},
				},
			},
			ClientMapping: map[string]config.ConditionalUpstreamMapping{
				"clSplit": {Upstreams: map[string][]config.Upstream{"cond-split.blocky-test.org": {upstreamFritzbox}}},
			},
		},
		Blocking: config.Blocking{
			Denylists: map[string][]config.BytesSource{
				"ads": config.NewBytesSources(
					doubleclickFile.Path,
					bildFile.Path,
					heiseFile.Path,
				),
				"youtube": config.NewBytesSources(youtubeFile.Path),
			},
			Allowlists: map[string][]config.BytesSource{
				"ads":       config.NewBytesSources(heiseFile.Path),
				"allowlist": config.NewBytesSources(heiseFile.Path),
			},
			ClientGroupsBlock: map[string][]string{
				"default":         {"ads"},
				"clAllowlistOnly": {"allowlist"},
				"clAdsAndYoutube": {"ads", "youtube"},
				"clYoutubeOnly":   {"youtube"},
			},
			BlockType: "zeroIp",
			BlockTTL:  config.Duration(6 * time.Hour),
		},
		Upstreams: config.Upstreams{
			Timeout: config.Duration(250 * time.Millisecond),
			Groups:  map[string][]config.Upstream{"default": {upstreamGoogle}},
		},
		ClientLookup: config.ClientLookup{
			Upstream: upstreamClient,
		},

		Ports: config.Ports{
			DNS:     config.ListenConfig{GetHostPort("", dnsBasePort)},
			TLS:     config.ListenConfig{GetHostPort("", tlsBasePort)},
			HTTP:    config.ListenConfig{GetHostPort("", httpBasePort)},
			HTTPS:   config.ListenConfig{GetHostPort("", httpsBasePort)},
			DOHPath: "/dns-query",
		},
		CertFile: certPem.Path,
		KeyFile:  keyPem.Path,
		Prometheus: config.Metrics{
			Enable: true,
			Path:   "/metrics",
		},
	}

	// create server
	sut, err = NewServer(ctx, cfg)
	Expect(err).Should(Succeed())

	errChan := make(chan error, 10)

	// start server
	go sut.Start(ctx, errChan)
	DeferCleanup(func() { Expect(sut.Stop(ctx)).Should(Succeed()) })

	Consistently(errChan, "1s").ShouldNot(Receive())
})

var _ = Describe("Running DNS server", func() {
	var (
		ctx      context.Context
		cancelFn context.CancelFunc
	)
	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)
	})
	Describe("performing DNS request with running server", func() {
		BeforeEach(func() {
			mockClientName.Store("")
			// reset client cache
			clientNamesResolver, err := resolver.GetFromChainWithType[*resolver.ClientNamesResolver](sut.queryResolver)
			Expect(err).Should(Succeed())

			clientNamesResolver.FlushCache()
		})

		Context("DNS query is resolvable via external DNS", func() {
			It("should return valid answer", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("google.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("google.de.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("==", 123)),
						))
			})
		})
		Context("Custom DNS entry with exact match", func() {
			It("should return valid answer", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("custom.lan.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("custom.lan.", A, "192.168.178.55"),
							HaveTTL(BeNumerically("==", 3600)),
						))
			})
		})
		Context("Custom DNS entry with sub domain", func() {
			It("should return valid answer", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("host.lan.home.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("host.lan.home.", A, "192.168.178.56"),
							HaveTTL(BeNumerically("==", 3600)),
						))
			})
		})
		DescribeTable("Mapping of one client",
			func(name, answer string) {
				clientNamesResolver, err := resolver.GetFromChainWithType[*resolver.ClientNamesResolver](sut.queryResolver)
				Expect(err).Should(Succeed())

				asClient := func(name string) {
					mockClientName.Store(name)
					clientNamesResolver.FlushCache()
				}

				query := func() *dns.Msg {
					return requestServer(ctx, util.NewMsgWithQuestion(name, A))
				}

				own := BeDNSRecord(name, A, answer)
				upstream := BeDNSRecord(name, A, "123.124.122.122")

				asClient("clSplit")
				Expect(query()).Should(own)

				asClient("clOther")
				Expect(query()).Should(upstream)
				// from the cache now
				Expect(query()).Should(upstream)

				asClient("clSplit")
				Expect(query()).Should(own)
			},
			Entry("custom DNS is answered for that client only, and never through the shared cache",
				"split.blocky-test.org.", "192.168.178.60"),
			Entry("conditional is asked for that client only, and never through the shared cache",
				"cond-split.blocky-test.org.", "192.168.178.2"),
		)
		Context("Conditional upstream", func() {
			It("should resolve query via conditional upstream resolver", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("host.fritz.box.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("host.fritz.box.", A, "192.168.178.2"),
							HaveTTL(BeNumerically("==", 3600)),
						))
			})
		})
		Context("Conditional upstream blocking", func() {
			It("Query should be blocked, domain is in default group", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("doubleclick.net.cn.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("doubleclick.net.cn.", A, "0.0.0.0"),
							HaveTTL(BeNumerically("==", 21600)),
						))
			})
		})
		Context("Blocking default group", func() {
			It("Query should be blocked, domain is in default group", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("doubleclick.net.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("doubleclick.net.", A, "0.0.0.0"),
							HaveTTL(BeNumerically("==", 21600)),
						))
			})
		})
		Context("Blocking default group with sub domain", func() {
			It("Query with subdomain should be blocked, domain is in default group", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("www.bild.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.bild.de.", A, "0.0.0.0"),
							HaveTTL(BeNumerically("==", 21600)),
						))
			})
		})
		Context("no blocking default group with sub domain", func() {
			It("Query with should not be blocked, sub domain is not in denylist", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("bild.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("bild.de.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("<=", 123)),
						))
			})
		})
		Context("domain is on allow/denylist default group", func() {
			It("Query with should not be blocked, domain is on allow/denylist", func() {
				Expect(requestServer(ctx, util.NewMsgWithQuestion("heise.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("heise.de.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("<=", 123)),
						))
			})
		})
		Context("domain is on client specific allowlist", func() {
			It("Query with should not be blocked, domain is on client's allowlist", func() {
				mockClientName.Store("clAllowlistOnly")
				Expect(requestServer(ctx, util.NewMsgWithQuestion("heise.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("heise.de.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("<=", 123)),
						))
			})
		})
		Context("block client allowlist only", func() {
			It("Query with should be blocked, client has only allowlist, domain is not on client's allowlist", func() {
				mockClientName.Store("clAllowlistOnly")
				Expect(requestServer(ctx, util.NewMsgWithQuestion("google.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("google.de.", A, "0.0.0.0"),
							HaveTTL(BeNumerically("==", 21600)),
						))
			})
		})
		Context("block client with 2 groups", func() {
			It("Query with should be blocked, domain is on black list", func() {
				mockClientName.Store("clAdsAndYoutube")

				Expect(requestServer(ctx, util.NewMsgWithQuestion("www.bild.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.bild.de.", A, "0.0.0.0"),
							HaveTTL(BeNumerically("==", 21600)),
						))

				Expect(requestServer(ctx, util.NewMsgWithQuestion("youtube.com.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("youtube.com.", A, "0.0.0.0"),
							HaveTTL(BeNumerically("==", 21600)),
						))
			})
		})
		Context("client with 1 group: no block if domain in other group", func() {
			It("Query with should not be blocked, domain is on black list in another group", func() {
				mockClientName.Store("clYoutubeOnly")

				Expect(requestServer(ctx, util.NewMsgWithQuestion("www.bild.de.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("www.bild.de.", A, "123.124.122.122"),
							HaveTTL(BeNumerically("<=", 123)),
						))
			})
		})
		Context("block client with 1 group", func() {
			It("Query with should not  blocked, domain is on black list in client's group", func() {
				mockClientName.Store("clYoutubeOnly")

				Expect(requestServer(ctx, util.NewMsgWithQuestion("youtube.com.", A))).
					Should(
						SatisfyAll(
							BeDNSRecord("youtube.com.", A, "0.0.0.0"),
							HaveTTL(BeNumerically("==", 21600)),
						))
			})
		})
		Context("health check", func() {
			It("Should always return dummy response", func() {
				resp := requestServer(ctx, util.NewMsgWithQuestion("healthcheck.blocky.", A))

				Expect(resp.Answer).Should(BeEmpty())
			})
		})
	})

	Describe("Prometheus endpoint", func() {
		When("Prometheus URL is called", func() {
			It("should return prometheus data", func() {
				resp, err := http.Get(baseURL + "metrics")
				Expect(err).Should(Succeed())
				Expect(resp).Should(HaveHTTPStatus(http.StatusOK))
			})
		})
	})
	Describe("Root endpoint", func() {
		When("Root URL is called", func() {
			It("should return root page", func() {
				resp, err := http.Get(baseURL)
				Expect(err).Should(Succeed())
				Expect(resp).Should(
					SatisfyAll(
						HaveHTTPStatus(http.StatusOK),
						HaveHTTPHeaderWithValue("Content-type", "text/html; charset=UTF-8"),
					))
			})
		})
	})
	Describe("Docs endpoints", func() {
		When("OpenApi URL is called", func() {
			It("should return openAPI definition file", func() {
				resp, err := http.Get(baseURL + "docs/openapi.yaml")
				Expect(err).Should(Succeed())
				Expect(resp).Should(
					SatisfyAll(
						HaveHTTPStatus(http.StatusOK),
						HaveHTTPHeaderWithValue("Content-type", "text/yaml"),
						HaveHTTPBody(docs.OpenAPI),
					))
			})
		})
		When("config schema URL is called", func() {
			It("should return the config JSON schema file", func() {
				resp, err := http.Get(baseURL + "docs/config.schema.json")
				Expect(err).Should(Succeed())
				DeferCleanup(resp.Body.Close)
				Expect(resp).Should(
					SatisfyAll(
						HaveHTTPStatus(http.StatusOK),
						HaveHTTPHeaderWithValue("Content-type", "application/json"),
						HaveHTTPBody(docs.ConfigSchema),
					))
			})
		})
	})

	Describe("DOH endpoint", func() {
		Context("DOH over GET (RFC 8484)", func() {
			When("DOH get request with 'example.com' is performed", func() {
				It("should get a valid response", func() {
					resp, err := http.Get(queryURL + "?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB")
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusOK))
					Expect(resp).Should(HaveHTTPHeaderWithValue("Content-type", "application/dns-message"))
					Expect(resp).Should(HaveHTTPHeaderWithValue("cache-control", "max-age=123"))

					rawMsg, err := io.ReadAll(resp.Body)
					Expect(err).Should(Succeed())

					msg := new(dns.Msg)
					err = msg.Unpack(rawMsg)
					Expect(err).Should(Succeed())

					Expect(msg.Answer).Should(BeDNSRecord("www.example.com.", A, "123.124.122.122"))
				})
			})
			When("DOH get request with a non-UTF-8 client ID in the URL is performed", func() {
				It("should still get a valid response", func() {
					resp, err := http.Get(queryURL + "/a%FFb?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB")
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusOK))
					Expect(resp).Should(HaveHTTPHeaderWithValue("Content-type", "application/dns-message"))

					rawMsg, err := io.ReadAll(resp.Body)
					Expect(err).Should(Succeed())

					msg := new(dns.Msg)
					err = msg.Unpack(rawMsg)
					Expect(err).Should(Succeed())

					Expect(msg.Rcode).Should(Equal(dns.RcodeSuccess))
					Expect(msg.Answer).Should(BeDNSRecord("www.example.com.", A, "123.124.122.122"))
				})
			})
			When("Request does not contain a valid DNS message", func() {
				It("should return 'Bad Request'", func() {
					resp, err := http.Get(queryURL + "?dns=xxxx")
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusBadRequest))
				})
			})
			When("Request's parameter does not contain a valid base64'", func() {
				It("should return 'Bad Request'", func() {
					resp, err := http.Get(queryURL + "?dns=äöä")
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusBadRequest))
				})
			})
			When("Request does not contain a dns parameter", func() {
				It("should return 'Bad Request'", func() {
					resp, err := http.Get(queryURL + "?test")
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusBadRequest))
				})
			})
			When("Request's dns parameter is too long'", func() {
				It("should return 'URI Too Long'", func() {
					longBase64msg := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("t", 513)))

					resp, err := http.Get(queryURL + "?dns=" + longBase64msg)
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusRequestURITooLong))
				})
			})
		})
		Context("DOH over POST (RFC 8484)", func() {
			var (
				resp *http.Response
				msg  *dns.Msg
			)
			When("DOH post request with 'example.com' is performed", func() {
				It("should get a valid response", func() {
					msg = util.NewMsgWithQuestion("www.example.com.", A)
					rawDNSMessage, err := msg.Pack()
					Expect(err).Should(Succeed())

					resp, err = http.Post(queryURL,
						"application/dns-message", bytes.NewReader(rawDNSMessage))
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(
						SatisfyAll(
							HaveHTTPStatus(http.StatusOK),
							HaveHTTPHeaderWithValue("Content-type", "application/dns-message"),
						))

					rawMsg, err := io.ReadAll(resp.Body)
					Expect(err).Should(Succeed())

					msg = new(dns.Msg)
					err = msg.Unpack(rawMsg)
					Expect(err).Should(Succeed())

					Expect(msg.Answer).Should(BeDNSRecord("www.example.com.", A, "123.124.122.122"))
				})
				It("should get a valid response, clientId is passed", func() {
					msg = util.NewMsgWithQuestion("www.example.com.", A)
					rawDNSMessage, err := msg.Pack()
					Expect(err).Should(Succeed())

					resp, err = http.Post(queryURL+"/client123",
						"application/dns-message", bytes.NewReader(rawDNSMessage))
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(
						SatisfyAll(
							HaveHTTPStatus(http.StatusOK),
							HaveHTTPHeaderWithValue("Content-type", "application/dns-message"),
						))
					rawMsg, err := io.ReadAll(resp.Body)
					Expect(err).Should(Succeed())

					msg = new(dns.Msg)
					err = msg.Unpack(rawMsg)
					Expect(err).Should(Succeed())

					Expect(msg.Answer).Should(BeDNSRecord("www.example.com.", A, "123.124.122.122"))
				})
			})
			When("DOH post request is one that the DNS listeners refuse", func() {
				// records returns n records for the name of the request
				records := func(n int) []dns.RR {
					rrs := make([]dns.RR, n)
					for i := range rrs {
						rr, err := dns.NewRR(fmt.Sprintf("refused.example. 300 IN A 192.0.2.%d", i+1))
						Expect(err).Should(Succeed())

						rrs[i] = rr
					}

					return rrs
				}

				DescribeTable("should return what the DNS listener returns",
					func(change func(msg *dns.Msg), rcode int) {
						msg = util.NewMsgWithQuestion("refused.example.", A)
						change(msg)
						rawDNSMessage, err := msg.Pack()
						Expect(err).Should(Succeed())

						viaDNS := requestServer(ctx, msg)
						Expect(viaDNS.Rcode).Should(Equal(rcode))

						resp, err = http.Post(queryURL,
							"application/dns-message", bytes.NewReader(rawDNSMessage))
						Expect(err).Should(Succeed())
						DeferCleanup(resp.Body.Close)

						Expect(resp).Should(HaveHTTPStatus(http.StatusOK))

						rawMsg, err := io.ReadAll(resp.Body)
						Expect(err).Should(Succeed())

						msg = new(dns.Msg)
						Expect(msg.Unpack(rawMsg)).Should(Succeed())
						Expect(msg.MsgHdr).Should(Equal(viaDNS.MsgHdr))
						Expect(msg.Question).Should(BeEmpty())
						Expect(msg.Answer).Should(BeEmpty())
						Expect(msg.Ns).Should(BeEmpty())
						Expect(msg.Extra).Should(BeEmpty())
					},
					Entry("two questions", func(msg *dns.Msg) {
						msg.Question = append(msg.Question,
							dns.Question{Name: "second.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
					}, dns.RcodeFormatError),
					Entry("opcode UPDATE", func(msg *dns.Msg) {
						msg.Opcode = dns.OpcodeUpdate
					}, dns.RcodeNotImplemented),
					Entry("two answer records", func(msg *dns.Msg) {
						msg.Answer = records(2)
					}, dns.RcodeFormatError),
					Entry("two authority records", func(msg *dns.Msg) {
						msg.Ns = records(2)
					}, dns.RcodeFormatError),
					Entry("three additional records", func(msg *dns.Msg) {
						msg.Extra = records(3)
					}, dns.RcodeFormatError),
				)

				// The resolver chain refuses this one, on every listener, with a reply that is
				// formed like every other.
				It("should return what the DNS listener returns for a query without a question", func() {
					msg = util.NewMsgWithQuestion("refused.example.", A)
					msg.Question = nil
					rawDNSMessage, err := msg.Pack()
					Expect(err).Should(Succeed())

					viaDNS := requestServer(ctx, msg)
					Expect(viaDNS.Rcode).Should(Equal(dns.RcodeFormatError))

					resp, err = http.Post(queryURL,
						"application/dns-message", bytes.NewReader(rawDNSMessage))
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusOK))

					rawMsg, err := io.ReadAll(resp.Body)
					Expect(err).Should(Succeed())

					msg = new(dns.Msg)
					Expect(msg.Unpack(rawMsg)).Should(Succeed())
					Expect(msg.MsgHdr).Should(Equal(viaDNS.MsgHdr))
					Expect(msg.Question).Should(BeEmpty())
					Expect(msg.Answer).Should(BeEmpty())
				})
			})
			When("DOH post request has the QR flag", func() {
				It("should return 'Bad Request'", func() {
					msg = util.NewMsgWithQuestion("refused.example.", A)
					msg.Response = true
					rawDNSMessage, err := msg.Pack()
					Expect(err).Should(Succeed())

					resp, err = http.Post(queryURL,
						"application/dns-message", bytes.NewReader(rawDNSMessage))
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusBadRequest))
				})
			})
			When("POST payload exceeds 512 bytes", func() {
				It("should return 'Payload Too Large'", func() {
					largeMessage := []byte(strings.Repeat("t", 513))

					resp, err = http.Post(queryURL, "application/dns-message", bytes.NewReader(largeMessage))
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusRequestEntityTooLarge))
				})
			})
			When("Request has wrong type", func() {
				It("should return 'Unsupported Media Type'", func() {
					resp, err = http.Post(queryURL, "application/text", bytes.NewReader([]byte("a")))
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusUnsupportedMediaType))
				})
			})
			When("DNS error occurs", func() {
				It("should return 'ServFail'", func() {
					msg = util.NewMsgWithQuestion("error.", A)
					rawDNSMessage, err := msg.Pack()
					Expect(err).Should(Succeed())

					resp, err = http.Post(queryURL,
						"application/dns-message", bytes.NewReader(rawDNSMessage))
					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusOK))

					body, err := io.ReadAll(resp.Body)
					Expect(err).Should(Succeed())

					msg := new(dns.Msg)
					Expect(msg.Unpack(body)).Should(Succeed())
					Expect(msg.Rcode).Should(Equal(dns.RcodeServerFailure))
				})
			})
			When("Internal error occurs", func() {
				It("should return 'ServFail'", func() {
					// A server of its own, which panics without a resolver chain: the running
					// one is not written to while its listeners serve.
					broken := &Server{cfg: sut.cfg}

					msg = util.NewMsgWithQuestion("error.", A)
					rawDNSMessage, err := msg.Pack()
					Expect(err).Should(Succeed())

					post := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(rawDNSMessage))
					post.Header.Set(contentTypeHeader, dnsContentType)

					answer := httptest.NewRecorder()
					broken.dohPostRequestHandler(answer, post)

					Expect(answer).Should(HaveHTTPStatus(http.StatusOK))

					msg := new(dns.Msg)
					Expect(msg.Unpack(answer.Body.Bytes())).Should(Succeed())
					Expect(msg.Rcode).Should(Equal(dns.RcodeServerFailure))
				})
			})
		})
		Context("DOH request whose header counts more than its message has", func() {
			const headerLength = 12

			// send passes the octets of a DNS message to the DoH endpoint and returns the DNS response
			send := func(method string, rawDNSMessage []byte) *dns.Msg {
				GinkgoHelper()

				var (
					resp *http.Response
					err  error
				)

				if method == http.MethodGet {
					resp, err = http.Get(queryURL + "?dns=" + base64.RawURLEncoding.EncodeToString(rawDNSMessage))
				} else {
					resp, err = http.Post(queryURL, "application/dns-message", bytes.NewReader(rawDNSMessage))
				}

				Expect(err).Should(Succeed())
				DeferCleanup(resp.Body.Close)

				Expect(resp).Should(HaveHTTPStatus(http.StatusOK))

				rawMsg, err := io.ReadAll(resp.Body)
				Expect(err).Should(Succeed())

				msg := new(dns.Msg)
				Expect(msg.Unpack(rawMsg)).Should(Succeed())

				return msg
			}

			DescribeTable("should return what the DNS listener returns for two questions in the header and one in the message",
				func(method string) {
					one := util.NewMsgWithQuestion("first.example.", A)
					two := util.CopyMsg(one)
					two.Question = append(two.Question,
						dns.Question{Name: "second.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})

					complete, err := one.Pack()
					Expect(err).Should(Succeed())

					rawDNSMessage, err := two.Pack()
					Expect(err).Should(Succeed())

					// the header of the query for two names, and its first question
					rawDNSMessage = rawDNSMessage[:len(complete)]

					conn, err := (&net.Dialer{}).DialContext(ctx, "udp", GetHostPort("", dnsBasePort))
					Expect(err).Should(Succeed())
					DeferCleanup(conn.Close)

					Expect(conn.SetDeadline(time.Now().Add(2 * time.Second))).Should(Succeed())

					_, err = conn.Write(rawDNSMessage)
					Expect(err).Should(Succeed())

					out := make([]byte, 1024)

					n, err := conn.Read(out)
					Expect(err).Should(Succeed())

					viaDNS := new(dns.Msg)
					Expect(viaDNS.Unpack(out[:n])).Should(Succeed())
					Expect(viaDNS.Rcode).Should(Equal(dns.RcodeFormatError))

					msg := send(method, rawDNSMessage)
					Expect(msg.MsgHdr).Should(Equal(viaDNS.MsgHdr))
					Expect(msg.Question).Should(BeEmpty())
					Expect(msg.Answer).Should(BeEmpty())
					Expect(msg.Ns).Should(BeEmpty())
					Expect(msg.Extra).Should(BeEmpty())
				},
				Entry("over POST", http.MethodPost),
				Entry("over GET", http.MethodGet),
			)

			DescribeTable("should return 'FormErr' for a header that counts one question and no message after it",
				func(method string) {
					rawDNSMessage, err := util.NewMsgWithQuestion("first.example.", A).Pack()
					Expect(err).Should(Succeed())

					msg := send(method, rawDNSMessage[:headerLength])
					Expect(msg.Rcode).Should(Equal(dns.RcodeFormatError))
					Expect(msg.Question).Should(BeEmpty())
					Expect(msg.Answer).Should(BeEmpty())
				},
				Entry("over POST", http.MethodPost),
				Entry("over GET", http.MethodGet),
			)

			DescribeTable("should return 'Bad Request' for a header that counts one question and a message that ends inside it",
				func(method string) {
					rawDNSMessage, err := util.NewMsgWithQuestion("first.example.", A).Pack()
					Expect(err).Should(Succeed())

					// the header and the first octets of the name
					rawDNSMessage = rawDNSMessage[:headerLength+3]

					var resp *http.Response

					if method == http.MethodGet {
						resp, err = http.Get(queryURL + "?dns=" + base64.RawURLEncoding.EncodeToString(rawDNSMessage))
					} else {
						resp, err = http.Post(queryURL, "application/dns-message", bytes.NewReader(rawDNSMessage))
					}

					Expect(err).Should(Succeed())
					DeferCleanup(resp.Body.Close)

					Expect(resp).Should(HaveHTTPStatus(http.StatusBadRequest))
				},
				Entry("over POST", http.MethodPost),
				Entry("over GET", http.MethodGet),
			)
		})
	})

	Describe("PROXY protocol", func() {
		It("uses the PROXY source address for DoT requests", func() {
			srv := newProxyProtocolTestServer(ctx, func(ports *config.Ports) {
				ports.TLS = config.ListenConfig{"127.0.0.1:0"}
				ports.ProxyProtocol = config.ProxyProtocolListeners{config.ProxyProtocolTypeTls}
			})
			addr := srv.dnsServers[0].Listener.Addr().String()

			expectedIP := net.ParseIP("192.0.2.10")
			response := util.NewMsgWithQuestion("example.com.", A)
			response.SetReply(response)

			mockResolver := resolver.NewMockChainedResolver(GinkgoT())
			mockResolver.EXPECT().Resolve(mock.Anything, mock.MatchedBy(func(req *model.Request) bool {
				return expectedIP.Equal(req.ClientIP) && req.Protocol == model.RequestProtocolTLS
			})).Return(&model.Response{Res: response}, nil).Once()
			srv.queryResolver = mockResolver

			rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			Expect(err).Should(Succeed())
			DeferCleanup(rawConn.Close)

			_, err = rawConn.Write([]byte(proxyProtocolLine(expectedIP, net.ParseIP("127.0.0.1"))))
			Expect(err).Should(Succeed())

			tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
			Expect(tlsConn.HandshakeContext(ctx)).Should(Succeed())

			dnsConn := &dns.Conn{Conn: tlsConn}
			query := util.NewMsgWithQuestion("example.com.", A)
			Expect(dnsConn.WriteMsg(query)).Should(Succeed())

			msg, err := dnsConn.ReadMsg()
			Expect(err).Should(Succeed())
			Expect(msg.Rcode).Should(Equal(dns.RcodeSuccess))
		})

		It("uses the PROXY source address for HTTPS DoH requests", func() {
			srv := newProxyProtocolTestServer(ctx, func(ports *config.Ports) {
				ports.HTTPS = config.ListenConfig{"127.0.0.1:0"}
				ports.ProxyProtocol = config.ProxyProtocolListeners{config.ProxyProtocolTypeHttps}
			})
			addr := firstHTTPListenerAddr(srv)

			expectedIP := net.ParseIP("192.0.2.11")
			response := util.NewMsgWithQuestion("example.com.", A)
			response.SetReply(response)

			mockResolver := resolver.NewMockChainedResolver(GinkgoT())
			mockResolver.EXPECT().Resolve(mock.Anything, mock.MatchedBy(func(req *model.Request) bool {
				return expectedIP.Equal(req.ClientIP) && req.Protocol == model.RequestProtocolHTTPS
			})).Return(&model.Response{Res: response}, nil).Once()
			srv.queryResolver = mockResolver

			rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			Expect(err).Should(Succeed())
			DeferCleanup(rawConn.Close)

			_, err = rawConn.Write([]byte(proxyProtocolLine(expectedIP, net.ParseIP("127.0.0.1"))))
			Expect(err).Should(Succeed())

			tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
			Expect(tlsConn.HandshakeContext(ctx)).Should(Succeed())

			query := util.NewMsgWithQuestion("example.com.", A)
			rawQuery, err := query.Pack()
			Expect(err).Should(Succeed())

			req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/dns-query", bytes.NewReader(rawQuery))
			Expect(err).Should(Succeed())
			req.Header.Set(contentTypeHeader, dnsContentType)

			Expect(req.Write(tlsConn)).Should(Succeed())
			resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
			Expect(err).Should(Succeed())
			DeferCleanup(resp.Body.Close)
			Expect(resp).Should(HaveHTTPStatus(http.StatusOK))
		})

		It("uses the PROXY source address for DNS-over-TCP requests", func() {
			srv := newProxyProtocolTestServer(ctx, func(ports *config.Ports) {
				ports.DNS = config.ListenConfig{"127.0.0.1:0"}
				ports.ProxyProtocol = config.ProxyProtocolListeners{config.ProxyProtocolTypeDns}
			})

			var addr string
			for _, dnsSrv := range srv.dnsServers {
				if dnsSrv.Net == "tcp" {
					addr = dnsSrv.Listener.Addr().String()
				}
			}
			Expect(addr).ShouldNot(BeEmpty())

			expectedIP := net.ParseIP("192.0.2.12")
			response := util.NewMsgWithQuestion("example.com.", A)
			response.SetReply(response)

			mockResolver := resolver.NewMockChainedResolver(GinkgoT())
			mockResolver.EXPECT().Resolve(mock.Anything, mock.MatchedBy(func(req *model.Request) bool {
				return expectedIP.Equal(req.ClientIP) && req.Protocol == model.RequestProtocolTCP
			})).Return(&model.Response{Res: response}, nil).Once()
			srv.queryResolver = mockResolver

			rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			Expect(err).Should(Succeed())
			DeferCleanup(rawConn.Close)

			_, err = rawConn.Write([]byte(proxyProtocolLine(expectedIP, net.ParseIP("127.0.0.1"))))
			Expect(err).Should(Succeed())

			dnsConn := &dns.Conn{Conn: rawConn}
			query := util.NewMsgWithQuestion("example.com.", A)
			Expect(dnsConn.WriteMsg(query)).Should(Succeed())

			msg, err := dnsConn.ReadMsg()
			Expect(err).Should(Succeed())
			Expect(msg.Rcode).Should(Equal(dns.RcodeSuccess))
		})

		It("uses the PROXY source address for HTTP DoH requests", func() {
			srv := newProxyProtocolTestServer(ctx, func(ports *config.Ports) {
				ports.HTTP = config.ListenConfig{"127.0.0.1:0"}
				ports.ProxyProtocol = config.ProxyProtocolListeners{config.ProxyProtocolTypeHttp}
			})
			addr := firstHTTPListenerAddr(srv)

			expectedIP := net.ParseIP("192.0.2.13")
			response := util.NewMsgWithQuestion("example.com.", A)
			response.SetReply(response)

			mockResolver := resolver.NewMockChainedResolver(GinkgoT())
			mockResolver.EXPECT().Resolve(mock.Anything, mock.MatchedBy(func(req *model.Request) bool {
				return expectedIP.Equal(req.ClientIP) && req.Protocol == model.RequestProtocolHTTP
			})).Return(&model.Response{Res: response}, nil).Once()
			srv.queryResolver = mockResolver

			rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			Expect(err).Should(Succeed())
			DeferCleanup(rawConn.Close)

			_, err = rawConn.Write([]byte(proxyProtocolLine(expectedIP, net.ParseIP("127.0.0.1"))))
			Expect(err).Should(Succeed())

			query := util.NewMsgWithQuestion("example.com.", A)
			rawQuery, err := query.Pack()
			Expect(err).Should(Succeed())

			req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/dns-query", bytes.NewReader(rawQuery))
			Expect(err).Should(Succeed())
			req.Header.Set(contentTypeHeader, dnsContentType)

			Expect(req.Write(rawConn)).Should(Succeed())
			resp, err := http.ReadResponse(bufio.NewReader(rawConn), req)
			Expect(err).Should(Succeed())
			DeferCleanup(resp.Body.Close)
			Expect(resp).Should(HaveHTTPStatus(http.StatusOK))
		})

		It("keeps HTTPS working without PROXY protocol enabled", func() {
			client := &http.Client{Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			}}

			resp, err := client.Get(fmt.Sprintf("https://%s/docs/config.schema.json", GetHostPort("localhost", httpsBasePort)))
			Expect(err).Should(Succeed())
			DeferCleanup(resp.Body.Close)
			Expect(resp).Should(HaveHTTPStatus(http.StatusOK))
		})
	})

	Describe("Server create", func() {
		var (
			cfg  config.Config
			cErr error
		)
		BeforeEach(func() {
			cfg = config.Config{}
			cErr = defaults.Set(&cfg)

			Expect(cErr).Should(Succeed())

			cfg.Upstreams.Groups = map[string][]config.Upstream{
				"default": {config.Upstream{Net: config.NetProtocolTcpUdp, Host: "1.1.1.1", Port: 53}},
			}

			cfg.Redis.Address = "test-fail"
		})
		When("Server is created", func() {
			It("is created without redis connection", func() {
				_, err = NewServer(ctx, &cfg)

				Expect(err).Should(Succeed())
			})
			It("can't be created if redis server is unavailable", func() {
				cfg.Redis.Required = true

				_, err = NewServer(ctx, &cfg)

				Expect(err).Should(HaveOccurred())
			})
		})

		When("EDNS options to pass on are configured", func() {
			It("names them in the configuration that it logs", func() {
				cfg.EDNS.ForwardOptions = []uint16{20292, 65001}

				captured := installLogHook()
				DeferCleanup(captured.uninstall)

				_, err = NewServer(ctx, &cfg)
				Expect(err).Should(Succeed())

				Expect(captured.messages()).Should(ContainElement(ContainSubstring("forward options = [20292 65001]")))
			})
		})

		When("HTTP/3 is enabled with HTTPS addresses", func() {
			It("creates an http3Server and one packet conn per HTTPS address", func() {
				// Clear the default DNS port so Stop has no never-started
				// dns.Server to shut down.
				cfg.Ports.DNS = config.ListenConfig{}
				cfg.Ports.HTTPS = config.ListenConfig{"127.0.0.1:0", "127.0.0.1:0"}
				cfg.HTTP3.Enable = true

				srv, err := NewServer(ctx, &cfg)

				Expect(err).Should(Succeed())
				DeferCleanup(func() { _ = srv.Stop(ctx) })

				Expect(srv.http3Server).ShouldNot(BeNil())
				Expect(srv.http3PacketConns).To(HaveLen(2))
			})

			It("does not leak spurious errors when Stop closes after Serve has started", func() {
				cfg.Ports.DNS = config.ListenConfig{GetHostPort("127.0.0.1", dnsBasePort2)}
				cfg.Ports.HTTPS = config.ListenConfig{"127.0.0.1:0"}
				cfg.HTTP3.Enable = true

				srv, err := NewServer(ctx, &cfg)
				Expect(err).Should(Succeed())

				errCh := make(chan error, 10)
				go srv.Start(ctx, errCh)

				// Let the http3 Serve goroutine enter its Accept loop.
				Consistently(errCh, "200ms").ShouldNot(Receive())

				Expect(srv.Stop(ctx)).Should(Succeed())

				// Stop must close the http3 server before its UDP packet
				// conns; reverse order makes Serve return a non-sentinel
				// error that would land here.
				Consistently(errCh, "200ms").ShouldNot(Receive())
			})
		})

		When("HTTP/3 is enabled but no HTTPS address is configured", func() {
			It("logs a warning and leaves http3Server nil", func() {
				cfg.HTTP3.Enable = true

				logHook := installLogHook()
				DeferCleanup(logHook.uninstall)

				srv, err := NewServer(ctx, &cfg)

				Expect(err).Should(Succeed())
				Expect(srv.http3Server).Should(BeNil())
				Expect(srv.http3PacketConns).To(BeEmpty())

				Expect(logHook.messages()).Should(ContainElement(
					ContainSubstring("http3.enable is true but ports.https is empty")))
			})
		})

		When("HTTP/3 is enabled together with proxyProtocol on https", func() {
			It("disables HTTP/3 and logs a warning", func() {
				// Clear the default DNS port so Stop has no never-started
				// dns.Server to shut down.
				cfg.Ports.DNS = config.ListenConfig{}
				cfg.Ports.HTTPS = config.ListenConfig{"127.0.0.1:0"}
				cfg.HTTP3.Enable = true
				cfg.Ports.ProxyProtocol = config.ProxyProtocolListeners{config.ProxyProtocolTypeHttps}

				logHook := installLogHook()
				DeferCleanup(logHook.uninstall)

				srv, err := NewServer(ctx, &cfg)

				Expect(err).Should(Succeed())
				DeferCleanup(func() { _ = srv.Stop(ctx) })

				Expect(srv.http3Server).Should(BeNil())
				Expect(srv.http3PacketConns).To(BeEmpty())

				Expect(logHook.messages()).Should(ContainElement(
					ContainSubstring("ports.proxyProtocol includes 'https'")))
			})
		})

		When("HTTP/3 is disabled", func() {
			It("opens no UDP listeners even with HTTPS configured", func() {
				cfg.Ports.HTTPS = config.ListenConfig{"127.0.0.1:0"}

				srv, err := NewServer(ctx, &cfg)

				Expect(err).Should(Succeed())
				Expect(srv.http3Server).Should(BeNil())
				Expect(srv.http3PacketConns).To(BeEmpty())
			})
		})
	})

	Describe("Server start", Label("XX"), func() {
		When("Server start is called", func() {
			var (
				server  *Server
				errChan chan error
			)
			BeforeEach(func() {
				// create server
				server, err = NewServer(ctx, &config.Config{
					Upstreams: config.Upstreams{
						Groups: map[string][]config.Upstream{
							"default": {config.Upstream{Net: config.NetProtocolTcpUdp, Host: "4.4.4.4", Port: 53}},
						},
					},
					CustomDNS: config.CustomDNS{
						Mapping: config.CustomDNSMapping{
							"custom.lan": {&dns.A{A: net.ParseIP("192.168.178.55")}},
							"lan.home":   {&dns.A{A: net.ParseIP("192.168.178.56")}},
						},
					},
					Blocking: config.Blocking{BlockType: "zeroIp"},
					Ports: config.Ports{
						DNS:     config.ListenConfig{GetHostPort("127.0.0.1", dnsBasePort2)},
						DOHPath: "/dns-query",
					},
				})

				Expect(err).Should(Succeed())

				errChan = make(chan error, 10)
				// start server
				go server.Start(ctx, errChan)

				DeferCleanup(server.Stop)
			})
			It("start was called 2 times, start should fail", func() {
				Consistently(errChan, "1s").ShouldNot(Receive())

				// start again -> should fail
				server.Start(ctx, errChan)

				Eventually(errChan).Should(Receive())
			})
		})
	})
	Describe("Server stop", func() {
		When("Stop is called", func() {
			var (
				server  *Server
				errChan chan error
			)
			BeforeEach(func() {
				// create server
				server, err = NewServer(ctx, &config.Config{
					Upstreams: config.Upstreams{
						Groups: map[string][]config.Upstream{
							"default": {config.Upstream{Net: config.NetProtocolTcpUdp, Host: "4.4.4.4", Port: 53}},
						},
					},
					CustomDNS: config.CustomDNS{
						Mapping: config.CustomDNSMapping{
							"custom.lan": {&dns.A{A: net.ParseIP("192.168.178.55")}},
							"lan.home":   {&dns.A{A: net.ParseIP("192.168.178.56")}},
						},
					},
					Blocking: config.Blocking{BlockType: "zeroIp"},
					Ports: config.Ports{
						DNS:     config.ListenConfig{GetHostPort("127.0.0.1", dnsBasePort2)},
						DOHPath: "/dns-query",
					},
				})

				Expect(err).Should(Succeed())

				errChan = make(chan error, 10)
			})
			It("stop was called 2 times, start should fail", func() {
				// start server
				go server.Start(ctx, errChan)

				// Wait for server to start successfully (no errors)
				Consistently(errChan, "200ms").ShouldNot(Receive())

				err = server.Stop(ctx)

				// stop server, should be ok
				Expect(err).Should(Succeed())

				// stop again, should raise error
				err = server.Stop(ctx)

				Expect(err).Should(HaveOccurred())
			})
		})
	})

	Describe("resolve client IP", func() {
		Context("UDP address", func() {
			It("should correct resolve client IP", func() {
				ip := clientIPFromAddr(&net.UDPAddr{IP: net.ParseIP("192.168.178.88")})
				Expect(ip).Should(Equal(net.ParseIP("192.168.178.88")))
			})
		})
		Context("TCP address", func() {
			It("should correct resolve client IP", func() {
				ip := clientIPFromAddr(&net.TCPAddr{IP: net.ParseIP("192.168.178.88")})
				Expect(ip).Should(Equal(net.ParseIP("192.168.178.88")))
			})
		})
		Context("unknown address type", func() {
			It("should return nil IP", func() {
				ip := clientIPFromAddr(&net.UnixAddr{Name: "/tmp/test.sock", Net: "unix"})
				Expect(ip).Should(BeNil())
			})
		})
	})

	Describe("requestProtocolFromNetwork", func() {
		It("should map udp to UDP", func() {
			Expect(requestProtocolFromNetwork("udp")).Should(Equal(model.RequestProtocolUDP))
		})
		It("should map tcp to TCP", func() {
			Expect(requestProtocolFromNetwork("tcp")).Should(Equal(model.RequestProtocolTCP))
		})
		It("should map tcp-tls to TLS", func() {
			Expect(requestProtocolFromNetwork("tcp-tls")).Should(Equal(model.RequestProtocolTLS))
		})
		It("should fall back to UDP for unknown networks", func() {
			Expect(requestProtocolFromNetwork("unknown")).Should(Equal(model.RequestProtocolUDP))
		})
	})

	Describe("httpProtocol", func() {
		It("should detect HTTP/3 before TLS", func() {
			req := &http.Request{ProtoMajor: 3, TLS: &tls.ConnectionState{}}
			Expect(httpProtocol(req)).Should(Equal(model.RequestProtocolHTTP3))
		})
		It("should detect HTTPS when the request carries TLS", func() {
			req := &http.Request{ProtoMajor: 2, TLS: &tls.ConnectionState{}}
			Expect(httpProtocol(req)).Should(Equal(model.RequestProtocolHTTPS))
		})
		It("should report HTTP for plaintext requests", func() {
			req := &http.Request{ProtoMajor: 1, ProtoMinor: 1}
			Expect(httpProtocol(req)).Should(Equal(model.RequestProtocolHTTP))
		})
	})

	Describe("getMaxResponseSize", func() {
		Context("TCP protocol", func() {
			It("should return maximum DNS message size", func() {
				msg := new(dns.Msg)
				msg.SetQuestion("example.com.", dns.TypeA)

				req := &model.Request{
					Protocol: model.RequestProtocolTCP,
					Req:      msg,
				}

				size := getMaxResponseSize(req)
				Expect(size).Should(Equal(dns.MaxMsgSize)) // 65535 bytes
			})

			It("should ignore EDNS UDP size for TCP", func() {
				msg := new(dns.Msg)
				msg.SetQuestion("example.com.", dns.TypeA)
				msg.SetEdns0(1232, false) // Set EDNS UDP size

				req := &model.Request{
					Protocol: model.RequestProtocolTCP,
					Req:      msg,
				}

				size := getMaxResponseSize(req)
				Expect(size).Should(Equal(dns.MaxMsgSize)) // Should still return 65535, not 1232
			})
		})

		Context("TLS and DoH protocols", func() {
			DescribeTable("should return maximum DNS message size and ignore the EDNS UDP size",
				func(protocol model.RequestProtocol) {
					msg := new(dns.Msg)
					msg.SetQuestion("example.com.", dns.TypeA)
					msg.SetEdns0(1232, false) // Set EDNS UDP size

					req := &model.Request{
						Protocol: protocol,
						Req:      msg,
					}

					Expect(getMaxResponseSize(req)).Should(Equal(dns.MaxMsgSize))
				},
				Entry("TLS", model.RequestProtocolTLS),
				Entry("HTTP", model.RequestProtocolHTTP),
				Entry("HTTPS", model.RequestProtocolHTTPS),
				Entry("HTTP3", model.RequestProtocolHTTP3),
				Entry("API", model.RequestProtocolAPI),
			)
		})

		Context("UDP protocol with EDNS", func() {
			It("should return EDNS UDP size", func() {
				msg := new(dns.Msg)
				msg.SetQuestion("example.com.", dns.TypeA)
				msg.SetEdns0(1232, false)

				req := &model.Request{
					Protocol: model.RequestProtocolUDP,
					Req:      msg,
				}

				size := getMaxResponseSize(req)
				Expect(size).Should(Equal(1232))
			})

			It("should handle different EDNS buffer sizes", func() {
				msg := new(dns.Msg)
				msg.SetQuestion("example.com.", dns.TypeA)
				msg.SetEdns0(4096, false)

				req := &model.Request{
					Protocol: model.RequestProtocolUDP,
					Req:      msg,
				}

				size := getMaxResponseSize(req)
				Expect(size).Should(Equal(4096))
			})
		})

		Context("UDP protocol with an EDNS buffer size below 512", func() {
			It("should return minimum DNS message size", func() {
				msg := new(dns.Msg)
				msg.SetQuestion("example.com.", dns.TypeA)
				msg.SetEdns0(100, false)

				req := &model.Request{
					Protocol: model.RequestProtocolUDP,
					Req:      msg,
				}

				size := getMaxResponseSize(req)
				Expect(size).Should(Equal(dns.MinMsgSize)) // RFC 6891 section 6.2.3
			})
		})

		Context("UDP protocol without EDNS", func() {
			It("should return minimum DNS message size", func() {
				msg := new(dns.Msg)
				msg.SetQuestion("example.com.", dns.TypeA)

				req := &model.Request{
					Protocol: model.RequestProtocolUDP,
					Req:      msg,
				}

				size := getMaxResponseSize(req)
				Expect(size).Should(Equal(dns.MinMsgSize)) // 512 bytes
			})
		})
	})

	Describe("extractClientIDFromHost", func() {
		It("should extract client ID from hostname with id- prefix", func() {
			clientID := extractClientIDFromHost("id-client123.example.com")
			Expect(clientID).Should(Equal("client123"))
		})
		It("should return empty string if hostname does not start with id-", func() {
			clientID := extractClientIDFromHost("client123.example.com")
			Expect(clientID).Should(Equal(""))
		})
		It("should return empty string if hostname has id- prefix but no dot", func() {
			clientID := extractClientIDFromHost("id-client123")
			Expect(clientID).Should(Equal(""))
		})
		It("should return empty string for empty hostname", func() {
			clientID := extractClientIDFromHost("")
			Expect(clientID).Should(Equal(""))
		})
	})

	Describe("newRequest", func() {
		It("logs the request at trace level with what identifies it", func() {
			logger, entries := test.NewNullLogger()
			logger.SetLevel(logrus.TraceLevel)

			ctx, _ = NewCtx(ctx, logrus.NewEntry(logger))

			msg := util.NewMsgWithQuestion("example.com.", A)
			msg.Id = 4711
			clientIP := net.ParseIP("192.168.178.1")

			_, _ = newRequest(ctx, clientIP, "client123", model.RequestProtocolUDP, msg)

			Expect(entries.AllEntries()).Should(HaveLen(1))
			Expect(entries.LastEntry().Message).Should(Equal("new incoming request"))
			Expect(entries.LastEntry().Data).Should(SatisfyAll(
				HaveKey("req_id"),
				HaveKeyWithValue("question", util.QuestionToString(msg.Question)),
				HaveKeyWithValue("client_ip", clientIP),
				HaveKeyWithValue("client_request_id", msg.Id),
				HaveKeyWithValue("client_id", "client123"),
				HaveKeyWithValue("protocol", model.RequestProtocolUDP),
			))
		})
	})

	Describe("Query", func() {
		It("should resolve a query", func() {
			resp, err := sut.Query(ctx, "host.example.com", net.ParseIP("192.168.178.1"), "google.de.", dns.Type(dns.TypeA))
			Expect(err).Should(Succeed())
			Expect(resp).ShouldNot(BeNil())
			Expect(resp.Res.Answer).Should(BeDNSRecord("google.de.", A, "123.124.122.122"))
		})

		It("should resolve a query with client ID in host", func() {
			resp, err := sut.Query(ctx, "id-myclient.example.com", net.ParseIP("192.168.178.1"), "google.de.", dns.Type(dns.TypeA))
			Expect(err).Should(Succeed())
			Expect(resp).ShouldNot(BeNil())
		})
	})

	Describe("API query transport", func() {
		expectAPIProtocol := func(srv *Server) {
			response := util.NewMsgWithQuestion("example.com.", A)
			response.SetReply(response)

			mockResolver := resolver.NewMockChainedResolver(GinkgoT())
			mockResolver.EXPECT().Resolve(mock.Anything, mock.MatchedBy(func(req *model.Request) bool {
				return req.Protocol == model.RequestProtocolAPI
			})).Return(&model.Response{Res: response}, nil).Once()
			srv.queryResolver = mockResolver
		}

		When("served directly through Server.Query", func() {
			It("reaches the resolver chain with the api protocol", func() {
				srv := newProxyProtocolTestServer(ctx, func(ports *config.Ports) {})
				expectAPIProtocol(srv)

				resp, err := srv.Query(ctx, "host.example.com", net.ParseIP("192.168.178.1"), "example.com.", dns.Type(dns.TypeA))
				Expect(err).Should(Succeed())
				Expect(resp).ShouldNot(BeNil())
			})
		})

		When("logging to CSV", func() {
			It("writes the api transport to the query log", func() {
				tmpDir := NewTmpFolder("api-csv")

				upstream := resolver.NewMockUDPUpstreamServer().WithAnswerFn(func(request *dns.Msg) *dns.Msg {
					response := new(dns.Msg)
					response.SetReply(request)

					return response
				}).Start()

				cfg := config.Config{}
				Expect(defaults.Set(&cfg)).Should(Succeed())
				cfg.Upstreams.Groups = map[string][]config.Upstream{"default": {upstream}}
				cfg.Ports.DNS = config.ListenConfig{}
				cfg.Ports.HTTP = config.ListenConfig{"127.0.0.1:0"}
				cfg.Ports.HTTPS = config.ListenConfig{}
				cfg.Ports.TLS = config.ListenConfig{}
				cfg.Ports.DOHPath = "/dns-query"
				cfg.QueryLog.Type = config.QueryLogTypeCsv
				cfg.QueryLog.Target = config.Secret(tmpDir.Path)

				srv, err := NewServer(ctx, &cfg)
				Expect(err).Should(Succeed())
				DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })

				errChan := make(chan error, 10)
				go srv.Start(ctx, errChan)
				Consistently(errChan, "200ms").ShouldNot(Receive())

				_, err = srv.Query(ctx, "host.example.com", net.ParseIP("192.168.178.1"), "example.com.", dns.Type(dns.TypeA))
				Expect(err).Should(Succeed())

				Eventually(func(g Gomega) {
					files, err := os.ReadDir(tmpDir.Path)
					g.Expect(err).Should(Succeed())
					g.Expect(files).Should(HaveLen(1))

					data, err := os.ReadFile(filepath.Join(tmpDir.Path, files[0].Name()))
					g.Expect(err).Should(Succeed())

					reader := csv.NewReader(bytes.NewReader(data))
					reader.Comma = '\t'
					rows, err := reader.ReadAll()
					g.Expect(err).Should(Succeed())
					g.Expect(rows).Should(HaveLen(1))
					g.Expect(rows[0]).Should(HaveLen(12))
					g.Expect(rows[0][5]).Should(Equal("example.com."))
					g.Expect(rows[0][11]).Should(Equal("api"))
				}, "5s", "100ms").Should(Succeed())
			})
		})
	})

	Describe("resolve with empty question", func() {
		It("should return format error for message without questions", func() {
			msg := new(dns.Msg)
			msg.Id = dns.Id()
			// No questions set

			ctx, req := newRequest(ctx, net.ParseIP("192.168.178.1"), "", model.RequestProtocolTCP, msg)
			resp, err := sut.resolve(ctx, req)
			Expect(err).Should(Succeed())
			Expect(resp.Res.Rcode).Should(Equal(dns.RcodeFormatError))
		})
	})

	Describe("client response normalization", func() {
		// The resolver chain mutates request.Req in place: ECS, DNSSEC, and the upstream EDNS0
		// buffer floor may add or enlarge an OPT record the client never sent, and the DNSSEC
		// resolver overwrites the DO bit. The response sent back must be normalized against what
		// the client itself asked for.
		var chainResponse *dns.Msg

		newServerWithChain := func(chain func(req *model.Request) *dns.Msg) *Server {
			m := resolver.NewMockChainedResolver(GinkgoT())
			m.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
				func(_ context.Context, req *model.Request) (*model.Response, error) {
					return &model.Response{Res: chain(req), RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
				})

			return &Server{
				queryResolver: m,
				cfg: &config.Config{Upstreams: config.Upstreams{
					Timeout: config.Duration(time.Second),
				}},
			}
		}

		// chainAddingEdns0 simulates a chain member adding EDNS0 to the request (like DNSSEC/ECS)
		// and an upstream echoing it in the response.
		chainAddingEdns0 := func(req *model.Request) *dns.Msg {
			req.Req.SetEdns0(4096, true)

			chainResponse.SetReply(req.Req)
			chainResponse.SetEdns0(4096, false)

			return chainResponse
		}

		// chainValidatingDNSSEC simulates the DNSSEC resolver: it sets the DO bit on the request
		// whatever the client asked for (a validating resolver must, per RFC 4035 section 3.2.1),
		// the upstream answers with the signatures, and validation sets the AD flag.
		chainValidatingDNSSEC := func(req *model.Request) *dns.Msg {
			req.Req.SetEdns0(4096, true)

			chainResponse.SetReply(req.Req)
			chainResponse.SetEdns0(4096, true)
			chainResponse.AuthenticatedData = true

			return chainResponse
		}

		// rr parses a record from its zone file presentation, failing the spec if it is invalid.
		rr := func(s string) dns.RR {
			record, err := dns.NewRR(s)
			Expect(err).Should(Succeed())

			return record
		}

		// rrsig returns a signature over the given record type, sized like a real ECDSA P-256
		// signature so the specs exercise realistic message sizes.
		rrsig := func(name, covered string) dns.RR {
			return rr(name + " 300 IN RRSIG " + covered +
				" 13 2 300 20260806185109 20260716185109 12345 example.com. " +
				"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk=")
		}

		// answerTypes returns the RR types of the response's answer section.
		answerTypes := func(res *dns.Msg) []uint16 {
			result := make([]uint16, 0, len(res.Answer))
			for _, record := range res.Answer {
				result = append(result, record.Header().Rrtype)
			}

			return result
		}

		BeforeEach(func() {
			var err error

			chainResponse, err = util.NewMsgWithAnswer("example.com.", 123, A, "1.2.3.4")
			Expect(err).Should(Succeed())
		})

		When("the client did not use EDNS0", func() {
			It("strips the OPT record added by the resolver chain from the response", func() {
				s := newServerWithChain(chainAddingEdns0)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", A))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.IsEdns0()).Should(BeNil())
			})

			It("truncates the response to the client's 512 byte limit, not the chain's buffer size", func() {
				for i := range 40 {
					rr, err := dns.NewRR(fmt.Sprintf("example.com. 123 IN A 1.2.3.%d", i))
					Expect(err).Should(Succeed())
					chainResponse.Answer = append(chainResponse.Answer, rr)
				}

				s := newServerWithChain(chainAddingEdns0)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", A))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.Len()).Should(BeNumerically("<=", dns.MinMsgSize))
				Expect(resp.Res.Truncated).Should(BeTrue())
			})
		})

		When("the client used EDNS0", func() {
			It("keeps the OPT record in the response", func() {
				s := newServerWithChain(chainAddingEdns0)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(1232, false)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.IsEdns0()).ShouldNot(BeNil())
			})
		})

		When("the client used EDNS0 and the response has no OPT record", func() {
			// RFC 6891 section 6.1.1: cache hits are served without the OPT record, and a client
			// reads its absence as a server without EDNS0 support.
			It("adds an OPT record mirroring the DO bit", func() {
				s := newServerWithChain(func(req *model.Request) *dns.Msg {
					return chainResponse.SetReply(req.Req)
				})

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(1232, true)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.IsEdns0()).ShouldNot(BeNil())
				Expect(resp.Res.IsEdns0().Do()).Should(BeTrue())
				Expect(resp.Res.IsEdns0().UDPSize()).Should(BeNumerically(">", 0))
			})

			It("adds an OPT record with the DO bit clear when the client cleared it", func() {
				s := newServerWithChain(func(req *model.Request) *dns.Msg {
					return chainResponse.SetReply(req.Req)
				})

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(1232, false)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.IsEdns0()).ShouldNot(BeNil())
				Expect(resp.Res.IsEdns0().Do()).Should(BeFalse())
				Expect(resp.Res.IsEdns0().UDPSize()).Should(BeNumerically(">", 0))
			})
		})

		When("the response carries an OPT record blocky added itself", func() {
			// util.SetEdns0Option, which the EDE resolver uses on cache hits and blocked answers,
			// leaves the class field zero. RFC 6891 section 6.2.4 makes a peer read that as 512.
			It("advertises a usable buffer size instead of zero", func() {
				s := newServerWithChain(func(req *model.Request) *dns.Msg {
					res := chainResponse.SetReply(req.Req)
					util.SetEdns0Option(res, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeCachedError})

					return res
				})

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(1232, true)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.IsEdns0()).ShouldNot(BeNil())
				Expect(resp.Res.IsEdns0().Do()).Should(BeTrue())
				Expect(resp.Res.IsEdns0().UDPSize()).Should(BeNumerically(">", 0))
			})
		})

		When("the client sent a DNS Cookie", func() {
			// Blocky doesn't implement DNS Cookies (RFC 7873): it can neither produce a Server
			// Cookie of its own nor validate one a client returns. An upstream's cookie must
			// therefore not reach the client, and the client's cookie must not reach an upstream.
			const (
				clientCookie = "0102030405060708"
				serverCookie = "1112131415161718"
			)

			var upstreamRequest *dns.Msg

			// chainWithUpstreamCookie records the request as the chain saw it and answers like a
			// cookie-supporting upstream.
			chainWithUpstreamCookie := func(req *model.Request) *dns.Msg {
				upstreamRequest = util.CopyMsg(req.Req)

				res := chainResponse.SetReply(req.Req)
				res.SetEdns0(4096, false)
				util.SetEdns0Option(res, &dns.EDNS0_COOKIE{
					Code: dns.EDNS0COOKIE, Cookie: clientCookie + serverCookie,
				})

				return res
			}

			resolveWithCookie := func(udpSize uint16, do bool) *model.Response {
				s := newServerWithChain(chainWithUpstreamCookie)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(udpSize, do)
				util.SetEdns0Option(clientMsg, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: clientCookie})

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())

				return resp
			}

			BeforeEach(func() {
				upstreamRequest = nil
			})

			It("removes the upstream's COOKIE option from the response", func() {
				resp := resolveWithCookie(1232, false)

				Expect(resp.Res).ShouldNot(HaveEdnsOption(dns.EDNS0COOKIE))
				Expect(resp.Res.IsEdns0()).ShouldNot(BeNil())
			})

			It("does not forward the client's COOKIE option upstream", func() {
				resolveWithCookie(1232, false)

				Expect(upstreamRequest).ShouldNot(BeNil())
				Expect(upstreamRequest).ShouldNot(HaveEdnsOption(dns.EDNS0COOKIE))
			})

			It("keeps the OPT record sent upstream when the cookie was the only option", func() {
				resolveWithCookie(1232, true)

				Expect(upstreamRequest).ShouldNot(BeNil())
				Expect(upstreamRequest.IsEdns0()).ShouldNot(BeNil())
				Expect(upstreamRequest.IsEdns0().Do()).Should(BeTrue())
				Expect(upstreamRequest.IsEdns0().UDPSize()).Should(BeNumerically("==", 1232))
			})
		})

		When("the client and the upstream sent EDNS options", func() {
			// An OPT record is between two hosts (RFC 6891 section 6.1.1). Of the client's options
			// those reach an upstream that their RFC sends on: DAU, DHU and N3U (RFC 6975) and, in
			// a DNSKEY query, the key tag (RFC 8145). Of an upstream's, extended DNS errors (RFC
			// 8914) reach the client. What else passes is what edns.forwardOptions names. The
			// client subnet (8) is left to the ecs settings, and the reply has the server's own.
			var upstreamRequest *dns.Msg

			// options returns an option of every code of the IANA registry that is assigned, and
			// of some that are not
			options := func() []dns.EDNS0 {
				var all []dns.EDNS0

				for code := uint16(1); code <= 27; code++ {
					if code == dns.EDNS0SUBNET {
						all = append(all, &dns.EDNS0_SUBNET{
							Code: code, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.0").To4(),
						})

						continue
					}

					all = append(all, &dns.EDNS0_LOCAL{Code: code, Data: []byte{1}})
				}

				for _, code := range []uint16{20292, 26946, dns.EDNS0LOCALSTART} {
					all = append(all, &dns.EDNS0_LOCAL{Code: code, Data: []byte{1}})
				}

				return all
			}

			codesOf := func(msg *dns.Msg) []uint16 {
				options := msg.IsEdns0().Option
				codes := make([]uint16, 0, len(options))

				for _, option := range options {
					codes = append(codes, option.Option())
				}

				return codes
			}

			chainWithUpstreamOptions := func(req *model.Request) *dns.Msg {
				upstreamRequest = util.CopyMsg(req.Req)

				res := chainResponse.SetReply(req.Req)
				res.SetEdns0(4096, false)
				res.IsEdns0().Option = options()

				return res
			}

			resolveWithOptions := func(s *Server, qType dns.Type) *dns.Msg {
				clientMsg := util.NewMsgWithQuestion("example.com.", qType)
				clientMsg.SetEdns0(1232, false)
				clientMsg.IsEdns0().Option = options()

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolTCP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())

				return resp.Res
			}

			It("sends on those of the client's and passes on those of the upstream's that their RFC lets through", func() {
				reply := resolveWithOptions(newServerWithChain(chainWithUpstreamOptions), A)

				Expect(codesOf(upstreamRequest)).Should(Equal([]uint16{
					dns.EDNS0DAU, dns.EDNS0DHU, dns.EDNS0N3U, dns.EDNS0SUBNET,
				}))
				Expect(codesOf(reply)).Should(Equal([]uint16{dns.EDNS0EDE, dns.EDNS0SUBNET}))
			})

			It("sends the key tag of a DNSKEY query on", func() {
				resolveWithOptions(newServerWithChain(chainWithUpstreamOptions), dns.Type(dns.TypeDNSKEY))

				Expect(codesOf(upstreamRequest)).Should(Equal([]uint16{
					dns.EDNS0DAU, dns.EDNS0DHU, dns.EDNS0N3U, dns.EDNS0SUBNET, util.Edns0KeyTag,
				}))
			})

			It("passes the options that edns.forwardOptions names in both directions", func() {
				s := newServerWithChain(chainWithUpstreamOptions)
				s.cfg.EDNS.ForwardOptions = []uint16{dns.EDNS0LOCALSTART, 20292}

				reply := resolveWithOptions(s, A)

				Expect(codesOf(upstreamRequest)).Should(Equal([]uint16{
					dns.EDNS0DAU, dns.EDNS0DHU, dns.EDNS0N3U, dns.EDNS0SUBNET, 20292, dns.EDNS0LOCALSTART,
				}))
				Expect(codesOf(reply)).Should(Equal([]uint16{dns.EDNS0EDE, 20292, dns.EDNS0LOCALSTART, dns.EDNS0SUBNET}))
			})

			// RFC 6891 section 6.1.1: an OPT record is not forwarded, so no field of the upstream's
			// record goes on: its payload size, its version, its flags, a second record
			Context("when the upstream's response has two OPT records of its own", func() {
				chainWithTwoRecords := func(req *model.Request) *dns.Msg {
					res := chainWithUpstreamOptions(req)
					res.IsEdns0().SetUDPSize(1232)
					res.IsEdns0().Hdr.Ttl = 0x0101_8040 // an extended RCODE, version 1, DO and a flag without a name
					res.Extra = append(res.Extra, dns.Copy(res.IsEdns0()))

					return res
				}

				It("gives the response the one OPT record of the server", func() {
					reply := resolveWithOptions(newServerWithChain(chainWithTwoRecords), A)

					Expect(reply.Extra).Should(HaveLen(1))
					Expect(reply.IsEdns0().UDPSize()).Should(BeNumerically("==", dns.DefaultMsgSize))
					Expect(reply.IsEdns0().Hdr.Ttl).Should(BeZero())
					Expect(codesOf(reply)).Should(Equal([]uint16{dns.EDNS0EDE, dns.EDNS0SUBNET}))
				})

				It("gives the response none for a client that did not use EDNS0", func() {
					_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolTCP,
						util.NewMsgWithQuestion("example.com.", A))

					resp, err := newServerWithChain(chainWithTwoRecords).resolve(ctx, req)
					Expect(err).Should(Succeed())
					Expect(resp.Res.Extra).Should(BeEmpty())
				})
			})
		})

		When("the response is longer than the client takes", func() {
			// RFC 8914 section 3: "servers SHOULD truncate messages by dropping EDE options before
			// dropping other data from packets. Implementations SHOULD set the truncation bit when
			// dropping EDE options." The OPT record itself stays (RFC 6891 section 7).
			const named = dns.EDNS0LOCALSTART

			extendedError := func(octets int) *dns.EDNS0_EDE {
				return &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNetworkError, ExtraText: strings.Repeat("e", octets)}
			}

			// chainWith returns a chain whose reply, a new message each time, has rcode and the given options
			chainWith := func(rcode int, options ...dns.EDNS0) func(*model.Request) *dns.Msg {
				return func(req *model.Request) *dns.Msg {
					res := util.CopyMsg(chainResponse).SetRcode(req.Req, rcode)
					res.SetEdns0(4096, false)
					res.IsEdns0().Option = append([]dns.EDNS0{}, options...)

					return res
				}
			}

			// resolveOver returns the reply to a query with an OPT record of size and options that
			// came over protocol, and its length on the wire
			resolveOver := func(
				s *Server, protocol model.RequestProtocol, size uint16, options ...dns.EDNS0,
			) (*dns.Msg, int) {
				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(size, false)
				clientMsg.IsEdns0().Option = options

				_, req := newRequest(ctx, net.ParseIP("192.0.2.1"), "", protocol, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())

				packed, err := resp.Res.Pack()
				Expect(err).Should(Succeed())

				return resp.Res, len(packed)
			}

			DescribeTable("has its extended errors over UDP only if it is no longer with them, and the TC bit without them",
				func(size uint16, most, fits int) {
					failure := func(octets int) *Server {
						chainResponse.Answer = nil

						return newServerWithChain(chainWith(dns.RcodeServerFailure, extendedError(octets)))
					}

					reply, length := resolveOver(failure(fits), model.RequestProtocolUDP, size)
					Expect(length).Should(Equal(most))
					Expect(util.GetEdns0Option[*dns.EDNS0_EDE](reply)).Should(Equal(extendedError(fits)))
					Expect(reply.Truncated).Should(BeFalse())

					reply, length = resolveOver(failure(fits+1), model.RequestProtocolUDP, size)
					Expect(length).Should(BeNumerically("<", most))
					Expect(reply.Rcode).Should(Equal(dns.RcodeServerFailure))
					Expect(reply.IsEdns0()).ShouldNot(BeNil())
					Expect(reply.IsEdns0().Option).Should(BeEmpty())
					Expect(reply.Truncated).Should(BeTrue())

					// over TCP, where the client asks next, they are all there
					reply, _ = resolveOver(failure(fits+1), model.RequestProtocolTCP, size)
					Expect(util.GetEdns0Option[*dns.EDNS0_EDE](reply)).Should(Equal(extendedError(fits + 1)))
					Expect(reply.Truncated).Should(BeFalse())
				},
				Entry("512 octets", uint16(512), 512, 466),
				Entry("1232 octets", uint16(1232), 1232, 1186),
				Entry("less than 512 octets, which are 512 (RFC 6891 section 6.2.3)", uint16(100), 512, 466),
			)

			It("loses its extended errors before a record of its answer, and none if compression makes it fit", func() {
				// withAnswers returns a server whose reply has that many records and an extended error
				withAnswers := func(records int) *Server {
					for i := len(chainResponse.Answer); i < records; i++ {
						chainResponse.Answer = append(chainResponse.Answer, rr(fmt.Sprintf("example.com. 123 IN A 192.0.2.%d", i)))
					}

					return newServerWithChain(chainWith(dns.RcodeSuccess, extendedError(100)))
				}

				reply, length := resolveOver(withAnswers(20), model.RequestProtocolUDP, 512)
				Expect(length).Should(BeNumerically("<=", 512))
				Expect(reply.Answer).Should(HaveLen(20))
				Expect(util.GetEdns0Option[*dns.EDNS0_EDE](reply)).Should(Equal(extendedError(100)))
				Expect(reply.Truncated).Should(BeFalse())

				reply, length = resolveOver(withAnswers(24), model.RequestProtocolUDP, 512)
				Expect(length).Should(BeNumerically("<=", 512))
				Expect(reply.Answer).Should(HaveLen(24))
				Expect(reply.IsEdns0().Option).Should(BeEmpty())
				Expect(reply.Truncated).Should(BeTrue())
			})

			It("keeps the client subnet, which a reply mirrors", func() {
				chainResponse.Answer = nil
				subnet := &dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.0").To4(),
				}

				s := newServerWithChain(chainWith(dns.RcodeServerFailure, extendedError(600)))

				reply, length := resolveOver(s, model.RequestProtocolUDP, 512, subnet)
				Expect(length).Should(BeNumerically("<=", 512))
				Expect(reply.IsEdns0().Option).Should(Equal([]dns.EDNS0{subnet}))
				Expect(reply.Truncated).Should(BeTrue())
			})

			// RFC 2181 section 9: "The TC bit should not be set merely because some extra information
			// could have been included, but there was insufficient room."
			It("loses an option that edns.forwardOptions names too, with the TC bit only for an extended error", func() {
				option := &dns.EDNS0_LOCAL{Code: named, Data: make([]byte, 600)}

				s := newServerWithChain(chainWith(dns.RcodeSuccess, option))
				s.cfg.EDNS.ForwardOptions = []uint16{named}

				reply, length := resolveOver(s, model.RequestProtocolUDP, 512, &dns.EDNS0_LOCAL{Code: named, Data: []byte{1}})
				Expect(length).Should(BeNumerically("<=", 512))
				Expect(reply.Answer).Should(HaveLen(1))
				Expect(reply.IsEdns0().Option).Should(BeEmpty())
				Expect(reply.Truncated).Should(BeFalse())

				reply, _ = resolveOver(s, model.RequestProtocolTCP, 512, &dns.EDNS0_LOCAL{Code: named, Data: []byte{1}})
				Expect(reply.IsEdns0().Option).Should(Equal([]dns.EDNS0{option}))
				Expect(reply.Truncated).Should(BeFalse())

				s = newServerWithChain(chainWith(dns.RcodeSuccess, option, extendedError(10)))
				s.cfg.EDNS.ForwardOptions = []uint16{named}

				reply, length = resolveOver(s, model.RequestProtocolUDP, 512, &dns.EDNS0_LOCAL{Code: named, Data: []byte{1}})
				Expect(length).Should(BeNumerically("<=", 512))
				Expect(reply.Answer).Should(HaveLen(1))
				Expect(reply.IsEdns0().Option).Should(BeEmpty())
				Expect(reply.Truncated).Should(BeTrue())
			})
		})

		When("the query or the response has an EDNS Client Subnet option", func() {
			// The upstream answers a query that has a subnet with the scope of its answer. The
			// subnet is the client's, as it came or under a shorter prefix, or one that blocky
			// added from ecs.ipv4Mask.
			subnet := func(scope uint8) *dns.EDNS0_SUBNET {
				return &dns.EDNS0_SUBNET{
					Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: scope,
					Address: net.ParseIP("192.0.2.0").To4(),
				}
			}

			address := func(ip string) *dns.EDNS0_SUBNET {
				return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP(ip).To4()}
			}

			// scoped returns the option of the client as a reply has it, with the given scope
			scoped := func(option *dns.EDNS0_SUBNET, scope uint8) *dns.EDNS0_SUBNET {
				own := *option
				own.SourceScope = scope

				return &own
			}

			chainWithUpstreamSubnet := func(req *model.Request) *dns.Msg {
				res := chainResponse.SetReply(req.Req)
				res.SetEdns0(4096, false)
				util.SetEdns0Option(res, subnet(24))

				return res
			}

			// resolveThrough returns the response to a query of the client 192.0.2.1 with the
			// option clientSubnet, or without one, as the server forms it from what chain returns
			resolveThrough := func(chain func(*model.Request) *dns.Msg, clientSubnet *dns.EDNS0_SUBNET) *model.Response {
				s := newServerWithChain(chain)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(1232, false)
				if clientSubnet != nil {
					util.SetEdns0Option(clientMsg, clientSubnet)
				}

				_, req := newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())

				return resp
			}

			resolveWith := func(clientSubnet *dns.EDNS0_SUBNET) *model.Response {
				return resolveThrough(chainWithUpstreamSubnet, clientSubnet)
			}

			It("passes the upstream's on, with its scope, to a client that sent one", func() {
				resp := resolveWith(subnet(0))

				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(subnet(24)))
			})

			It("does not pass it on to a client that sent none, and keeps the OPT record", func() {
				resp := resolveWith(nil)

				Expect(resp.Res).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
				Expect(resp.Res.IsEdns0()).ShouldNot(BeNil())
			})

			It("passes none of two on to a client that sent none", func() {
				resp := resolveThrough(func(req *model.Request) *dns.Msg {
					res := chainResponse.SetReply(req.Req)
					res.SetEdns0(4096, false)
					res.IsEdns0().Option = []dns.EDNS0{subnet(24), subnet(0)}

					return res
				}, nil)

				Expect(resp.Res).ShouldNot(HaveEdnsOption(dns.EDNS0SUBNET))
				Expect(resp.Res.IsEdns0()).ShouldNot(BeNil())
			})

			It("returns the client's own option with that scope when blocky sent the subnet on under a shorter prefix", func() {
				resp := resolveWith(address("192.0.2.77"))

				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(scoped(address("192.0.2.77"), 24)))
			})

			// chainWith returns a chain whose reply has the ECS option answered, or none
			chainWith := func(answered *dns.EDNS0_SUBNET) func(*model.Request) *dns.Msg {
				return func(req *model.Request) *dns.Msg {
					res := chainResponse.SetReply(req.Req)
					res.SetEdns0(4096, false)

					if answered != nil {
						util.SetEdns0Option(res, answered)
					}

					return res
				}
			}

			// RFC 7871 §7.3: "In a response to a query that specified only SOURCE PREFIX-LENGTH for
			// privacy masking, the FAMILY and ADDRESS fields MUST contain the appropriate non-zero
			// information that the Authoritative Nameserver used to generate the answer"
			DescribeTable("tells a query that names a prefix and no address the address of its answer, with that scope",
				func(family uint16, prefix uint8, zeros, used net.IP) {
					masked := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: prefix, Address: zeros}
					answered := &dns.EDNS0_SUBNET{
						Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: prefix, SourceScope: prefix, Address: used,
					}

					resp := resolveThrough(chainWith(answered), masked)

					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(answered))
				},
				Entry("of an IPv4 prefix", uint16(1), uint8(24), net.IPv4zero.To4(), net.ParseIP("192.0.2.0").To4()),
				Entry("of an IPv6 prefix", uint16(2), uint8(56), net.IPv6zero, net.ParseIP("2001:db8:f00d::")),
			)

			// told returns the option that tells address under prefix, with scope
			told := func(address string, prefix, scope uint8) *dns.EDNS0_SUBNET {
				family, ip := uint16(1), net.ParseIP(address).To4()
				if strings.Contains(address, ":") {
					family, ip = 2, net.ParseIP(address)
				}

				return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: prefix, SourceScope: scope, Address: ip}
			}

			// RFC 7871 §6: the source prefix of a reply "mirrors the same value as in the queries"
			DescribeTable("tells such a query, under its own prefix, the address and the scope of an answer for another prefix",
				func(masked, answered, reply *dns.EDNS0_SUBNET) {
					resp := resolveThrough(chainWith(answered), masked)

					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(reply))
				},
				Entry("a shorter one, IPv4", told("0.0.0.0", 24, 0), told("192.0.0.0", 16, 16), told("192.0.0.0", 24, 16)),
				Entry("a shorter one, IPv6", told("::", 64, 0), told("2001:db8:f00d::", 56, 56), told("2001:db8:f00d::", 64, 56)),
				Entry("a longer one: the address within its prefix", told("0.0.0.0", 16, 0), subnet(24), told("192.0.0.0", 16, 24)),
			)

			// RFC 7871 §7.3.1: a scope that is longer than the source prefix is for that subnet's queries alone
			It("has the scope of an upstream's answer for a part of the option's network, which is longer than its prefix", func() {
				resp := resolveThrough(chainWith(subnet(24)), told("192.0.0.0", 16, 0))

				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(told("192.0.0.0", 16, 24)))
			})

			DescribeTable("says the scope 0, for every address, only of a reply that is tied to no network",
				func(masked *dns.EDNS0_SUBNET, reply func(req *model.Request) *dns.Msg, told *dns.EDNS0_SUBNET) {
					resp := resolveThrough(reply, masked)

					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(told))
				},
				Entry("no option in the reply: no subnet went upstream", told("0.0.0.0", 16, 0), chainWith(nil), told("0.0.0.0", 16, 0)),
				Entry("the upstream's answer has the scope 0", address("192.0.2.77"), chainWith(subnet(0)),
					scoped(address("192.0.2.77"), 0)),
				Entry("a reply without an answer, which still tells its address (RFC 7871 §7.4)", told("0.0.0.0", 24, 0),
					func(req *model.Request) *dns.Msg {
						res := new(dns.Msg).SetRcode(req.Req, dns.RcodeNameError)
						res.SetEdns0(4096, false)
						util.SetEdns0Option(res, subnet(24))

						return res
					}, told("192.0.2.0", 24, 0)),
			)

			DescribeTable("says the prefix of the subnet that went upstream, and no more than the option's own, "+
				"when the answer was made for another network than the option names",
				func(own, answered *dns.EDNS0_SUBNET, scope uint8) {
					resp := resolveThrough(chainWith(answered), own)

					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(scoped(own, scope)))
				},
				Entry("a subnet that a mask set in the place of the client's", address("198.51.100.77"), subnet(24), uint8(24)),
				Entry("a subnet that has none of the option's address bits, answered for a network of the upstream's choice",
					told("::ffff:198.51.100.8", 128, 0), told("2001:db8:f00d::", 56, 56), uint8(56)),
				Entry("a shorter option than that subnet", told("198.51.0.0", 16, 0), subnet(24), uint8(16)),
				Entry("an option of the other address family: its whole prefix", told("2001:db8::", 56, 0), subnet(24), uint8(56)),
				Entry("an option with a prefix of 0 that went upstream in the IPv4 family: that prefix, as from the cache",
					told("::", 0, 0), told("0.0.0.0", 0, 24), uint8(0)),
				Entry("such an option that went upstream in the IPv6 family", told("0.0.0.0", 0, 0), told("::", 0, 56), uint8(0)),
			)

			// RFC 7871 §10: of an address in private space the scope is to "cover all of the relevant
			// private space", which is 8 for 10.1.2.0/24. The answer is one for that block, and the
			// rules above say what a query is told of an answer for a network.
			DescribeTable("tells the block of an unroutable address that blocky asked for as itself, as an answer for it",
				func(ecs config.ECS, own *dns.EDNS0_SUBNET, rcode int, stray, reply *dns.EDNS0_SUBNET) {
					s := newServerWithChain(func(req *model.Request) *dns.Msg {
						if rcode != dns.RcodeSuccess {
							return new(dns.Msg).SetRcode(req.Req, rcode)
						}

						res := chainResponse.SetReply(req.Req)
						if stray != nil {
							util.SetEdns0Option(res, stray)
						}

						return res
					})
					s.cfg.ECS = ecs

					clientMsg := util.NewMsgWithQuestion("example.com.", A)
					clientMsg.SetEdns0(1232, false)
					util.SetEdns0Option(clientMsg, own)

					_, req := newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolUDP, clientMsg)

					resp, err := s.resolve(ctx, req)
					Expect(err).Should(Succeed())
					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(reply))
				},
				Entry("an option that ecs.forward would send on: 8 for 10.1.2.0/24",
					config.ECS{Forward: true}, told("10.1.2.0", 24, 0), dns.RcodeSuccess, nil, told("10.1.2.0", 24, 8)),
				Entry("one of the unique local block",
					config.ECS{Forward: true}, told("fd00:1:2::", 48, 0), dns.RcodeSuccess, nil, told("fd00:1:2::", 48, 7)),
				Entry("an IPv4-mapped address, which is one of the block of such IPv6 addresses",
					config.ECS{Forward: true}, told("::ffff:10.1.2.3", 128, 0), dns.RcodeSuccess, nil,
					told("::ffff:10.1.2.3", 128, 96)),
				Entry("the option of a client for its own network, whose address a mask would send",
					config.ECS{IPv4Mask: 24}, told("192.0.2.0", 24, 0), dns.RcodeSuccess, nil, told("192.0.2.0", 24, 24)),
				Entry("an option for a network around the block of that client's address: the prefix of the block",
					config.ECS{IPv4Mask: 24}, told("192.0.0.0", 16, 0), dns.RcodeSuccess, nil, told("192.0.0.0", 16, 24)),
				Entry("an option of the other address family: its own prefix",
					config.ECS{IPv4Mask: 24}, told("::", 56, 0), dns.RcodeSuccess, nil, told("::", 56, 56)),
				Entry("an option with a prefix and no address: the address of the block within that prefix",
					config.ECS{IPv4Mask: 24}, told("0.0.0.0", 16, 0), dns.RcodeSuccess, nil, told("192.0.0.0", 16, 24)),
				Entry("the same with an option of its own in the upstream's reply, which went without one",
					config.ECS{Forward: true}, told("10.1.2.0", 24, 0), dns.RcodeSuccess, told("198.51.100.0", 24, 24),
					told("10.1.2.0", 24, 8)),
				Entry("0 for a reply without an answer, which is tied to no network",
					config.ECS{Forward: true}, told("10.1.2.0", 24, 0), dns.RcodeNameError, nil, told("10.1.2.0", 24, 0)),
				Entry("the address of the block in such a reply too, for an option with a prefix and no address (RFC 7871 §7.3)",
					config.ECS{IPv4Mask: 24}, told("0.0.0.0", 16, 0), dns.RcodeNameError, nil, told("192.0.0.0", 16, 0)),
				Entry("no address in a failure reply, which answers nothing",
					config.ECS{IPv4Mask: 24}, told("0.0.0.0", 16, 0), dns.RcodeServerFailure, nil, told("0.0.0.0", 16, 0)),
				Entry("0 where no subnet of any address goes to the upstream",
					config.ECS{UseAsClient: true}, told("192.0.2.0", 24, 0), dns.RcodeSuccess, nil, told("192.0.2.0", 24, 0)),
				Entry("0 with ecs.sendUnroutable, when the upstream's reply has no option",
					config.ECS{Forward: true, SendUnroutable: true}, told("10.1.2.0", 24, 0), dns.RcodeSuccess, nil,
					told("10.1.2.0", 24, 0)),
			)

			DescribeTable("returns the client's own option with the scope 0 for a reply that does not depend on a subnet",
				func(reply func(req *model.Request) *dns.Msg) {
					resp := resolveThrough(reply, address("198.51.100.77"))

					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(scoped(address("198.51.100.77"), 0)))
				},
				Entry("an answer without the option, as an upstream gives that got no subnet", func(req *model.Request) *dns.Msg {
					res := chainResponse.SetReply(req.Req)
					res.SetEdns0(4096, false)

					return res
				}),
				Entry("an answer without an OPT record, as the cache and blocky's own answers have none", func(req *model.Request) *dns.Msg {
					return chainResponse.SetReply(req.Req)
				}),
				Entry("a failure reply", func(req *model.Request) *dns.Msg {
					return new(dns.Msg).SetRcode(req.Req, dns.RcodeRefused)
				}),
			)

			DescribeTable("returns the client's own option with its whole prefix as the scope when blocky answered for that address",
				func(reply func(req *model.Request) *dns.Msg) {
					// what ecs.useAsClient does: the address of the option is the client
					asClient := func(req *model.Request) *dns.Msg {
						req.ClientIP = net.ParseIP("192.0.2.77")

						return reply(req)
					}

					resp := resolveThrough(asClient, address("192.0.2.77"))

					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(scoped(address("192.0.2.77"), 32)))
				},
				Entry("with an answer of its own", func(req *model.Request) *dns.Msg {
					return chainResponse.SetReply(req.Req)
				}),
				Entry("with an upstream's answer for a wider network", chainWithUpstreamSubnet),
			)

			// RFC 7871 §6: "FAMILY, 2 octets, indicates the family of the address contained in the option"
			When("an option of the IPv6 family has an IPv4-mapped address", func() {
				mapped := func(ip string, prefix, scope uint8) *dns.EDNS0_SUBNET {
					return &dns.EDNS0_SUBNET{
						Code: dns.EDNS0SUBNET, Family: 2, SourceNetmask: prefix, SourceScope: scope, Address: net.ParseIP(ip),
					}
				}

				It("has the scope of an upstream's answer for its subnet, an IPv6 one", func() {
					resp := resolveThrough(chainWith(mapped("::ffff:192.0.2.0", 120, 120)), mapped("::ffff:192.0.2.0", 120, 0))

					Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(mapped("::ffff:192.0.2.0", 120, 120)))
				})

				DescribeTable("names the client's address only when ecs.useAsClient took it for that",
					func(useAsClient bool, scope uint8) {
						s := newServerWithChain(func(req *model.Request) *dns.Msg {
							if useAsClient {
								req.ClientIP = net.ParseIP("::ffff:192.0.2.1")
							}

							return chainResponse.SetReply(req.Req)
						})
						s.cfg.ECS.UseAsClient = useAsClient

						clientMsg := util.NewMsgWithQuestion("example.com.", A)
						clientMsg.SetEdns0(1232, false)
						util.SetEdns0Option(clientMsg, mapped("::ffff:192.0.2.1", 128, 0))

						_, req := newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolUDP, clientMsg)

						resp, err := s.resolve(ctx, req)
						Expect(err).Should(Succeed())
						Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).
							Should(Equal(mapped("::ffff:192.0.2.1", 128, scope)))
					},
					Entry("with it, the whole prefix is the scope", true, uint8(128)),
					Entry("without it, the query came from an IPv4 address: the scope 0", false, uint8(0)),
				)
			})

			It("returns the option of a client that tells no subnet, a prefix of no bits", func() {
				// what "dig +subnet=0" sends: an address family of 0, no prefix and no address
				noSubnet := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET}

				resp := resolveThrough(func(req *model.Request) *dns.Msg {
					res := chainResponse.SetReply(req.Req)
					res.SetEdns0(4096, false)
					util.SetEdns0Option(res, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET})

					return res
				}, noSubnet)

				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](resp.Res)).Should(Equal(noSubnet))
			})

			It("gives the server's own SERVFAIL the option of the query, with the scope 0", func() {
				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(1232, false)
				util.SetEdns0Option(clientMsg, address("198.51.100.77"))

				_, req := newRequest(ctx, net.ParseIP("192.0.2.1"), "", model.RequestProtocolUDP, clientMsg)

				reply := newClientQuery(req).failureReply()

				Expect(reply.Rcode).Should(Equal(dns.RcodeServerFailure))
				Expect(util.GetEdns0Option[*dns.EDNS0_SUBNET](reply)).Should(Equal(scoped(address("198.51.100.77"), 0)))
			})
		})

		When("the client left the DO bit clear", func() {
			// RFC 4035 section 3.2.1: the DNSSEC records the chain requested upstream on the
			// client's behalf must not be added to the response of a client that didn't ask.
			It("strips the DNSSEC records and mirrors the cleared DO bit", func() {
				chainResponse.Answer = append(chainResponse.Answer, rrsig("example.com.", "A"))

				s := newServerWithChain(chainValidatingDNSSEC)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(4096, false)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(answerTypes(resp.Res)).Should(Equal([]uint16{dns.TypeA}))
				Expect(resp.Res.IsEdns0().Do()).Should(BeFalse())
			})

			It("strips the DNSSEC records for a client that didn't use EDNS0 at all", func() {
				chainResponse.Answer = append(chainResponse.Answer, rrsig("example.com.", "A"))

				s := newServerWithChain(chainValidatingDNSSEC)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", A))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(answerTypes(resp.Res)).Should(Equal([]uint16{dns.TypeA}))
				Expect(resp.Res.IsEdns0()).Should(BeNil())
			})

			It("clears the AD flag set by validation", func() {
				s := newServerWithChain(chainValidatingDNSSEC)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(4096, false)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.AuthenticatedData).Should(BeFalse())
			})

			It("keeps a DNSSEC type the query explicitly asked for, without its signature", func() {
				chainResponse.Answer = []dns.RR{
					rr("example.com. 3600 IN DNSKEY 256 3 13 a2V5"),
					rrsig("example.com.", "DNSKEY"),
				}

				s := newServerWithChain(chainValidatingDNSSEC)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeDNSKEY)))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(answerTypes(resp.Res)).Should(Equal([]uint16{dns.TypeDNSKEY}))
			})

			It("strips DNSSEC records the chain returns without validating them", func() {
				// The chain can carry signatures without the DNSSEC resolver being involved at
				// all: the cache is keyed on qtype and name only, so an entry a DO client
				// populated is served to every other client of that name.
				chainResponse.Answer = append(chainResponse.Answer, rrsig("example.com.", "A"))

				s := newServerWithChain(chainAddingEdns0)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(4096, false)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(answerTypes(resp.Res)).Should(Equal([]uint16{dns.TypeA}))
			})

			It("keeps everything for an ANY query", func() {
				// RFC 3225 section 3: security records matching an ANY query are included whether
				// or not the DO bit was set
				chainResponse.Answer = append(chainResponse.Answer, rrsig("example.com.", "A"))

				s := newServerWithChain(chainValidatingDNSSEC)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", dns.Type(dns.TypeANY)))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(answerTypes(resp.Res)).Should(Equal([]uint16{dns.TypeA, dns.TypeRRSIG}))
			})

			It("keeps a signed answer within the client's 512 byte limit instead of truncating it", func() {
				chainResponse.Answer = nil
				for i := range 5 {
					chainResponse.Answer = append(chainResponse.Answer,
						rr(fmt.Sprintf("example.com. 123 IN A 1.2.3.%d", i)),
						rrsig("example.com.", "A"))
				}

				// premise: carrying the signatures would push the answer past the 512 bytes a
				// client without EDNS0 accepts, and Truncate would drop records and set TC
				signed := util.CopyMsg(chainResponse)
				signed.SetQuestion("example.com.", dns.TypeA)
				Expect(signed.Len()).Should(BeNumerically(">", dns.MinMsgSize))

				s := newServerWithChain(chainValidatingDNSSEC)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", A))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.Truncated).Should(BeFalse())
				Expect(resp.Res.Answer).Should(HaveLen(5))
			})
		})

		When("the client set the DO bit", func() {
			It("returns the DNSSEC records, the AD flag and the DO bit", func() {
				chainResponse.Answer = append(chainResponse.Answer, rrsig("example.com.", "A"))

				s := newServerWithChain(chainValidatingDNSSEC)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.SetEdns0(4096, true)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(answerTypes(resp.Res)).Should(Equal([]uint16{dns.TypeA, dns.TypeRRSIG}))
				Expect(resp.Res.AuthenticatedData).Should(BeTrue())
				Expect(resp.Res.IsEdns0().Do()).Should(BeTrue())
			})
		})

		When("the client set only the AD bit", func() {
			// RFC 6840 section 5.7: setting AD asks for the validation result, not for the DNSSEC
			// records themselves.
			It("keeps the AD flag but still strips the DNSSEC records", func() {
				chainResponse.Answer = append(chainResponse.Answer, rrsig("example.com.", "A"))

				s := newServerWithChain(chainValidatingDNSSEC)

				clientMsg := util.NewMsgWithQuestion("example.com.", A)
				clientMsg.AuthenticatedData = true

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, clientMsg)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(answerTypes(resp.Res)).Should(Equal([]uint16{dns.TypeA}))
				Expect(resp.Res.AuthenticatedData).Should(BeTrue())
			})
		})
	})

	Describe("response compression", func() {
		newServerWithResponse := func(res *dns.Msg) *Server {
			m := resolver.NewMockChainedResolver(GinkgoT())
			m.EXPECT().Resolve(mock.Anything, mock.Anything).RunAndReturn(
				func(_ context.Context, req *model.Request) (*model.Response, error) {
					res.SetReply(req.Req)

					return &model.Response{Res: res, RType: model.ResponseTypeRESOLVED, Reason: "RESOLVED"}, nil
				})

			return &Server{
				queryResolver: m,
				cfg: &config.Config{Upstreams: config.Upstreams{
					Timeout: config.Duration(time.Second),
				}},
			}
		}

		When("the response fits the client buffer uncompressed", func() {
			// Some stub resolvers drop an answer whose owner name isn't a pointer (#2272).
			It("still compresses it", func() {
				res, err := util.NewMsgWithAnswer("example.com.", 123, A, "1.2.3.4")
				Expect(err).Should(Succeed())

				s := newServerWithResponse(res)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", A))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())

				packed, err := resp.Res.Pack()
				Expect(err).Should(Succeed())
				// the answer's owner name, after the 12-byte header and the 17-byte question,
				// points to the question's name at offset 12
				Expect(packed[29:31]).Should(Equal([]byte{0xc0, 0x0c}))
			})
		})

		When("the response does not fit the client buffer uncompressed", func() {
			It("keeps compression enabled so Pack can shrink the message", func() {
				res := new(dns.Msg)
				for i := range 20 {
					rr, err := dns.NewRR(fmt.Sprintf("example.com. 123 IN A 1.2.3.%d", i))
					Expect(err).Should(Succeed())
					res.Answer = append(res.Answer, rr)
				}

				s := newServerWithResponse(res)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP,
					util.NewMsgWithQuestion("example.com.", A))

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				Expect(resp.Res.Compress).Should(BeTrue())
				// guard the scenario: the message must fit *because* of compression, not by
				// being truncated — otherwise this would also pass on the truncated path.
				Expect(resp.Res.Truncated).Should(BeFalse())
			})
		})

		When("the response fits the client buffer uncompressed but exceeds 512 bytes", func() {
			// A forwarder in front of blocky advertises its own (large) EDNS0 buffer, so the
			// buffer we truncate against is not the one the real client behind it uses. Sending
			// such an answer uncompressed makes the forwarder truncate it for its 512-byte
			// clients, which costs them the whole answer section.
			It("compresses it so a forwarder can relay it to a 512-byte client", func() {
				res := new(dns.Msg)
				for i := range 20 {
					rr, err := dns.NewRR(fmt.Sprintf("example.com. 123 IN A 1.2.3.%d", i))
					Expect(err).Should(Succeed())
					res.Answer = append(res.Answer, rr)
				}

				s := newServerWithResponse(res)

				query := util.NewMsgWithQuestion("example.com.", A)
				query.SetEdns0(1232, false)

				_, req := newRequest(ctx, net.ParseIP("1.2.3.4"), "", model.RequestProtocolUDP, query)

				resp, err := s.resolve(ctx, req)
				Expect(err).Should(Succeed())
				// guard the scenario: it fits the advertised 1232 uncompressed, so Truncate
				// leaves the answer complete and sees no reason to compress.
				Expect(resp.Res.Truncated).Should(BeFalse())
				Expect(resp.Res.Answer).Should(HaveLen(20))

				// guard the scenario: the answer must not fit 512 bytes on its own, otherwise
				// this passes without the response ever needing compression.
				uncompressed := util.CopyMsg(resp.Res)
				uncompressed.Compress = false
				Expect(uncompressed.Len()).Should(BeNumerically(">", dns.MinMsgSize))

				packed, err := resp.Res.Pack()
				Expect(err).Should(Succeed())
				Expect(len(packed)).Should(BeNumerically("<=", dns.MinMsgSize))
			})
		})
	})

	Describe("secureHeadersMiddleware", func() {
		It("should set security headers for TLS requests", func() {
			handler := secureHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			req, err := http.NewRequest(http.MethodGet, "/", nil)
			Expect(err).Should(Succeed())
			req.TLS = &tls.ConnectionState{} // simulate TLS request

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			Expect(rr.Header().Get("Strict-Transport-Security")).Should(Equal("max-age=63072000"))
			Expect(rr.Header().Get("X-Frame-Options")).Should(Equal("DENY"))
			Expect(rr.Header().Get("X-Content-Type-Options")).Should(Equal("nosniff"))
			Expect(rr.Header().Get("X-XSS-Protection")).Should(Equal("1; mode=block"))
		})

		It("should not set security headers for non-TLS requests", func() {
			handler := secureHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			req, err := http.NewRequest(http.MethodGet, "/", nil)
			Expect(err).Should(Succeed())

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			Expect(rr.Header().Get("Strict-Transport-Security")).Should(BeEmpty())
		})
	})

	Describe("self-signed certificate creation", func() {
		var (
			cfg  config.Config
			cErr error
		)
		BeforeEach(func() {
			cErr = defaults.Set(&cfg)

			Expect(cErr).Should(Succeed())

			cfg.Upstreams.Groups = map[string][]config.Upstream{
				"default": {config.Upstream{Net: config.NetProtocolTcpUdp, Host: "1.1.1.1", Port: 53}},
			}
		})

		It("should create self-signed certificate if key/cert files are not provided", func() {
			cfg.KeyFile = ""
			cfg.CertFile = ""
			cfg.Ports = config.Ports{
				HTTPS: []string{":0"},
			}

			sut, err := newTLSConfig(&cfg)
			Expect(err).Should(Succeed())
			Expect(sut.Certificates).ShouldNot(BeEmpty())
		})
	})

	Describe("Rate-limited request handling", func() {
		It("writes no response when resolver returns ErrRateLimited", func() {
			w := &countingMsgWriter{}

			m := resolver.NewMockChainedResolver(GinkgoT())
			m.EXPECT().Resolve(mock.Anything, mock.Anything).Return(nil, model.ErrRateLimited)

			s := &Server{
				queryResolver: m,
				cfg: &config.Config{Upstreams: config.Upstreams{
					Timeout: config.Duration(time.Second),
				}},
			}
			req := &model.Request{
				Req:      util.NewMsgWithQuestion("example.com.", A),
				Protocol: model.RequestProtocolUDP,
				ClientIP: net.ParseIP("1.2.3.4"),
			}
			s.handleReq(context.Background(), req, w)
			Expect(w.writes).Should(BeZero())
		})
	})
})

func requestServer(ctx context.Context, request *dns.Msg) *dns.Msg {
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", GetHostPort("", dnsBasePort))
	if err != nil {
		Log().Fatal("could not connect to server: ", err)
	}
	defer conn.Close()

	msg, err := request.Pack()
	if err != nil {
		Log().Fatal("can't pack request: ", err)
	}

	if _, err = conn.Write(msg); err != nil {
		Log().Fatal("can't send request to server: ", err)
	}

	out := make([]byte, 1024)

	if _, err := conn.Read(out); err == nil {
		response := new(dns.Msg)

		err = response.Unpack(out)
		if err != nil {
			Log().Fatal("can't unpack response: ", err)
		}

		return response
	}

	if err != nil {
		Log().Fatal("could not read from connection", err)
	}

	return nil
}

func newProxyProtocolTestServer(ctx context.Context, configurePorts func(*config.Ports)) *Server {
	cfg := config.Config{}
	Expect(defaults.Set(&cfg)).Should(Succeed())
	cfg.Upstreams.Groups = map[string][]config.Upstream{
		"default": {config.Upstream{Net: config.NetProtocolTcpUdp, Host: "1.1.1.1", Port: 53}},
	}
	cfg.Ports.DNS = config.ListenConfig{}
	cfg.Ports.HTTP = config.ListenConfig{}
	cfg.Ports.HTTPS = config.ListenConfig{}
	cfg.Ports.TLS = config.ListenConfig{}
	cfg.Ports.DOHPath = "/dns-query"
	configurePorts(&cfg.Ports)

	srv, err := NewServer(ctx, &cfg)
	Expect(err).Should(Succeed())

	errChan := make(chan error, 10)
	go srv.Start(ctx, errChan)
	DeferCleanup(func() { Expect(srv.Stop(ctx)).Should(Succeed()) })
	Consistently(errChan, "200ms").ShouldNot(Receive())

	return srv
}

func firstHTTPListenerAddr(srv *Server) string {
	for listener := range srv.servers {
		return listener.Addr().String()
	}

	Fail("server has no HTTP listener")

	return ""
}

func proxyProtocolLine(srcIP, dstIP net.IP) string {
	return fmt.Sprintf("PROXY TCP4 %s %s 12345 443\r\n", srcIP, dstIP)
}

type countingMsgWriter struct {
	writes int
}

func (w *countingMsgWriter) WriteMsg(*dns.Msg) error {
	w.writes++

	return nil
}

func writeCertPem(tmpDir *TmpFolder) *TmpFile {
	return tmpDir.CreateStringFile("cert.pem",
		"-----BEGIN CERTIFICATE-----",
		"MIICMzCCAZygAwIBAgIRAJCCrDTGEtZfRpxDY1KAoswwDQYJKoZIhvcNAQELBQAw",
		"EjEQMA4GA1UEChMHQWNtZSBDbzAgFw03MDAxMDEwMDAwMDBaGA8yMDg0MDEyOTE2",
		"MDAwMFowEjEQMA4GA1UEChMHQWNtZSBDbzCBnzANBgkqhkiG9w0BAQEFAAOBjQAw",
		"gYkCgYEA4mEaF5yWYYrTfMgRXdBpgGnqsHIADQWlw7BIJWD/gNp+fgp4TUZ/7ggV",
		"rrvRORvRFjw14avd9L9EFP7XLi8ViU3uoE1UWI32MlrKqLbGNCXyUIApIoqlbRg6",
		"iErxIk5+ChzFuysQOx01S2yv/ML6dx7NOGHs1S38MUzRZtcXBH8CAwEAAaOBhjCB",
		"gzAOBgNVHQ8BAf8EBAMCAqQwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDwYDVR0TAQH/",
		"BAUwAwEB/zAdBgNVHQ4EFgQUslNI6tYIv909RttHaZVMS/u/VYYwLAYDVR0RBCUw",
		"I4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMA0GCSqGSIb3DQEB",
		"CwUAA4GBAJ2gRpQHr5Qj7dt26bYVMdN4JGXTsvjbVrJfKI0VfPGJ+SUY/uTVBUeX",
		"+Cwv4DFEPBlNx/lzuUkwmRaExC4/w81LWwxe5KltYsjyJuYowiUbLZ6tzLaQ9Bcx",
		"jxClAVvgj90TGYOwsv6ESOX7GWteN1FlD3+jk7vefjFagaKKFYR9",
		"-----END CERTIFICATE-----")
}

func writeKeyPem(tmpDir *TmpFolder) *TmpFile {
	return tmpDir.CreateStringFile("key.pem",
		"-----BEGIN PRIVATE KEY-----",
		"MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBAOJhGheclmGK03zI",
		"EV3QaYBp6rByAA0FpcOwSCVg/4Dafn4KeE1Gf+4IFa670Tkb0RY8NeGr3fS/RBT+",
		"1y4vFYlN7qBNVFiN9jJayqi2xjQl8lCAKSKKpW0YOohK8SJOfgocxbsrEDsdNUts",
		"r/zC+ncezThh7NUt/DFM0WbXFwR/AgMBAAECgYEA1exixstPhI+2+OTrHFc1S4dL",
		"oz+ncqbSlZEBLGl0KWTQQfVM5+FmRR7Yto1/0lLKDBQL6t0J2x3fjWOhHmCaHKZA",
		"VAvZ8+OKxwofih3hlO0tGCB8szUJygp2FAmd0rOUqvPQ+PTohZEUXyDaB8MOIbX+",
		"qoo7g19+VlbyKqmM8HkCQQDs4GQJwEn7GXKllSMyOfiYnjQM2pwsqO0GivXkH+p3",
		"+h5KDp4g3O4EbmbrvZyZB2euVsBjW3pFMu+xPXuOXf91AkEA9KfC7LGLD2OtLmrM",
		"iCZAqHlame+uEEDduDmqjTPnNKUWVeRtYKMF5Hltbeo1jMXMSbVZ+fRWKfQ+HAhQ",
		"xjFJowJAV6U7PqRoe0FSO1QwXrA2fHnk9nCY4qlqckZObyckAVqJhIteFPjKFNeo",
		"u0dAPxsPUOGGc/zwA9Sx/ZmrMuUy1QJBALl7bqawO/Ng6G0mfwZBqgeQaYYHVnnw",
		"E6iV353J2eHpvzNDSUFYlyEOhk4soIindSf0m9CK08Be8a+jBkocF+0CQQC+Hi7L",
		"kZV1slpW82BxYIhs9Gb0OQgK8SsI4aQPTFGUarQXXAm4eRqBO0kaG+jGX6TtW353",
		"EHK784GIxwVXKej/",
		"-----END PRIVATE KEY-----")
}

type shutdownRecorder struct {
	calls atomic.Int32
}

func (r *shutdownRecorder) Shutdown(context.Context) error {
	r.calls.Add(1)

	return nil
}

var _ = Describe("Stopping the server", func() {
	It("finds the resolvers that hold work in the chain", func() {
		Expect(sut.shutdowners).Should(ContainElement(BeAssignableToTypeOf(&resolver.QueryLoggingResolver{})))
	})

	It("shuts down the resolvers that hold work, once the DNS listeners have stopped", func(ctx context.Context) {
		recorder := &shutdownRecorder{}
		srv := &Server{shutdowners: []resolver.Shutdowner{recorder}}
		srv.dnsServeWG.Add(1) // a listener that is still serving

		stopped := make(chan error, 1)

		go func() { stopped <- srv.Stop(ctx) }()

		Consistently(recorder.calls.Load, "100ms").Should(BeZero())

		srv.dnsServeWG.Done()

		Eventually(stopped).Should(Receive(BeNil()))
		Expect(recorder.calls.Load()).Should(BeNumerically("==", 1))
	})
})
