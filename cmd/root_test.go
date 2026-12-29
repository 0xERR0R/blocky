package cmd

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"

	"github.com/0xERR0R/blocky/log"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	. "github.com/0xERR0R/blocky/helpertest"
)

// Mock implementation of codeWithStatus interface for testing
type mockResponse struct {
	statusCode int
	status     string
}

func (m mockResponse) StatusCode() int {
	return m.statusCode
}

func (m mockResponse) Status() string {
	return m.status
}

var _ = Describe("root command", func() {
	When("Version command is called", func() {
		log.Log().ExitFunc = nil
		It("should execute without error", func() {
			c := NewRootCommand()
			c.SetOut(io.Discard)
			c.SetArgs([]string{"help"})
			err := c.Execute()
			Expect(err).Should(Succeed())
		})
	})

	When("Config provided", func() {
		var (
			tmpDir  *TmpFolder
			tmpFile *TmpFile
		)

		BeforeEach(func() {
			configPath = defaultConfigPath

			tmpDir = NewTmpFolder("RootCommand")
			tmpFile = tmpDir.CreateStringFile("config",
				"upstreams:",
				"  groups:",
				"    default:",
				"      - 1.1.1.1",
				"blocking:",
				"  denylists:",
				"    ads:",
				"      - https://s3.amazonaws.com/lists.disconnect.me/simple_ad.txt",
				"  clientGroupsBlock:",
				"    default:",
				"      - ads",
				"port: 5333",
			)
		})

		It("should accept old env var", func() {
			os.Setenv(configFileEnvVarOld, tmpFile.Path)
			DeferCleanup(func() { os.Unsetenv(configFileEnvVarOld) })

			Expect(initConfig()).Should(Succeed())

			Expect(configPath).Should(Equal(tmpFile.Path))
		})

		It("should accept new env var", func() {
			os.Setenv(configFileEnvVar, tmpFile.Path)
			DeferCleanup(func() { os.Unsetenv(configFileEnvVar) })

			Expect(initConfig()).Should(Succeed())

			Expect(configPath).Should(Equal(tmpFile.Path))
		})

		It("should keep command output in the terminal when the server logs to syslog", func() {
			syslogConfig := tmpDir.CreateStringFile("config_with_syslog",
				"upstreams:",
				"  groups:",
				"    default:",
				"      - 1.1.1.1",
				"log:",
				"  target: syslog",
				"  syslog:",
				"    network: udp",
				"    address: 127.0.0.1:1",
			)

			configPath = syslogConfig.Path

			Expect(initConfig()).Should(Succeed())
			Expect(fmt.Sprintf("%T", log.Log().Out)).ShouldNot(ContainSubstring("syslog"))
		})

		It("should handle config with HTTP port", func() {
			configWithHTTP := tmpDir.CreateStringFile("config_with_http",
				"upstreams:",
				"  groups:",
				"    default:",
				"      - 1.1.1.1",
				"ports:",
				"  http:",
				"    - 127.0.0.1:8080",
			)

			configPath = configWithHTTP.Path

			Expect(initConfig()).Should(Succeed())
			Expect(apiHost).Should(Equal("127.0.0.1"))
			Expect(apiPort).Should(Equal(uint16(8080)))
		})

		It("should handle config with invalid HTTP port", func() {
			configWithInvalidHTTP := tmpDir.CreateStringFile("config_with_invalid_http",
				"upstreams:",
				"  groups:",
				"    default:",
				"      - 1.1.1.1",
				"ports:",
				"  http:",
				"    - 127.0.0.1:invalid",
			)

			configPath = configWithInvalidHTTP.Path

			err := initConfig()
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("can't convert port"))
		})

		It("should reject an IPv6 HTTP address without brackets", func() {
			configPath = tmpDir.CreateStringFile("config_with_bare_ipv6",
				"ports:",
				"  http: '::1:8080'",
			).Path

			Expect(initConfig()).Should(MatchError(ContainSubstring("can't parse HTTP listen address '::1:8080'")))
		})
	})

	Describe("apiURL function", func() {
		It("should return correct URL with default values", func() {
			apiHost = defaultHost
			apiPort = defaultPort

			url := apiURL()
			Expect(url).Should(Equal("http://localhost:4000/api"))
		})

		It("should return correct URL with custom values", func() {
			apiHost = "127.0.0.1"
			apiPort = 8080

			url := apiURL()
			Expect(url).Should(Equal("http://127.0.0.1:8080/api"))
		})

		It("should escape the IPv6 zone in an explicit --apiHost", func() {
			keepGlobals()

			cfg := NewTmpFolder("apiURL").CreateStringFile("config.yml",
				"ports:", "  http: '[fe80::1%eth0]:4000'")

			cmd, _, err := NewRootCommand().Find([]string{"blocking", "status"})
			Expect(err).Should(Succeed())
			Expect(cmd.ParseFlags([]string{"-c", cfg.Path, "--apiHost", "fe80::1%eth0"})).Should(Succeed())

			Expect(initConfigPreRun(cmd, nil)).Should(Succeed())
			Expect(apiURL()).Should(Equal("http://[fe80::1%25eth0]:4000/api"))
		})

		DescribeTable("should return the URL of the HTTP listen address in the config",
			func(listenAddress, expectedURL string) {
				keepGlobals()

				configPath = NewTmpFolder("apiURL").CreateStringFile("config.yml",
					"ports:",
					"  http: '"+listenAddress+"'",
				).Path

				Expect(initConfig()).Should(Succeed())
				Expect(apiURL()).Should(Equal(expectedURL))
			},
			Entry("port", "8080", "http://:8080/api"),
			Entry("IPv4", "127.0.0.1:8080", "http://127.0.0.1:8080/api"),
			Entry("host name", "localhost:8080", "http://localhost:8080/api"),
			Entry("IPv6", "[::1]:8080", "http://[::1]:8080/api"),
			Entry("all IPv6 addresses", "[::]:8080", "http://[::]:8080/api"),
			Entry("IPv6 with a zone", "[fe80::1%eth0]:8080", "http://[fe80::1%25eth0]:8080/api"),
		)
	})

	DescribeTable("API flags override ports.http from config",
		func(cfgAddr func(port, wrong string) string, args func(cfg, host, port string) []string) {
			keepGlobals()

			ts := testHTTPAPIServer(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"enabled": true}`)
			})
			DeferCleanup(ts.Close)

			wrong := testHTTPAPIServer(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
			DeferCleanup(wrong.Close)

			host, port, err := net.SplitHostPort(ts.Listener.Addr().String())
			Expect(err).Should(Succeed())

			cfgFile := NewTmpFolder("apiFlags").CreateStringFile("config.yml",
				"ports:", "  http: "+cfgAddr(port, wrong.Listener.Addr().String()))

			c := NewRootCommand()
			c.SetArgs(args(cfgFile.Path, host, port))
			Expect(c.Execute()).Should(Succeed())
		},
		Entry("both flags after subcommand", func(_, w string) string { return w },
			func(cfg, h, p string) []string {
				return []string{"blocking", "status", "-c", cfg, "--apiHost", h, "--apiPort", p}
			}),
		Entry("both flags before subcommand", func(_, w string) string { return w },
			func(cfg, h, p string) []string {
				return []string{"--apiHost", h, "--apiPort", p, "blocking", "status", "-c", cfg}
			}),
		Entry("--apiHost only, port from config", func(p, _ string) string { return `"[::1]:` + p + `"` },
			func(cfg, h, _ string) []string { return []string{"blocking", "status", "-c", cfg, "--apiHost", h} }),
		Entry("--apiPort only, host from config", func(_, w string) string { return w },
			func(cfg, _, p string) []string { return []string{"blocking", "status", "-c", cfg, "--apiPort", p} }),
	)

	Describe("log.level in the config", func() {
		execute := func(level string, args ...string) *test.Hook {
			keepGlobals()

			ts := testHTTPAPIServer(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"enabled": true, "returnCode": "NOERROR"}`)
			})
			DeferCleanup(ts.Close)

			cfgFile := NewTmpFolder("logLevel").CreateStringFile("config.yml",
				"ports:",
				"  http: "+ts.Listener.Addr().String(),
				"log:",
				"  level: "+level,
			)

			hook := test.NewLocal(log.Log())

			c := NewRootCommand()
			c.SetArgs(append(args, "--config", cfgFile.Path))
			Expect(c.Execute()).Should(Succeed())

			return hook
		}

		DescribeTable("should not hide the answer of a command",
			func(level, answer string, args ...string) {
				Expect(execute(level, args...).AllEntries()).Should(
					ContainElement(HaveField("Message", ContainSubstring(answer))))
			},
			Entry("blocking status, warn", "warn", "blocking enabled", "blocking", "status"),
			Entry("blocking status, error", "error", "blocking enabled", "blocking", "status"),
			Entry("blocking disable", "warn", "OK", "blocking", "disable"),
			Entry("query", "warn", "NOERROR", "query", "example.com"),
			Entry("cache flush", "warn", "OK", "cache", "flush"),
			Entry("lists refresh", "warn", "OK", "lists", "refresh"),
		)

		It("should stay as it is when it is more verbose than info", func() {
			execute("debug", "blocking", "status")

			Expect(log.Log().GetLevel()).Should(Equal(logrus.DebugLevel))
		})

		It("should not run the command when the config can't be loaded", func() {
			keepGlobals()

			cfgFile := NewTmpFolder("logLevel").CreateStringFile("config.yml",
				"ports:",
				"  http: 127.0.0.1:invalid",
			)

			c := NewRootCommand()
			c.SetArgs([]string{"blocking", "status", "--config", cfgFile.Path})
			Expect(c.Execute()).Should(MatchError(ContainSubstring("unable to load configuration file")))
		})
	})

	Describe("printOkOrError function", func() {
		It("should return nil for OK status", func() {
			resp := mockResponse{
				statusCode: http.StatusOK,
				status:     "200 OK",
			}

			err := printOkOrError(resp, "")
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should return error for non-OK status", func() {
			resp := mockResponse{
				statusCode: http.StatusBadRequest,
				status:     "400 Bad Request",
			}

			err := printOkOrError(resp, "Error message")
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("400 Bad Request"))
			Expect(err.Error()).Should(ContainSubstring("Error message"))
		})
	})

	Describe("Command execution", func() {
		BeforeEach(func() {
			// Reset to default values before each test
			configPath = defaultConfigPath
			apiHost = defaultHost
			apiPort = defaultPort
		})

		It("should create root command with all subcommands", func() {
			cmd := NewRootCommand()

			// Check if all subcommands are added
			subCmdNames := make([]string, 0, len(cmd.Commands()))
			for _, subCmd := range cmd.Commands() {
				subCmdNames = append(subCmdNames, subCmd.Name())
			}

			expectedCmds := []string{
				"refresh", "query", "version", "serve",
				"blocking", "lists", "healthcheck", "cache", "validate",
			}
			for _, expected := range expectedCmds {
				Expect(subCmdNames).Should(ContainElement(expected))
			}
		})

		It("should set flags correctly", func() {
			cmd := NewRootCommand()

			// Test config flag
			configFlag := cmd.PersistentFlags().Lookup("config")
			Expect(configFlag).ShouldNot(BeNil())
			Expect(configFlag.Shorthand).Should(Equal("c"))
			Expect(configFlag.DefValue).Should(Equal(defaultConfigPath))

			// Test apiHost flag
			apiHostFlag := cmd.PersistentFlags().Lookup("apiHost")
			Expect(apiHostFlag).ShouldNot(BeNil())
			Expect(apiHostFlag.DefValue).Should(Equal(defaultHost))

			// Test apiPort flag
			apiPortFlag := cmd.PersistentFlags().Lookup("apiPort")
			Expect(apiPortFlag).ShouldNot(BeNil())
			Expect(apiPortFlag.DefValue).Should(Equal("4000"))
		})
	})
})
