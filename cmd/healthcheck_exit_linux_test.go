//go:build linux

package cmd

import (
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0xERR0R/blocky/helpertest"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Exit on unhealthy", func() {
	var (
		sut       unhealthyExit
		sent      []os.Signal
		signalErr error
		now       time.Time
	)

	startProcess := func(startTime string) {
		// the name contains a parenthesis and a space on purpose
		stat := "1 (blo) cky) S " + strings.Repeat("0 ", 18) + startTime + " 0 0\n"
		Expect(os.WriteFile(sut.statFile, []byte(stat), 0o600)).Should(Succeed())
	}

	BeforeEach(func() {
		dir := GinkgoT().TempDir()
		sent = nil
		signalErr = nil
		now = time.Now()

		sut = unhealthyExit{
			stateFile: filepath.Join(dir, "state.json"),
			statFile:  filepath.Join(dir, "stat"),
			signal: func(sig os.Signal) error {
				sent = append(sent, sig)

				return signalErr
			},
			now: func() time.Time { return now },
		}

		startProcess("100")
	})

	DescribeTable("threshold from the environment",
		func(val string, expected int) {
			GinkgoT().Setenv(exitOnUnhealthyEnvVar, val)
			Expect(exitOnUnhealthyThreshold()).Should(Equal(expected))
		},
		Entry("empty", "", 0),
		Entry("negative", "-1", 0),
		Entry("zero", "0", 0),
		Entry("one", "1", 1),
		Entry("more than one", " 5 ", 5),
		Entry("boolean", "true", 0),
		Entry("fraction", "1.5", 0),
		Entry("out of range", "99999999999999999999", 0),
	)

	It("does nothing when disabled", func() {
		Expect(sut.handle(true, 0)).Should(Succeed())
		Expect(sut.handle(false, 0)).Should(Succeed())
		Expect(sent).Should(BeEmpty())
		Expect(sut.stateFile).ShouldNot(BeAnExistingFile())
	})

	It("ignores failures before the first success", func() {
		for range 5 {
			Expect(sut.handle(false, 1)).Should(Succeed())
		}

		Expect(sent).Should(BeEmpty())
	})

	It("terminates on the first failure with a threshold of 1", func() {
		Expect(sut.handle(true, 1)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(Succeed())
		Expect(sent).Should(Equal([]os.Signal{syscall.SIGTERM}))
	})

	It("terminates only when the threshold is reached", func() {
		Expect(sut.handle(true, 3)).Should(Succeed())
		Expect(sut.handle(false, 3)).Should(Succeed())
		Expect(sut.handle(false, 3)).Should(Succeed())
		Expect(sent).Should(BeEmpty())

		Expect(sut.handle(false, 3)).Should(Succeed())
		Expect(sent).Should(Equal([]os.Signal{syscall.SIGTERM}))
	})

	It("counts only consecutive failures", func() {
		for range 3 {
			Expect(sut.handle(true, 2)).Should(Succeed())
			Expect(sut.handle(false, 2)).Should(Succeed())
		}

		Expect(sent).Should(BeEmpty())
	})

	It("forces the exit only after the time for a graceful shutdown", func() {
		Expect(sut.handle(true, 1)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(Succeed())

		now = now.Add(forceExitDelay - time.Second)
		Expect(sut.handle(false, 1)).Should(Succeed())
		Expect(sent).Should(Equal([]os.Signal{syscall.SIGTERM}))

		now = now.Add(time.Second)
		Expect(sut.handle(false, 1)).Should(Succeed())
		Expect(sent).Should(Equal([]os.Signal{syscall.SIGTERM, syscall.SIGQUIT}))
	})

	It("reports a signal that can't be sent and tries again", func() {
		signalErr = errors.New("not permitted")

		Expect(sut.handle(true, 1)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(MatchError(signalErr))
		Expect(sut.handle(false, 1)).Should(MatchError(signalErr))
		Expect(sent).Should(Equal([]os.Signal{syscall.SIGTERM, syscall.SIGTERM}))
	})

	It("loses no failure and terminates once when healthchecks overlap", func() {
		const checks = 20

		var signals atomic.Int32

		sut.signal = func(os.Signal) error {
			signals.Add(1)

			return nil
		}

		Expect(sut.handle(true, checks)).Should(Succeed())

		overlap := func(count int) {
			var wg sync.WaitGroup
			for range count {
				wg.Go(func() {
					defer GinkgoRecover()
					Expect(sut.handle(false, checks)).Should(Succeed())
				})
			}

			wg.Wait()
		}

		overlap(checks - 1)
		Expect(signals.Load()).Should(BeZero())
		Expect(sut.load()).Should(HaveField("Failures", checks-1))

		overlap(checks)
		Expect(signals.Load()).Should(BeEquivalentTo(1))
	})

	It("ignores the state of a previous process", func() {
		Expect(sut.handle(true, 2)).Should(Succeed())
		Expect(sut.handle(false, 2)).Should(Succeed())

		startProcess("200")
		Expect(sut.handle(false, 2)).Should(Succeed())
		Expect(sent).Should(BeEmpty())
	})

	It("ignores a damaged state", func() {
		Expect(os.WriteFile(sut.stateFile, []byte("{"), 0o600)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(Succeed())
		Expect(sent).Should(BeEmpty())
	})

	It("sends no signal when the state is unusable", func() {
		sut.stateFile = filepath.Join(GinkgoT().TempDir(), "missing", "state.json")
		Expect(sut.handle(true, 1)).Should(HaveOccurred())
		Expect(sut.handle(false, 1)).Should(HaveOccurred())

		// a directory can't be read as a file
		sut.stateFile = GinkgoT().TempDir()
		Expect(sut.handle(false, 1)).Should(HaveOccurred())
		Expect(sent).Should(BeEmpty())
	})

	It("sends no signal when the failure can't be stored", func() {
		Expect(sut.handle(true, 1)).Should(Succeed())

		// a directory in place of the temporary file can't be written
		Expect(os.Mkdir(sut.stateFile+".tmp", 0o700)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(HaveOccurred())
		Expect(sent).Should(BeEmpty())
	})

	It("reports a state that can't be replaced", func() {
		// a file can't replace a directory
		Expect(os.Mkdir(sut.stateFile, 0o700)).Should(Succeed())
		Expect(sut.handle(true, 1)).Should(HaveOccurred())
	})

	It("reports a forced exit that can't be signaled", func() {
		Expect(sut.handle(true, 1)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(Succeed())

		now = now.Add(forceExitDelay)
		signalErr = errors.New("not permitted")
		Expect(sut.handle(false, 1)).Should(MatchError(signalErr))
		Expect(sent).Should(Equal([]os.Signal{syscall.SIGTERM, syscall.SIGQUIT}))
	})

	It("sends no signal when the main process can't be identified", func() {
		Expect(sut.handle(true, 1)).Should(Succeed())

		Expect(os.WriteFile(sut.statFile, []byte("1 (blocky) S"), 0o600)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(HaveOccurred())

		Expect(os.Remove(sut.statFile)).Should(Succeed())
		Expect(sut.handle(false, 1)).Should(HaveOccurred())
		Expect(sent).Should(BeEmpty())
	})

	It("signals the given process", func() {
		received := make(chan os.Signal, 1)
		signal.Notify(received, syscall.SIGHUP)
		DeferCleanup(func() { signal.Stop(received) })

		Expect(signalProcess(os.Getpid(), syscall.SIGHUP)).Should(Succeed())
		Eventually(received).Should(Receive(Equal(syscall.SIGHUP)))
	})

	It("is used by the healthcheck command", func() {
		old := onUnhealthy
		onUnhealthy = sut

		DeferCleanup(func() { onUnhealthy = old })
		GinkgoT().Setenv(exitOnUnhealthyEnvVar, "1")

		ip := "127.0.0.1"
		port := helpertest.GetStringPort(65120)
		srv := createMockServer(helpertest.GetHostPort(ip, 65120))

		go func() {
			defer GinkgoRecover()
			Expect(srv.ListenAndServe()).Should(Succeed())
		}()

		check := func(port string) error {
			c := NewHealthcheckCommand()
			c.SetArgs([]string{"-p", port, "-b", ip})

			return c.Execute()
		}

		Eventually(check, "2s").WithArguments(port).Should(Succeed())
		Expect(sent).Should(BeEmpty())

		// nothing listens on this port
		Expect(check(helpertest.GetStringPort(65121))).Should(MatchError(ContainSubstring("healthcheck failed")))
		Expect(sent).Should(Equal([]os.Signal{syscall.SIGTERM}))

		// an error while handling the result must not change it
		Expect(os.Remove(sut.statFile)).Should(Succeed())
		Expect(check(port)).Should(Succeed())
	})
})
