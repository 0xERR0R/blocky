package log

import (
	"bytes"
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

var _ = Describe("Logger", func() {
	var cfg *Config

	BeforeEach(func() {
		cfg = DefaultConfig()
	})

	Describe("server lifecycle", func() {
		var out *bytes.Buffer

		BeforeEach(func() {
			original := logger
			DeferCleanup(func() { logger = original })

			out = new(bytes.Buffer)
			logger = newGlobalLogger()
			logger.SetOutput(out)
			logger.SetFormatter(&logrus.JSONFormatter{DisableTimestamp: true})
		})

		DescribeTable("renders one Info entry without extra fields", func(ctx context.Context, level logrus.Level) {
			logger.SetLevel(level)

			ServerStarted(ctx)
			PrefixedLog("server").Info("ordinary")

			Expect(out.String()).Should(MatchJSON(`{"level":"info","prefix":"server","msg":"Server started"}`))
			Expect(logger.GetLevel()).Should(Equal(level))
		},
			Entry("at Warn", logrus.WarnLevel),
			Entry("at Error", logrus.ErrorLevel),
			Entry("at Fatal", logrus.FatalLevel),
			Entry("at Panic", logrus.PanicLevel),
		)

		DescribeTable("preserves fields from the caller", func(ctx context.Context, level logrus.Level) {
			logger.SetLevel(level)
			ctx = CtxWithFields(ctx, logrus.Fields{"instance": "test"})

			StoppingServer(ctx)

			Expect(out.String()).Should(MatchJSON(`{"level":"info","prefix":"server","msg":"Stopping server","instance":"test"}`))
		},
			Entry("at Info", logrus.InfoLevel),
			Entry("at Warn", logrus.WarnLevel),
		)

		It("keeps the severity of ordinary warnings and errors", func() {
			logger.SetLevel(logrus.WarnLevel)
			entry := PrefixedLog("server").WithContext(context.Background())

			entry.Warn("warning")
			Expect(out.String()).Should(MatchJSON(`{"level":"warning","prefix":"server","msg":"warning"}`))

			out.Reset()
			entry.Error("error")
			Expect(out.String()).Should(MatchJSON(`{"level":"error","prefix":"server","msg":"error"}`))
		})

		It("sends the shutdown message to syslog at Info", func(ctx context.Context) {
			logger.SetLevel(logrus.ErrorLevel)
			logger.SetFormatter(levelFormatter{syslogFormatter{}})

			StoppingServer(ctx)

			level, line := splitLevel(out.Bytes())
			Expect(level).Should(Equal(logrus.InfoLevel))
			Expect(string(line)).Should(Equal("server: Stopping server\n"))
		})
	})

	Describe("target", func() {
		It("defaults to stdout", func() {
			Expect(cfg.Target).Should(Equal(TargetTypeStdout))
		})

		It("parses each accepted value", func() {
			Expect(ParseTargetType("stdout")).Should(Equal(TargetTypeStdout))
			Expect(ParseTargetType("stderr")).Should(Equal(TargetTypeStderr))
			Expect(ParseTargetType("syslog")).Should(Equal(TargetTypeSyslog))
		})

		It("rejects anything else", func() {
			_, err := ParseTargetType("nowhere")
			Expect(err).Should(HaveOccurred())
		})
	})

	Describe("syslog", func() {
		It("defaults to the daemon facility and the blocky tag", func() {
			Expect(cfg.Syslog.Facility).Should(Equal(SyslogFacility("daemon")))
			Expect(cfg.Syslog.Tag).Should(Equal("blocky"))
		})

		It("keeps logging when syslog can't be used", func() {
			cfg.Target = TargetTypeSyslog
			cfg.Syslog.Facility = "not-a-facility"

			logger := logrus.New()
			ConfigureLogger(logger, cfg)

			out := new(bytes.Buffer)
			logger.SetOutput(out)
			logger.Warn("still here")

			Expect(out.String()).Should(ContainSubstring("still here"))
		})
	})

	Describe("Silence", func() {
		It("leaves a logger that still logs the fields of a context", func() {
			original := logger
			DeferCleanup(func() { logger = original })

			Silence()

			hook := test.NewLocal(logger)

			FromCtx(CtxWithFields(context.Background(), logrus.Fields{"a": 1})).Info("message")

			Expect(hook.LastEntry().Data).Should(Equal(logrus.Fields{"a": 1}))
		})
	})
})
