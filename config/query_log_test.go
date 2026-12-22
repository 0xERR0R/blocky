package config

import (
	"os"
	"path/filepath"
	"time"

	"github.com/creasty/defaults"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"gopkg.in/yaml.v2"
)

var _ = Describe("QueryLogConfig", func() {
	var cfg QueryLog

	suiteBeforeEach()

	BeforeEach(func() {
		cfg = QueryLog{
			Target:           "/dev/null",
			Type:             QueryLogTypeCsvClient,
			LogRetentionDays: 0,
			CreationAttempts: 1,
			CreationCooldown: Duration(time.Millisecond),
		}
	})

	Describe("IsEnabled", func() {
		It("should be true by default", func() {
			cfg := QueryLog{}
			Expect(defaults.Set(&cfg)).Should(Succeed())

			Expect(cfg.IsEnabled()).Should(BeTrue())
		})

		When("enabled", func() {
			It("should be true", func() {
				Expect(cfg.IsEnabled()).Should(BeTrue())
			})
		})

		When("disabled", func() {
			It("should be false", func() {
				cfg := QueryLog{
					Type: QueryLogTypeNone,
				}

				Expect(cfg.IsEnabled()).Should(BeFalse())
			})
		})
	})

	Describe("LogConfig", func() {
		It("should log configuration", func() {
			cfg.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
			Expect(hook.Messages).Should(ContainElement(ContainSubstring("logRetentionDays:")))
			Expect(hook.Messages).Should(ContainElement(ContainSubstring("sudn:")))
		})

		It("should log the ignored domains", func() {
			cfg.Ignore.Domains = []string{"example.com", "*.lan", "/\\.arpa$/"}

			cfg.LogConfig(logger)

			Expect(hook.Messages).Should(ContainElement(ContainSubstring("domains (3):")))
		})

		DescribeTable("secret censoring", func(target string) {
			cfg.Type = QueryLogTypeMysql
			cfg.Target = Secret(target)

			cfg.LogConfig(logger)

			Expect(hook.Calls).ShouldNot(BeEmpty())
			Expect(hook.Messages).ShouldNot(ContainElement(ContainSubstring("password")))
		},
			Entry("without scheme", "user:password@localhost"),
			Entry("with scheme", "scheme://user:password@localhost"),
			Entry("no password", "localhost"),
			Entry("not a URL", "invalid!://"),
		)
	})

	Describe("ignore.domains parsing", func() {
		It("parses the domains list", func() {
			yamlStr := "type: console\nignore:\n  domains:\n    - example.com\n    - \"*.lan\"\n"

			var qlCfg QueryLog
			Expect(yaml.UnmarshalStrict([]byte(yamlStr), &qlCfg)).Should(Succeed())
			Expect(qlCfg.Ignore.Domains).Should(Equal([]string{"example.com", "*.lan"}))
		})
	})

	Describe("secret target handling", func() {
		It("loads the target DSN from a file and censors it when logging", func() {
			dir := GinkgoT().TempDir()
			path := filepath.Join(dir, "dsn")
			Expect(os.WriteFile(path, []byte("postgresql://u:secretpw@host/db\n"), 0o600)).Should(Succeed())

			yamlStr := "type: postgresql\ntarget: file:" + path + "\n"

			var qlCfg QueryLog
			Expect(yaml.UnmarshalStrict([]byte(yamlStr), &qlCfg)).Should(Succeed())
			Expect(qlCfg.Target.Reveal()).Should(Equal("postgresql://u:secretpw@host/db"))
			Expect(qlCfg.censoredTarget()).ShouldNot(ContainSubstring("secretpw"))
			Expect(qlCfg.censoredTarget()).Should(ContainSubstring(secretObfuscator))
		})

		It("censors the embedded password of an inline DSN", func() {
			cfg := QueryLog{Type: QueryLogTypePostgresql, Target: "postgresql://u:secretpw@host/db"}
			Expect(cfg.censoredTarget()).ShouldNot(ContainSubstring("secretpw"))
			Expect(cfg.censoredTarget()).Should(ContainSubstring(secretObfuscator))
		})

		DescribeTable("censors only the password, as it is written in the target",
			func(logType QueryLogType, target, expected string) {
				cfg := QueryLog{Type: logType, Target: Secret(target)}
				Expect(cfg.censoredTarget()).Should(Equal(expected))
			},
			Entry("percent-encoded password in a URL",
				QueryLogTypePostgresql,
				"postgres://blocky:p%40ss%2Fword@db:5432/blocky?sslmode=disable",
				"postgres://blocky:"+secretObfuscator+"@db:5432/blocky?sslmode=disable"),
			Entry("password with a percent sign in a DSN without scheme",
				QueryLogTypeMysql,
				"blocky:p%40ssword@unix(/run/mysqld/mysqld.sock)/blocky",
				"blocky:"+secretObfuscator+"@unix(/run/mysqld/mysqld.sock)/blocky"),
			Entry("password that is also the host and database name",
				QueryLogTypePostgresql,
				"postgres://blocky:db@db:5432/db",
				"postgres://blocky:"+secretObfuscator+"@db:5432/db"),
			Entry("empty password",
				QueryLogTypePostgresql,
				"postgres://blocky:@db:5432/blocky",
				"postgres://blocky:"+secretObfuscator+"@db:5432/blocky"),
			Entry("password with ':' and '@', and a '@' in the query",
				QueryLogTypePostgresql,
				"postgres://blocky:p:w@rd@[::1]:5432?application_name=a@b",
				"postgres://blocky:"+secretObfuscator+"@[::1]:5432?application_name=a@b"),
			Entry("user without a password",
				QueryLogTypePostgresql,
				"postgres://blocky@db:5432/blocky",
				"postgres://blocky@db:5432/blocky"),
			Entry("password as a query parameter",
				QueryLogTypePostgresql,
				"postgres://blocky@db:5432/blocky?sslmode=disable&password=p%40ss&application_name=password#password=x",
				"postgres://blocky@db:5432/blocky?sslmode=disable&password="+secretObfuscator+
					"&application_name=password#password=x"),
			Entry("password in the user info and as a query parameter",
				QueryLogTypePostgresql,
				"postgres://blocky:secret@db/blocky?password=secret&sslpassword=other",
				"postgres://blocky:"+secretObfuscator+"@db/blocky?password="+secretObfuscator+
					"&sslpassword="+secretObfuscator),
			Entry("password as a query parameter with a '#'",
				QueryLogTypePostgresql,
				"postgres://blocky@db/blocky?password=secret#tail",
				"postgres://blocky@db/blocky?password="+secretObfuscator),
			Entry("password as a query parameter with spaces around the key",
				QueryLogTypePostgresql,
				"postgres://blocky@db/blocky? password =secret&sslmode=disable",
				"postgres://blocky@db/blocky? password ="+secretObfuscator+"&sslmode=disable"),
			Entry("copies of the password in another query parameter",
				QueryLogTypePostgresql,
				"postgres://blocky:p%40ss@db/p@ss?application_name=p%40ss&options=p@ss",
				"postgres://blocky:"+secretObfuscator+"@db/p@ss?application_name="+secretObfuscator+
					"&options="+secretObfuscator),
			Entry("password that is part of the name of a password parameter",
				QueryLogTypePostgresql,
				"postgres://blocky:pass@db/blocky?password=other&sslpassword=tls",
				"postgres://blocky:"+secretObfuscator+"@db/blocky?password="+secretObfuscator+
					"&sslpassword="+secretObfuscator),
			Entry("copy of the password in the user name",
				QueryLogTypePostgresql,
				"postgres://secret-user:secret@db/blocky",
				"postgres://"+secretObfuscator+"-user:"+secretObfuscator+"@db/blocky"),
			Entry("copy of the percent-decoded password in the user name",
				QueryLogTypePostgresql,
				"postgres://p@ss-user:p%40ss@db/blocky",
				"postgres://"+secretObfuscator+"-user:"+secretObfuscator+"@db/blocky"),
			Entry("query without a password parameter",
				QueryLogTypeMysql,
				"blocky@unix(/run/mysqld/mysqld.sock)/blocky?parseTime=true&passwordless",
				"blocky@unix(/run/mysqld/mysqld.sock)/blocky?parseTime=true&passwordless"),
			Entry("MySQL address with a port",
				QueryLogTypeMysql,
				"blocky:secret@tcp(db:3306)/blocky?timeout=15s",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky?timeout=15s"),
			Entry("MySQL password with a '@'",
				QueryLogTypeMysql,
				"blocky:p@ssword@tcp(db:3306)/blocky",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky"),
			Entry("MySQL password with a '/'",
				QueryLogTypeMysql,
				"blocky:pa/ss@unix(/run/mysqld/mysqld.sock)/blocky",
				"blocky:"+secretObfuscator+"@unix(/run/mysqld/mysqld.sock)/blocky"),
			Entry("MySQL password with a '?'",
				QueryLogTypeMysql,
				"blocky:pa?ss@tcp(db:3306)/blocky?parseTime=true",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky?parseTime=true"),
			Entry("MySQL password with '@', '/' and '?'",
				QueryLogTypeMysql,
				"blocky:p@ss/w?rd@tcp(db:3306)/blocky",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky"),
			Entry("MySQL password with digits before a '/'",
				QueryLogTypeMysql,
				"blocky:12/ss@/blocky",
				"blocky:"+secretObfuscator+"@/blocky"),
			Entry("MySQL password with a \"://\"",
				QueryLogTypeMysql,
				"blocky:p://w@tcp(db:3306)/blocky",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky"),
			Entry("MySQL parameter value with a \"://\"",
				QueryLogTypeMysql,
				"blocky:secret@tcp(db:3306)/blocky?x=a://b",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky?x=a://b"),
			Entry("copy of the MySQL password in a parameter value",
				QueryLogTypeMysql,
				"blocky:p@ss@tcp(db:3306)/blocky?parseTime=true&connectionAttributes=program_name:p@ss",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky?parseTime=true&connectionAttributes=program_name:"+
					secretObfuscator),
			Entry("copy of the MySQL password in a parameter value, before a value with a '/'",
				QueryLogTypeMysql,
				"blocky:secret@tcp(db:3306)/blocky?connectionAttributes=program_name:secret&loc=Asia/Kolkata",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky?connectionAttributes=program_name:"+
					secretObfuscator+"&loc=Asia/Kolkata"),
			Entry("percent-encoded copy of the MySQL password in a parameter value",
				QueryLogTypeMysql,
				"blocky:p@ss@tcp(db:3306)/blocky?connectionAttributes=program_name:p%40ss&parseTime=true",
				"blocky:"+secretObfuscator+"@tcp(db:3306)/blocky?connectionAttributes="+secretObfuscator+
					"&parseTime=true"),
			Entry("copy of the password in a query parameter, percent-encoded in another way",
				QueryLogTypePostgresql,
				"postgres://blocky:p%40ss@db/blocky?application_name=app-p%40s%73&sslmode=disable",
				"postgres://blocky:"+secretObfuscator+"@db/blocky?application_name="+secretObfuscator+
					"&sslmode=disable"),
		)
	})

	Describe("QueryLogType enum", func() {
		It("parses the sqlite type", func() {
			t, err := ParseQueryLogType("sqlite")
			Expect(err).Should(Succeed())
			Expect(t).Should(Equal(QueryLogTypeSqlite))
		})
	})

	Describe("SetDefaults", func() {
		It("should log configuration", func() {
			cfg := QueryLog{}
			Expect(cfg.Fields).Should(BeEmpty())

			Expect(defaults.Set(&cfg)).Should(Succeed())

			Expect(cfg.Fields).ShouldNot(BeEmpty())
		})
	})
})
