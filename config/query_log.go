package config

import (
	"net/url"
	"strings"

	"github.com/0xERR0R/blocky/log"
	"github.com/sirupsen/logrus"
)

// QueryLog configuration for the query logging
type QueryLog struct {
	// Directory for CSV log files, file path for sqlite, or database URL for mysql/postgresql/timescale,
	// or dnstap socket address (unix:/path, tcp://host:port, or bare /path for unix).
	Target Secret `yaml:"target"`
	// Log target type: mysql, postgresql, timescale, sqlite, csv, csv-client, console, dnstap, or none.
	Type QueryLogType `yaml:"type"`
	// Delete log entries older than this many days. 0 disables retention cleanup.
	LogRetentionDays uint64 `yaml:"logRetentionDays"`
	// Maximum number of attempts to create the query log writer on startup.
	CreationAttempts int `default:"3" yaml:"creationAttempts"`
	// Delay between query log writer creation attempts.
	CreationCooldown Duration `default:"2s" yaml:"creationCooldown"`
	// Which fields to include in log entries; defaults to all available fields.
	Fields []QueryLogField `yaml:"fields"`
	// Interval at which buffered log entries are flushed in bulk to the database or dnstap socket
	// (used by the mysql, postgresql, timescale, sqlite and dnstap targets).
	FlushInterval Duration `default:"30s" yaml:"flushInterval"`
	// Rules to suppress certain queries from being logged.
	Ignore QueryLogIgnore `yaml:"ignore"`
}

type QueryLogIgnore struct {
	// If true, queries resolved as Special Use Domain Names (SUDN) are not logged.
	SUDN bool `default:"false" yaml:"sudn"`
	// Domains whose queries are not logged. Each entry is matched against the
	// query name as an exact domain, a *.wildcard, or a /regex/.
	Domains []string `yaml:"domains"`
	// Clients whose queries are not logged. Each entry is a client IP, a CIDR, or
	// a client name, which can use * and ? wildcards as in clientGroupsBlock.
	Clients []string `yaml:"clients"`
}

// SetDefaults implements `defaults.Setter`.
func (c *QueryLog) SetDefaults() {
	// Since the default depends on the enum values, set it dynamically
	// to avoid having to repeat the values in the annotation.
	c.Fields = QueryLogFieldValues()
}

// IsEnabled implements `config.Configurable`.
func (c *QueryLog) IsEnabled() bool {
	return c.Type != QueryLogTypeNone
}

// LogConfig implements `config.Configurable`.
func (c *QueryLog) LogConfig(logger *logrus.Entry) {
	logger.Infof("type: %s", c.Type)

	if c.Target != "" {
		logger.Infof("target: %s", c.censoredTarget())
	}

	logger.Infof("logRetentionDays: %d", c.LogRetentionDays)
	logger.Debugf("creationAttempts: %d", c.CreationAttempts)
	logger.Debugf("creationCooldown: %s", c.CreationCooldown)
	logger.Infof("flushInterval: %s", c.FlushInterval)
	logger.Infof("fields: %s", c.Fields)

	logger.Infof("ignore:")
	log.WithIndent(logger, "  ", func(e *logrus.Entry) {
		e.Infof("sudn: %t", c.Ignore.SUDN)

		if len(c.Ignore.Domains) > 0 {
			e.Infof("domains (%d):", len(c.Ignore.Domains))
			log.WithIndent(e, "  ", func(e *logrus.Entry) {
				for _, d := range c.Ignore.Domains {
					e.Debugf("- %s", d)
				}
			})
		}

		if len(c.Ignore.Clients) > 0 {
			e.Infof("clients (%d):", len(c.Ignore.Clients))
			log.WithIndent(e, "  ", func(e *logrus.Entry) {
				for _, cl := range c.Ignore.Clients {
					e.Debugf("- %s", cl)
				}
			})
		}
	})
}

func (c *QueryLog) censoredTarget() string {
	target := c.Target.Reveal()

	if c.Type == QueryLogTypeMysql {
		if censored, ok := censorMySQLPassword(target); ok {
			return censored
		}
	}

	// Make sure there's a scheme, otherwise the user is parsed as the scheme
	targetStr := target
	if !strings.Contains(targetStr, "://") {
		targetStr = c.Type.String() + "://" + targetStr
	}

	parsed, err := url.Parse(targetStr)
	if err != nil {
		// The target couldn't be parsed, so we can't locate and redact an embedded
		// password. Redact the whole value rather than risk leaking a secret.
		return secretObfuscator
	}

	censored := targetStr

	// Copies of the user info password are censored in the user name and in the values of the
	// query too, as written and percent-decoded.
	var copies []string

	if password, ok := parsed.User.Password(); ok {
		var rawPassword string

		censored, rawPassword = censorUserInfoPassword(censored, password)
		copies = []string{rawPassword, password}
	}

	censored = censorQuery(censored, copies)

	// Leave out the scheme that was added for parsing
	return censored[len(targetStr)-len(target):]
}

// censorMySQLPassword replaces the password of a MySQL DSN, and its copies in the user name and
// in the values of the parameters. It reports false if the DSN has no password where the driver
// looks for one.
// The DSN isn't a URL: the driver takes the password as it is written, from the first ':' to the
// last '@' before the last '/', so it can contain '@', '/' and '?'. url.Parse ends the user info
// at the first '/' or '?' and would find only a part of such a password, or none of it.
func censorMySQLPassword(dsn string) (censored string, ok bool) {
	dbStart := strings.LastIndex(dsn, "/") + 1

	passEnd := strings.LastIndex(dsn[:dbStart], "@")
	if passEnd == -1 {
		return "", false
	}

	userEnd := strings.Index(dsn[:passEnd], ":")
	if userEnd == -1 {
		return "", false
	}

	password := dsn[userEnd+1 : passEnd]
	user := censorCopies(dsn[:userEnd], password)

	// The parameters are taken from the first '?' after the password. The driver looks for it
	// after the last '/' only, but a DSN it refuses for an unescaped '/' in a value is logged too.
	rest := censorQuery(dsn[passEnd:], []string{password})

	return user + ":" + secretObfuscator + rest, true
}

// censorUserInfoPassword replaces the password in the user info of rawURL, which must have one,
// and its copies in the user name, as written and percent-decoded (password). It returns the
// password as it was written.
func censorUserInfoPassword(rawURL, password string) (censored, rawPassword string) {
	// Cut the password out where url.Parse found it, instead of searching the target for
	// the value it returns: that value is percent-decoded, so a password written with an
	// escape (`p%40ss`) isn't found, and one that is also the host or the database name
	// is found too often.
	// The authority follows the first "//" and ends at the path, query or fragment. Its
	// user info ends at the last '@', and the password starts after the first ':'.
	authStart := strings.Index(rawURL, "//") + len("//")

	authority := rawURL[authStart:]
	if end := strings.IndexAny(authority, "/?#"); end != -1 {
		authority = authority[:end]
	}

	passStart := authStart + strings.Index(authority, ":") + 1
	passEnd := authStart + strings.LastIndex(authority, "@")

	rawPassword = rawURL[passStart:passEnd]
	user := censorCopies(rawURL[authStart:passStart-1], rawPassword, password)

	return rawURL[:authStart] + user + ":" + secretObfuscator + rawURL[passEnd:], rawPassword
}

// censorValue replaces the copies of a secret in the value of a parameter. The drivers unescape
// the value, so a copy can also be written percent-encoded. Such a copy can't be cut out of the
// value as it is written, and the whole value is replaced.
func censorValue(value string, copies []string) string {
	censored := censorCopies(value, copies...)

	unescaped, err := url.QueryUnescape(censored)
	if err != nil {
		return censored
	}

	for _, secret := range copies {
		if secret != "" && strings.Contains(unescaped, secret) {
			return secretObfuscator
		}
	}

	return censored
}

// censorCopies replaces every copy of the given secrets in s.
func censorCopies(s string, secrets ...string) string {
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, secretObfuscator)
		}
	}

	return s
}

// censorQuery replaces the values of the password parameters in the query of rawURL, and the copies
// of the user info password in the other values, for example in `application_name`. The keys are
// left alone, so a password that is part of a key's name doesn't hide which parameter it is.
// PostgreSQL accepts the password as a parameter as well: `postgres://user@host/db?password=secret`.
func censorQuery(rawURL string, copies []string) string {
	// Like the PostgreSQL driver, take everything after the first '?' as the query: a '#' doesn't
	// start a fragment there, so it can be part of the password.
	rest, query, hasQuery := strings.Cut(rawURL, "?")
	if !hasQuery {
		return rawURL
	}

	params := strings.Split(query, "&")
	for i, param := range params {
		key, value, hasValue := strings.Cut(param, "=")
		if !hasValue {
			params[i] = censorCopies(param, copies...)

			continue
		}

		// The driver ignores spaces around a key. A key that can't be unescaped is censored too,
		// rather than risk leaking a secret.
		name, err := url.QueryUnescape(strings.Trim(key, " "))
		if err != nil || name == "password" || name == "sslpassword" {
			params[i] = key + "=" + secretObfuscator
		} else {
			params[i] = key + "=" + censorValue(value, copies)
		}
	}

	return rest + "?" + strings.Join(params, "&")
}
