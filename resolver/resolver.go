package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"

	"github.com/sirupsen/logrus"
)

const (
	logFieldDomain   = "domain"
	logFieldAnswer   = "answer"
	logFieldUpstream = "upstream"
	logFieldProtocol = "protocol"
	localhostName    = "localhost"
	loopbackIPv4Str  = "127.0.0.1"
)

func newRequest(question string, rType dns.Type) *model.Request {
	return &model.Request{
		Req:      util.NewMsgWithQuestion(question, rType),
		Protocol: model.RequestProtocolUDP,
	}
}

func newRequestWithClient(question string, rType dns.Type, ip string, clientNames ...string) *model.Request {
	return &model.Request{
		ClientIP:    net.ParseIP(ip),
		ClientNames: clientNames,
		Req:         util.NewMsgWithQuestion(question, rType),
		RequestTS:   time.Time{},
		Protocol:    model.RequestProtocolUDP,
	}
}

// newResponse creates a response to the given request
func newResponse(request *model.Request, rcode int, rtype model.ResponseType, reason string) *model.Response {
	response := new(dns.Msg)
	response.SetReply(request.Req)
	response.Rcode = rcode

	return &model.Response{
		Res:    response,
		RType:  rtype,
		Reason: reason,
	}
}

func newRequestWithClientID(question string, rType dns.Type, ip, requestClientID string) *model.Request {
	return &model.Request{
		ClientIP:        net.ParseIP(ip),
		RequestClientID: requestClientID,
		Req:             util.NewMsgWithQuestion(question, rType),
		RequestTS:       time.Time{},
		Protocol:        model.RequestProtocolUDP,
	}
}

// requestFor returns the request that a resolver makes on behalf of the client of request,
// for another question: the client's query with that question, with its flags and its OPT
// record, for the same client. request itself is not changed.
func requestFor(request *model.Request, question dns.Question) *model.Request {
	query := util.CopyMsg(request.Req)
	query.Question = []dns.Question{question}

	onBehalf := *request
	onBehalf.Req = query

	return &onBehalf
}

// Resolver generic interface for all resolvers
type Resolver interface {
	config.Configurable
	fmt.Stringer

	// Type returns a short, user-friendly, name for the resolver.
	//
	// It should be the same for all instances of a specific Resolver type.
	Type() string

	// Resolve performs resolution of a DNS request
	Resolve(ctx context.Context, req *model.Request) (*model.Response, error)
}

// ChainedResolver represents a resolver, which can delegate result to the next one
type ChainedResolver interface {
	Resolver

	// Next sets the next resolver
	Next(n Resolver)

	// GetNext returns the next resolver
	GetNext() Resolver
}

// NextResolver is the base implementation of ChainedResolver
type NextResolver struct {
	next Resolver
}

// Next sets the next resolver
func (r *NextResolver) Next(n Resolver) {
	r.next = n
}

// GetNext returns the next resolver
func (r *NextResolver) GetNext() Resolver {
	return r.next
}

// NamedResolver is a resolver with a special name
type NamedResolver interface {
	// Name returns the full name of the resolver
	Name() string
}

// Shutdowner is implemented by resolvers, and query log writers, that hold work in
// memory: Shutdown finishes it, giving up when ctx is done.
type Shutdowner interface {
	Shutdown(ctx context.Context) error
}

// Chain creates a chain of resolvers
func Chain(resolvers ...Resolver) ChainedResolver {
	for i, res := range resolvers {
		if i+1 < len(resolvers) {
			if cr, ok := res.(ChainedResolver); ok {
				cr.Next(resolvers[i+1])
			}
		}
	}

	//nolint:forcetypeassert // all resolvers in a chain implement ChainedResolver by construction
	return resolvers[0].(ChainedResolver)
}

func GetFromChainWithType[T any](resolver ChainedResolver) (result T, err error) {
	for resolver != nil {
		if result, found := resolver.(T); found {
			return result, nil
		}

		if cr, ok := resolver.GetNext().(ChainedResolver); ok {
			resolver = cr
		} else {
			break
		}
	}

	return result, errors.New("type was not found in the chain")
}

// Name returns a user-friendly name of a resolver
func Name(resolver Resolver) string {
	if named, ok := resolver.(NamedResolver); ok {
		return named.Name()
	}

	return resolver.Type()
}

// ForEach iterates over all resolvers in the chain.
//
// If resolver is not a chain, or is unlinked,
// the callback is called exactly once.
func ForEach(resolver Resolver, callback func(Resolver)) {
	for resolver != nil {
		callback(resolver)

		if chained, ok := resolver.(ChainedResolver); ok {
			resolver = chained.GetNext()
		} else {
			break
		}
	}
}

// LogResolverConfig logs the resolver's type and config.
func LogResolverConfig(res Resolver, logger *logrus.Entry) {
	// Use the type, not the full typeName, to avoid redundant information with the config
	typeName := res.Type()

	if !res.IsEnabled() {
		logger.Debugf("-> %s: disabled", typeName)

		return
	}

	logger.Infof("-> %s:", typeName)
	log.WithIndent(logger, "     ", res.LogConfig)
}

// Should be embedded in a Resolver to auto-implement `Resolver.Type`.
type typed struct {
	typeName string

	// logFields gives the resolver's loggers its type as prefix. Each resolver sets its
	// own prefix, so the prefixes of the resolvers before it in the chain don't add up.
	// Built once: every request adds the same fields to its context.
	logFields logrus.Fields
}

func withType(t string) typed {
	return typed{typeName: t, logFields: log.PrefixFields(t)}
}

// Type implements `Resolver`.
func (t *typed) Type() string {
	return t.typeName
}

// String implements `fmt.Stringer`.
func (t *typed) String() string {
	return t.Type()
}

func (t *typed) log(ctx context.Context) (context.Context, *logrus.Entry) {
	ctx = log.CtxWithFields(ctx, t.logFields)

	return ctx, log.FromCtx(ctx)
}

func (t *typed) logWithFields(ctx context.Context, fields logrus.Fields) (context.Context, *logrus.Entry) {
	ctx = log.CtxWithFields(log.CtxWithFields(ctx, t.logFields), fields)

	return ctx, log.FromCtx(ctx)
}

// isDebugEnabled reports whether logger would emit at Debug level. Use it to guard
// construction of expensive Debug-only log fields on the hot path, since Go evaluates
// log-call arguments before logrus checks the level.
func isDebugEnabled(logger *logrus.Entry) bool {
	return logger.Logger.IsLevelEnabled(logrus.DebugLevel)
}

// isTraceEnabled is isDebugEnabled for the Trace level.
func isTraceEnabled(logger *logrus.Entry) bool {
	return logger.Logger.IsLevelEnabled(logrus.TraceLevel)
}

// withDebugField returns logger with the field if it emits at Debug level, and logger
// itself otherwise. Use it on the hot path for a field only Debug lines are logged with:
// adding a field copies the logger. The value is query data, so it is obfuscated when
// log privacy is enabled.
func withDebugField(logger *logrus.Entry, name, value string) *logrus.Entry {
	if isDebugEnabled(logger) {
		return logger.WithField(name, util.Obfuscate(value))
	}

	return logger
}

// logReason returns the response reason to write to logs. With log privacy enabled it
// prefers the low-cardinality reasonLabel: a blocked response's reason names the matched
// rule, which for exact-match lists is the queried domain.
func logReason(reason, reasonLabel string) string {
	if reasonLabel != "" && util.LogPrivacy.Load() {
		return reasonLabel
	}

	return reason
}

// Should be embedded in a Resolver to auto-implement `config.Configurable`.
type configurable[T config.Configurable] struct {
	cfg T
}

func withConfig[T config.Configurable](cfg T) configurable[T] {
	return configurable[T]{cfg: cfg}
}

// IsEnabled implements `config.Configurable`.
func (c *configurable[T]) IsEnabled() bool {
	return c.cfg.IsEnabled()
}

// LogConfig implements `config.Configurable`.
func (c *configurable[T]) LogConfig(logger *logrus.Entry) {
	c.cfg.LogConfig(logger)
}

type initializable interface {
	log(ctx context.Context) (context.Context, *logrus.Entry)
	setResolvers(resolvers []*upstreamResolverStatus)
}

func initGroupResolvers[T initializable](
	ctx context.Context, r T, cfg config.UpstreamGroup, bootstrap *Bootstrap,
) (T, error) {
	init := func(ctx context.Context) error {
		resolvers, err := createGroupResolvers(ctx, cfg, bootstrap)
		if err != nil {
			return err
		}

		r.setResolvers(resolvers)

		return nil
	}

	onErr := func(err error) {
		_, logger := r.log(ctx)

		logger.WithError(err).Error("upstream verification error, will continue to use bootstrap DNS")
	}

	err := cfg.Init.Strategy.Do(ctx, init, onErr)
	if err != nil {
		var zero T

		return zero, fmt.Errorf("failed to initialize upstream group '%s' with strategy %s: %w",
			cfg.Name, cfg.Init.Strategy, err)
	}

	return r, nil
}

func createGroupResolvers(
	ctx context.Context, cfg config.UpstreamGroup, bootstrap *Bootstrap,
) ([]*upstreamResolverStatus, error) {
	upstreams := cfg.GroupUpstreams()
	resolvers := make([]*upstreamResolverStatus, 0, len(upstreams))

	for _, upstream := range upstreams {
		resolver, err := NewUpstreamResolver(ctx, newUpstreamConfig(upstream, cfg.Upstreams), bootstrap)
		if err != nil {
			continue // err was already logged
		}

		resolvers = append(resolvers, newUpstreamResolverStatus(resolver))
	}

	if len(resolvers) == 0 {
		return nil, fmt.Errorf("no valid upstream for group %s", cfg.Name)
	}

	return resolvers, nil
}

// formatUpstreamResolvers formats a list of upstream resolvers with their type and name
func formatUpstreamResolvers(typeName, name string, resolvers []*upstreamResolverStatus) string {
	upstreams := make([]string, len(resolvers))
	for i, s := range resolvers {
		upstreams[i] = s.resolver.String()
	}

	return fmt.Sprintf("%s upstreams '%s (%s)'", typeName, name, strings.Join(upstreams, ","))
}
