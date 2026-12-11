//go:generate go tool oapi-codegen --config=types.cfg.yaml ../docs/api/openapi.yaml
//go:generate go tool oapi-codegen --config=server.cfg.yaml ../docs/api/openapi.yaml
//go:generate go tool oapi-codegen --config=client.cfg.yaml ../docs/api/openapi.yaml

package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/stats"
	"github.com/0xERR0R/blocky/util"
	"github.com/go-chi/chi/v5"
	"github.com/miekg/dns"
)

// rateLimitExceeded is the text of the status 429.
const rateLimitExceeded = "rate limit exceeded"

type httpReqCtxKey struct{}

// BlockingStatus represents the current blocking status
type BlockingStatus struct {
	// True if blocking is enabled
	Enabled bool
	// Disabled group names
	DisabledGroups []string
	// If blocking is temporarily disabled: amount of seconds until blocking will be enabled
	AutoEnableInSec int
}

// BlockingControl interface to control the blocking status
type BlockingControl interface {
	EnableBlocking(ctx context.Context)
	DisableBlocking(ctx context.Context, duration time.Duration, disableGroups []string) error
	BlockingStatus() BlockingStatus
}

// ListRefresher interface to control the list refresh
type ListRefresher interface {
	RefreshLists(ctx context.Context) error
}

type Querier interface {
	Query(
		ctx context.Context, serverHost string, clientIP net.IP, question string, qType dns.Type,
	) (*model.Response, error)
	// Refuse counts a request that holds no query for the rate limit of its client, as a query
	// would be counted. The error is model.ErrRateLimited when the client is over its limit.
	Refuse(ctx context.Context, serverHost string, clientIP net.IP) error
}

type CacheControl interface {
	FlushCaches(ctx context.Context)
}

// StatsProvider exposes the in-memory statistics snapshot.
type StatsProvider interface {
	// StatsEnabled reports whether statistics collection is active.
	StatsEnabled() bool
	// Stats returns the current snapshot.
	Stats() stats.Result
}

func RegisterOpenAPIEndpoints(router chi.Router, impl *OpenAPIInterfaceImpl) {
	middleware := []StrictMiddlewareFunc{ctxWithHTTPRequestMiddleware}

	options := StrictHTTPServerOptions{
		RequestErrorHandlerFunc: impl.refuseRequest,
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		},
	}

	HandlerFromMuxWithBaseURL(NewStrictHandlerWithOptions(impl, middleware, options), router, "/api")
}

func ctxWithHTTPRequestMiddleware(handler StrictHandlerFunc, operationID string) StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (response any, err error) {
		ctx = context.WithValue(ctx, httpReqCtxKey{}, r)

		return handler(ctx, w, r, request)
	}
}

type OpenAPIInterfaceImpl struct {
	control        BlockingControl
	querier        Querier
	refresher      ListRefresher
	cacheControl   CacheControl
	stats          StatsProvider
	trustedProxies []*net.IPNet
}

func NewOpenAPIInterfaceImpl(control BlockingControl,
	querier Querier,
	refresher ListRefresher,
	cacheControl CacheControl,
	statsProvider StatsProvider,
	trustedProxies ...*net.IPNet,
) *OpenAPIInterfaceImpl {
	return &OpenAPIInterfaceImpl{
		control:        control,
		querier:        querier,
		refresher:      refresher,
		cacheControl:   cacheControl,
		stats:          statsProvider,
		trustedProxies: trustedProxies,
	}
}

func (i *OpenAPIInterfaceImpl) DisableBlocking(ctx context.Context,
	request DisableBlockingRequestObject,
) (DisableBlockingResponseObject, error) {
	var (
		duration time.Duration
		groups   []string
		err      error
	)

	if request.Params.Duration != nil {
		duration, err = time.ParseDuration(*request.Params.Duration)
		if err != nil {
			return DisableBlocking400TextResponse(log.EscapeInput(err.Error())), nil
		}
	}

	if request.Params.Groups != nil && len(*request.Params.Groups) > 0 {
		groups = strings.Split(*request.Params.Groups, ",")
	}

	err = i.control.DisableBlocking(ctx, duration, groups)
	if err != nil {
		return DisableBlocking400TextResponse(log.EscapeInput(err.Error())), nil
	}

	return DisableBlocking200Response{}, nil
}

func (i *OpenAPIInterfaceImpl) EnableBlocking(ctx context.Context, _ EnableBlockingRequestObject,
) (EnableBlockingResponseObject, error) {
	i.control.EnableBlocking(ctx)

	return EnableBlocking200Response{}, nil
}

func (i *OpenAPIInterfaceImpl) BlockingStatus(_ context.Context, _ BlockingStatusRequestObject,
) (BlockingStatusResponseObject, error) {
	blStatus := i.control.BlockingStatus()

	result := ApiBlockingStatus{
		Enabled: blStatus.Enabled,
	}

	if blStatus.AutoEnableInSec > 0 {
		result.AutoEnableInSec = &blStatus.AutoEnableInSec
	}

	if len(blStatus.DisabledGroups) > 0 {
		result.DisabledGroups = &blStatus.DisabledGroups
	}

	return BlockingStatus200JSONResponse(result), nil
}

func (i *OpenAPIInterfaceImpl) ListRefresh(ctx context.Context,
	_ ListRefreshRequestObject,
) (ListRefreshResponseObject, error) {
	err := i.refresher.RefreshLists(ctx)
	if err != nil {
		return ListRefresh500TextResponse(log.EscapeInput(err.Error())), nil
	}

	return ListRefresh200Response{}, nil
}

// refuseRequest answers a request whose body cannot be read with the status 400. Of the API only
// a query has a body: it takes a token of the rate limit like one that can be read.
func (i *OpenAPIInterfaceImpl) refuseRequest(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(i.querier.Refuse(r.Context(), r.Host, i.clientIP(r)), model.ErrRateLimited) {
		writeErr := Query429TextResponse(rateLimitExceeded).VisitQueryResponse(w)
		util.LogOnError(r.Context(), "can't write the response: ", writeErr)

		return
	}

	http.Error(w, err.Error(), http.StatusBadRequest)
}

func (i *OpenAPIInterfaceImpl) clientIP(httpReq *http.Request) net.IP {
	return util.HTTPClientIP(httpReq, i.trustedProxies...)
}

func (i *OpenAPIInterfaceImpl) Query(ctx context.Context, request QueryRequestObject) (QueryResponseObject, error) {
	var (
		serverHost string
		clientIP   net.IP
	)

	httpReq, ok := ctx.Value(httpReqCtxKey{}).(*http.Request)
	if ok {
		serverHost = httpReq.Host
		clientIP = i.clientIP(httpReq)
	}

	qType := dns.Type(dns.StringToType[request.Body.Type])
	if qType == dns.Type(dns.TypeNone) {
		// no query to ask, and a token of the rate limit all the same
		if errors.Is(i.querier.Refuse(ctx, serverHost, clientIP), model.ErrRateLimited) {
			return Query429TextResponse(rateLimitExceeded), nil
		}

		return Query400TextResponse(fmt.Sprintf("unknown query type '%s'", request.Body.Type)), nil
	}

	resp, err := i.querier.Query(ctx, serverHost, clientIP, dns.Fqdn(request.Body.Query), qType)
	if errors.Is(err, model.ErrRateLimited) {
		return Query429TextResponse(rateLimitExceeded), nil
	}

	if err != nil {
		return nil, fmt.Errorf("query failed for '%s' (type %s): %w", request.Body.Query, request.Body.Type, err)
	}

	return Query200JSONResponse(ApiQueryResult{
		Reason:       resp.Reason,
		ResponseType: resp.RType.String(),
		Response:     util.AnswerToString(resp.Res.Answer),
		ReturnCode:   dns.RcodeToString[resp.Res.Rcode],
	}), nil
}

func (i *OpenAPIInterfaceImpl) CacheFlush(ctx context.Context,
	_ CacheFlushRequestObject,
) (CacheFlushResponseObject, error) {
	i.cacheControl.FlushCaches(ctx)

	return CacheFlush200Response{}, nil
}

func (i *OpenAPIInterfaceImpl) GetStats(_ context.Context, _ GetStatsRequestObject,
) (GetStatsResponseObject, error) {
	if i.stats == nil || !i.stats.StatsEnabled() {
		return GetStats503TextResponse("statistics are disabled"), nil
	}

	return GetStats200JSONResponse(toAPIStats(i.stats.Stats())), nil
}

func toAPIStats(r stats.Result) ApiStats {
	return ApiStats{
		Start: r.Start,
		End:   r.End,
		Summary: ApiStatsSummary{
			Queries:       r.Summary.Queries,
			Cached:        r.Summary.Cached,
			Forwarded:     r.Summary.Forwarded,
			Blocked:       r.Summary.Blocked,
			Filtered:      r.Summary.Filtered,
			Local:         r.Summary.Local,
			Dropped:       r.Summary.Dropped,
			Errors:        r.Summary.Errors,
			AvgResponseMs: r.Summary.AvgResponseMs,
			CacheHitRate:  r.Summary.CacheHitRate,
		},
		ByResponseType:    r.ByResponseType,
		ByQueryType:       r.ByQueryType,
		ByResponseCode:    r.ByResponseCode,
		PerHour:           toAPIHourPoints(r.PerHour),
		TopDomains:        toAPINameCounts(r.TopDomains),
		TopBlockedDomains: toAPINameCounts(r.TopBlockedDomains),
		TopClients:        toAPINameCounts(r.TopClients),
		Lists: ApiListCounts{
			Denylist:  r.Lists.Denylist,
			Allowlist: r.Lists.Allowlist,
		},
		Cache: ApiCacheStats{Entries: r.CacheEntries},
	}
}

func toAPINameCounts(in []stats.NameCount) []ApiNameCount {
	out := make([]ApiNameCount, 0, len(in))
	for _, nc := range in {
		out = append(out, ApiNameCount{Name: nc.Name, Count: nc.Count})
	}

	return out
}

func toAPIHourPoints(in []stats.HourPoint) []ApiHourPoint {
	out := make([]ApiHourPoint, 0, len(in))
	for _, p := range in {
		out = append(out, ApiHourPoint{
			Hour: p.Hour, Queries: p.Queries, Blocked: p.Blocked, Filtered: p.Filtered,
		})
	}

	return out
}
