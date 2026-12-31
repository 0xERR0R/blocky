package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/sirupsen/logrus"
)

const (
	upstreamTreeResolverType = "upstream_tree"
)

type UpstreamTreeResolver struct {
	configurable[*config.Upstreams]
	typed

	branches map[string]Resolver
	// clients has the names of the groups, classified once: by their form in lower case, in which
	// a client's name is compared with them, each with the names that have it
	clients clientIndex[[]string]
	// byAddress has the groups whose name is the address of a client, as net.IP writes it
	byAddress map[netip.Addr]string
}

func NewUpstreamTreeResolver(ctx context.Context, cfg config.Upstreams, bootstrap *Bootstrap) (Resolver, error) {
	if len(cfg.Groups[upstreamDefaultCfgName]) == 0 {
		return nil, fmt.Errorf("no external DNS resolvers configured as default upstream resolvers. "+
			"Please configure at least one under '%s' configuration name", upstreamDefaultCfgName)
	}

	branches, err := createUpstreamBranches(ctx, cfg, bootstrap)
	if err != nil {
		return nil, err
	}

	if len(branches) == 1 {
		for _, r := range branches {
			return r, nil
		}
	}

	// return resolver that forwards request to specific resolver branch depending on the client
	r := UpstreamTreeResolver{
		configurable: withConfig(&cfg),
		typed:        withType(upstreamTreeResolverType),

		branches:  branches,
		clients:   newClientIndex(groupsByID(branches)),
		byAddress: groupsByAddress(branches),
	}

	return &r, nil
}

func groupsByID(branches map[string]Resolver) map[string][]string {
	byID := make(map[string][]string, len(branches))

	for group := range branches {
		id := strings.ToLower(group)
		byID[id] = append(byID[id], group)
	}

	return byID
}

func groupsByAddress(branches map[string]Resolver) map[netip.Addr]string {
	byAddress := make(map[netip.Addr]string)

	for group := range branches {
		// an address in another spelling is not the text of a client's address
		if addr, err := netip.ParseAddr(group); err == nil && addr.Unmap().String() == group {
			byAddress[addr.Unmap()] = group
		}
	}

	return byAddress
}

func createUpstreamBranches(
	ctx context.Context, cfg config.Upstreams, bootstrap *Bootstrap,
) (map[string]Resolver, error) {
	branches := make(map[string]Resolver, len(cfg.Groups))
	errs := make([]error, 0, len(cfg.Groups))

	for group, upstreams := range cfg.Groups {
		var (
			upstream Resolver
			err      error
		)

		groupConfig := config.NewUpstreamGroup(group, cfg, upstreams)

		switch cfg.Strategy {
		case config.UpstreamStrategyParallelBest:
			fallthrough
		case config.UpstreamStrategyRandom:
			upstream, err = NewParallelBestResolver(ctx, groupConfig, bootstrap)
		case config.UpstreamStrategyStrict:
			upstream, err = NewStrictResolver(ctx, groupConfig, bootstrap)
		}

		if err != nil {
			errs = append(errs, fmt.Errorf("group %s: %w", group, err))

			continue
		}

		branches[group] = upstream
	}

	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}

	return branches, nil
}

func (r *UpstreamTreeResolver) Name() string {
	return r.String()
}

func (r *UpstreamTreeResolver) String() string {
	result := make([]string, 0, len(r.branches))

	for group, res := range r.branches {
		result = append(result, fmt.Sprintf("%s (%s)", group, res.Type()))
	}

	return fmt.Sprintf("%s upstreams %q", upstreamTreeResolverType, strings.Join(result, ", "))
}

func (r *UpstreamTreeResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	ctx, logger := r.log(ctx)

	group := r.upstreamGroupByClient(logger, request)

	// delegate request to group resolver
	if isDebugEnabled(logger) {
		logger.WithField("resolver", fmt.Sprintf("%s (%s)", group, r.branches[group].Type())).
			Debug("delegating to resolver")
	}

	resp, err := r.branches[group].Resolve(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("upstream resolution failed for group '%s': %w", group, err)
	}

	return resp, nil
}

// upstreamGroupByClient returns the upstream group of request, which the request then keeps: the
// resolvers above that keep answers by group ask for it too, and the query goes to the group
// under which they keep its answer
func (r *UpstreamTreeResolver) upstreamGroupByClient(logger *logrus.Entry, request *model.Request) string {
	if request.UpstreamGroup == "" {
		request.UpstreamGroup = r.groupOfClient(logger, request)
	}

	return request.UpstreamGroup
}

func (r *UpstreamTreeResolver) groupOfClient(logger *logrus.Entry, request *model.Request) string {
	// try IP
	if addr, ok := netip.AddrFromSlice(request.ClientIP); ok {
		if group, exists := r.byAddress[addr.Unmap()]; exists {
			return group
		}
	}

	// a client matches few groups: their slice is not allocated
	var few [4]string

	groups := few[:0]

	// try client names
	for _, name := range request.ClientNames {
		name = strings.ToLower(name)
		groups = append(groups, r.clients.byID[name]...)

		for _, glob := range r.clients.names {
			if matched, _ := filepath.Match(glob.pattern, name); matched {
				groups = append(groups, glob.value...)
			}
		}
	}

	// try CIDR (only if no client name matched)
	if len(groups) == 0 {
		for _, cidr := range r.clients.cidrs {
			if cidr.ipNet.Contains(request.ClientIP) {
				groups = append(groups, cidr.value...)
			}
		}
	}

	if len(groups) > 0 {
		if len(groups) > 1 {
			// Pick the same group for every request of the client: the DNSSEC resolver keys its
			// validation cache by this group, and its sub-queries must reach the same group.
			slices.Sort(groups)

			logger.WithFields(logrus.Fields{
				"clientNames": request.ClientNames,
				"clientIP":    request.ClientIP.String(),
				"groups":      slices.Clone(groups),
			}).Warn("client matches multiple groups")
		}

		return groups[0]
	}

	return upstreamDefaultCfgName
}
