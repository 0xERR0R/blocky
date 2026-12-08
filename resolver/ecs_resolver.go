package resolver

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// https://www.rfc-editor.org/rfc/rfc7871.html#section-6
const (
	ecsSourceScope = uint8(0)

	ecsMaskIPv4 = uint8(net.IPv4len * 8)
	ecsMaskIPv6 = uint8(net.IPv6len * 8)
)

// https://www.iana.org/assignments/address-family-numbers/address-family-numbers.xhtml
const (
	ecsFamilyIPv4 = uint16(iota + 1)
	ecsFamilyIPv6
)

// ECSMask is an interface for all ECS subnet masks as type constraint for generics
type ECSMask interface {
	config.ECSv4Mask | config.ECSv6Mask
}

// ECSClientResolver adopts the EDNS Client Subnet address of a request as the internal
// client IP (the ecs.useAsClient option).
type ECSClientResolver struct {
	configurable[*config.ECS]
	NextResolver
	typed
}

// NewECSClientResolver creates a new resolver instance which uses the ECS subnet as client IP
func NewECSClientResolver(cfg config.ECS) ChainedResolver {
	return &ECSClientResolver{
		configurable: withConfig(&cfg),
		typed:        withType("ecs_as_client"),
	}
}

// Resolve adopts the request's full-prefix EDNS Client Subnet address as the internal
// client IP (when ecs.useAsClient is enabled) and delegates to the next resolver.
//
// It must run above the client-name lookup and the cache so the ECS-derived client identity
// is used for those features and survives cache hits (the cache short-circuits the chain on a
// hit, so anything below it never runs for cached answers).
func (r *ECSClientResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if r.cfg.UseAsClient {
		_, logger := r.log(ctx)

		// A full prefix (/32 for IPv4, /128 for IPv6) identifies a single client, so the
		// subnet address can stand in for the connecting client's IP.
		so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)
		if so != nil && so.Address != nil && ((so.Family == ecsFamilyIPv4 && so.SourceNetmask == ecsMaskIPv4) ||
			(so.Family == ecsFamilyIPv6 && so.SourceNetmask == ecsMaskIPv6)) {
			logger.Debugf("using request's edns0 address as internal client IP: %s", so.Address)
			request.ClientIP = so.Address
		}
	}

	return r.next.Resolve(ctx, request)
}

// IsEnabled implements `config.Configurable`.
func (r *ECSClientResolver) IsEnabled() bool {
	return r.cfg.UseAsClient
}

// LogConfig implements `config.Configurable`.
func (r *ECSClientResolver) LogConfig(logger *logrus.Entry) {
	logger.Infof("use ECS subnet as client = %t", r.cfg.UseAsClient)
}

// ECSResolver is responsible for adding the EDNS Client Subnet information as EDNS0 option.
type ECSResolver struct {
	configurable[*config.ECS]
	NextResolver
	typed
}

// NewECSResolver creates new resolver instance which adds the subnet information as EDNS0 option
func NewECSResolver(cfg config.ECS) ChainedResolver {
	return &ECSResolver{
		configurable: withConfig(&cfg),
		typed:        withType("extended_client_subnet"),
	}
}

// Resolve adds, forwards or removes the EDNS Client Subnet option on the request before it is
// sent upstream (see upstreamOption). Adopting the ECS subnet as the internal client IP
// (ecs.useAsClient) is handled separately by the ECSClientResolver, which runs above the
// client-name lookup and the cache.
func (r *ECSResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)

	if subnet := upstreamOption(r.cfg, request); subnet != so {
		_, logger := r.log(ctx)

		if subnet == nil {
			logger.Debug("remove edns0 subnet option")
			util.RemoveEdns0OptionKeepRecord[*dns.EDNS0_SUBNET](request.Req)
		} else {
			logger.Debugf("set edns0 subnet option address: %s", subnet.Address)
			util.SetEdns0Option(request.Req, subnet)
		}
	}

	return r.next.Resolve(ctx, request)
}

// upstreamOption returns the EDNS Client Subnet option with which the query of request goes to
// the upstream, or nil if it goes without one. It is the one place that says so: ECSResolver
// makes the query so, and what the cache keeps of its answer follows from it.
func upstreamOption(cfg *config.ECS, request *model.Request) *dns.EDNS0_SUBNET {
	so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)

	// Without any ECS setting the option of the client goes on as it is. One with a prefix of 0
	// does so with every setting: it names no subnet and says that none is to be added (RFC 7871
	// §7.1.2).
	if !cfg.IsEnabled() || (so != nil && so.SourceNetmask == 0) {
		return so
	}

	// With an ECS setting on, the client's own option goes to the upstream only with ecs.forward.
	// Without it the option is removed, whether or not a mask sets another in its place.
	if !cfg.Forward {
		so = nil
	}

	// A mask sets the subnet of the client IP, or of the address of an option that is sent on,
	// if that is IPv4 or IPv6 and the mask for it is set in the configuration
	subIP := request.ClientIP
	if so != nil && so.Address != nil {
		subIP = so.Address
	}

	if ip := subIP.To4(); ip != nil && cfg.IPv4Mask > 0 {
		if mip, err := maskIP(ip, cfg.IPv4Mask); err == nil {
			return newEdnsSubnetOption(mip, ecsFamilyIPv4, cfg.IPv4Mask)
		}
	} else if ip := subIP.To16(); ip != nil && cfg.IPv6Mask > 0 {
		if mip, err := maskIP(ip, cfg.IPv6Mask); err == nil {
			return newEdnsSubnetOption(mip, ecsFamilyIPv6, cfg.IPv6Mask)
		}
	}

	return so
}

// network returns the client subnet that option names: the bits of its address that its source
// prefix holds. An option that names none gives the Prefix that is not valid.
func network(option *dns.EDNS0_SUBNET) netip.Prefix {
	address, _ := netip.AddrFromSlice(option.Address)
	if option.Family == ecsFamilyIPv4 {
		address = address.Unmap()
	}

	prefix, _ := address.Prefix(int(option.SourceNetmask))

	return prefix
}

// answersSubnetOf reports whether reply may be the reply to query by its ECS option: it has
// none, or query has none, or the option has the family, the source prefix and the address
// bits of the one of query that are not zero. Any other reply MUST be dropped (RFC 7871 §7.3).
func answersSubnetOf(query, reply *dns.Msg) bool {
	sent := util.GetEdns0Option[*dns.EDNS0_SUBNET](query)
	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](reply)

	if sent == nil || answered == nil {
		return true
	}

	if sent.Family != 0 && answered.Family != sent.Family {
		return false
	}

	return sent.SourceNetmask == 0 ||
		(answered.SourceNetmask == sent.SourceNetmask && network(answered) == network(sent))
}

// asClientOf makes request one of a client of subnet: it comes from the address of the subnet,
// which a mask takes, and has its option, which goes on where a client's does. It reports
// whether the query of request then goes to the upstream with subnet (see upstreamOption).
func asClientOf(cfg *config.ECS, request *model.Request, subnet *dns.EDNS0_SUBNET) bool {
	option := *subnet
	option.SourceScope = 0

	request.ClientIP = subnet.Address
	util.SetEdns0Option(request.Req, &option)

	sent := upstreamOption(cfg, request)

	return sent != nil && subnetName(sent) == subnetName(subnet)
}

// maskIP masks the IP with the given mask and return an error if the mask is invalid
func maskIP[maskType ECSMask](ip net.IP, mask maskType) (net.IP, error) {
	_, mip, err := net.ParseCIDR(fmt.Sprintf("%s/%d", ip.String(), mask))
	if err != nil {
		return nil, fmt.Errorf("failed to parse CIDR for ECS mask (IP: %s, mask: %d): %w", ip, mask, err)
	}

	return mip.IP, nil
}

// newEdnsSubnetOption( creates a new EDNS0 subnet option with the given IP, family and mask
func newEdnsSubnetOption[maskType ECSMask](ip net.IP, family uint16, mask maskType) *dns.EDNS0_SUBNET {
	return &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		SourceScope:   ecsSourceScope,
		Family:        family,
		SourceNetmask: uint8(mask),
		Address:       ip,
	}
}
