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
// sent upstream. Adopting the ECS subnet as the internal client IP (ecs.useAsClient) is handled
// separately by the ECSClientResolver, which runs above the client-name lookup and the cache.
func (r *ECSResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)

	// SCOPE PREFIX-LENGTH: "In queries, it MUST be set to 0" (RFC 7871 §6), in one that is sent
	// on as in one that is made here
	if so != nil {
		so.SourceScope = ecsSourceScope
	}

	// An option with a prefix of 0 names no subnet and says that none is to be added (RFC 7871
	// §7.1.2): it goes to the upstream with every setting, in the address family of the
	// transport (see sentTo).
	if r.cfg.IsEnabled() && (so == nil || so.SourceNetmask > 0) {
		_, logger := r.log(ctx)

		// Adopting the ECS subnet as the internal client IP (ecs.useAsClient) happens in the
		// ECSClientResolver, which runs above the client-name lookup and the cache.

		// With an ECS setting on, the client's own option goes to the upstream only with ecs.forward.
		// Without it the option is removed, whether or not a mask sets another in its place.
		if so != nil && !r.cfg.Forward {
			logger.Debug("remove edns0 subnet option")
			util.RemoveEdns0OptionKeepRecord[*dns.EDNS0_SUBNET](request.Req)
		}

		// Set the Edns0 subnet option if the client IP is IPv4 or IPv6 and the masks are set in the configuration
		if r.cfg.IPv4Mask > 0 || r.cfg.IPv6Mask > 0 {
			r.setSubnet(so, request, logger)
		}
	}

	return r.next.Resolve(ctx, request)
}

// setSubnet appends the subnet information to the request as EDNS0 option
// if the client IP is IPv4 or IPv6 and the corresponding mask is set in the configuration
func (r *ECSResolver) setSubnet(so *dns.EDNS0_SUBNET, request *model.Request, logger *logrus.Entry) {
	var subIP net.IP
	if so != nil && r.cfg.Forward && so.Address != nil {
		subIP = so.Address
	} else {
		subIP = request.ClientIP
	}

	var edsOption *dns.EDNS0_SUBNET

	if ip := subIP.To4(); ip != nil && r.cfg.IPv4Mask > 0 {
		if mip, err := maskIP(ip, r.cfg.IPv4Mask); err == nil {
			edsOption = newEdnsSubnetOption(mip, ecsFamilyIPv4, r.cfg.IPv4Mask)
		}
	} else if ip := subIP.To16(); ip != nil && r.cfg.IPv6Mask > 0 {
		if mip, err := maskIP(ip, r.cfg.IPv6Mask); err == nil {
			edsOption = newEdnsSubnetOption(mip, ecsFamilyIPv6, r.cfg.IPv6Mask)
		}
	}

	if edsOption != nil {
		logger.Debugf("set edns0 subnet option address: %s", edsOption.Address)
		util.SetEdns0Option(request.Req, edsOption)
	}
}

// withoutAddress returns the ECS option with "no ADDRESS set, i.e., SOURCE PREFIX-LENGTH is set
// to 0", for a query that goes to the address to: its "FAMILY SHOULD be set to the transport over
// which the query is sent". With it the upstream "MUST NOT add the client's address" (RFC 7871 §7.1.2).
func withoutAddress(to net.IP) *dns.EDNS0_SUBNET {
	if to.To4() != nil {
		return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: ecsFamilyIPv4, Address: net.IPv4zero.To4()}
	}

	return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: ecsFamilyIPv6, Address: net.IPv6zero}
}

// sentTo returns query as it goes to the address to of an upstream: an ECS option with a prefix
// of 0 is the one for that transport (see withoutAddress). A query without one is not changed.
func sentTo(query *dns.Msg, to net.IP) *dns.Msg {
	so := util.GetEdns0Option[*dns.EDNS0_SUBNET](query)
	if so == nil || so.SourceNetmask > 0 {
		return query
	}

	sent := query.Copy()
	util.SetEdns0Option(sent, withoutAddress(to))

	return sent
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
// none, or query has none, or its family, source prefix and address bits "match the non-zero
// fields in the corresponding query". Any other reply "MUST be dropped" (RFC 7871 §7.3).
func answersSubnetOf(query, reply *dns.Msg) bool {
	sent := util.GetEdns0Option[*dns.EDNS0_SUBNET](query)
	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](reply)

	if sent == nil || answered == nil {
		return true
	}

	if sent.Family != 0 && answered.Family != sent.Family {
		return false
	}

	if sent.SourceNetmask == 0 {
		return true
	}

	// to a prefix without address bits the upstream answers with the address that it used
	return answered.SourceNetmask == sent.SourceNetmask &&
		(network(sent).Addr().IsUnspecified() || network(answered) == network(sent))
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
