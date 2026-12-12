package resolver

import (
	"context"
	"fmt"
	"net"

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
	if r.cfg.IsEnabled() {
		_, logger := r.log(ctx)

		so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)

		// Adopting the ECS subnet as the internal client IP (ecs.useAsClient) happens in the
		// ECSClientResolver, which runs above the client-name lookup and the cache.

		// Set the Edns0 subnet option when the configuration adds a subnet or provides a netmask
		if r.cfg.HasNetmask() || r.cfg.HasAddedSubnet() {
			r.setSubnet(so, request, logger)
		}

		// Remove the Edns0 subnet option unless the configuration sets a subnet, a netmask, or enabled forwarding
		if !r.cfg.HasNetmask() && so != nil && !r.cfg.Forward && !r.cfg.HasAddedSubnet() {
			logger.Debug("remove edns0 subnet option")
			util.RemoveEdns0OptionKeepRecord[*dns.EDNS0_SUBNET](request.Req)
		}
	}

	return r.next.Resolve(ctx, request)
}

// setSubnet appends the subnet information to the request as EDNS0 option
// if the client IP is IPv4 or IPv6 and the corresponding mask is set in the configuration
func (r *ECSResolver) setSubnet(so *dns.EDNS0_SUBNET, request *model.Request, logger *logrus.Entry) {
	var edsOption *dns.EDNS0_SUBNET

	if so != nil && r.cfg.Forward && so.Address != nil {
		// Forwarding an ECS has highest priority, when enabled
		edsOption = newEdnsSubnetOption(so.Address, r.cfg.IPv4Mask, r.cfg.IPv6Mask)
	}

	if edsOption == nil {
		// When setting a fixed subnet, choose between IPv4 and IPv6 based on incoming request
		referenceIP := request.ClientIP
		if so != nil && so.Address != nil {
			referenceIP = so.Address
		}

		if referenceIP.To4() != nil && r.cfg.AddIPv4Subnet != nil {
			ones, _ := r.cfg.AddIPv4Subnet.Mask.Size()
			edsOption = newEdnsSubnetOption(r.cfg.AddIPv4Subnet.IP, config.ECSv4Mask(ones), 0)
		} else if referenceIP.To16() != nil && r.cfg.AddIPv6Subnet != nil {
			ones, _ := r.cfg.AddIPv6Subnet.Mask.Size()
			edsOption = newEdnsSubnetOption(r.cfg.AddIPv6Subnet.IP, 0, config.ECSv6Mask(ones))
		}
	}

	if edsOption == nil {
		// Building an ECS from client IP has the lowest preference
		edsOption = newEdnsSubnetOption(request.ClientIP, r.cfg.IPv4Mask, r.cfg.IPv6Mask)
	}

	if edsOption != nil {
		logger.Debugf("set edns0 subnet option address: %s", edsOption.Address)
		util.SetEdns0Option(request.Req, edsOption)
	}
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
func newEdnsSubnetOption(ip net.IP, maskv4 config.ECSv4Mask, maskv6 config.ECSv6Mask) *dns.EDNS0_SUBNET {
	if ipv4 := ip.To4(); ipv4 != nil && maskv4 > 0 {
		if mip, err := maskIP(ipv4, maskv4); err == nil {
			return &dns.EDNS0_SUBNET{
				Code:          dns.EDNS0SUBNET,
				SourceScope:   ecsSourceScope,
				Family:        ecsFamilyIPv4,
				SourceNetmask: uint8(maskv4),
				Address:       mip,
			}
		}
	} else if ipv6 := ip.To16(); ipv6 != nil && maskv6 > 0 {
		if mip, err := maskIP(ipv6, maskv6); err == nil {
			return &dns.EDNS0_SUBNET{
				Code:          dns.EDNS0SUBNET,
				SourceScope:   ecsSourceScope,
				Family:        ecsFamilyIPv6,
				SourceNetmask: uint8(maskv6),
				Address:       mip,
			}
		}
	}
	return nil
}
