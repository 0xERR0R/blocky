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
		if namesOne(so) {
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
	subnet := upstreamOption(r.cfg, request)

	if query := withSubnet(request.Req, subnet); query != request.Req {
		_, logger := r.log(ctx)

		if subnet == nil {
			logger.Debug("remove edns0 subnet option")
		} else {
			logger.Debugf("set edns0 subnet option address: %s", subnet.Address)
		}

		// The query goes on as a copy. The request stays as the client sent it: a resolver above
		// that asks again with it (DNSSEC, DNS64) then gets the same subnet for its query.
		sent := *request
		sent.Req = query
		request = &sent
	}

	return r.next.Resolve(ctx, request)
}

// withSubnet returns query as it goes to the upstream with subnet, the option that
// upstreamOption gives for it: query itself if that is the option that it has, and else a copy
// without a client subnet, or with subnet in the place of one. It is the one place that makes
// the query so: what names the query in the cache of resolution failures is made here too.
func withSubnet(query *dns.Msg, subnet *dns.EDNS0_SUBNET) *dns.Msg {
	if subnet == util.GetEdns0Option[*dns.EDNS0_SUBNET](query) {
		return query
	}

	sent := util.CopyMsg(query)

	if subnet == nil {
		util.RemoveEdns0OptionKeepRecord[*dns.EDNS0_SUBNET](sent)
	} else {
		util.SetEdns0Option(sent, subnet)
	}

	return sent
}

// upstreamOption returns the EDNS Client Subnet option with which the query of request goes to
// the upstream, or nil if it goes without one. It is the one place that says so: ECSResolver
// makes the query so, and what the cache keeps of its answer follows from it.
func upstreamOption(cfg *config.ECS, request *model.Request) *dns.EDNS0_SUBNET {
	so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)

	// Without any ECS setting the option of the client goes on. One with a prefix of 0 does so
	// with every setting: it names no subnet and says that none is to be added (RFC 7871 §7.1.2),
	// and has the address family of the transport where it is sent (see sentTo).
	if !cfg.IsEnabled() || (so != nil && so.SourceNetmask == 0) {
		return inQuery(so)
	}

	// With an ECS setting on, the client's own option goes to the upstream only with ecs.forward.
	// Without it the option is removed, whether or not a mask sets another in its place.
	own := so
	if !cfg.Forward {
		so = nil
	}

	// A mask sets the subnet of the client's address, or of the address of an option that is sent
	// on, if the mask for its address family is set in the configuration. The family of an option
	// is its FAMILY field, whatever form its address has (RFC 7871 §6).
	from := clientOption(cfg, own, request.ClientIP)
	if so != nil && so.Address != nil {
		from = so
	}

	if from.Family == ecsFamilyIPv4 && cfg.IPv4Mask > 0 {
		if mip, err := maskIP(from.Address, cfg.IPv4Mask); err == nil {
			return newEdnsSubnetOption(mip, ecsFamilyIPv4, cfg.IPv4Mask)
		}
	} else if from.Family == ecsFamilyIPv6 && cfg.IPv6Mask > 0 {
		if mip, err := maskIP(from.Address, cfg.IPv6Mask); err == nil {
			return newEdnsSubnetOption(mip, ecsFamilyIPv6, cfg.IPv6Mask)
		}
	}

	return inQuery(so)
}

// namesOne reports whether option names one address: it has the full prefix of its address family
func namesOne(option *dns.EDNS0_SUBNET) bool {
	return option != nil && option.Address != nil &&
		((option.Family == ecsFamilyIPv4 && option.SourceNetmask == ecsMaskIPv4) ||
			(option.Family == ecsFamilyIPv6 && option.SourceNetmask == ecsMaskIPv6))
}

// clientOption returns the ECS option that names the address of a client alone, in the address
// family of that address: own, the option of the client's query, when ecs.useAsClient takes its
// address for the client's, and else one of ip, the address that the query came from
func clientOption(cfg *config.ECS, own *dns.EDNS0_SUBNET, ip net.IP) *dns.EDNS0_SUBNET {
	if cfg.UseAsClient && namesOne(own) {
		return own
	}

	if ip4 := ip.To4(); ip4 != nil {
		return newEdnsSubnetOption(ip4, ecsFamilyIPv4, config.ECSv4Mask(ecsMaskIPv4))
	}

	return newEdnsSubnetOption(ip, ecsFamilyIPv6, config.ECSv6Mask(ecsMaskIPv6))
}

// inQuery returns option as a query has it: SCOPE PREFIX-LENGTH, "In queries, it MUST be set to
// 0" (RFC 7871 §6), also in an option that is sent on and that came with another scope
func inQuery(option *dns.EDNS0_SUBNET) *dns.EDNS0_SUBNET {
	if option == nil || option.SourceScope == ecsSourceScope {
		return option
	}

	sent := *option
	sent.SourceScope = ecsSourceScope

	return &sent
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

	sent := util.CopyMsg(query)
	util.SetEdns0Option(sent, withoutAddress(to))

	return sent
}

// ClientSubnet returns the client subnet that option names: the bits of its address that its
// source prefix holds, in the address family of its FAMILY field. An option that names none
// gives the Prefix that is not valid.
func ClientSubnet(option *dns.EDNS0_SUBNET) netip.Prefix {
	address, _ := netip.AddrFromSlice(option.Address)
	if option.Family == ecsFamilyIPv4 {
		address = address.Unmap()
	}

	prefix, _ := address.Prefix(int(option.SourceNetmask))

	return prefix
}

// answersSubnetOf reports whether reply may be the reply to query by its ECS option. To a query
// without the option every reply may be: no option of it is read. To a query with it, a reply
// has none, or one whose family, source prefix and address bits "match the non-zero fields in
// the corresponding query": any other "MUST be dropped" (RFC 7871 §7.3), and so is one with more
// than one such option, of which none is its subnet or its scope (see RefusalRcode).
func answersSubnetOf(query, reply *dns.Msg) bool {
	sent := util.GetEdns0Option[*dns.EDNS0_SUBNET](query)
	if sent == nil {
		return true
	}

	if util.HasMultipleEdns0Options[*dns.EDNS0_SUBNET](reply) {
		return false
	}

	answered := util.GetEdns0Option[*dns.EDNS0_SUBNET](reply)
	if answered == nil {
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
		(ClientSubnet(sent).Addr().IsUnspecified() || ClientSubnet(answered) == ClientSubnet(sent))
}

// refusedSubnet returns the ECS option of query if reply refuses a query "that includes a
// non-zero ADDRESS" (RFC 7871 §7.1.3), and nil for every other reply
func refusedSubnet(query, reply *dns.Msg) *dns.EDNS0_SUBNET {
	sent := util.GetEdns0Option[*dns.EDNS0_SUBNET](query)
	if reply == nil || reply.Rcode != dns.RcodeRefused || sent == nil || sent.SourceNetmask == 0 {
		return nil
	}

	return sent
}

// forSubnetAlone gives reply, the answer to the query asked again with no address, a scope above
// the prefix (a full prefix: its own): "valid only to answer client queries that specify exactly
// the same SOURCE PREFIX-LENGTH" (RFC 7871 §7.3.1). With 0 a cache below gives it to every subnet.
func forSubnetAlone(reply *dns.Msg, subnet *dns.EDNS0_SUBNET) {
	if util.IsFailureRcode(reply.Rcode) {
		return
	}

	scope := ecsMaskIPv6
	if subnet.Family == ecsFamilyIPv4 {
		scope = ecsMaskIPv4
	}

	if subnet.SourceNetmask < scope {
		scope = subnet.SourceNetmask + 1
	}

	util.SetEdns0Option(reply, withScope(subnet, scope))
}

// takenFor returns reply, which isReplyTo took for the reply to query, as it is passed on: without
// its OPT record if query had none (RFC 6891 §7: the padding or the UDP buffer floor added one for
// the upstream), and without its ECS options if query had none, which nothing above then reads.
func takenFor(query, reply *dns.Msg) *dns.Msg {
	if query.IsEdns0() == nil {
		util.RemoveEdns0Record(reply)
	} else if util.GetEdns0Option[*dns.EDNS0_SUBNET](query) == nil {
		util.RemoveEdns0OptionKeepRecord[*dns.EDNS0_SUBNET](reply)
	}

	return reply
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

// ClientAddress returns the address of the client of a query, in its address family: that of own,
// the ECS option of the query, when ecs.useAsClient takes it for the client's, and else ip, the
// address that the query came from. No address gives the Addr that is not valid.
func ClientAddress(cfg *config.ECS, own *dns.EDNS0_SUBNET, ip net.IP) netip.Addr {
	return ClientSubnet(clientOption(cfg, own, ip)).Addr()
}

// maskIP masks the IP with the given mask and return an error if the mask is invalid. The type of
// the mask says the address family: an IPv4-mapped address is an IPv6 address under an IPv6 mask.
func maskIP[maskType ECSMask](ip net.IP, mask maskType) (net.IP, error) {
	address, bits := ip.To16(), int(ecsMaskIPv6)
	if _, isIPv4 := any(mask).(config.ECSv4Mask); isIPv4 {
		address, bits = ip.To4(), int(ecsMaskIPv4)
	}

	subnet := net.CIDRMask(int(mask), bits)
	if address == nil || subnet == nil {
		return nil, fmt.Errorf("no ECS mask of %d bits for the IP %s", mask, ip)
	}

	return address.Mask(subnet), nil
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
