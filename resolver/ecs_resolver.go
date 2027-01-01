package resolver

import (
	"cmp"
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

	// ecsSentOnIPv4 and ecsSentOnIPv6 are the most bits of a client's option that are sent on
	// when no mask is set for its address family: resolvers "are strongly encouraged to conceal
	// part of the user's IP address" (RFC 7871 §11.1, which names 24 and 56 bits)
	ecsSentOnIPv4 = config.ECSv4Mask(24)
	ecsSentOnIPv6 = config.ECSv6Mask(56)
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

// ECSRefusalResolver refuses a request whose EDNS Client Subnet option is not used (see
// unusedOption), whatever would reply to it: it is right below the query check, above every
// resolver that replies to a query. The health check at the head of the chain asks its rule.
type ECSRefusalResolver struct {
	configurable[*config.ECS]
	NextResolver
	typed
}

// NewECSRefusalResolver creates a new resolver instance which refuses an ECS option that is not used
func NewECSRefusalResolver(cfg config.ECS) ChainedResolver {
	return &ECSRefusalResolver{
		configurable: withConfig(&cfg),
		typed:        withType("ecs_refusal"),
	}
}

// Resolve refuses the request if its ECS option is not used: "If, for any reason, the Intermediate
// Nameserver does not want to use the information in an ECS option it receives [...], it SHOULD
// drop the query and return a REFUSED response" (RFC 7871 §7.5; §7.1.1 and §7.3.2 say the same).
func (r *ECSRefusalResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if unusedOption(r.cfg, request) {
		return model.NewResponseWithRcode(request, dns.RcodeRefused, model.ResponseTypeECSREFUSED,
			"ECS option not used"), nil
	}

	return r.next.Resolve(ctx, request)
}

// IsEnabled implements `config.Configurable`: ECS is in use, and there is an option that
// unusedOption refuses
func (r *ECSRefusalResolver) IsEnabled() bool {
	return r.cfg.IsEnabled() && (!r.cfg.Forward || r.cfg.UseAsClient)
}

// LogConfig implements `config.Configurable`.
func (r *ECSRefusalResolver) LogConfig(logger *logrus.Entry) {
	logger.Info("a query with an ECS option that is not used is refused")
}

// unusedOption reports whether the query of request has an ECS option that is not used, with ECS
// on. One without address bits names no network and is used (RFC 7871 §7.5). Of the others:
//   - with ecs.useAsClient, one that names a subnet and not one address: "too little address
//     information" (§7.5) to tell a client by, also when ecs.forward sends it on and when it holds
//     the address that the query came from, which the answer would then be for
//   - without ecs.forward, one that names another network than the client's (the option's own
//     address once ecs.useAsClient took it)
func unusedOption(cfg *config.ECS, request *model.Request) bool {
	so := util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req)
	if so == nil || !cfg.IsEnabled() {
		return false
	}

	named := ClientSubnet(so)
	if !named.IsValid() || named.Addr().IsUnspecified() {
		return false
	}

	if cfg.UseAsClient && !namesOne(so) {
		return true
	}

	// the address families are compared before the networks: no IPv6 subnet holds an IPv4 address
	return !cfg.Forward && !named.Contains(ClientAddress(cfg, so, request.ClientIP))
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

		// The query goes on as a copy. The request stays as the client sent it: a resolver above
		// that asks again with it (DNSSEC, DNS64) then gets the same subnet for its query.
		sent := *request
		sent.Req = util.CopyMsg(request.Req)
		request = &sent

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
	option, _ := subnetFor(cfg, util.GetEdns0Option[*dns.EDNS0_SUBNET](request.Req), request.ClientIP)

	return option
}

// OwnIdentityBlock returns the address block that a query with the ECS option own, from the
// address ip, is answered for as for blocky itself, because its address is unroutable (see
// subnetFor): as the ECS option of an answer for that block. Every other query has none.
func OwnIdentityBlock(cfg *config.ECS, own *dns.EDNS0_SUBNET, ip net.IP) *dns.EDNS0_SUBNET {
	if own == nil {
		// no reply to a query without the option names a block
		return nil
	}

	_, block := subnetFor(cfg, own, ip)
	if !block.IsValid() {
		return nil
	}

	family, bits := ecsFamilyIPv6, uint8(block.Bits()) //nolint:gosec // a prefix has at most 128 bits
	if block.Addr().Is4() {
		family = ecsFamilyIPv4
	}

	return &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: family, Address: block.Addr().AsSlice(), SourceNetmask: bits, SourceScope: bits,
	}
}

// subnetFor returns the ECS option with which a query with the option so, from the address ip,
// goes to the upstream, or nil if it goes without one. If that is because its address is
// unroutable, it also returns the block of that address.
func subnetFor(cfg *config.ECS, so *dns.EDNS0_SUBNET, ip net.IP) (*dns.EDNS0_SUBNET, netip.Prefix) {
	// An option with a prefix of 0 goes on with every setting: it names no subnet and says that
	// none is to be added (RFC 7871 §7.1.2). It has the address family of the transport where it
	// is sent (see sentTo).
	if so != nil && so.SourceNetmask == 0 {
		return inQuery(so), netip.Prefix{}
	}

	// Without an ECS setting no subnet goes, and none is made of the client's address
	if !cfg.IsEnabled() {
		return nil, netip.Prefix{}
	}

	// The client's own option goes to the upstream only with ecs.forward. Without it the option
	// is removed in every configuration, whether or not a mask sets another in its place.
	own := so
	if !cfg.Forward {
		so = nil
	}

	// A mask sets the subnet of the client's address, or of the address of an option that is sent
	// on, if the mask for its address family is set in the configuration. The family of an option
	// is its FAMILY field, whatever form its address has (RFC 7871 §6).
	from, mask4, mask6 := clientOption(cfg, own, ip), cfg.IPv4Mask, cfg.IPv6Mask
	if so != nil && so.Address != nil {
		// without a mask for its family an option that is sent on still has a longest prefix
		from = so
		mask4, mask6 = cmp.Or(mask4, ecsSentOnIPv4), cmp.Or(mask6, ecsSentOnIPv6)
	}

	var masked *dns.EDNS0_SUBNET

	switch from.Family {
	case ecsFamilyIPv4:
		masked = maskedOption(from.Address, ecsFamilyIPv4, mask4, own)
	case ecsFamilyIPv6:
		masked = maskedOption(from.Address, ecsFamilyIPv6, mask6, own)
	}

	if masked == nil {
		return inQuery(so), netip.Prefix{}
	}

	// Resolvers "SHOULD at least treat unroutable addresses, such as some of the address blocks
	// defined in [RFC6890], as equivalent to the Recursive Resolver's own identity" (RFC 7871
	// §11.3): no subnet goes. A prefix without address bits names no address, and goes on.
	if named := ClientSubnet(from); !cfg.SendUnroutable && !named.Addr().IsUnspecified() {
		if block := unroutableBlock(named); block.IsValid() {
			return nil, block
		}
	}

	return masked, netip.Prefix{}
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

// maskedOption returns the option for the subnet of ip that mask sets, or nil if mask is not
// set. Its prefix is "the shorter of the incoming query's SOURCE PREFIX-LENGTH or the server's
// maximum" (RFC 7871 §7.1.1): at most that of own, the option of the query, if that is of family.
func maskedOption[maskType ECSMask](ip net.IP, family uint16, mask maskType, own *dns.EDNS0_SUBNET,
) *dns.EDNS0_SUBNET {
	if own != nil && own.Family == family && own.SourceNetmask < uint8(mask) {
		mask = maskType(own.SourceNetmask)
	}

	if mask == 0 {
		return nil
	}

	if mip, err := maskIP(ip, mask); err == nil {
		return newEdnsSubnetOption(mip, family, mask)
	}

	return nil
}

// ClientSubnet returns the client subnet that option names: the bits of its address that its
// source prefix holds, in the address family of its FAMILY field. An option that names none, and
// no option, give the Prefix that is not valid.
func ClientSubnet(option *dns.EDNS0_SUBNET) netip.Prefix {
	if option == nil {
		return netip.Prefix{}
	}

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

// forSubnetAlone gives reply, the answer to the query asked again with no address, the scope that
// keeps it for the queries with subnet alone (see SubnetAloneScope). With 0 a cache above gives
// it to every subnet. A reply without an answer keeps that scope too (see ReplyScope).
func forSubnetAlone(reply *dns.Msg, subnet *dns.EDNS0_SUBNET) {
	if util.IsFailureRcode(reply.Rcode) {
		return
	}

	util.SetEdns0Option(reply, withScope(subnet, SubnetAloneScope(subnet)))
}

// SubnetAloneScope returns the scope that says of a reply to a query with the option subnet that
// it is for such queries alone, and for no network: one above the prefix, "valid only to answer
// client queries that specify exactly the same SOURCE PREFIX-LENGTH" (RFC 7871 §7.3.1). A full
// prefix has none above it, and its own is one address. A prefix of 0 needs none: its answer
// "should only be used for other /0 queries" (§7.3.1).
func SubnetAloneScope(subnet *dns.EDNS0_SUBNET) uint8 {
	full := ecsMaskIPv6
	if subnet.Family == ecsFamilyIPv4 {
		full = ecsMaskIPv4
	}

	if subnet.SourceNetmask == 0 || subnet.SourceNetmask >= full {
		return subnet.SourceNetmask
	}

	return subnet.SourceNetmask + 1
}

// ReplyScope returns the scope that answered, the ECS option of a reply, has for whoever keeps
// the reply or is told it. With an answer it is the option's. Without one, the scope of a network
// is 0: what the other sections hold "MUST NOT be tied to a network" (RFC 7871 §7.3.1, §7.4).
// One that keeps the reply for the queries with that subnet alone stays (see SubnetAloneScope):
// forSubnetAlone gives it, and so does an upstream that answers one client.
func ReplyScope(answered *dns.EDNS0_SUBNET, hasAnswer bool) uint8 {
	if hasAnswer || (answered.SourceNetmask > 0 && answered.SourceScope >= SubnetAloneScope(answered)) {
		return answered.SourceScope
	}

	return 0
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

	return subnetName(upstreamOption(cfg, request)) == subnetName(subnet)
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
