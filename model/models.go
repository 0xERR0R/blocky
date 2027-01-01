package model

//go:generate go tool go-enum -f=$GOFILE --marshal --names
import (
	"errors"
	"net"
	"time"

	"github.com/miekg/dns"
)

// ResponseType represents the type of the response ENUM(
// RESOLVED // the response was resolved by the external upstream resolver
// CACHED // the response was resolved from cache
// BLOCKED // the query was blocked
// CONDITIONAL // the query was resolved by the conditional upstream resolver
// CUSTOMDNS // the query was resolved by a custom rule
// HOSTSFILE // the query was resolved by looking up the hosts file
// FILTERED // the query was filtered by query type
// NOTFQDN // the query was filtered as it is not fqdn conform
// SPECIAL // the query was resolved by the special use domain name resolver
// SYNTHESIZED // the response was synthesized by DNS64
// REBIND // the answer was blocked by the DNS rebinding protection
// BOGUS // the answer failed DNSSEC validation
// REJECTED // the query was refused as one that blocky does not serve
// ECSREFUSED // the query was refused as its client subnet option is not used
// )
type ResponseType int

func (t ResponseType) ToExtendedErrorCode() uint16 {
	switch t {
	case ResponseTypeRESOLVED:
		return dns.ExtendedErrorCodeOther
	case ResponseTypeCACHED:
		return dns.ExtendedErrorCodeCachedError
	case ResponseTypeCONDITIONAL:
		return dns.ExtendedErrorCodeForgedAnswer
	case ResponseTypeCUSTOMDNS:
		return dns.ExtendedErrorCodeForgedAnswer
	case ResponseTypeHOSTSFILE:
		return dns.ExtendedErrorCodeForgedAnswer
	case ResponseTypeNOTFQDN:
		return dns.ExtendedErrorCodeBlocked
	case ResponseTypeBLOCKED:
		return dns.ExtendedErrorCodeBlocked
	// RFC 8914: "Blocked" is blocking due to an internal security policy of the
	// operator, "Filtered" is blocking requested by the client. Rebinding
	// protection is operator policy, so it reports as Blocked.
	case ResponseTypeREBIND:
		return dns.ExtendedErrorCodeBlocked
	// The DNSSEC resolver sets the EDE option of its SERVFAIL itself, with the code
	// that says why validation failed, and EdeResolver, which sits above it, leaves
	// that option in place. This is the code for a BOGUS response without one.
	case ResponseTypeBOGUS:
		return dns.ExtendedErrorCodeDNSBogus
	case ResponseTypeFILTERED:
		return dns.ExtendedErrorCodeFiltered
	case ResponseTypeSPECIAL:
		return dns.ExtendedErrorCodeFiltered
	case ResponseTypeSYNTHESIZED:
		return dns.ExtendedErrorCodeForgedAnswer
	// the RCODE of the refusal says why: for ECSREFUSED it is the REFUSED of RFC 7871 §7.5
	case ResponseTypeREJECTED, ResponseTypeECSREFUSED:
		return dns.ExtendedErrorCodeOther
	default:
		return dns.ExtendedErrorCodeOther
	}
}

// Response represents the response of a DNS query
type Response struct {
	Res    *dns.Msg
	Reason string
	// ReasonLabel is a low-cardinality variant of Reason, used as a Prometheus
	// metric label. When empty, metrics fall back to Reason. Blocked responses
	// set this to the matched group names only (without the matched rule), to
	// keep the `reason` label bounded even with large deny lists.
	ReasonLabel string
	RType       ResponseType
}

// RequestProtocol represents the server protocol ENUM(
// TCP // is the TCP protocol
// UDP // is the UDP protocol
// TLS // is DNS over TLS (DoT)
// HTTP // is DNS over HTTP (DoH) without TLS
// HTTPS // is DNS over HTTP (DoH) with TLS
// HTTP3 // is DNS over HTTP (DoH) over HTTP/3 (QUIC)
// API // is a synthetic query issued through the local API/UI
// )
type RequestProtocol uint8

// ErrRateLimited is the error of a query that the rate limiter dropped. Its client gets no
// reply, or the HTTP status 429 where the transport owes it a response.
var ErrRateLimited = errors.New("client rate-limited")

// Request represents client's DNS request
type Request struct {
	ClientIP        net.IP
	RequestClientID string
	Protocol        RequestProtocol
	ClientNames     []string
	Req             *dns.Msg
	RequestTS       time.Time
	// AskedAgain says that the request is sent to the upstream once more because the response
	// that came for it failed DNSSEC validation: a cache does not answer it with the response
	// that it holds, and holds the new one in its place
	AskedAgain bool
	// HasLocalRecords says that a resolver above (custom DNS, hosts file, conditional) passed
	// the query on although the queried name exists there: it holds records of the name, though
	// not of the queried type, or of a name below it, or a zone below it is mapped. A resolver
	// that answers the zone locally answers NODATA rather than NXDOMAIN
	HasLocalRecords bool
	// FromHTTP says that the query came over HTTP, by DoH or the API, and not to a DNS listener
	FromHTTP bool
	// UpstreamGroup is the upstream group that the request goes to where there are several. The
	// resolver of the groups writes it when it is first asked for the group of the request, and
	// the cache names the group of a reload with it, which has no client.
	UpstreamGroup string
}
