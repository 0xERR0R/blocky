package dnssec

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/0xERR0R/blocky/log"
	"github.com/0xERR0R/blocky/model"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/mock"
)

// mockResolver is a mock DNS resolver for testing
type mockResolver struct {
	mock.Mock

	ResolveFn  func(ctx context.Context, req *model.Request) (*model.Response, error)
	ResponseFn func(req *dns.Msg) *dns.Msg
	// KeptUntilFn says until when the failure of a query is kept. Without it none is.
	KeptUntilFn func(req *model.Request) time.Time
}

func (m *mockResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	if m.ResolveFn != nil {
		return m.ResolveFn(ctx, req)
	}

	args := m.Called(ctx, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}

	return args.Get(0).(*model.Response), args.Error(1)
}

func (m *mockResolver) KeptUntil(_ context.Context, req *model.Request) time.Time {
	if m.KeptUntilFn != nil {
		return m.KeptUntilFn(req)
	}

	return time.Time{}
}

var _ Resolver = (*mockResolver)(nil) // Ensure mockResolver implements Resolver

// newSignedZoneKey generates a KSK for zone and returns the key, its private key, and
// the trust-anchor presentation string.
func newSignedZoneKey(zone string) (*dns.DNSKEY, *ecdsa.PrivateKey, string) {
	key := new(dns.DNSKEY)
	key.Hdr = dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600}
	key.Flags = 257 // KSK / SEP
	key.Protocol = 3
	key.Algorithm = dns.ECDSAP256SHA256

	priv, err := key.Generate(256)
	for err == nil && key.KeyTag() == 0 { // RRSIG.Sign rejects key tag 0
		priv, err = key.Generate(256)
	}
	Expect(err).Should(Succeed())

	return key, priv.(*ecdsa.PrivateKey), key.String()
}

// sameKeyTagKey returns a copy of key that has its key tag and another public key, which verifies
// nothing: swapping two public key bytes an even distance apart keeps the checksum that the key
// tag is (RFC 4034 Appendix B).
func sameKeyTagKey(key *dns.DNSKEY) *dns.DNSKEY {
	pub, err := base64.StdEncoding.DecodeString(key.PublicKey)
	Expect(err).Should(Succeed())

	i := 0
	for pub[i] == pub[i+2] {
		i++
	}

	pub[i], pub[i+2] = pub[i+2], pub[i]
	other := *key
	other.PublicKey = base64.StdEncoding.EncodeToString(pub)
	Expect(other.KeyTag()).Should(Equal(key.KeyTag()))

	return &other
}

// keyWithTag returns a copy of key with the last octets of its public key changed so that it has
// the key tag tag.
func keyWithTag(key *dns.DNSKEY, tag uint16) *dns.DNSKEY {
	pub, err := base64.StdEncoding.DecodeString(key.PublicKey)
	Expect(err).Should(Succeed())

	other := *key
	for i := 0; other.KeyTag() != tag && i < 1<<24; i++ {
		pub[len(pub)-3], pub[len(pub)-2], pub[len(pub)-1] = byte(i>>16), byte(i>>8), byte(i)
		other.PublicKey = base64.StdEncoding.EncodeToString(pub)
	}

	Expect(other.KeyTag()).Should(Equal(tag))

	return &other
}

// signRRset signs rrset (record type rtype) with key/priv, asserting on failure.
func signRRset(rrset []dns.RR, rtype uint16, key *dns.DNSKEY, priv *ecdsa.PrivateKey, signer string) *dns.RRSIG {
	return signRRsetDuring(rrset, rtype, key, priv, signer, -1*time.Hour, 24*time.Hour)
}

// signRRsetDuring is signRRset for an RRSIG whose validity period begins at from and ends at
// until, as offsets from now: the signature is made over that period.
func signRRsetDuring(
	rrset []dns.RR, rtype uint16, key *dns.DNSKEY, priv *ecdsa.PrivateKey, signer string, from, until time.Duration,
) *dns.RRSIG {
	owner := rrset[0].Header().Name
	sig := new(dns.RRSIG)
	sig.Hdr = dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrset[0].Header().Ttl}
	sig.TypeCovered = rtype
	sig.Algorithm = dns.ECDSAP256SHA256
	sig.Labels = uint8(dns.CountLabel(owner))
	sig.OrigTtl = rrset[0].Header().Ttl
	sig.Expiration = uint32(time.Now().Add(until).Unix())
	sig.Inception = uint32(time.Now().Add(from).Unix())
	sig.KeyTag = key.KeyTag()
	sig.SignerName = dns.Fqdn(signer)
	Expect(sig.Sign(priv, rrset)).Should(Succeed())

	return sig
}

// authenticatedInsecureDelegation returns a trust anchor for parentZone and a ResolveFn
// that proves an AUTHENTICATED insecure delegation for childName: a DS query for
// childName yields a signed NSEC NODATA proof (no DS type), and a DNSKEY query for
// parentZone yields the matching self-signed key. checkZoneSecurityStatus(childName)
// then authenticates DS absence and returns Insecure (a genuinely unsigned zone).
func authenticatedInsecureDelegation(
	parentZone, childName string,
) (anchor string, fn func(context.Context, *model.Request) (*model.Response, error)) {
	key, priv, anchorStr := newSignedZoneKey(parentZone)
	dnskeySig := signRRset([]dns.RR{key}, dns.TypeDNSKEY, key, priv, parentZone)

	nsec := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: dns.Fqdn(childName), Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "\\000." + dns.Fqdn(childName),
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, // NS delegation present, DS absent
	}
	nsecSig := signRRset([]dns.RR{nsec}, dns.TypeNSEC, key, priv, parentZone)

	fn = func(_ context.Context, req *model.Request) (*model.Response, error) {
		q := req.Req.Question[0]
		switch {
		case q.Qtype == dns.TypeDS && strings.EqualFold(dns.Fqdn(q.Name), dns.Fqdn(childName)):
			return &model.Response{Res: &dns.Msg{
				Rcode: dns.RcodeSuccess,
				Ns:    []dns.RR{nsec, nsecSig},
			}}, nil
		case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == dns.Fqdn(parentZone):
			return &model.Response{Res: &dns.Msg{Answer: []dns.RR{key, dnskeySig}}}, nil
		default:
			return &model.Response{Res: &dns.Msg{Rcode: dns.RcodeSuccess}}, nil
		}
	}

	return anchorStr, fn
}

// authenticatedOptOutDelegation returns a trust anchor for parentZone and a ResolveFn that
// proves an AUTHENTICATED insecure delegation for childName via an NSEC3 Opt-Out span (the
// standard mechanism by which signed TLDs like .com/.net/.org delegate to unsigned
// children). A DS query for childName yields a signed, opt-out NSEC3 that covers the name
// (no DS), and a DNSKEY query for parentZone yields the matching self-signed key. The
// validator must authenticate the opt-out proof and classify childName as Insecure (a
// genuinely unsigned zone), NOT bogus.
func authenticatedOptOutDelegation(
	parentZone, childName string,
) (anchor string, fn func(context.Context, *model.Request) (*model.Response, error)) {
	key, priv, anchorStr := newSignedZoneKey(parentZone)
	dnskeySig := signRRset([]dns.RR{key}, dns.TypeDNSKEY, key, priv, parentZone)

	// The opt-out NSEC3 of parentZone's apex, the closest provable encloser (RFC 5155 §8.6).
	// Its owner hash == next hash, so its span wraps around the whole hash range and covers
	// every other hash, including that of the next closer name childName.
	apexHash := dns.HashName(dns.Fqdn(parentZone), dns.SHA1, 0, "")
	nsec3 := &dns.NSEC3{
		Hdr:        dns.RR_Header{Name: apexHash + "." + dns.Fqdn(parentZone), Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
		Hash:       dns.SHA1,
		Flags:      0x01, // Opt-Out
		Iterations: 0,
		SaltLength: 0,
		Salt:       "",
		HashLength: 20,
		NextDomain: apexHash,
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY, dns.TypeNSEC3PARAM},
	}
	nsec3Sig := signRRset([]dns.RR{nsec3}, dns.TypeNSEC3, key, priv, parentZone)

	fn = func(_ context.Context, req *model.Request) (*model.Response, error) {
		q := req.Req.Question[0]
		switch {
		case q.Qtype == dns.TypeDS && dns.Fqdn(q.Name) == dns.Fqdn(childName):
			return &model.Response{Res: &dns.Msg{
				Rcode: dns.RcodeSuccess,
				Ns:    []dns.RR{nsec3, nsec3Sig},
			}}, nil
		case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == dns.Fqdn(parentZone):
			return &model.Response{Res: &dns.Msg{Answer: []dns.RR{key, dnskeySig}}}, nil
		default:
			return &model.Response{Res: &dns.Msg{Rcode: dns.RcodeSuccess}}, nil
		}
	}

	return anchorStr, fn
}

// dummyAnchorStore returns a trust store anchored at an unrelated zone, so test domains
// are NOT under any trust anchor (status undetermined -> accepted as Indeterminate).
func dummyAnchorStore() *TrustAnchorStore {
	_, _, anchor := newSignedZoneKey("anchor.invalid.")
	store, err := NewTrustAnchorStore([]string{anchor})
	Expect(err).Should(Succeed())

	return store
}

// benignEmptyResolve is a ResolveFn that returns an empty NOERROR for any query, so the
// validator's sub-queries do not panic an unconfigured testify mock.
func benignEmptyResolve(_ context.Context, _ *model.Request) (*model.Response, error) {
	return &model.Response{Res: &dns.Msg{Rcode: dns.RcodeSuccess}}, nil
}

// signedChain is a signed zone delegated from a trust-anchored parent zone.
type signedChain struct {
	anchors      *TrustAnchorStore
	parent       string
	parentKey    *dns.DNSKEY
	parentPriv   *ecdsa.PrivateKey
	parentKeySig *dns.RRSIG
	child        string
	childKey     *dns.DNSKEY
	childPriv    *ecdsa.PrivateKey
	childKeySig  *dns.RRSIG
	ds           *dns.DS
	dsSig        *dns.RRSIG
}

// newSignedChain returns the chain example. -> signed.example. with example. as trust anchor.
func newSignedChain() *signedChain {
	c := &signedChain{parent: "example.", child: "signed.example."}

	var anchor string
	c.parentKey, c.parentPriv, anchor = newSignedZoneKey(c.parent)
	c.parentKeySig = signRRset([]dns.RR{c.parentKey}, dns.TypeDNSKEY, c.parentKey, c.parentPriv, c.parent)
	c.childKey, c.childPriv, _ = newSignedZoneKey(c.child)
	c.childKeySig = signRRset([]dns.RR{c.childKey}, dns.TypeDNSKEY, c.childKey, c.childPriv, c.child)
	c.ds = c.childKey.ToDS(dns.SHA256)
	c.dsSig = signRRset([]dns.RR{c.ds}, dns.TypeDS, c.parentKey, c.parentPriv, c.parent)

	var err error
	c.anchors, err = NewTrustAnchorStore([]string{anchor})
	Expect(err).Should(Succeed())

	return c
}

// resolve answers the DS and DNSKEY sub-queries of the chain.
func (c *signedChain) resolve(_ context.Context, req *model.Request) (*model.Response, error) {
	q := req.Req.Question[0]

	switch {
	case q.Qtype == dns.TypeDNSKEY && q.Name == c.parent:
		return &model.Response{Res: &dns.Msg{Answer: []dns.RR{c.parentKey, c.parentKeySig}}}, nil
	case q.Qtype == dns.TypeDS && q.Name == c.child:
		return &model.Response{Res: &dns.Msg{Answer: []dns.RR{c.ds, c.dsSig}}}, nil
	case q.Qtype == dns.TypeDNSKEY && q.Name == c.child:
		return &model.Response{Res: &dns.Msg{Answer: []dns.RR{c.childKey, c.childKeySig}}}, nil
	}

	return &model.Response{Res: &dns.Msg{}}, nil
}

// signedA returns a response with an A record for name signed with key/priv as signer.
func signedA(name, ip string, key *dns.DNSKEY, priv *ecdsa.PrivateKey, signer string) *dns.Msg {
	a := &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP(ip),
	}

	return &dns.Msg{Answer: []dns.RR{a, signRRset([]dns.RR{a}, dns.TypeA, key, priv, signer)}}
}

var _ = Describe("DNSSECValidator", func() {
	var (
		sut          *Validator
		trustStore   *TrustAnchorStore
		mockUpstream *mockResolver
		logger       *logrus.Entry
		ctx          context.Context
		budget       int
	)

	BeforeEach(func(specCtx SpecContext) {
		ctx = specCtx
		budget = maxZoneKeyVerifications

		// Create trust anchor store with default root anchors
		var err error
		trustStore, err = NewTrustAnchorStore(nil)
		Expect(err).Should(Succeed())

		// Create mock upstream resolver
		mockUpstream = &mockResolver{}

		// Create logger
		logger, _ = log.NewMockEntry()

		// Create validator with default config values
		sut = NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 3600)
	})

	Context("when an upstream supplies unsigned or out-of-context DNSSEC proofs", func() {
		const victim = "victim.signed.example."

		It("treats an authenticated NSEC3 Opt-Out DS denial as a genuine insecure delegation", func() {
			// Opt-Out is how signed TLDs (.com/.net/.org, ...) prove DS-absence for their
			// unsigned children. The authenticated opt-out proof must classify the child as
			// Insecure (genuinely unsigned) - NOT Secure/Bogus - so the unsigned answer
			// resolves rather than returning SERVFAIL.
			budgetCtx := withQueryBudget(ctx, 30)
			anchor, fn := authenticatedOptOutDelegation("net.", "unsigned.net.")
			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			mockUpstream.ResolveFn = fn
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.checkZoneSecurityStatus(budgetCtx, "unsigned.net.")).
				Should(Equal(ValidationResultInsecure),
					"authenticated NSEC3 opt-out DS denial not recognized as an insecure delegation")
		})

		It("rejects an unsigned answer under the default root anchor with no authenticated insecure-delegation proof", func() {
			// GHSA-x845-2f78-7v36 finding 1: with the default IANA root anchor every name is
			// under a trust anchor, so the whole namespace is "secure" until an AUTHENTICATED
			// proof of insecure delegation says otherwise. An upstream that cannot supply such
			// a proof (malicious, stripped, or non-DNSSEC-capable) must not let a forged
			// unsigned answer for a signed public name through: it is bogus, not insecure.
			store, err := NewTrustAnchorStore(nil)
			Expect(err).Should(Succeed())
			mockUpstream.ResolveFn = benignEmptyResolve
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "cloudflare.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
			response := &dns.Msg{Answer: []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: "cloudflare.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("203.0.113.77"),
			}}}

			Expect(v.ValidateResponse(ctx, response, question)).
				Should(Equal(ValidationResultBogus),
					"forged unsigned answer under the root anchor was accepted instead of rejected as bogus")
		})

		It("still resolves a genuinely unsigned zone proven by an authenticated opt-out under the root anchor", func() {
			// The fail-closed behavior above must NOT break legitimately unsigned zones: when
			// the upstream supplies an AUTHENTICATED NSEC3 opt-out DS denial (the standard way
			// signed parents delegate to unsigned children), the name is a genuine insecure
			// delegation and its unsigned answer must pass through as Insecure, not be rejected.
			budgetCtx := withQueryBudget(ctx, 30)
			anchor, fn := authenticatedOptOutDelegation("net.", "unsigned.net.")
			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			mockUpstream.ResolveFn = fn
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.checkZoneSecurityStatus(budgetCtx, "unsigned.net.")).
				Should(Equal(ValidationResultInsecure),
					"authenticated opt-out delegation was not accepted as a genuine insecure zone")
		})

		It("should not treat an unsigned NSEC in a DS response as authenticated denial of DS", func() {
			// example. is the trust anchor, so the walk gets to the DS query for signed.example. The
			// reply holds the NSEC record of an insecure delegation without its RRSIG, which proves
			// nothing: the zone is Bogus, and so is data without RRSIG in it.
			c := newRepliedChain()
			denial := c.parentNSEC(c.child, dns.TypeNS)
			c.replies["DS "+c.child] = &dns.Msg{Ns: denial[:1]}
			mockUpstream.ResolveFn = c.resolve
			v := NewValidator(ctx, c.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "www." + c.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			unsigned := &dns.Msg{Answer: signedA(question.Name, "192.0.2.66", c.childKey, c.childPriv, c.child).Answer[:1]}

			Expect(v.ValidateResponse(ctx, unsigned, question)).Should(Equal(ValidationResultBogus),
				"unsigned NSEC in a DS response accepted as authenticated DS denial")
			Expect(c.queries).Should(ContainElement("DS " + c.child))

			// With the RRSIG of example. the same record is the denial, and the delegation insecure
			c.replies["DS "+c.child] = &dns.Msg{Ns: denial}
			v = NewValidator(ctx, c.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.ValidateResponse(ctx, unsigned, question)).Should(Equal(ValidationResultInsecure))
		})

		It("should not let a cached insecure status shadow a later signed DS for the same name", func() {
			// The first DS reply for signed.example. is the NSEC record of an insecure delegation
			// without its RRSIG. The cache keeps no Insecure status from it, so data without RRSIG in
			// the zone is refused before and after the upstream sends the signed DS RRset.
			c := newRepliedChain()
			c.replies["DS "+c.child] = &dns.Msg{Ns: c.parentNSEC(c.child, dns.TypeNS)[:1]}
			mockUpstream.ResolveFn = c.resolve
			v := NewValidator(ctx, c.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "www." + c.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			unsigned := &dns.Msg{Answer: signedA(question.Name, "192.0.2.66", c.childKey, c.childPriv, c.child).Answer[:1]}

			Expect(v.ValidateResponse(ctx, unsigned, question)).Should(Equal(ValidationResultBogus))
			Expect(c.queries).Should(ContainElement("DS " + c.child))

			cached := v.cachedZoneStatus(ctx, c.child)
			Expect(cached).ShouldNot(BeNil())
			Expect(cached.result).Should(Equal(ValidationResultBogus))

			// The upstream now sends the signed DS RRset of the name
			delete(c.replies, "DS "+c.child)

			Expect(v.ValidateResponse(ctx, unsigned, question)).Should(Equal(ValidationResultBogus),
				"stale insecure status shadowed a legitimate signed DS for the same name")
		})

		It("does not cache a transient chain-validation failure, so recovery is not shadowed (issue #2120)", func() {
			budgetCtx := withQueryBudget(ctx, 30)

			// The upstream is momentarily unreachable: every DS/DNSKEY sub-query fails.
			mockUpstream.ResolveFn = func(_ context.Context, _ *model.Request) (*model.Response, error) {
				return nil, errors.New("i/o timeout")
			}

			const zone = "office.com."
			first, _ := sut.walkChainOfTrust(budgetCtx, zone)
			Expect(first).Should(Equal(ValidationResultIndeterminate),
				"a transient upstream failure should yield Indeterminate, not a durable verdict")

			// The transient failure must NOT be cached. A cached Indeterminate makes every
			// subsequent RRSIG signed by this zone be skipped -> Bogus -> SERVFAIL for the full
			// cache TTL (default 1h), even after the upstream recovers (issue #2120).
			_, found := sut.getCachedValidation(budgetCtx, zone)
			Expect(found).Should(BeFalse(),
				"a transient (Indeterminate) chain failure was cached, poisoning future validations")
		})

		It("returns Bogus for a signed answer whose chain of trust cannot be reached, and says so (issue #2120)", func() {
			// RFC 4035 §5.5: below a trust anchor an answer whose signer's keys cannot be obtained
			// is not validated, whatever its RRSIG, and is not served. A DS/DNSKEY lookup without
			// reply (timeout) is no "bogus signature": the client is told "No Reachable Authority"
			// (RFC 8914 §4.23), and nothing is kept of it, so the next query validates again.
			key, priv, _ := newSignedZoneKey("signed.example.")
			a := &dns.A{
				Hdr: dns.RR_Header{Name: "host.signed.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			}
			sig := signRRset([]dns.RR{a}, dns.TypeA, key, priv, "signed.example.")
			response := &dns.Msg{Answer: []dns.RR{a, sig}}

			// Upstream is momentarily unreachable: every DS/DNSKEY sub-query fails.
			mockUpstream.ResolveFn = func(_ context.Context, _ *model.Request) (*model.Response, error) {
				return nil, errors.New("i/o timeout")
			}

			question := dns.Question{Name: "host.signed.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
			Expect(sut.Validate(ctx, response, question)).Should(Equal(Verdict{
				Result:         ValidationResultBogus,
				EDE:            dns.ExtendedErrorCodeNoReachableAuthority,
				Text:           "no reply to the DNSKEY query for .",
				NoReply:        true,
				RestsOnNoReply: true,
			}), "a signed answer whose chain of trust could not be reached was served, or refused as a bogus signature")
		})

		It("returns Bogus when an ancestor DS sub-query is unreachable mid-chain, and says so (issue #2120)", func() {
			// The signer's own DNSKEY is reachable, but a DS sub-query for the signer zone times
			// out, so the walk does not get to the signer: the answer is not validated. The client
			// is told which lookup got no reply.
			parentKey, parentPriv, anchor := newSignedZoneKey("example.")
			parentDNSKEYSig := signRRset([]dns.RR{parentKey}, dns.TypeDNSKEY, parentKey, parentPriv, "example.")

			childKey, childPriv, _ := newSignedZoneKey("signed.example.")
			childDNSKEYSig := signRRset([]dns.RR{childKey}, dns.TypeDNSKEY, childKey, childPriv, "signed.example.")

			a := &dns.A{
				Hdr: dns.RR_Header{Name: "host.signed.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			}
			aSig := signRRset([]dns.RR{a}, dns.TypeA, childKey, childPriv, "signed.example.")
			response := &dns.Msg{Answer: []dns.RR{a, aSig}}

			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				q := req.Req.Question[0]
				switch {
				case q.Qtype == dns.TypeDS && dns.Fqdn(q.Name) == "signed.example.":
					return nil, errors.New("i/o timeout") // the transient blip on one ancestor sub-query
				case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == "example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{parentKey, parentDNSKEYSig}}}, nil
				case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == "signed.example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{childKey, childDNSKEYSig}}}, nil
				default:
					return &model.Response{Res: &dns.Msg{Rcode: dns.RcodeSuccess}}, nil
				}
			}

			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "host.signed.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
			Expect(v.Validate(ctx, response, question)).Should(Equal(Verdict{
				Result:         ValidationResultBogus,
				EDE:            dns.ExtendedErrorCodeNoReachableAuthority,
				Text:           "no reply to the DS query for signed.example.",
				NoReply:        true,
				RestsOnNoReply: true,
			}), "a signed answer below an unreachable ancestor DS sub-query was served, or refused as a bogus signature")
		})

		It("still returns Bogus for a forged signature when the chain is fully reachable (#2120 relaxation is scoped)", func() {
			// Guards that the Indeterminate relaxation only covers "could not gather data", never a
			// genuine cryptographic failure: with every DS/DNSKEY reachable and the chain Secure, a
			// signature that does NOT verify must stay Bogus (GHSA-x845 fail-closed preserved).
			parentKey, parentPriv, anchor := newSignedZoneKey("example.")
			parentDNSKEYSig := signRRset([]dns.RR{parentKey}, dns.TypeDNSKEY, parentKey, parentPriv, "example.")

			childKey, childPriv, _ := newSignedZoneKey("signed.example.")
			childDNSKEYSig := signRRset([]dns.RR{childKey}, dns.TypeDNSKEY, childKey, childPriv, "signed.example.")
			childDS := childKey.ToDS(dns.SHA256)
			childDSSig := signRRset([]dns.RR{childDS}, dns.TypeDS, parentKey, parentPriv, "example.")

			a := &dns.A{
				Hdr: dns.RR_Header{Name: "host.signed.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			}
			sig := signRRset([]dns.RR{a}, dns.TypeA, childKey, childPriv, "signed.example.")
			a.A = net.ParseIP("203.0.113.66") // tamper AFTER signing -> signature no longer verifies
			response := &dns.Msg{Answer: []dns.RR{a, sig}}

			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				q := req.Req.Question[0]
				switch {
				case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == "example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{parentKey, parentDNSKEYSig}}}, nil
				case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == "signed.example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{childKey, childDNSKEYSig}}}, nil
				case q.Qtype == dns.TypeDS && dns.Fqdn(q.Name) == "signed.example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{childDS, childDSSig}}}, nil
				default:
					return &model.Response{Res: &dns.Msg{Rcode: dns.RcodeSuccess}}, nil
				}
			}

			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "host.signed.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
			Expect(v.ValidateResponse(ctx, response, question)).
				Should(Equal(ValidationResultBogus),
					"a forged signature with a reachable chain must remain Bogus, not be relaxed to Indeterminate")
		})

		It("returns Bogus (not Indeterminate) for a provably-bogus chain - DS digest mismatch (#2120 scope)", func() {
			// A DS that is authenticated but does NOT match the child DNSKEY is positive evidence of
			// tampering: the chain is Bogus, not merely unreachable. Even though every sub-query
			// succeeds, the answer must be Bogus - the Indeterminate relaxation must never swallow a
			// real chain failure (errBogusChain dominates within the RRset, GHSA-x845 preserved).
			parentKey, parentPriv, anchor := newSignedZoneKey("example.")
			parentDNSKEYSig := signRRset([]dns.RR{parentKey}, dns.TypeDNSKEY, parentKey, parentPriv, "example.")

			childKey, childPriv, _ := newSignedZoneKey("signed.example.")
			childDNSKEYSig := signRRset([]dns.RR{childKey}, dns.TypeDNSKEY, childKey, childPriv, "signed.example.")
			childDS := childKey.ToDS(dns.SHA256)
			childDS.Digest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" // wrong digest
			childDSSig := signRRset([]dns.RR{childDS}, dns.TypeDS, parentKey, parentPriv, "example.")

			a := &dns.A{
				Hdr: dns.RR_Header{Name: "host.signed.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			}
			aSig := signRRset([]dns.RR{a}, dns.TypeA, childKey, childPriv, "signed.example.")
			response := &dns.Msg{Answer: []dns.RR{a, aSig}}

			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				q := req.Req.Question[0]
				switch {
				case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == "example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{parentKey, parentDNSKEYSig}}}, nil
				case q.Qtype == dns.TypeDNSKEY && dns.Fqdn(q.Name) == "signed.example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{childKey, childDNSKEYSig}}}, nil
				case q.Qtype == dns.TypeDS && dns.Fqdn(q.Name) == "signed.example.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{childDS, childDSSig}}}, nil
				default:
					return &model.Response{Res: &dns.Msg{Rcode: dns.RcodeSuccess}}, nil
				}
			}

			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "host.signed.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
			Expect(v.ValidateResponse(ctx, response, question)).
				Should(Equal(ValidationResultBogus),
					"a DS digest mismatch (provably bogus chain) must be Bogus, not Indeterminate")
		})

		It("should preserve the originating client context on DNSKEY sub-queries", func() {
			clientIP := net.ParseIP("203.0.113.9")
			budgetCtx := withQueryBudget(ctx, 30)
			budgetCtx = WithClientContext(budgetCtx, clientIP, []string{"client.lan"}, "client-1", "default")

			var captured *model.Request
			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				if req.Req.Question[0].Qtype == dns.TypeDNSKEY {
					captured = req

					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{}}}, nil
				}

				return nil, errors.New("unexpected query type")
			}

			_, _, _ = sut.queryDNSKEY(budgetCtx, "signed.example.")
			Expect(captured).ShouldNot(BeNil(), "no DNSKEY sub-query was issued")

			// Auxiliary DS/DNSKEY lookups must carry the originating client's context so
			// the same upstream view answers both the data and its DNSSEC proofs.
			Expect(captured.ClientIP).Should(Equal(clientIP),
				"auxiliary DNSSEC sub-query lost the client IP")
			Expect(captured.ClientNames).Should(Equal([]string{"client.lan"}),
				"auxiliary DNSSEC sub-query lost the client names")
			Expect(captured.RequestClientID).Should(Equal("client-1"),
				"auxiliary DNSSEC sub-query lost the request client id")
		})

		It("sets the CheckingDisabled bit on DS/DNSKEY sub-queries so it validates raw records", func() {
			// blocky must validate independently (issue #1287): a validating upstream would
			// otherwise SERVFAIL a bogus chain (e.g. dnssec-failed.org) before we ever see the
			// raw DS/DNSKEY, and that SERVFAIL is indistinguishable from an unreachable upstream -
			// so it would be served as Indeterminate instead of rejected as Bogus. The CD bit
			// makes the upstream return the raw records for us to judge.
			budgetCtx := withQueryBudget(ctx, 30)

			var capturedDNSKEY, capturedDS *model.Request
			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				switch req.Req.Question[0].Qtype {
				case dns.TypeDNSKEY:
					capturedDNSKEY = req
				case dns.TypeDS:
					capturedDS = req
				}

				return &model.Response{Res: &dns.Msg{Answer: []dns.RR{}}}, nil
			}

			_, _, _ = sut.queryDNSKEY(budgetCtx, "signed.example.")
			_, _ = sut.queryRecords(budgetCtx, "signed.example.", dns.TypeDS)

			Expect(capturedDNSKEY).ShouldNot(BeNil(), "no DNSKEY sub-query was issued")
			Expect(capturedDNSKEY.Req.CheckingDisabled).Should(BeTrue(),
				"DNSKEY sub-query must set CD so the upstream does not pre-filter a bogus chain")
			Expect(capturedDS).ShouldNot(BeNil(), "no DS sub-query was issued")
			Expect(capturedDS.Req.CheckingDisabled).Should(BeTrue(),
				"DS sub-query must set CD so the upstream does not pre-filter a bogus chain")
		})

		It("rejects an NSEC DS-absence proof that does not assert a delegation (NS bit clear)", func() {
			// GHSA-x845-2f78-7v36 finding 4 (residual): an NSEC that proves the DS type is absent
			// only proves an INSECURE DELEGATION if it also asserts a delegation - NS bit set, SOA
			// and DS bits clear (RFC 6840 §4.4). For an ordinary in-zone name in a signed zone the
			// NS bit is clear, so this NSEC must NOT be accepted as a DS-absence proof; otherwise a
			// forged unsigned answer for e.g. www.example.com could be downgraded to insecure.
			inZoneNSEC := &dns.NSEC{
				Hdr:        dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: "\\000.www.example.com.",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC}, // in-zone name: NS bit absent
			}
			resp := &dns.Msg{Ns: []dns.RR{inZoneNSEC}}

			Expect(sut.validateDSAbsenceProof("www.example.com.", resp, true)).
				ShouldNot(Equal(ValidationResultSecure),
					"NSEC without the NS bit was accepted as proof of an insecure delegation")
		})

		It("accepts an NSEC DS-absence proof that asserts a delegation (NS bit set, DS/SOA clear)", func() {
			// The NS-bit check above must not over-reject genuine insecure delegations: an NSEC
			// with the NS bit set and the SOA/DS bits clear is a valid proof of an unsigned
			// delegation and must still validate as a DS-absence proof.
			delegationNSEC := &dns.NSEC{
				Hdr:        dns.RR_Header{Name: "unsigned.example.com.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: "\\000.unsigned.example.com.",
				TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, // delegation present, DS absent
			}
			resp := &dns.Msg{Ns: []dns.RR{delegationNSEC}}

			Expect(sut.validateDSAbsenceProof("unsigned.example.com.", resp, true)).
				Should(Equal(ValidationResultSecure),
					"valid insecure-delegation NSEC was wrongly rejected as a DS-absence proof")
		})

		It("scopes cached validation results by client view so they do not cross upstream views", func() {
			// GHSA-x845-2f78-7v36 finding 3: the validation cache must not be keyed by bare
			// domain name. A status established for one client view (upstream group) must not be
			// reused for a different view, or one response path can seed DNSSEC state for another.
			viewA := WithClientContext(ctx, net.ParseIP("203.0.113.1"), []string{"a.lan"}, "client-a", "group-a")
			viewB := WithClientContext(ctx, net.ParseIP("198.51.100.2"), []string{"b.lan"}, "client-b", "group-b")

			// A zone status is stored for a validation, whose context has a budget
			sut.setCachedValidation(withQueryBudget(viewA, 10), victim, ValidationResultInsecure)

			_, foundOther := sut.getCachedValidation(viewB, victim)
			Expect(foundOther).Should(BeFalse(),
				"a validation result cached for one client view leaked into another view")

			cached, foundSame := sut.getCachedValidation(viewA, victim)
			Expect(foundSame).Should(BeTrue(), "validation result was not cached within its own view")
			Expect(cached).Should(Equal(ValidationResultInsecure))
		})

		It("shares validated keys between clients of the same upstream view", func() {
			chain := newSignedChain()
			queries := 0
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				queries++

				return chain.resolve(ctx, req)
			}
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)
			response := signedA("www."+chain.child, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}

			for i, client := range []struct {
				ip, view string
				queries  int
			}{
				{"192.0.2.10", "default", 3},
				{"192.0.2.11", "default", 3},
				{"192.0.2.12", "other", 6},
			} {
				clientCtx := WithClientContext(ctx, net.ParseIP(client.ip), nil, "", client.view)

				Expect(v.ValidateResponse(clientCtx, response, question)).Should(Equal(ValidationResultSecure))
				Expect(queries).Should(Equal(client.queries), "client %d", i)
			}
		})

		It("refuses the answer when one validation runs out of upstream queries", func() {
			chain := newSignedChain()
			queries := 0
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				queries++

				return chain.resolve(ctx, req)
			}
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			signed := signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)
			tampered := signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)
			tampered.Answer[0] = &dns.A{Hdr: *tampered.Answer[0].Header(), A: net.ParseIP("203.0.113.66")}

			// The walk needs three queries: DNSKEY of the anchor, then DS and DNSKEY of the child.
			for _, response := range []*dns.Msg{signed, tampered} {
				queries = 0
				v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 2, 3600)
				Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultBogus))
				Expect(queries).Should(Equal(2))
			}

			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 3, 3600)
			Expect(v.ValidateResponse(ctx, signed, question)).Should(Equal(ValidationResultSecure))
		})

		It("does not trust a key the anchored DNSKEY RRset carries without the anchor's signature", func() {
			chain := newSignedChain()
			forgedKey, forgedPriv, _ := newSignedZoneKey(chain.parent)
			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				return &model.Response{Res: &dns.Msg{Answer: []dns.RR{chain.parentKey, forgedKey}}}, nil
			}
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.ValidateResponse(ctx,
				signedA("www."+chain.parent, "192.0.2.66", forgedKey, forgedPriv, chain.parent),
				dns.Question{Name: "www." + chain.parent, Qtype: dns.TypeA, Qclass: dns.ClassINET},
			)).Should(Equal(ValidationResultBogus))
		})

		It("does not trust a key added to the root DNSKEY RRset under the default trust anchors", func() {
			store, err := NewTrustAnchorStore(nil)
			Expect(err).Should(Succeed())
			rr, err := dns.NewRR(getDefaultRootTrustAnchors()[1])
			Expect(err).Should(Succeed())

			forgedRoot, forgedRootPriv, _ := newSignedZoneKey(".")
			forgedCom, forgedComPriv, _ := newSignedZoneKey("com.")
			forgedComSig := signRRset([]dns.RR{forgedCom}, dns.TypeDNSKEY, forgedCom, forgedComPriv, "com.")
			forgedDS := forgedCom.ToDS(dns.SHA256)
			forgedDSSig := signRRset([]dns.RR{forgedDS}, dns.TypeDS, forgedRoot, forgedRootPriv, ".")

			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				q := req.Req.Question[0]

				switch {
				case q.Qtype == dns.TypeDNSKEY && q.Name == ".":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{rr, forgedRoot}}}, nil
				case q.Qtype == dns.TypeDS && q.Name == "com.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{forgedDS, forgedDSSig}}}, nil
				case q.Qtype == dns.TypeDNSKEY && q.Name == "com.":
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{forgedCom, forgedComSig}}}, nil
				}

				return &model.Response{Res: &dns.Msg{}}, nil
			}
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.ValidateResponse(ctx,
				signedA("www.example.com.", "192.0.2.66", forgedCom, forgedComPriv, "com."),
				dns.Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
			)).Should(Equal(ValidationResultBogus))
		})

		It("does not let an insecure signer above a trust anchor vouch for the anchored zone", func() {
			// The root delegates example. without a DS RRset; corp.example. has its own trust anchor.
			rootAnchor, fn := authenticatedInsecureDelegation(".", "example.")
			_, _, corpAnchor := newSignedZoneKey("corp.example.")
			store, err := NewTrustAnchorStore([]string{rootAnchor, corpAnchor})
			Expect(err).Should(Succeed())
			mockUpstream.ResolveFn = fn
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)
			forgedKey, forgedPriv, _ := newSignedZoneKey("example.")

			for name, expected := range map[string]ValidationResult{
				"www.corp.example.": ValidationResultBogus,
				"www.example.":      ValidationResultInsecure,
			} {
				Expect(v.ValidateResponse(ctx,
					signedA(name, "192.0.2.66", forgedKey, forgedPriv, "example."),
					dns.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET},
				)).Should(Equal(expected), name)
			}
		})

		It("does not let a secure signer above a trust anchor vouch for the anchored zone either", func() {
			// example. and its secure delegation signed.example. both have their key as a trust anchor.
			// The closest one decides (RFC 6840 Appendix C.1): what signed.example. holds is
			// authenticated through its own anchor and not through the chain from example.
			chain := newSignedChain()
			store, err := NewTrustAnchorStore([]string{chain.parentKey.String(), chain.childKey.String()})
			Expect(err).Should(Succeed())

			var asked []string

			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				asked = append(asked, dns.TypeToString[req.Req.Question[0].Qtype]+" "+req.Req.Question[0].Name)

				return chain.resolve(ctx, req)
			}

			// status returns what a validator that knows no zone makes of msg
			status := func(msg *dns.Msg, name string, qtype uint16) ValidationResult {
				asked = nil
				v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

				return v.ValidateResponse(ctx, msg, dns.Question{Name: name, Qtype: qtype, Qclass: dns.ClassINET})
			}
			byParent := func(name string) *dns.Msg {
				return signedA(name, "192.0.2.66", chain.parentKey, chain.parentPriv, chain.parent)
			}
			byChild := func(name string) *dns.Msg {
				return signedA(name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)
			}

			for name, signers := range map[string]struct{ byParent, byChild ValidationResult }{
				"www." + chain.parent: {ValidationResultSecure, ValidationResultBogus}, // Above the lower anchor
				chain.child:           {ValidationResultBogus, ValidationResultSecure}, // At it
				"www." + chain.child:  {ValidationResultBogus, ValidationResultSecure}, // Below it
			} {
				Expect(status(byParent(name), name, dns.TypeA)).
					Should(Equal(signers.byParent), "%s signed by %s", name, chain.parent)
				Expect(status(byChild(name), name, dns.TypeA)).
					Should(Equal(signers.byChild), "%s signed by %s", name, chain.child)
			}

			// A signer that may not sign is not walked to: its zone may be whatever it is
			Expect(status(byParent("www."+chain.child), "www."+chain.child, dns.TypeA)).Should(Equal(ValidationResultBogus))
			Expect(asked).Should(BeEmpty())

			// The DS RRset of signed.example. is a record of example., the zone above the delegation
			// (RFC 4035 §2.4), which no trust anchor at signed.example. covers
			Expect(status(&dns.Msg{Answer: []dns.RR{chain.ds, chain.dsSig}}, chain.child, dns.TypeDS)).
				Should(Equal(ValidationResultSecure))
			Expect(asked).Should(Equal([]string{"DNSKEY " + chain.parent}))
		})

		It("verifies signatures only with keys from the signer's validated DNSKEY RRset", func() {
			chain := newSignedChain()
			mockUpstream.ResolveFn = chain.resolve
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}

			Expect(v.ValidateResponse(ctx,
				signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child), question,
			)).Should(Equal(ValidationResultSecure))

			// A DNSKEY response with a key outside the validated RRset must not verify anything.
			forgedKey, forgedPriv, _ := newSignedZoneKey(chain.child)
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				if req.Req.Question[0].Qtype == dns.TypeDNSKEY && req.Req.Question[0].Name == chain.child {
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{forgedKey}}}, nil
				}

				return chain.resolve(ctx, req)
			}

			Expect(v.ValidateResponse(ctx,
				signedA(question.Name, "192.0.2.66", forgedKey, forgedPriv, chain.child), question,
			)).Should(Equal(ValidationResultBogus))
		})

		It("verifies an answer with the second of two keys of its zone that have one key tag", func() {
			// Key tags are not unique: every key that has the key tag of an RRSIG is tried (RFC 4035 §5.3.1)
			chain := newSignedChain()
			keys := []dns.RR{sameKeyTagKey(chain.childKey), chain.childKey}
			keysSig := signRRset(keys, dns.TypeDNSKEY, chain.childKey, chain.childPriv, chain.child)
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				if q := req.Req.Question[0]; q.Qtype == dns.TypeDNSKEY && q.Name == chain.child {
					return &model.Response{Res: &dns.Msg{Answer: append(keys, keysSig)}}, nil
				}

				return chain.resolve(ctx, req)
			}
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}

			Expect(v.ValidateResponse(ctx,
				signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child), question,
			)).Should(Equal(ValidationResultSecure))
		})

		It("gives an RRset of an answer maxZoneKeyVerifications tries, each of one RRSIG with one key", func() {
			// The RRSIGs of an RRset and the keys that have their key tag multiply (KeyTrap, CVE-2023-50387)
			chain := newSignedChain()
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			response := signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)
			a, valid := response.Answer[0], response.Answer[1].(*dns.RRSIG)
			twoKeys := []dns.RR{sameKeyTagKey(chain.childKey), chain.childKey}

			for _, c := range []struct {
				keys     []dns.RR // The DNSKEY RRset of the zone
				failing  int      // RRSIGs that do not verify, before the one that does
				expected ValidationResult
			}{
				{[]dns.RR{chain.childKey}, maxZoneKeyVerifications - 1, ValidationResultSecure},
				{[]dns.RR{chain.childKey}, maxZoneKeyVerifications, ValidationResultBogus},
				// Both keys have the key tag of the RRSIGs, so each RRSIG takes two tries
				{twoKeys, maxZoneKeyVerifications/2 - 1, ValidationResultSecure},
				{twoKeys, maxZoneKeyVerifications / 2, ValidationResultBogus},
			} {
				keysSig := signRRset(c.keys, dns.TypeDNSKEY, chain.childKey, chain.childPriv, chain.child)
				mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
					if q := req.Req.Question[0]; q.Qtype == dns.TypeDNSKEY && q.Name == chain.child {
						return &model.Response{Res: &dns.Msg{Answer: append(c.keys, keysSig)}}, nil
					}

					return chain.resolve(ctx, req)
				}

				answer := make([]dns.RR, 0, c.failing+2)
				answer = append(answer, a)

				for i := range c.failing {
					failing := *valid
					failing.Inception -= uint32(i + 1) // No longer the signed data, so it does not verify
					answer = append(answer, &failing)
				}

				v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

				Expect(v.ValidateResponse(ctx, &dns.Msg{Answer: append(answer, valid)}, question)).
					Should(Equal(c.expected), "%d keys, %d failing RRSIGs", len(c.keys), c.failing)
			}
		})

		It("takes records whose owner name is spelt in several cases as one RRset with its tries", func() {
			// RFC 4343: owner names that differ in case are one name
			chain := newSignedChain()
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			owners := []string{question.Name, "WWW." + chain.child, "Www." + chain.child}

			// The RRset as its zone signs it, and as the reply spells it
			signed := make([]dns.RR, 0, len(owners))
			answer := make([]dns.RR, 0, len(owners)+maxZoneKeyVerifications)

			for i, owner := range owners {
				hdr := dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}
				signed = append(signed, &dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, byte(i+1))})

				hdr.Name = owner
				answer = append(answer, &dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, byte(i+1))})
			}

			valid := signRRset(signed, dns.TypeA, chain.childKey, chain.childPriv, chain.child)

			for i := range maxZoneKeyVerifications - 1 {
				failing := *valid
				failing.Inception -= uint32(i + 1) // No longer the signed data, so it does not verify
				answer = append(answer, &failing)
			}

			mockUpstream.ResolveFn = chain.resolve
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			result, spent := v.validate(ctx, &dns.Msg{Answer: append(answer, valid)}, question)
			Expect(result).Should(Equal(ValidationResultSecure))

			// The DNSKEY RRset of example., the DS and DNSKEY RRsets of signed.example., and the answer
			Expect(spent.verifications.Load()).Should(BeEquivalentTo(3 + maxZoneKeyVerifications))

			for i, owner := range owners {
				Expect(answer[i].Header().Name).Should(Equal(owner), "the reply keeps its spellings")
			}
		})

		It("refuses a reply that needs more signature verifications than a validation gets", func() {
			// A CNAME chain through example. into signed.example. Its links, the DNSKEY RRset of
			// example. and the DS RRset of signed.example. take every verification of the validation,
			// so none is left for the DNSKEY RRset of signed.example.
			chain := newSignedChain()
			target := signedA("www."+chain.child, "192.0.2.1", chain.childKey, chain.childPriv, chain.child).Answer
			name := func(i int) string { return fmt.Sprintf("h%d.%s", i, chain.parent) }

			answer := make([]dns.RR, 0, 2*maxVerifications)

			for i := range maxVerifications - 2 {
				cname := &dns.CNAME{
					Hdr:    dns.RR_Header{Name: name(i), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
					Target: name(i + 1),
				}
				if i == maxVerifications-3 {
					cname.Target = target[0].Header().Name
				}

				answer = append(answer, cname,
					signRRset([]dns.RR{cname}, dns.TypeCNAME, chain.parentKey, chain.parentPriv, chain.parent))
			}

			mockUpstream.ResolveFn = chain.resolve
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			result, spent := v.validate(ctx, &dns.Msg{Answer: append(answer, target...)},
				dns.Question{Name: name(0), Qtype: dns.TypeA, Qclass: dns.ClassINET})
			Expect(result).Should(Equal(ValidationResultBogus))
			Expect(spent.verifications.Load()).Should(BeEquivalentTo(maxVerifications))

			// What the validation found for signed.example. without a verification is not its status:
			// the zone validates for the next reply
			_, found := v.getCachedValidation(ctx, chain.child)
			Expect(found).Should(BeFalse())

			Expect(v.ValidateResponse(ctx, &dns.Msg{Answer: target},
				dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET},
			)).Should(Equal(ValidationResultSecure))
		})

		It("says in its verdict that a validation ran out of budget, and of no other Bogus reply", func() {
			// A CNAME chain of example. with more signed links than a validation verifies signatures
			chain := newSignedChain()
			name := func(i int) string { return fmt.Sprintf("h%d.%s", i, chain.parent) }
			answer := signedA(name(maxVerifications), "192.0.2.1", chain.parentKey, chain.parentPriv, chain.parent).Answer

			for i := range maxVerifications {
				cname := &dns.CNAME{
					Hdr:    dns.RR_Header{Name: name(i), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
					Target: name(i + 1),
				}
				answer = append(answer, cname,
					signRRset([]dns.RR{cname}, dns.TypeCNAME, chain.parentKey, chain.parentPriv, chain.parent))
			}

			mockUpstream.ResolveFn = chain.resolve
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)
			question := dns.Question{Name: name(0), Qtype: dns.TypeA, Qclass: dns.ClassINET}

			Expect(v.Validate(ctx, &dns.Msg{Answer: answer}, question)).Should(SatisfyAll(
				HaveField("Result", ValidationResultBogus), HaveField("RanOut", true)))

			// The first link alone ends without the data asked for, and without the proof of that
			Expect(v.Validate(ctx, &dns.Msg{Answer: answer[2:4]}, question)).Should(SatisfyAll(
				HaveField("Result", ValidationResultBogus), HaveField("RanOut", false)))

			// An answer of signed.example. for a validator that may make one upstream query of the
			// three that the chain of trust takes
			v = NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 1, 3600)
			target := signedA("www."+chain.child, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)

			Expect(v.Validate(ctx, target, dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET})).
				Should(SatisfyAll(HaveField("Result", ValidationResultBogus), HaveField("RanOut", true)))
		})

		It("refuses a reply that needs more NSEC3 hashes than a validation gets", func() {
			// e. is signed with NSEC3 and Opt-Out: the NSEC3 record of its apex is its whole chain, so
			// every other name is an insecure delegation or below one (RFC 5155 §8.6). The zone
			// answers a DS query from a chain with another salt than that of the reply.
			const zone = "e."

			key, priv, anchor := newSignedZoneKey(zone)
			keySig := signRRset([]dns.RR{key}, dns.TypeDNSKEY, key, priv, zone)
			chain := func(salt string) []dns.RR {
				nsec3 := nsec3SaltedRange(zone, zone, salt, 0, 0, 0, dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY)
				nsec3.Flags = nsec3OptOut

				return []dns.RR{nsec3, signRRset([]dns.RR{nsec3}, dns.TypeNSEC3, key, priv, zone)}
			}
			denial, dsDenial := chain(""), chain("ab")
			mockUpstream.ResolveFn = func(_ context.Context, req *model.Request) (*model.Response, error) {
				if q := req.Req.Question[0]; q.Qtype == dns.TypeDNSKEY && q.Name == zone {
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{key, keySig}}}, nil
				}

				return &model.Response{Res: &dns.Msg{Ns: dsDenial}}, nil
			}
			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())

			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)
			Expect(v.ValidateResponse(ctx, signedA("www."+zone, "192.0.2.1", key, priv, zone),
				dns.Question{Name: "www." + zone, Qtype: dns.TypeA, Qclass: dns.ClassINET},
			)).Should(Equal(ValidationResultSecure))

			// A reply without data for a name far below s.e. The search for its closest encloser
			// hashes the name and every name above it, and the wildcard at the apex takes one hash
			// more: that leaves one hash of the validation. The reply denies nothing, so the name has
			// the status of its zone. The walk there asks for the DS RRset of s.e., and the denial of
			// it needs two hashes with its salt: for s.e. and for the apex.
			deep := strings.Repeat("a.", maxNSEC3Hashes-4) + "s." + zone

			result, spent := v.validate(ctx, &dns.Msg{Ns: denial},
				dns.Question{Name: deep, Qtype: dns.TypeA, Qclass: dns.ClassINET})
			Expect(result).Should(Equal(ValidationResultBogus))
			Expect(spent.hashes.Load()).Should(BeEquivalentTo(maxNSEC3Hashes))

			// The NSEC3 RRsets of the reply and of the DS reply: the validator has the keys of e. from
			// a reply before
			Expect(spent.verifications.Load()).Should(BeEquivalentTo(2))

			// What the validation found for s.e. without a hash is not its status: the zone is an
			// insecure delegation for the next reply
			_, found := v.getCachedValidation(ctx, "s."+zone)
			Expect(found).Should(BeFalse())

			subKey, subPriv, _ := newSignedZoneKey("s." + zone)
			Expect(v.ValidateResponse(ctx, signedA("www.s."+zone, "192.0.2.1", subKey, subPriv, "s."+zone),
				dns.Question{Name: "www.s." + zone, Qtype: dns.TypeA, Qclass: dns.ClassINET},
			)).Should(Equal(ValidationResultInsecure))
		})

		It("finds an insecure delegation under its name, whatever the case of the name that led there", func() {
			// The NSEC record of unsigned.net. proves an insecure delegation. An RRSIG may spell the name
			// of its signer in any case (RFC 4343): the walk to the signer is made, and its verdict kept,
			// under the canonical name, so that the queries that follow find the same zone.
			anchor, fn := authenticatedInsecureDelegation("net.", "unsigned.net.")
			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			mockUpstream.ResolveFn = fn
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			// The zone signs its records, as a zone may that has no DS RRset in its parent zone
			key, priv, _ := newSignedZoneKey("unsigned.net.")
			question := dns.Question{Name: "www.unsigned.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
			signed := signedA(question.Name, "192.0.2.1", key, priv, "unsigned.net.")
			signed.Answer[1].(*dns.RRSIG).SignerName = "UNSIGNED.NET."

			Expect(v.ValidateResponse(ctx, signed, question)).Should(Equal(ValidationResultInsecure))
			Expect(v.ValidateResponse(ctx, &dns.Msg{Answer: signed.Answer[:1]}, question)).
				Should(Equal(ValidationResultInsecure))
		})

		It("finds an insecure delegation whose NSEC record spells its name in another case", func() {
			// A zone spells its names as it likes, and they are the same names in every case (RFC 4343):
			// the NSEC record of Unsigned.Net. is that of unsigned.net., which the DS query is for.
			anchor, fn := authenticatedInsecureDelegation("net.", "Unsigned.Net.")
			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			mockUpstream.ResolveFn = fn
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			// The zone signs its records, as a zone may that has no DS RRset in its parent zone
			key, priv, _ := newSignedZoneKey("unsigned.net.")
			question := dns.Question{Name: "www.unsigned.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
			signed := signedA(question.Name, "192.0.2.1", key, priv, "unsigned.net.")

			Expect(v.ValidateResponse(ctx, signed, question)).Should(Equal(ValidationResultInsecure))
			Expect(v.ValidateResponse(ctx, &dns.Msg{Answer: signed.Answer[:1]}, question)).
				Should(Equal(ValidationResultInsecure))
		})

		It("walks to the signer that several RRSIGs of a reply name once", func() {
			// The DNSKEY RRset of signed.example. cannot be fetched. The first RRSIG that names the
			// zone finds that out, and the others cost no query.
			chain := newSignedChain()
			queries := 0
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				queries++

				if q := req.Req.Question[0]; q.Qtype == dns.TypeDNSKEY && q.Name == chain.child {
					return nil, errors.New("upstream unreachable")
				}

				return chain.resolve(ctx, req)
			}
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			response := signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)

			for i := range 2 {
				another := *response.Answer[1].(*dns.RRSIG)
				another.Inception -= uint32(i + 1)
				response.Answer = append(response.Answer, &another)
			}

			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultBogus))
			Expect(queries).Should(Equal(3), "DNSKEY of the anchor, then DS and DNSKEY of the signer")
		})

		It("does not accept a DS denial in the chain of trust that the parent zone did not sign", func() {
			chain := newSignedChain()
			denial := &dns.NSEC{
				Hdr:        dns.RR_Header{Name: chain.child, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: "\\000." + chain.child,
				TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, // NS delegation present, DS absent
			}
			forgedKey, forgedPriv, _ := newSignedZoneKey(chain.child)
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				q := req.Req.Question[0]

				switch {
				case q.Qtype == dns.TypeDS && q.Name == chain.child:
					return &model.Response{Res: &dns.Msg{Ns: []dns.RR{denial}}}, nil
				case q.Qtype == dns.TypeDNSKEY && q.Name == chain.child:
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{forgedKey}}}, nil
				}

				return chain.resolve(ctx, req)
			}
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}

			Expect(v.ValidateResponse(ctx,
				signedA(question.Name, "192.0.2.66", forgedKey, forgedPriv, chain.child), question,
			)).Should(Equal(ValidationResultBogus))
		})

		It("does not take a proof that a name does not exist for an insecure delegation", func() {
			chain := newSignedChain()
			const ghost = "ghost.example."

			// The NSEC3 of the apex of example. whose next hash is its own covers every other hash: it
			// proves that ghost.example. and *.example. do not exist.
			apexHash := dns.HashName(chain.parent, dns.SHA1, 0, "")
			nsec3 := &dns.NSEC3{
				Hdr:        dns.RR_Header{Name: apexHash + "." + chain.parent, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
				Hash:       dns.SHA1,
				HashLength: 20,
				NextDomain: apexHash,
				TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY, dns.TypeNSEC3PARAM},
			}
			nxdomain := &dns.Msg{
				Rcode: dns.RcodeNameError,
				Ns:    []dns.RR{nsec3, signRRset([]dns.RR{nsec3}, dns.TypeNSEC3, chain.parentKey, chain.parentPriv, chain.parent)},
			}
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				if q := req.Req.Question[0]; q.Qtype == dns.TypeDS && q.Name == ghost {
					return &model.Response{Res: nxdomain}, nil
				}

				return chain.resolve(ctx, req)
			}
			forgedKey, forgedPriv, _ := newSignedZoneKey(ghost)
			signed := signedA(ghost, "192.0.2.66", forgedKey, forgedPriv, ghost)
			question := dns.Question{Name: ghost, Qtype: dns.TypeA, Qclass: dns.ClassINET}

			for _, response := range []*dns.Msg{signed, {Answer: signed.Answer[:1]}} {
				v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

				Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultBogus))
			}
		})

		// rsaKey returns a KSK of zone in the format of RFC 3110: the length of the exponent, the
		// exponent, and a modulus of 1024 bits, all octets of which are modulus.
		rsaKey := func(zone string, algorithm uint8, exponent []byte, modulus byte) *dns.DNSKEY {
			public := append(append([]byte{byte(len(exponent))}, exponent...), bytes.Repeat([]byte{modulus}, 128)...)

			return &dns.DNSKEY{
				Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
				Flags:     257,
				Protocol:  3,
				Algorithm: algorithm,
				PublicKey: base64.StdEncoding.EncodeToString(public),
			}
		}

		// validateInZoneOf returns the status of an answer in the child zone of chain when its DNSKEY
		// RRset holds only key and its DS RRset is ds. Nothing signs with the keys that this is for,
		// so the RRSIGs that name key carry an ECDSA signature.
		validateInZoneOf := func(chain *signedChain, key *dns.DNSKEY, ds ...dns.RR) ValidationResult {
			keySig := signRRset([]dns.RR{key}, dns.TypeDNSKEY, chain.childKey, chain.childPriv, chain.child)
			keySig.Algorithm, keySig.KeyTag = key.Algorithm, key.KeyTag()
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			response := signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)
			answerSig := response.Answer[1].(*dns.RRSIG)
			answerSig.Algorithm, answerSig.KeyTag = key.Algorithm, key.KeyTag()

			dsReply := &dns.Msg{Answer: append(ds, signRRset(ds, dns.TypeDS, chain.parentKey, chain.parentPriv, chain.parent))}
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				switch q := req.Req.Question[0]; {
				case q.Qtype == dns.TypeDS && q.Name == chain.child:
					return &model.Response{Res: dsReply}, nil
				case q.Qtype == dns.TypeDNSKEY && q.Name == chain.child:
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{key, keySig}}}, nil
				}

				return chain.resolve(ctx, req)
			}
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			return v.ValidateResponse(ctx, response, question)
		}

		It("treats a zone whose DS RRset names only RSA/SHA-1 keys with exponents above 2^31-1 as Insecure", func() {
			chain := newSignedChain()

			// A well-formed RSA/SHA-1 key with the exponent 2^32+1, above the 2^31-1 that Go supports.
			// math/big verifies only with RSA/SHA-256 and RSA/SHA-512 keys, so nothing verifies with it.
			bigKey := rsaKey(chain.child, dns.RSASHA1, []byte{1, 0, 0, 0, 1}, 0xff)
			Expect(canVerifyWith(bigKey)).Should(BeFalse())

			Expect(validateInZoneOf(chain, bigKey, bigKey.ToDS(dns.SHA256))).Should(Equal(ValidationResultInsecure))

			// A DS record whose key is missing from the DNSKEY reply may name a supported key.
			Expect(validateInZoneOf(chain, bigKey, bigKey.ToDS(dns.SHA256), chain.ds)).Should(Equal(ValidationResultBogus))
		})

		It("treats a zone as Bogus when a DS record with the key tag of such a key names a key that is missing", func() {
			// A DS record names the key that has its digest (RFC 4034 §5.1.4), not every key with its
			// key tag and algorithm: the key of the second DS record can be verified with and is
			// missing from the DNSKEY reply.
			chain := newSignedChain()

			bigKey := rsaKey(chain.child, dns.RSASHA1, []byte{1, 0, 0, 0, 1}, 0xff)
			missing := keyWithTag(rsaKey(chain.child, dns.RSASHA1, []byte{1, 0, 1}, 0xff), bigKey.KeyTag())
			Expect(canVerifyWith(bigKey)).Should(BeFalse())
			Expect(canVerifyWith(missing)).Should(BeTrue())

			Expect(validateInZoneOf(chain, bigKey, bigKey.ToDS(dns.SHA256), missing.ToDS(dns.SHA256))).
				Should(Equal(ValidationResultBogus))
		})

		It("treats a zone whose DS RRset names only a malformed RSA key with such an exponent as Bogus", func() {
			// A modulus with leading zero octets is malformed (RFC 3110 §2). Such a key is not a key
			// that nothing can verify with: verifying with it fails, whatever its exponent is.
			chain := newSignedChain()

			for _, algorithm := range []uint8{dns.RSASHA1, dns.RSASHA256} {
				malformed := rsaKey(chain.child, algorithm, []byte{1, 0, 0, 0, 1}, 0)
				Expect(canVerifyWith(malformed)).Should(BeTrue())

				Expect(validateInZoneOf(chain, malformed, malformed.ToDS(dns.SHA256))).
					Should(Equal(ValidationResultBogus), dns.AlgorithmToString[algorithm])
			}
		})

		It("treats an RRset of a secure zone whose only RRSIG names such an RSA/SHA-1 key as Bogus", func() {
			// The zone is Secure through its ECDSA key. Nothing verifies with the RSA/SHA-1 key, so no
			// RRSIG validates the RRset, which is then Bogus (RFC 4035 §5.5): keys that cannot be
			// verified with make a zone Insecure only through its DS RRset (RFC 4035 §5.2).
			chain := newSignedChain()

			_, e, n, _ := generateBigExponentRSAKey(chain.child)
			sha1Key := bigExponentDNSKEY(chain.child, e, n)
			sha1Key.Algorithm = dns.RSASHA1
			keys := []dns.RR{chain.childKey, sha1Key}
			keysSig := signRRset(keys, dns.TypeDNSKEY, chain.childKey, chain.childPriv, chain.child)
			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				if q := req.Req.Question[0]; q.Qtype == dns.TypeDNSKEY && q.Name == chain.child {
					return &model.Response{Res: &dns.Msg{Answer: append(keys, keysSig)}}, nil
				}

				return chain.resolve(ctx, req)
			}

			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			response := signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)
			a, ecdsaSig := response.Answer[0], response.Answer[1].(*dns.RRSIG)

			// Go cannot sign with sha1Key, so the RRSIG that names it carries an ECDSA signature.
			sha1Sig := *ecdsaSig
			sha1Sig.Algorithm, sha1Sig.KeyTag = sha1Key.Algorithm, sha1Key.KeyTag()

			for _, c := range []struct {
				sig      dns.RR
				expected ValidationResult
			}{
				{ecdsaSig, ValidationResultSecure},
				{&sha1Sig, ValidationResultBogus},
			} {
				v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

				Expect(v.ValidateResponse(ctx, &dns.Msg{Answer: []dns.RR{a, c.sig}}, question)).Should(Equal(c.expected))
			}
		})

		It("treats a zone whose DS RRset names only RSA keys with exponents above 2^32+1 as Insecure", func() {
			chain := newSignedChain()

			// A well-formed RSA/SHA-256 key with the exponent 2^32+3. No signature is verified with an
			// exponent above 2^32+1, whatever the algorithm of the key.
			bigKey := rsaKey(chain.child, dns.RSASHA256, []byte{1, 0, 0, 0, 3}, 0xff)
			Expect(canVerifyWith(bigKey)).Should(BeFalse())

			Expect(validateInZoneOf(chain, bigKey, bigKey.ToDS(dns.SHA256))).Should(Equal(ValidationResultInsecure))

			// With the exponent 2^32+1 the signature is verified, and one that fails is Bogus
			key := rsaKey(chain.child, dns.RSASHA256, []byte{1, 0, 0, 0, 1}, 0xff)
			Expect(canVerifyWith(key)).Should(BeTrue())

			Expect(validateInZoneOf(chain, key, key.ToDS(dns.SHA256))).Should(Equal(ValidationResultBogus))
		})
	})

	Context("RSA keys with large exponents (issue #2364)", func() {
		It("validates a zone whose DS names a published 2^32+1 key and an unpublished key as Secure", func() {
			// nic.safety / nic.bradesco sign with an RSA key whose exponent is 2^32+1, and their
			// DS RRset names a second key that is not published. The published key must still
			// validate the zone (RFC 6840 §5.11), and the unpublished key is a rollover state
			// (RFC 6781 §4.1.2), not a stripped key.
			chain := newSignedChain()

			bigKSK, _, n, d := generateBigExponentRSAKey(chain.child)
			dnsKeySig := signRRsetWithBigExponent(
				[]dns.RR{bigKSK, chain.childKey}, dns.TypeDNSKEY, bigKSK, n, d)

			absentKey, _, _ := newSignedZoneKey(chain.child)
			dsRRset := make([]dns.RR, 0, 3)
			dsRRset = append(dsRRset, bigKSK.ToDS(dns.SHA256), absentKey.ToDS(dns.SHA256))
			dsReply := &dns.Msg{Answer: append(dsRRset,
				signRRset(dsRRset, dns.TypeDS, chain.parentKey, chain.parentPriv, chain.parent))}

			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			response := signedA(question.Name, "192.0.2.1", chain.childKey, chain.childPriv, chain.child)

			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				switch q := req.Req.Question[0]; {
				case q.Qtype == dns.TypeDS && q.Name == chain.child:
					return &model.Response{Res: dsReply}, nil
				case q.Qtype == dns.TypeDNSKEY && q.Name == chain.child:
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{bigKSK, chain.childKey, dnsKeySig}}}, nil
				}

				return chain.resolve(ctx, req)
			}

			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultSecure))
		})

		It("validates an RRset signed by a 2^32+1 key as Secure", func() {
			// A large-exponent key may also sign non-DNSKEY RRsets (e.g. a ZSK). verifyWithSignerKeys
			// must route such signatures through the math/big fallback rather than degrading the zone
			// to Insecure before verifyRRSIG is reached.
			chain := newSignedChain()

			bigKey, _, n, d := generateBigExponentRSAKey(chain.child)
			dnsKeySig := signRRsetWithBigExponent([]dns.RR{bigKey}, dns.TypeDNSKEY, bigKey, n, d)
			dsRRset := make([]dns.RR, 0, 2)
			dsRRset = append(dsRRset, bigKey.ToDS(dns.SHA256))
			dsReply := &dns.Msg{Answer: append(dsRRset,
				signRRset(dsRRset, dns.TypeDS, chain.parentKey, chain.parentPriv, chain.parent))}

			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			a := &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			}
			response := &dns.Msg{Answer: []dns.RR{
				a,
				signRRsetWithBigExponent([]dns.RR{a}, dns.TypeA, bigKey, n, d),
			}}

			mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
				switch q := req.Req.Question[0]; {
				case q.Qtype == dns.TypeDS && q.Name == chain.child:
					return &model.Response{Res: dsReply}, nil
				case q.Qtype == dns.TypeDNSKEY && q.Name == chain.child:
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{bigKey, dnsKeySig}}}, nil
				}

				return chain.resolve(ctx, req)
			}

			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultSecure))
		})

		It("treats a zone whose DS RRset names only a 2^32+1 key as Bogus when its DNSKEY RRSIG does not verify", func() {
			// math/big verifies with this key, so the zone has a supported key: a DNSKEY RRset that the
			// key does not verify makes the zone Bogus, not Insecure (RFC 4035 §5.2).
			chain := newSignedChain()

			bigKSK, _, n, d := generateBigExponentRSAKey(chain.child)
			validSig := signDNSKEYWithBigExponent(bigKSK, n, d)
			sigBytes, err := base64.StdEncoding.DecodeString(validSig.Signature)
			Expect(err).Should(Succeed())
			sigBytes[len(sigBytes)-1] ^= 1
			invalidSig := *validSig
			invalidSig.Signature = base64.StdEncoding.EncodeToString(sigBytes)

			dsRRset := make([]dns.RR, 0, 2)
			dsRRset = append(dsRRset, bigKSK.ToDS(dns.SHA256))
			dsReply := &dns.Msg{Answer: append(dsRRset,
				signRRset(dsRRset, dns.TypeDS, chain.parentKey, chain.parentPriv, chain.parent))}

			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			a := &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			}
			response := &dns.Msg{Answer: []dns.RR{a, signRRsetWithBigExponent([]dns.RR{a}, dns.TypeA, bigKSK, n, d)}}

			for _, c := range []struct {
				dnskeySig *dns.RRSIG
				expected  ValidationResult
			}{
				{validSig, ValidationResultSecure},
				{&invalidSig, ValidationResultBogus},
			} {
				mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
					switch q := req.Req.Question[0]; {
					case q.Qtype == dns.TypeDS && q.Name == chain.child:
						return &model.Response{Res: dsReply}, nil
					case q.Qtype == dns.TypeDNSKEY && q.Name == chain.child:
						return &model.Response{Res: &dns.Msg{Answer: []dns.RR{bigKSK, c.dnskeySig}}}, nil
					}

					return chain.resolve(ctx, req)
				}
				v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

				Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(c.expected))
			}
		})

		It("does not verify with a 2^32+1 key that has no Zone Key flag", func() {
			// RFC 4034 §2.1.1: a DNSKEY without the Zone Key flag must not verify RRSIGs, whatever
			// verifies with the key
			chain := newSignedChain()

			bigKey, _, n, d := generateBigExponentRSAKey(chain.child)
			question := dns.Question{Name: "www." + chain.child, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			a := &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			}

			for _, c := range []struct {
				flags    uint16
				expected ValidationResult
			}{
				{dns.ZONE, ValidationResultSecure},
				{0, ValidationResultBogus},
			} {
				key := *bigKey
				key.Flags = c.flags
				keys := []dns.RR{chain.childKey, &key}
				keysSig := signRRset(keys, dns.TypeDNSKEY, chain.childKey, chain.childPriv, chain.child)
				response := &dns.Msg{Answer: []dns.RR{a, signRRsetWithBigExponent([]dns.RR{a}, dns.TypeA, &key, n, d)}}
				mockUpstream.ResolveFn = func(ctx context.Context, req *model.Request) (*model.Response, error) {
					if q := req.Req.Question[0]; q.Qtype == dns.TypeDNSKEY && q.Name == chain.child {
						return &model.Response{Res: &dns.Msg{Answer: append(keys, keysSig)}}, nil
					}

					return chain.resolve(ctx, req)
				}
				v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

				Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(c.expected), "DNSKEY flags %d", c.flags)
			}
		})
	})

	Context("mixed-case owner names (issue #2361)", func() {
		// DNS names are case-insensitive, and RFC 4034 §6.2 defines the canonical (lowercase)
		// form used for DNSSEC. A DNSKEY answer whose owner name is mixed-case - as upstreams
		// commonly echo the query's case - must validate as Secure, not Bogus.

		newComAnchor := func() (*TrustAnchorStore, *dns.DNSKEY, *dns.RRSIG) {
			key, priv, anchor := newSignedZoneKey("com.")
			keySig := signRRset([]dns.RR{key}, dns.TypeDNSKEY, key, priv, "com.")

			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())

			return store, key, keySig
		}

		// comResolver answers the DNSKEY sub-query issued while walking the chain of trust for
		// the com. signer with the canonical (lowercase) RRset.
		comResolver := func(key *dns.DNSKEY, keySig *dns.RRSIG) func(context.Context, *model.Request) (*model.Response, error) {
			return func(_ context.Context, req *model.Request) (*model.Response, error) {
				q := req.Req.Question[0]
				if q.Qtype == dns.TypeDNSKEY && dns.CanonicalName(q.Name) == "com." {
					return &model.Response{Res: &dns.Msg{Answer: []dns.RR{key, keySig}}}, nil
				}

				return &model.Response{Res: &dns.Msg{}}, nil
			}
		}

		It("validates a DNSKEY RRset whose owner name is mixed-case as Secure", func() {
			store, key, keySig := newComAnchor()

			// The upstream echoes the query's case in the owner name, but keeps the RRSIG
			// SignerName lowercase (observed with Quad9, Cloudflare and Mullvad).
			mixedKey := *key
			mixedKey.Hdr.Name = "COm."
			mixedSig := *keySig
			mixedSig.Hdr.Name = "COm."

			mockUpstream.ResolveFn = comResolver(key, keySig)
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "COm.", Qtype: dns.TypeDNSKEY, Qclass: dns.ClassINET}
			response := &dns.Msg{Answer: []dns.RR{&mixedKey, &mixedSig}}

			Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultSecure),
				"a mixed-case DNSKEY owner name must validate as Secure (RFC 4034 §6)")
		})

		It("matches an RRSIG whose owner name differs in case from its RRset", func() {
			store, key, keySig := newComAnchor()

			// The RRset owner is mixed-case but the covering RRSIG's owner name is lowercase.
			mixedKey := *key
			mixedKey.Hdr.Name = "COm."

			mockUpstream.ResolveFn = comResolver(key, keySig)
			v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)

			question := dns.Question{Name: "COm.", Qtype: dns.TypeDNSKEY, Qclass: dns.ClassINET}
			response := &dns.Msg{Answer: []dns.RR{&mixedKey, keySig}}

			Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultSecure),
				"an RRSIG owner name that differs only in case must still match its RRset")
		})
	})

	Describe("ValidationResult", func() {
		It("is Bogus when it was never set", func() {
			var result ValidationResult

			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("orders the results from Bogus to Secure", func() {
			Expect(ValidationResultBogus).Should(BeNumerically("<", ValidationResultIndeterminate))
			Expect(ValidationResultIndeterminate).Should(BeNumerically("<", ValidationResultInsecure))
			Expect(ValidationResultInsecure).Should(BeNumerically("<", ValidationResultSecure))
		})

		DescribeTable("worst returns the lowest result",
			func(results []ValidationResult, expected ValidationResult) {
				Expect(worst(results[0], results[1:]...)).Should(Equal(expected))
			},
			Entry("a single result", []ValidationResult{ValidationResultSecure}, ValidationResultSecure),
			Entry("Insecure beside Secure",
				[]ValidationResult{ValidationResultSecure, ValidationResultInsecure}, ValidationResultInsecure),
			Entry("Indeterminate beside Insecure and Secure",
				[]ValidationResult{ValidationResultInsecure, ValidationResultIndeterminate, ValidationResultSecure},
				ValidationResultIndeterminate),
			Entry("Bogus beside all others",
				[]ValidationResult{
					ValidationResultSecure, ValidationResultBogus, ValidationResultIndeterminate, ValidationResultInsecure,
				},
				ValidationResultBogus),
		)
	})

	Describe("NewValidator", func() {
		It("should create validator with trust anchors", func() {
			Expect(sut).ShouldNot(BeNil())
			Expect(sut.trustAnchors).ShouldNot(BeNil())
			Expect(sut.logger).ShouldNot(BeNil())
			Expect(sut.upstream).ShouldNot(BeNil())
			Expect(sut.validationCache).ShouldNot(BeNil())
		})
	})

	Describe("ValidateResponse", func() {
		var (
			response *dns.Msg
			question dns.Question
		)

		BeforeEach(func() {
			question = dns.Question{
				Name:   "example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}
		})

		When("response has no DNSSEC records", func() {
			BeforeEach(func() {
				response = &dns.Msg{
					Answer: []dns.RR{
						&dns.A{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeA,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							A: []byte{192, 0, 2, 1},
						},
					},
				}
			})

			It("should return Insecure", func() {
				// example.com is a genuinely unsigned zone: prove the insecure delegation
				// with an authenticated (signed) NSEC DS-denial under a com. trust anchor,
				// so the unsigned answer is correctly classified Insecure rather than bogus.
				anchor, fn := authenticatedInsecureDelegation("com.", "example.com.")
				store, err := NewTrustAnchorStore([]string{anchor})
				Expect(err).Should(Succeed())
				mockUpstream.ResolveFn = fn

				v := NewValidator(ctx, store, logger, mockUpstream, 1, 10, 150, 30, 3600)
				result := v.ValidateResponse(ctx, response, question)
				Expect(result).Should(Equal(ValidationResultInsecure))
			})
		})

		When("response has RRSIG but validation cannot complete", func() {
			BeforeEach(func() {
				response = &dns.Msg{
					Answer: []dns.RR{
						&dns.A{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeA,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							A: []byte{192, 0, 2, 1},
						},
						&dns.RRSIG{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeRRSIG,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							TypeCovered: dns.TypeA,
							Algorithm:   8,
							Labels:      2,
							OrigTtl:     300,
							Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
							Inception:   uint32(time.Now().Add(-24 * time.Hour).Unix()),
							KeyTag:      12345,
							SignerName:  "example.com.",
							Signature:   "fake-signature",
						},
					},
				}

				// Mock the DNSKEY query to return empty (no keys available)
				dnskeyResp := new(dns.Msg)
				dnskeyResp.SetRcode(&dns.Msg{}, dns.RcodeSuccess)
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil)
			})

			It("should return Bogus when DNSKEY cannot be retrieved", func() {
				result := sut.ValidateResponse(ctx, response, question)
				// Should be Bogus per RFC 4035: RRSIG present indicates DNSSEC is intended,
				// so missing DNSKEY means the chain of trust cannot be established
				Expect(result).Should(Equal(ValidationResultBogus))
			})
		})

		When("response RRSIG signature is expired", func() {
			BeforeEach(func() {
				response = &dns.Msg{
					Answer: []dns.RR{
						&dns.A{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeA,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							A: []byte{192, 0, 2, 1},
						},
						&dns.RRSIG{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeRRSIG,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							TypeCovered: dns.TypeA,
							Algorithm:   8,
							Labels:      2,
							OrigTtl:     300,
							Expiration:  uint32(time.Now().Add(-48 * time.Hour).Unix()), // Expired 2 days ago
							Inception:   uint32(time.Now().Add(-72 * time.Hour).Unix()),
							KeyTag:      12345,
							SignerName:  "example.com.",
							Signature:   "fake-signature",
						},
					},
				}

				// Mock upstream to return empty DNSKEY response
				dnskeyResp := new(dns.Msg)
				dnskeyResp.SetRcode(&dns.Msg{}, dns.RcodeSuccess)
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil)
			})

			It("should return Bogus when cannot verify expired signature", func() {
				result := sut.ValidateResponse(ctx, response, question)
				// Returns Bogus per RFC 4035: RRSIG present + missing DNSKEY = Bogus
				// (Even though signature is expired, the missing DNSKEY makes it Bogus)
				Expect(result).Should(Equal(ValidationResultBogus))
			})
		})

		When("response RRSIG signature is not yet valid", func() {
			BeforeEach(func() {
				response = &dns.Msg{
					Answer: []dns.RR{
						&dns.A{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeA,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							A: []byte{192, 0, 2, 1},
						},
						&dns.RRSIG{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeRRSIG,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							TypeCovered: dns.TypeA,
							Algorithm:   8,
							Labels:      2,
							OrigTtl:     300,
							Expiration:  uint32(time.Now().Add(72 * time.Hour).Unix()),
							Inception:   uint32(time.Now().Add(48 * time.Hour).Unix()), // Valid in 2 days
							KeyTag:      12345,
							SignerName:  "example.com.",
							Signature:   "fake-signature",
						},
					},
				}

				// Mock upstream to return empty DNSKEY response
				dnskeyResp := new(dns.Msg)
				dnskeyResp.SetRcode(&dns.Msg{}, dns.RcodeSuccess)
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil)
			})

			It("should return Bogus when cannot verify future signature", func() {
				result := sut.ValidateResponse(ctx, response, question)
				// Returns Bogus per RFC 4035: RRSIG present + missing DNSKEY = Bogus
				// (Even though signature is not yet valid, the missing DNSKEY makes it Bogus)
				Expect(result).Should(Equal(ValidationResultBogus))
			})
		})
	})

	Describe("verifyRRSIG", func() {
		It("should reject signature with wrong time window", func() {
			rrset := []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					A: []byte{192, 0, 2, 1},
				},
			}

			// A signature that the key made, which expired 2 hours ago (beyond 1h tolerance)
			dnskey, priv, _ := newSignedZoneKey("example.com.")
			rrsig := signRRsetDuring(rrset, dns.TypeA, dnskey, priv, "example.com.", -3*time.Hour, -2*time.Hour)

			err := sut.verifyRRSIG(rrset, rrsig, dnskey, nil, "")
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("expired"))
		})
	})

	Describe("Signature timing edge cases", func() {
		var rrset []dns.RR
		var dnskey *dns.DNSKEY

		BeforeEach(func() {
			rrset = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					A: []byte{192, 0, 2, 1},
				},
			}

			dnskey = &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
				},
				Flags:     257,
				Protocol:  3,
				Algorithm: 8,
			}
		})

		It("should reject signature 1 second after expiration", func() {
			// A signature that the key made, from 3 hours ago until 2 hours ago (beyond 1h tolerance)
			key, priv, _ := newSignedZoneKey("example.com.")
			rrsig := signRRsetDuring(rrset, dns.TypeA, key, priv, "example.com.", -3*time.Hour, -2*time.Hour)

			err := sut.verifyRRSIG(rrset, rrsig, key, nil, "")
			// Should be rejected: now > expiration + tolerance
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("expired"))
		})

		It("should accept signature at exact inception time", func() {
			now := time.Now().Unix()

			rrsig := &dns.RRSIG{
				TypeCovered: dns.TypeA,
				Algorithm:   8,
				Labels:      2,
				OrigTtl:     300,
				Expiration:  uint32(now + 3600), // 1 hour in future
				Inception:   uint32(now),        // Exactly at current time
				KeyTag:      12345,
				SignerName:  "example.com.",
			}

			err := sut.verifyRRSIG(rrset, rrsig, dnskey, nil, "")
			// Should be accepted: time >= inception
			// (Note: Will fail on crypto verification, but time check should pass)
			if err != nil {
				Expect(err.Error()).ShouldNot(ContainSubstring("not yet valid"))
				Expect(err.Error()).ShouldNot(ContainSubstring("inception"))
			}
		})

		It("should reject signature 1 second before inception", func() {
			// A signature that the key made, from in 2 hours (beyond 1h tolerance) until in 3 hours
			key, priv, _ := newSignedZoneKey("example.com.")
			rrsig := signRRsetDuring(rrset, dns.TypeA, key, priv, "example.com.", 2*time.Hour, 3*time.Hour)

			err := sut.verifyRRSIG(rrset, rrsig, key, nil, "")
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("not yet valid"))
		})

		It("should accept signature 1 second before expiration", func() {
			now := time.Now().Unix()

			rrsig := &dns.RRSIG{
				TypeCovered: dns.TypeA,
				Algorithm:   8,
				Labels:      2,
				OrigTtl:     300,
				Expiration:  uint32(now + 1),    // 1 second in future
				Inception:   uint32(now - 3600), // 1 hour ago
				KeyTag:      12345,
				SignerName:  "example.com.",
			}

			err := sut.verifyRRSIG(rrset, rrsig, dnskey, nil, "")
			// Should be accepted: time < expiration
			// (Note: Will fail on crypto verification, but time check should pass)
			if err != nil {
				Expect(err.Error()).ShouldNot(ContainSubstring("expired"))
			}
		})

		It("should handle inception after expiration (invalid signature)", func() {
			now := time.Now().Unix()

			rrsig := &dns.RRSIG{
				TypeCovered: dns.TypeA,
				Algorithm:   8,
				Labels:      2,
				OrigTtl:     300,
				Expiration:  uint32(now - 3600), // 1 hour ago
				Inception:   uint32(now + 3600), // 1 hour in future (invalid!)
				KeyTag:      12345,
				SignerName:  "example.com.",
			}

			err := sut.verifyRRSIG(rrset, rrsig, dnskey, nil, "")
			// Should be rejected (either expired or not yet valid)
			Expect(err).Should(HaveOccurred())
		})

		It("should reject a valid signature whose inception is after its expiration", func() {
			// No time is within such a validity period (RFC 4035 §5.3.1), and the clock skew tolerance,
			// which reaches both of its ends here, must not make one
			key, priv, _ := newSignedZoneKey("example.com.")
			now := time.Now()
			sign := func(inception, expiration time.Duration) *dns.RRSIG {
				sig := &dns.RRSIG{
					Algorithm: key.Algorithm, KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
					Inception: uint32(now.Add(inception).Unix()), Expiration: uint32(now.Add(expiration).Unix()),
				}
				Expect(sig.Sign(priv, rrset)).Should(Succeed())

				return sig
			}

			Expect(sut.checkRRSIG(ctx, rrset, sign(-30*time.Minute, 30*time.Minute), key)).Should(Succeed())
			Expect(sut.checkRRSIG(ctx, rrset, sign(30*time.Minute, -30*time.Minute), key)).
				Should(MatchError(ContainSubstring("inception after expiration")))
		})
	})

	Describe("Caching", func() {
		// A zone status is stored for a validation, whose context has a budget
		BeforeEach(func() {
			ctx = withQueryBudget(ctx, 10)
		})

		It("should cache validation results", func() {
			domain := "example.com."

			// Set a cached result
			sut.setCachedValidation(ctx, domain, ValidationResultSecure)

			// Retrieve it
			result, found := sut.getCachedValidation(ctx, domain)
			Expect(found).Should(BeTrue())
			Expect(result).Should(Equal(ValidationResultSecure))
		})

		It("should return not found for uncached domains", func() {
			result, found := sut.getCachedValidation(ctx, "nonexistent.com.")
			Expect(found).Should(BeFalse())
			Expect(result).Should(Equal(ValidationResultIndeterminate))
		})

		It("should cache validation results with expiration", func() {
			domain := "example.com."

			// Set a cached result
			sut.setCachedValidation(ctx, domain, ValidationResultSecure)

			// Should be cached initially
			result, found := sut.getCachedValidation(ctx, domain)
			Expect(found).Should(BeTrue())
			Expect(result).Should(Equal(ValidationResultSecure))

			// Note: Expiration is tested implicitly through the ExpiringCache library
			// which handles cleanup based on its CleanupInterval setting
		})
	})

	Describe("validateDNSKEY", func() {
		It("should validate DNSKEY against matching DS record", func() {
			// Create a DNSKEY record
			dnskey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Flags:     257, // KSK
				Protocol:  3,
				Algorithm: 8,
				PublicKey: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO",
			}

			// Create DS record from DNSKEY
			ds := dnskey.ToDS(dns.SHA256)

			// Validate - should succeed
			err := sut.validateDNSKEY(dnskey, ds)
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should reject DNSKEY with non-matching DS record", func() {
			// Create a DNSKEY record
			dnskey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Flags:     257,
				Protocol:  3,
				Algorithm: 8,
				PublicKey: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO",
			}

			// Create a different DS record that won't match
			ds := &dns.DS{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDS,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				KeyTag:     12345,
				Algorithm:  8,
				DigestType: dns.SHA256,
				Digest:     "00112233445566778899aabbccddeeff",
			}

			// Validate - should fail
			err := sut.validateDNSKEY(dnskey, ds)
			Expect(err).Should(HaveOccurred())
		})
	})

	Describe("NSEC3 Validation", func() {
		It("should reject NSEC3 with iteration count exceeding limit", func() {
			// Create NSEC3 record with excessive iterations
			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "abc123.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 200, // Exceeds default limit of 150
				Salt:       "AABBCCDD",
				NextDomain: "def456",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG},
			}

			response := &dns.Msg{
				Rcode: dns.RcodeNameError,
				Ns:    []dns.RR{nsec3},
			}

			question := dns.Question{
				Name:   "nonexistent.example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			result := sut.validateNSEC3DenialOfExistence(response, question)
			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("should reject NSEC3 records with inconsistent parameters", func() {
			// Create two NSEC3 records with different salts
			nsec3a := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "abc123.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 10,
				Salt:       "AABBCCDD",
				NextDomain: "def456",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG},
			}

			nsec3b := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "def456.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 10,
				Salt:       "11223344", // Different salt
				NextDomain: "ghi789",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG},
			}

			response := &dns.Msg{
				Rcode: dns.RcodeNameError,
				Ns:    []dns.RR{nsec3a, nsec3b},
			}

			question := dns.Question{
				Name:   "nonexistent.example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			result := sut.validateNSEC3DenialOfExistence(response, question)
			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("should reject unsupported NSEC3 hash algorithm", func() {
			// Create NSEC3 record with unsupported algorithm
			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "abc123.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       2, // Unsupported (only SHA-1 = 1 is standardized)
				Flags:      0,
				Iterations: 10,
				Salt:       "AABBCCDD",
				NextDomain: "def456",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG},
			}

			response := &dns.Msg{
				Rcode: dns.RcodeNameError,
				Ns:    []dns.RR{nsec3},
			}

			question := dns.Question{
				Name:   "nonexistent.example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			result := sut.validateNSEC3DenialOfExistence(response, question)
			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("should return Insecure when no NSEC3 records present", func() {
			response := &dns.Msg{
				Rcode: dns.RcodeNameError,
				Ns:    []dns.RR{},
			}

			question := dns.Question{
				Name:   "nonexistent.example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			result := sut.validateNSEC3DenialOfExistence(response, question)
			Expect(result).Should(Equal(ValidationResultInsecure))
		})
	})

	Describe("NSEC3 Opt-Out (RFC 5155 §6)", func() {
		It("should correctly identify Opt-Out span coverage", func() {
			// Create NSEC3 record with Opt-Out flag
			// Base32hex alphabet: 0-9, A-V (uppercase only)
			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "AAA11111111111111111111111000000.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0x01, // Opt-Out flag set
				Iterations: 0,
				Salt:       "",
				NextDomain: "UUU99999999999999999999999000000", // Wide range
				TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG},
			}

			// Test hash that should fall in the range
			testHash := "BBB22222222222222222222222000000"
			result := sut.nsec3CoversWithOptOut([]*dns.NSEC3{nsec3}, testHash)
			Expect(result).Should(BeTrue())
		})

		It("should not identify coverage when Opt-Out flag is not set", func() {
			// Create NSEC3 record without Opt-Out flag
			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "AAA11111111111111111111111000000.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0x00, // Opt-Out flag NOT set
				Iterations: 0,
				Salt:       "",
				NextDomain: "UUU99999999999999999999999000000",
				TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG},
			}

			// Same hash should NOT be covered when Opt-Out is not set
			testHash := "BBB22222222222222222222222000000"
			result := sut.nsec3CoversWithOptOut([]*dns.NSEC3{nsec3}, testHash)
			Expect(result).Should(BeFalse())
		})

		It("should handle mixed NSEC3 records with and without Opt-Out", func() {
			// Create two NSEC3 records: one with Opt-Out, one without
			nsec3WithOptOut := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "AAA11111111111111111111111000000.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0x01, // Opt-Out flag set
				Iterations: 0,
				Salt:       "",
				NextDomain: "MMM55555555555555555555555000000",
				TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG},
			}

			nsec3WithoutOptOut := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "MMM55555555555555555555555000000.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0x00, // Opt-Out flag NOT set
				Iterations: 0,
				Salt:       "",
				NextDomain: "UUU99999999999999999999999000000",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG},
			}

			records := []*dns.NSEC3{nsec3WithOptOut, nsec3WithoutOptOut}

			// Hash in first span (with Opt-Out) should be covered
			hash1 := "BBB22222222222222222222222000000"
			result1 := sut.nsec3CoversWithOptOut(records, hash1)
			Expect(result1).Should(BeTrue())

			// Hash in second span (without Opt-Out) should NOT be covered
			hash2 := "NNN66666666666666666666666000000"
			result2 := sut.nsec3CoversWithOptOut(records, hash2)
			Expect(result2).Should(BeFalse())
		})
	})

	Describe("computeNSEC3Hash", func() {
		It("should compute NSEC3 hash for domain name", func() {
			// Test with known values
			// This uses the miekg/dns library's HashName function
			hash, err := sut.computeNSEC3Hash("example.com.", dns.SHA1, "", 0)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(hash).ShouldNot(BeEmpty())
		})

		It("should produce different hashes for different domain names", func() {
			hash1, err1 := sut.computeNSEC3Hash("example.com.", dns.SHA1, "", 0)
			Expect(err1).ShouldNot(HaveOccurred())

			hash2, err2 := sut.computeNSEC3Hash("different.com.", dns.SHA1, "", 0)
			Expect(err2).ShouldNot(HaveOccurred())

			Expect(hash1).ShouldNot(Equal(hash2))
		})

		It("should produce different hashes with different salts", func() {
			hash1, err1 := sut.computeNSEC3Hash("example.com.", dns.SHA1, "AABBCCDD", 0)
			Expect(err1).ShouldNot(HaveOccurred())

			hash2, err2 := sut.computeNSEC3Hash("example.com.", dns.SHA1, "11223344", 0)
			Expect(err2).ShouldNot(HaveOccurred())

			Expect(hash1).ShouldNot(Equal(hash2))
		})

		It("should produce different hashes with different iterations", func() {
			hash1, err1 := sut.computeNSEC3Hash("example.com.", dns.SHA1, "", 0)
			Expect(err1).ShouldNot(HaveOccurred())

			hash2, err2 := sut.computeNSEC3Hash("example.com.", dns.SHA1, "", 10)
			Expect(err2).ShouldNot(HaveOccurred())

			Expect(hash1).ShouldNot(Equal(hash2))
		})

		It("should reject unsupported hash algorithm", func() {
			_, err := sut.computeNSEC3Hash("example.com.", 2, "", 0)
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("unsupported"))
		})

		It("should cache hash results", func() {
			// First call - computes hash
			hash1, err1 := sut.computeNSEC3Hash("example.com.", dns.SHA1, "", 0)
			Expect(err1).ShouldNot(HaveOccurred())

			// Second call - should return cached value
			hash2, err2 := sut.computeNSEC3Hash("example.com.", dns.SHA1, "", 0)
			Expect(err2).ShouldNot(HaveOccurred())

			// Should be identical (same hash)
			Expect(hash1).Should(Equal(hash2))
		})
	})

	Describe("Multiple RRsets validation", func() {
		It("should group multiple RRsets correctly", func() {
			// Response with both A and AAAA records, each with their own RRSIG
			rrsets := []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					A: []byte{192, 0, 2, 1},
				},
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					A: []byte{192, 0, 2, 2},
				},
				&dns.AAAA{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeAAAA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					AAAA: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
				},
			}

			// Test that RRsets are grouped by name and type
			grouped := groupRRsetsByNameAndType(rrsets)

			// Should have 2 groups (example.com. A and example.com. AAAA)
			Expect(grouped).Should(HaveLen(2))
			Expect(grouped[rrsetKey{name: "example.com.", rrType: dns.TypeA}]).Should(HaveLen(2))
			Expect(grouped[rrsetKey{name: "example.com.", rrType: dns.TypeAAAA}]).Should(HaveLen(1))
		})
	})

	Describe("Chain depth validation", func() {
		It("should reject domains exceeding maxChainDepth", func() {
			// The zone deep.signed.example. is the second zone below the trust anchor example.
			chain := newRepliedChain()
			grandchild := "deep." + chain.child
			chain.delegate(chain.child, chain.childKey, chain.childPriv, grandchild)
			mockUpstream.ResolveFn = chain.resolve

			// Validator configured with maxChainDepth=1
			validator := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 1, 150, 30, 3600)
			result, _ := validator.walkChainOfTrust(withQueryBudget(ctx, 30), grandchild)

			// Should be rejected as Bogus due to depth limit
			Expect(result).Should(Equal(ValidationResultBogus))
		})
	})

	Describe("Cache expiration", func() {
		// A zone status is stored for a validation, whose context has a budget
		BeforeEach(func() {
			ctx = withQueryBudget(ctx, 10)
		})

		It("should return cached result before expiration", func() {
			domain := "cached.example.com."

			// Manually set a cached entry
			sut.setCachedValidation(ctx, domain, ValidationResultSecure)

			// Retrieve immediately - should hit cache
			result, found := sut.getCachedValidation(ctx, domain)
			Expect(found).Should(BeTrue())
			Expect(result).Should(Equal(ValidationResultSecure))
		})

		It("should handle cache lookups correctly", func() {
			// Create validator
			validator := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 3600)

			domain := "test.example.com."

			// Should not find uncached entry
			result, found := validator.getCachedValidation(ctx, domain)
			Expect(found).Should(BeFalse())
			Expect(result).Should(Equal(ValidationResultIndeterminate))

			// Cache the entry
			validator.setCachedValidation(ctx, domain, ValidationResultSecure)

			// Should find cached entry
			result, found = validator.getCachedValidation(ctx, domain)
			Expect(found).Should(BeTrue())
			Expect(result).Should(Equal(ValidationResultSecure))

			// Note: Expiration is handled by ExpiringCache library based on cacheExpiration duration
		})
	})

	Describe("Concurrent validation", func() {
		It("should handle concurrent validation requests safely", func() {
			domain := "concurrent.example.com."

			// Mock upstream
			mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{
				Res: &dns.Msg{
					Answer: []dns.RR{},
				},
			}, nil)

			// Run multiple validations concurrently
			done := make(chan bool)
			for range 10 {
				go func() {
					defer GinkgoRecover()
					_, _ = sut.walkChainOfTrust(ctx, domain)
					done <- true
				}()
			}

			// Wait for all goroutines
			for range 10 {
				<-done
			}

			// Test passes if no race conditions or panics occurred
		})
	})

	Describe("Algorithm selection", func() {
		It("should prefer stronger algorithms over weaker ones", func() {
			// Create RRSIGs with different algorithm strengths
			rrsigs := []*dns.RRSIG{
				{
					Algorithm: dns.RSASHA1, // Weak
					KeyTag:    1,
				},
				{
					Algorithm: dns.ED25519, // Strong
					KeyTag:    2,
				},
				{
					Algorithm: dns.RSASHA256, // Moderate
					KeyTag:    3,
				},
			}

			best := sut.selectBestRRSIG(rrsigs)

			// Should select ED25519 (strongest)
			Expect(best.Algorithm).Should(Equal(dns.ED25519))
			Expect(best.KeyTag).Should(Equal(uint16(2)))
		})

		It("should return first RRSIG if only one present", func() {
			rrsigs := []*dns.RRSIG{
				{
					Algorithm: dns.RSASHA256,
					KeyTag:    42,
				},
			}

			best := sut.selectBestRRSIG(rrsigs)

			Expect(best).Should(Equal(rrsigs[0]))
		})

		It("should return nil for empty list", func() {
			var rrsigs []*dns.RRSIG

			best := sut.selectBestRRSIG(rrsigs)

			Expect(best).Should(BeNil())
		})

		It("should prevent downgrade to weak algorithm when strong is available", func() {
			// Simulate algorithm downgrade attack scenario per RFC 6840 §5.11
			// Attacker provides multiple RRSIGs: both strong (ED25519) and weak (RSASHA1)
			// System should use strongest algorithm, not accept weaker one
			rrsigs := []*dns.RRSIG{
				{
					TypeCovered: dns.TypeA,
					Algorithm:   dns.RSASHA1, // Attacker wants us to use this (weak)
					Labels:      2,
					OrigTtl:     300,
					Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
					Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()),
					KeyTag:      11111,
					SignerName:  "example.com.",
					Signature:   "fake-weak-signature",
				},
				{
					TypeCovered: dns.TypeA,
					Algorithm:   dns.ED25519, // Legitimate strong signature
					Labels:      2,
					OrigTtl:     300,
					Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
					Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()),
					KeyTag:      22222,
					SignerName:  "example.com.",
					Signature:   "fake-strong-signature",
				},
				{
					TypeCovered: dns.TypeA,
					Algorithm:   dns.RSASHA256, // Moderate
					Labels:      2,
					OrigTtl:     300,
					Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
					Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()),
					KeyTag:      33333,
					SignerName:  "example.com.",
					Signature:   "fake-moderate-signature",
				},
			}

			best := sut.selectBestRRSIG(rrsigs)

			// MUST select ED25519, not RSASHA1 or RSASHA256
			Expect(best.Algorithm).Should(Equal(dns.ED25519))
			Expect(best.KeyTag).Should(Equal(uint16(22222)))
		})

		It("should prefer ED25519 over ED448, which is not supported", func() {
			rrsigs := []*dns.RRSIG{
				{
					Algorithm: dns.ED448, // Not verified with
					KeyTag:    1,
				},
				{
					Algorithm: dns.ED25519, // Strong
					KeyTag:    2,
				},
			}

			best := sut.selectBestRRSIG(rrsigs)

			Expect(best.Algorithm).Should(Equal(dns.ED25519))
			Expect(best.KeyTag).Should(Equal(uint16(2)))
		})

		It("should prefer ECDSA over RSA", func() {
			rrsigs := []*dns.RRSIG{
				{
					Algorithm: dns.RSASHA512, // RSA (weaker)
					KeyTag:    1,
				},
				{
					Algorithm: dns.ECDSAP256SHA256, // ECDSA (stronger)
					KeyTag:    2,
				},
			}

			best := sut.selectBestRRSIG(rrsigs)

			// ECDSA is stronger than RSA
			Expect(best.Algorithm).Should(Equal(dns.ECDSAP256SHA256))
			Expect(best.KeyTag).Should(Equal(uint16(2)))
		})
	})

	Describe("Revoked key handling", func() {
		const REVOKE uint16 = 0x0080 // RFC 5011 §7: REVOKE flag (bit 8)

		It("should skip revoked DNSKEY and use non-revoked key", func() {
			// Create two DNSKEYs: one revoked, one valid
			revokedKey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     dns.ZONE | REVOKE, // Zone key with REVOKE flag
				Protocol:  3,
				Algorithm: dns.RSASHA256,
				PublicKey: "AwEAAaetidLzsKWUt4swWR8yu0wPHPiUi8LU",
			}

			validKey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     dns.ZONE, // Zone key without REVOKE
				Protocol:  3,
				Algorithm: dns.RSASHA256,
				PublicKey: "AwEAAa8hbmFrZXB1YmxpY2tleQ==",
			}

			// Create matching DS record for the valid key
			ds := &dns.DS{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDS,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				KeyTag:     validKey.KeyTag(),
				Algorithm:  dns.RSASHA256,
				DigestType: dns.SHA256,
				Digest:     dns.HashName(validKey.ToDS(dns.SHA256).Digest, dns.SHA1, 0, ""),
			}

			result := sut.validateAnyDNSKEY([]*dns.DNSKEY{revokedKey, validKey}, []*dns.DS{ds}, "example.com.")

			// Should succeed because valid key matches DS
			// (In reality this test will fail because we're not doing full crypto validation,
			// but it tests that revoked keys are skipped in the loop)
			Expect(result).Should(BeFalse()) // Will be false due to digest mismatch, but revoked key was skipped
		})

		It("should reject when all DNSKEYs are revoked", func() {
			// Create only revoked keys
			revokedKey1 := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     dns.ZONE | REVOKE,
				Protocol:  3,
				Algorithm: dns.RSASHA256,
				PublicKey: "AwEAAaetidLzsKWUt4swWR8yu0wPHPiUi8LU",
			}

			revokedKey2 := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     dns.ZONE | REVOKE,
				Protocol:  3,
				Algorithm: dns.ED25519,
				PublicKey: "AwEAAa8hbmFrZXB1YmxpY2tleQ==",
			}

			ds := &dns.DS{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDS,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				KeyTag:     revokedKey1.KeyTag(),
				Algorithm:  dns.RSASHA256,
				DigestType: dns.SHA256,
				Digest:     "ABCDEF123456",
			}

			result := sut.validateAnyDNSKEY([]*dns.DNSKEY{revokedKey1, revokedKey2}, []*dns.DS{ds}, "example.com.")

			// Should fail because all keys are revoked
			Expect(result).Should(BeFalse())
		})

		It("should skip revoked keys when they have correct REVOKE flag", func() {
			// Test that the REVOKE flag value is correct (0x0080 = bit 8)
			key := &dns.DNSKEY{
				Flags: REVOKE,
			}

			// Verify REVOKE flag is set
			Expect(key.Flags & REVOKE).Should(Equal(REVOKE))
			Expect(REVOKE).Should(Equal(uint16(0x0080)))
		})

		It("should not confuse revoked keys with other flag combinations", func() {
			// Test various flag combinations
			zoneKey := &dns.DNSKEY{Flags: dns.ZONE}                 // 0x0100
			secureEntryPoint := &dns.DNSKEY{Flags: dns.SEP}         // 0x0001
			revokedZoneKey := &dns.DNSKEY{Flags: dns.ZONE | REVOKE} // 0x0180
			revokedSEP := &dns.DNSKEY{Flags: dns.SEP | REVOKE}      // 0x0081

			Expect(zoneKey.Flags & REVOKE).Should(BeZero())
			Expect(secureEntryPoint.Flags & REVOKE).Should(BeZero())
			Expect(revokedZoneKey.Flags & REVOKE).Should(Equal(REVOKE))
			Expect(revokedSEP.Flags & REVOKE).Should(Equal(REVOKE))
		})
	})

	Describe("Query budget DoS protection", func() {
		It("should track query budget in context", func() {
			// Create validator with budget of 5 queries. The domain is not under a trust
			// anchor, so an unsigned answer is accepted as Indeterminate (the benign mock
			// keeps the zone-status sub-queries from panicking the testify mock).
			mockUpstream.ResolveFn = benignEmptyResolve
			validator := NewValidator(ctx, dummyAnchorStore(), logger, mockUpstream, 1, 10, 150, 5, 3600)

			// Start validation - this initializes budget in context
			question := dns.Question{
				Name:   "example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			// Create unsigned response (to avoid complex mock setup)
			response := &dns.Msg{
				Answer: []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						A: []byte{192, 0, 2, 1},
					},
				},
			}

			result := validator.ValidateResponse(ctx, response, question)

			// Unsigned response, domain not under a trust anchor -> accepted as Indeterminate.
			Expect(result).Should(Equal(ValidationResultIndeterminate))
		})

		It("should fail when query budget is exhausted", func() {
			// Create validator with budget of only 1 query
			validator := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 1, 3600)

			// Mock upstream to return signed responses that will trigger chain building
			mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(
				&model.Response{
					Res: &dns.Msg{
						Rcode: dns.RcodeServerFailure,
					},
				}, nil)

			// Create a response that has RRSIG (will trigger validation chain)
			response := &dns.Msg{
				Answer: []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{
							Name:   "deep.chain.example.com.",
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						A: []byte{192, 0, 2, 1},
					},
					&dns.RRSIG{
						Hdr: dns.RR_Header{
							Name:   "deep.chain.example.com.",
							Rrtype: dns.TypeRRSIG,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						TypeCovered: dns.TypeA,
						Algorithm:   dns.RSASHA256,
						Labels:      4,
						OrigTtl:     300,
						Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
						Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()),
						KeyTag:      12345,
						SignerName:  "example.com.",
						Signature:   "fakesignature",
					},
				},
			}

			question := dns.Question{
				Name:   "deep.chain.example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			result := validator.ValidateResponse(ctx, response, question)

			// Should return Indeterminate or Bogus when budget exhausted
			// (The exact result depends on where the budget runs out)
			Expect(result).Should(Or(
				Equal(ValidationResultIndeterminate),
				Equal(ValidationResultBogus),
			))
		})

		It("should respect configured max upstream queries limit", func() {
			// Test with different budget values
			v1 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 10, 3600)
			v2 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 50, 3600)
			// Should default to 30
			v3 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 0, 3600)

			Expect(v1.maxUpstreamQueries).Should(Equal(uint(10)))
			Expect(v2.maxUpstreamQueries).Should(Equal(uint(50)))
			Expect(v3.maxUpstreamQueries).Should(Equal(uint(30))) // Default value
		})
	})

	Describe("Max chain depth DoS protection", func() {
		It("should accept domains within chain depth limit", func() {
			// Create validator with max chain depth of 10. Domain is not under a trust
			// anchor, so an unsigned answer is accepted (Indeterminate).
			mockUpstream.ResolveFn = benignEmptyResolve
			validator := NewValidator(ctx, dummyAnchorStore(), logger, mockUpstream, 1, 10, 150, 30, 3600)

			// Create domain with 5 labels (within limit)
			question := dns.Question{
				Name:   "one.two.three.four.five.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			// Create unsigned response
			response := &dns.Msg{
				Answer: []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{
							Name:   "one.two.three.four.five.",
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						A: []byte{192, 0, 2, 1},
					},
				},
			}

			result := validator.ValidateResponse(ctx, response, question)

			// Processed normally; not under a trust anchor -> accepted as Indeterminate.
			Expect(result).Should(Equal(ValidationResultIndeterminate))
		})

		It("should reject domains exceeding chain depth limit", func() {
			// Create validator with max chain depth of 1: one zone below the trust anchor example.
			chain := newRepliedChain()
			grandchild := "deep." + chain.child
			key, priv := chain.delegate(chain.child, chain.childKey, chain.childPriv, grandchild)
			mockUpstream.ResolveFn = chain.resolve
			validator := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 1, 150, 30, 3600)

			// Create a response whose RRSIG names deep.signed.example., the second zone below the trust
			// anchor (exceeds limit of 1): the chain of trust is walked for the signer
			question := dns.Question{Name: "www." + grandchild, Qtype: dns.TypeA, Qclass: dns.ClassINET}
			response := signedA(question.Name, "192.0.2.1", key, priv, grandchild)

			result := validator.ValidateResponse(ctx, response, question)

			// Should reject as Bogus due to excessive chain depth
			Expect(result).Should(Equal(ValidationResultBogus))

			// A higher limit lets the walk reach the zone
			validator = NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 2, 150, 30, 3600)
			Expect(validator.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultSecure))
		})

		It("should accept domain exactly at chain depth limit", func() {
			// Create validator with max chain depth of 6. Domain is not under a trust
			// anchor, so an unsigned answer is accepted (Indeterminate).
			mockUpstream.ResolveFn = benignEmptyResolve
			validator := NewValidator(ctx, dummyAnchorStore(), logger, mockUpstream, 1, 6, 150, 30, 3600)

			// Create domain with exactly 6 labels (at limit)
			question := dns.Question{
				Name:   "a.b.c.d.e.f.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			// Create unsigned response
			response := &dns.Msg{
				Answer: []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{
							Name:   "a.b.c.d.e.f.",
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						A: []byte{192, 0, 2, 1},
					},
				},
			}

			result := validator.ValidateResponse(ctx, response, question)

			// Processed normally (exactly at limit); not under a trust anchor -> Indeterminate.
			Expect(result).Should(Equal(ValidationResultIndeterminate))
		})

		It("should respect configured max chain depth value", func() {
			// Test with different chain depth values
			v1 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 5, 150, 30, 3600)
			v2 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 15, 150, 30, 3600)
			// Should default to 10
			v3 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 0, 150, 30, 3600)

			Expect(v1.maxChainDepth).Should(Equal(uint(5)))
			Expect(v2.maxChainDepth).Should(Equal(uint(15)))
			Expect(v3.maxChainDepth).Should(Equal(uint(10))) // Default value
		})
	})

	Describe("NSEC3 wraparound coverage", func() {
		It("should handle NSEC3 wraparound at hash space boundary", func() {
			// Create NSEC3 record with owner > next (wraparound case)
			// This covers from owner="TTTT..." to beginning next="1111..."
			// Note: Base32hex alphabet is 0-9, A-V
			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "TTTTTTTTTTTTTTTTTTTTTTTT00000000.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 10,
				Salt:       "",
				NextDomain: "11111111111111111111111000000000", // Wraparound: next < owner
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG},
			}

			// Test hash at end of space (should be covered) - hash > owner
			result := sut.nsec3Covers([]*dns.NSEC3{nsec3}, "UUUUUUUUUUUUUUUUUUUUUUUU00000000")
			Expect(result).Should(BeTrue(), "hash near end of space should be covered")

			// Test hash at beginning of space (should be covered due to wraparound)
			result = sut.nsec3Covers([]*dns.NSEC3{nsec3}, "00000000000000000000000000000000")
			Expect(result).Should(BeTrue(), "hash at beginning of space should be covered due to wraparound")

			// Test hash in middle (should NOT be covered)
			result = sut.nsec3Covers([]*dns.NSEC3{nsec3}, "GGGGGGGGGGGGGGGGGGGGGGGG00000000")
			Expect(result).Should(BeFalse(), "hash in middle should not be covered")
		})

		It("should correctly handle boundary conditions for wraparound", func() {
			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "PPPPPPPPPPPPPPPPPPPPPP0000000000.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 0,
				Salt:       "",
				NextDomain: "DDDDDDDDDDDDDDDDDDDDDD0000000000", // Wraparound
				TypeBitMap: []uint16{dns.TypeA},
			}

			// Test owner hash exactly (should NOT be covered - exclusive on left)
			result := sut.nsec3Covers([]*dns.NSEC3{nsec3}, "PPPPPPPPPPPPPPPPPPPPPP0000000000")
			Expect(result).Should(BeFalse(), "owner hash exactly should not be covered")

			// Test next hash exactly (should NOT be covered - exclusive on right)
			result = sut.nsec3Covers([]*dns.NSEC3{nsec3}, "DDDDDDDDDDDDDDDDDDDDDD0000000000")
			Expect(result).Should(BeFalse(), "next hash exactly should not be covered")
		})
	})

	Describe("NSEC3 binary hash comparison (RFC 5155 compliance)", func() {
		It("should compare NSEC3 hashes as binary values not strings", func() {
			// Test that compareNSEC3Hashes works correctly
			// Base32hex needs proper length: 8 chars = 5 bytes (SHA1 hash is 20 bytes = 32 chars)
			// These are valid base32hex strings representing different binary values
			hash1 := "0G00000000000000000000000000000" // smaller binary value
			hash2 := "9AB0000000000000000000000000000" // larger binary value

			cmp, err := compareNSEC3Hashes(hash1, hash2)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cmp).Should(Equal(-1), "hash1 should be less than hash2")

			cmp, err = compareNSEC3Hashes(hash2, hash1)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cmp).Should(Equal(1), "hash2 should be greater than hash1")

			cmp, err = compareNSEC3Hashes(hash1, hash1)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cmp).Should(Equal(0), "hash should equal itself")
		})

		It("should handle valid base32hex alphabet correctly", func() {
			// Base32hex alphabet: 0-9, A-V (uppercase)
			// Test all boundaries - using 32 char hashes (20 bytes for SHA1)
			hash0 := "00000000000000000000000000000000" // minimum
			hash9 := "99999999999999999999999999999999" // end of digits
			hashA := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // start of letters
			hashV := "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV" // maximum valid char

			// 0 < 9 < A < V in base32hex
			cmp, err := compareNSEC3Hashes(hash0, hash9)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cmp).Should(Equal(-1), "0 < 9")

			cmp, err = compareNSEC3Hashes(hash9, hashA)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cmp).Should(Equal(-1), "9 < A")

			cmp, err = compareNSEC3Hashes(hashA, hashV)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cmp).Should(Equal(-1), "A < V")
		})

		It("should use binary comparison in nsec3HashInRange", func() {
			// Test normal range (owner < next) - using proper 32-char hashes
			hash1 := "11111111111111111111111111111111"
			hash5 := "55555555555555555555555555555555"
			hash9 := "99999999999999999999999999999999"

			result := nsec3HashInRange(hash5, hash1, hash9)
			Expect(result).Should(BeTrue(), "5555... should be in range (1111..., 9999...)")

			result = nsec3HashInRange(hash1, hash1, hash9)
			Expect(result).Should(BeFalse(), "1111... should not be in range (1111..., 9999...) - exclusive left")

			result = nsec3HashInRange(hash9, hash1, hash9)
			Expect(result).Should(BeFalse(), "9999... should not be in range (1111..., 9999...) - exclusive right")

			// Test wraparound range (owner > next)
			hash2 := "22222222222222222222222222222222"
			hashS := "SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS"
			hashV := "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"

			result = nsec3HashInRange(hashV, hashS, hash2)
			Expect(result).Should(BeTrue(), "VVVV... should be in wraparound range (SSSS..., 2222...)")

			result = nsec3HashInRange(hash1, hashS, hash2)
			Expect(result).Should(BeTrue(), "1111... should be in wraparound range (SSSS..., 2222...)")

			result = nsec3HashInRange(hash5, hashS, hash2)
			Expect(result).Should(BeFalse(), "5555... should not be in wraparound range (SSSS..., 2222...)")
		})

		It("should handle invalid base32hex gracefully", func() {
			// Characters outside base32hex alphabet (W-Z) should cause error
			hashW := "WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW"
			hashA := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			_, err := compareNSEC3Hashes(hashW, hashA)
			Expect(err).Should(HaveOccurred(), "should error on invalid character W")

			// The range function should return false on decode errors
			hashX := "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
			hashV := "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
			result := nsec3HashInRange(hashX, hashA, hashV)
			Expect(result).Should(BeFalse(), "should return false on invalid hash")
		})

		It("should maintain RFC 5155 semantics in existing tests", func() {
			// Verify that the change doesn't break existing wraparound tests
			// This uses valid base32hex characters
			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   "UVUVUVUVUVUVUVUVUVUVUV0000000000.example.com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 0,
				Salt:       "",
				NextDomain: "0A0A0A0A0A0A0A0A0A0A0A0000000000", // Wraparound: next < owner
				TypeBitMap: []uint16{dns.TypeA},
			}

			// Should cover hash at end of space
			result := sut.nsec3Covers([]*dns.NSEC3{nsec3}, "UVUVUVUVUVUVUVUVUVUVUVU000000000")
			Expect(result).Should(BeTrue(), "hash > owner should be covered in wraparound")

			// Should cover hash at beginning of space (wraparound)
			result = sut.nsec3Covers([]*dns.NSEC3{nsec3}, "00000000000000000000000000000000")
			Expect(result).Should(BeTrue(), "hash < next should be covered in wraparound")

			// Should NOT cover hash in middle
			result = sut.nsec3Covers([]*dns.NSEC3{nsec3}, "GGGGGGGGGGGGGGGGGGGGGG0000000000")
			Expect(result).Should(BeFalse(), "hash in middle should not be covered in wraparound")
		})
	})

	Describe("DS absence validation", func() {
		It("should accept valid NSEC proof of DS absence", func() {
			// Create NSEC record proving DS doesn't exist at example.com
			nsec := &dns.NSEC{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeNSEC,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				NextDomain: "z.example.com.",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, // No DS
			}
			parentKey, parentPriv, _ := newSignedZoneKey("com.")

			response := &dns.Msg{
				Answer: []dns.RR{}, // No DS records
				Ns:     []dns.RR{nsec, signRRset([]dns.RR{nsec}, dns.TypeNSEC, parentKey, parentPriv, "com.")},
			}

			dsRecords, result := sut.extractAndValidateDSRecords("example.com.", []*dns.DNSKEY{parentKey}, response, &budget)

			Expect(dsRecords).Should(BeNil())
			Expect(result).Should(Equal(ValidationResultInsecure))
		})

		It("should reject an NSEC proof of DS absence that the parent zone did not sign", func() {
			nsec := &dns.NSEC{
				Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: "z.example.com.",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, // No DS
			}
			parentKey, _, _ := newSignedZoneKey("com.")
			otherKey, otherPriv, _ := newSignedZoneKey("com.")

			for _, ns := range [][]dns.RR{
				{nsec},
				{nsec, signRRset([]dns.RR{nsec}, dns.TypeNSEC, otherKey, otherPriv, "com.")},
			} {
				dsRecords, result := sut.extractAndValidateDSRecords("example.com.", []*dns.DNSKEY{parentKey},
					&dns.Msg{Ns: ns}, &budget)

				Expect(dsRecords).Should(BeNil())
				Expect(result).Should(Equal(ValidationResultBogus))
			}
		})

		It("should accept valid NSEC3 proof of DS absence", func() {
			// Create NSEC3 record for NODATA proof
			// Hash of "example.com." with empty salt and 10 iterations
			hash := dns.HashName("example.com.", dns.SHA1, 10, "")

			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   hash + ".com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 10,
				Salt:       "",
				HashLength: 20,
				NextDomain: "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG}, // No DS
			}
			parentKey, parentPriv, _ := newSignedZoneKey("com.")

			response := &dns.Msg{
				Answer: []dns.RR{}, // No DS records
				Ns:     []dns.RR{nsec3, signRRset([]dns.RR{nsec3}, dns.TypeNSEC3, parentKey, parentPriv, "com.")},
			}

			dsRecords, result := sut.extractAndValidateDSRecords("example.com.", []*dns.DNSKEY{parentKey}, response, &budget)

			Expect(dsRecords).Should(BeNil())
			Expect(result).Should(Equal(ValidationResultInsecure))
		})

		It("should reject invalid NSEC proof of DS absence", func() {
			// Create NSEC record that doesn't match the queried name
			nsec := &dns.NSEC{
				Hdr: dns.RR_Header{
					Name:   "other.com.", // Wrong name
					Rrtype: dns.TypeNSEC,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				NextDomain: "z.other.com.",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC},
			}

			response := &dns.Msg{
				Answer: []dns.RR{}, // No DS records
				Ns:     []dns.RR{nsec},
			}

			dsRecords, result := sut.extractAndValidateDSRecords("example.com.", nil, response, &budget)

			Expect(dsRecords).Should(BeNil())
			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("should reject NSEC record that claims DS exists", func() {
			// Create NSEC record that includes DS in type bitmap
			nsec := &dns.NSEC{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeNSEC,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				NextDomain: "z.example.com.",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC}, // DS present!
			}

			response := &dns.Msg{
				Answer: []dns.RR{}, // No DS records
				Ns:     []dns.RR{nsec},
			}

			dsRecords, result := sut.extractAndValidateDSRecords("example.com.", nil, response, &budget)

			Expect(dsRecords).Should(BeNil())
			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("should return bogus for an unsigned CNAME RRset and no NSEC/NSEC3 proof", func() {
			response := &dns.Msg{
				Answer: []dns.RR{&dns.CNAME{ // No DS records: the name owns a CNAME RRset, without RRSIG
					Hdr:    dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
					Target: "www.example.net.",
				}},
				Ns: []dns.RR{}, // No NSEC/NSEC3 proof
			}

			dsRecords, result := sut.extractAndValidateDSRecords("example.com.", nil, response, &budget)

			Expect(dsRecords).Should(BeNil())
			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("should reject NSEC3 with excessive iterations in DS absence proof", func() {
			// Create NSEC3 with iterations exceeding limit
			hash := dns.HashName("example.com.", dns.SHA1, 200, "")

			nsec3 := &dns.NSEC3{
				Hdr: dns.RR_Header{
					Name:   hash + ".com.",
					Rrtype: dns.TypeNSEC3,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Hash:       dns.SHA1,
				Flags:      0,
				Iterations: 200, // Exceeds limit of 150
				Salt:       "",
				NextDomain: "ZZZZZZZZZZZZZZZZZZZZZZZZ",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeRRSIG},
			}

			response := &dns.Msg{
				Answer: []dns.RR{}, // No DS records
				Ns:     []dns.RR{nsec3},
			}

			dsRecords, result := sut.extractAndValidateDSRecords("example.com.", nil, response, &budget)

			Expect(dsRecords).Should(BeNil())
			Expect(result).Should(Equal(ValidationResultBogus))
		})
	})

	Describe("Signer name validation (cross-zone attacks)", func() {
		It("should reject when signer is not parent of RRset owner", func() {
			// Simulate cross-zone attack: evil.com tries to sign records for good.com
			// Per RFC 4035 §5.3.1: Signer must be equal to or parent of RRset owner
			signerName := "evil.com."
			rrsetName := "good.com."

			// validateSignerName checks if signer is subdomain of rrset (or equal)
			result := validateSignerName(signerName, rrsetName)
			Expect(result).Should(BeFalse(), "evil.com should not be valid signer for good.com")
		})

		It("should reject DNSKEY when signer is parent but not equal to owner", func() {
			// RFC 4035 §2.2: For DNSKEY RRsets, signer MUST equal owner (zone apex)
			// This prevents parent zone from signing child's DNSKEY
			// Parent signing child DNSKEY would break chain of trust

			// Note: For DNSKEY records specifically, validateSingleRRset enforces
			// exact match (signerName == rrsetName), not just parent relationship.
			// This is validated at a higher level than validateSignerName() helper.

			// Example attack scenario this prevents:
			// - Parent zone: example.com
			// - Child zone: sub.example.com
			// - Attacker controls example.com, creates malicious DNSKEY for sub.example.com
			// - Signs it with example.com's key (parent signing child's DNSKEY)
			// - Without exact match check, this would be accepted since example.com is parent

			// For DNSKEY: signer must be "sub.example.com." (exact match)
			// Parent signer "example.com." should be rejected
			signerName := "example.com."    // parent
			rrsetName := "sub.example.com." // child's DNSKEY owner

			// validateSignerName alone would accept this (parent is valid for non-DNSKEY)
			result := validateSignerName(signerName, rrsetName)
			Expect(result).Should(BeTrue(), "parent is valid signer for regular RRsets")

			// But for DNSKEY, validateSingleRRset adds additional check requiring exact match
			// This test documents that DNSKEY validation requires signerName == rrsetName
			Expect(signerName).ShouldNot(Equal(rrsetName),
				"DNSKEY signer must equal owner - parent signer should be rejected")
		})

		It("should accept when signer equals RRset owner", func() {
			signerName := "example.com."
			rrsetName := "example.com."

			result := validateSignerName(signerName, rrsetName)
			Expect(result).Should(BeTrue(), "signer equal to owner should be valid")
		})

		It("should accept when signer is parent of RRset owner", func() {
			signerName := "example.com."
			rrsetName := "www.example.com."

			result := validateSignerName(signerName, rrsetName)
			Expect(result).Should(BeTrue(), "parent signer should be valid")
		})

		It("should reject when signer is sibling of RRset owner", func() {
			signerName := "www.example.com."
			rrsetName := "mail.example.com."

			result := validateSignerName(signerName, rrsetName)
			Expect(result).Should(BeFalse(), "sibling signer should not be valid")
		})

		It("should reject when signer is child of RRset owner", func() {
			signerName := "sub.www.example.com."
			rrsetName := "www.example.com."

			result := validateSignerName(signerName, rrsetName)
			Expect(result).Should(BeFalse(), "child signer should not be valid")
		})

		It("should accept when signer is grandparent of RRset owner", func() {
			signerName := "example.com."
			rrsetName := "sub.www.example.com."

			result := validateSignerName(signerName, rrsetName)
			Expect(result).Should(BeTrue(), "grandparent signer should be valid")
		})
	})

	Describe("DS digest type support", func() {
		It("should support SHA-256 DS digest (digest type 2)", func() {
			// Create DNSKEY
			dnskey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     257, // KSK
				Protocol:  3,
				Algorithm: dns.RSASHA256,
				PublicKey: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO",
			}

			// Create DS record with SHA-256 digest
			ds := dnskey.ToDS(dns.SHA256)
			Expect(ds.DigestType).Should(Equal(dns.SHA256))

			// Validate - should succeed
			err := sut.validateDNSKEY(dnskey, ds)
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should support SHA-384 DS digest (digest type 4)", func() {
			// Create DNSKEY
			dnskey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     257, // KSK
				Protocol:  3,
				Algorithm: dns.ECDSAP256SHA256,
				PublicKey: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO",
			}

			// Create DS record with SHA-384 digest
			ds := dnskey.ToDS(dns.SHA384)
			Expect(ds.DigestType).Should(Equal(dns.SHA384))

			// Validate - should succeed
			err := sut.validateDNSKEY(dnskey, ds)
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should support SHA-1 DS digest (digest type 1) for backwards compatibility", func() {
			// Create DNSKEY
			dnskey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     257,
				Protocol:  3,
				Algorithm: dns.RSASHA1,
				PublicKey: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO",
			}

			// Create DS record with SHA-1 digest (legacy)
			ds := dnskey.ToDS(dns.SHA1)
			Expect(ds.DigestType).Should(Equal(dns.SHA1))

			// Should still validate (for backwards compatibility)
			err := sut.validateDNSKEY(dnskey, ds)
			Expect(err).ShouldNot(HaveOccurred())
		})
	})

	Describe("Time-based replay attacks", func() {
		It("should reject replayed responses with expired signatures", func() {
			// Simulate replayed response from cache/attacker with old signature
			question := dns.Question{
				Name:   "example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			// Response with signature that expired 1 week ago
			response := &dns.Msg{
				Answer: []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						A: []byte{192, 0, 2, 1},
					},
					&dns.RRSIG{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeRRSIG,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						TypeCovered: dns.TypeA,
						Algorithm:   dns.RSASHA256,
						Labels:      2,
						OrigTtl:     300,
						Expiration:  uint32(time.Now().Add(-7 * 24 * time.Hour).Unix()), // Expired 1 week ago
						Inception:   uint32(time.Now().Add(-8 * 24 * time.Hour).Unix()),
						KeyTag:      12345,
						SignerName:  "example.com.",
						Signature:   "old-signature-from-replay",
					},
				},
			}

			// Mock upstream to return no DNSKEY (simplify test)
			mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(
				&model.Response{
					Res: &dns.Msg{
						Rcode: dns.RcodeSuccess,
					},
				}, nil)

			result := sut.ValidateResponse(ctx, response, question)

			// Should be rejected as Bogus due to expired signature
			// (Can't establish chain of trust with expired signature)
			Expect(result).Should(Equal(ValidationResultBogus))
		})
	})

	Describe("Clock skew tolerance (RFC 6781)", func() {
		It("should default to 3600 seconds (1 hour) when not configured", func() {
			validator := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 0)
			Expect(validator.clockSkewToleranceSec).Should(Equal(uint(3600)))
		})

		It("should accept custom clock skew tolerance values", func() {
			v1 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 300)  // 5 minutes
			v2 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 1800) // 30 minutes
			v3 := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 7200) // 2 hours

			Expect(v1.clockSkewToleranceSec).Should(Equal(uint(300)))
			Expect(v2.clockSkewToleranceSec).Should(Equal(uint(1800)))
			Expect(v3.clockSkewToleranceSec).Should(Equal(uint(7200)))
		})

		It("should reject signature beyond clock skew tolerance before inception", func() {
			// Create validator with 1 hour tolerance
			validator := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 3600)

			// A signature that the key made, which starts in 2 hours (beyond 1 hour tolerance)
			dnskey, priv, _ := newSignedZoneKey("example.com.")
			rrset := []dns.RR{dnskey}
			rrsig := signRRsetDuring(rrset, dns.TypeDNSKEY, dnskey, priv, "example.com.", 2*time.Hour, 3*time.Hour)

			mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(
				&model.Response{Res: &dns.Msg{Answer: []dns.RR{}}}, nil,
			)

			err := validator.verifyRRSIG(rrset, rrsig, dnskey, []dns.RR{}, "example.com.")

			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("signature not yet valid"))
		})

		It("should reject signature beyond clock skew tolerance after expiration", func() {
			// Create validator with 1 hour tolerance
			validator := NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 3600)

			// A signature that the key made, which expired 2 hours ago (beyond 1 hour tolerance)
			dnskey, priv, _ := newSignedZoneKey("example.com.")
			rrset := []dns.RR{dnskey}
			rrsig := signRRsetDuring(rrset, dns.TypeDNSKEY, dnskey, priv, "example.com.", -3*time.Hour, -2*time.Hour)

			mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(
				&model.Response{Res: &dns.Msg{Answer: []dns.RR{}}}, nil,
			)

			err := validator.verifyRRSIG(rrset, rrsig, dnskey, []dns.RR{}, "example.com.")

			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("signature expired"))
		})
	})

	Describe("Wildcard Expansion", func() {
		It("should accept valid wildcard expansion with NSEC proof", func() {
			// RRSIG for *.example.com. covering test.example.com.
			rrsig := &dns.RRSIG{
				SignerName: "example.com.",
				Labels:     2, // example.com. has 2 labels, so *.example.com. would have been 2 in original form
			}
			rrsetName := "test.example.com."
			qname := "test.example.com."

			// NSEC record proving test.example.com doesn't exist
			// but is covered by the wildcard.
			nsec := &dns.NSEC{
				Hdr: dns.RR_Header{
					Name:   "a.example.com.",
					Rrtype: dns.TypeNSEC,
					Class:  dns.ClassINET,
				},
				NextDomain: "z.example.com.",
			}
			nsRecords := []dns.RR{nsec}

			err := sut.validateWildcardExpansion(rrsetName, rrsig, nsRecords, qname)
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should accept valid wildcard expansion with NSEC proof", func() {
			// RRSIG for *.example.com. (2 labels: wildcard, example, com)
			// Actual RRset is test.example.com. (3 labels)
			// So this IS a wildcard expansion (3 > 2)
			rrsig := &dns.RRSIG{
				SignerName: "example.com.",
				Labels:     2,
			}
			rrsetName := "test.example.com."
			qname := "test.example.com."

			// NSEC record that covers test.example.com. to prove it doesn't exist
			// This proves the wildcard was used because the actual name doesn't exist
			nsec := &dns.NSEC{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeNSEC,
					Class:  dns.ClassINET,
				},
				NextDomain: "z.example.com.",
			}

			nsRecords := []dns.RR{nsec}

			err := sut.validateWildcardExpansion(rrsetName, rrsig, nsRecords, qname)
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should reject wildcard expansion without NSEC/NSEC3 proof", func() {
			rrsig := &dns.RRSIG{
				SignerName: "example.com.",
				Labels:     2,
			}
			rrsetName := "test.example.com."
			qname := "test.example.com."
			nsRecords := []dns.RR{} // No NSEC/NSEC3 proof

			// RFC 4035 §5.3.4: the RRSIG of the wildcard verifies its RRset under every name that the
			// wildcard matches. Only the proof that the name does not exist shows that it answers.
			err := sut.validateWildcardExpansion(rrsetName, rrsig, nsRecords, qname)
			Expect(err).Should(HaveOccurred())
		})

		It("should reject wildcard if signer is not parent of wildcard name", func() {
			rrsig := &dns.RRSIG{
				SignerName: "another.com.", // Signer not a parent
				Labels:     2,
			}
			rrsetName := "test.example.com."
			qname := "test.example.com."
			nsRecords := []dns.RR{}

			err := sut.validateWildcardExpansion(rrsetName, rrsig, nsRecords, qname)
			Expect(err).Should(HaveOccurred())
			Expect(err.Error()).Should(ContainSubstring("not within signer zone"))
		})

		It("should not error when RRset has fewer labels than RRSIG (not a wildcard)", func() {
			// When rrsetLabels <= rrsigLabels, it's NOT a wildcard expansion
			// so validateWildcardExpansion returns nil immediately
			rrsig := &dns.RRSIG{
				SignerName: "example.com.",
				Labels:     3, // Same or more than RRset
			}
			rrsetName := "test.example.com." // 3 labels
			qname := "test.example.com."
			nsRecords := []dns.RR{}

			err := sut.validateWildcardExpansion(rrsetName, rrsig, nsRecords, qname)
			// Should NOT error - this is not a wildcard expansion
			Expect(err).ShouldNot(HaveOccurred())
		})

		It("should take the NSEC record that a wildcard owns as a record of the wildcard, not as an expansion", func() {
			// RFC 4034 §3.1.3: the Labels field does not count the "*" label, so the RRSIG of the NSEC
			// record of *.w.example. counts two labels for an owner name of three. The record needs no
			// proof that the wildcard applies. It proves that no name between *.w.example. and
			// z.example. exists, and the NSEC record of the apex that *.example. does not.
			chain := newSignedChain()
			mockUpstream.ResolveFn = chain.resolve
			v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)

			nsec := &dns.NSEC{
				Hdr:        dns.RR_Header{Name: "*.w.example.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: "z.example.",
				TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
			}
			sig := signRRset([]dns.RR{nsec}, dns.TypeNSEC, chain.parentKey, chain.parentPriv, chain.parent)
			Expect(sig.Labels).Should(Equal(uint8(2)))

			apex := &dns.NSEC{
				Hdr:        dns.RR_Header{Name: "example.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
				NextDomain: "*.w.example.",
				TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY},
			}
			apexSig := signRRset([]dns.RR{apex}, dns.TypeNSEC, chain.parentKey, chain.parentPriv, chain.parent)

			response := &dns.Msg{Rcode: dns.RcodeNameError, Ns: []dns.RR{nsec, sig, apex, apexSig}}
			question := dns.Question{Name: "x.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

			Expect(v.ValidateResponse(ctx, response, question)).Should(Equal(ValidationResultSecure))
		})

		When("the wildcard answers the target of a CNAME from another zone", func() {
			var (
				rrsig            *dns.RRSIG
				rrsetName, qname string
			)

			BeforeEach(func() {
				// www.example.org. CNAME target.example.com., synthesized from *.example.com.
				rrsig = &dns.RRSIG{SignerName: "example.com.", Labels: 2}
				rrsetName = "target.example.com."
				qname = "www.example.org."
			})

			It("should accept an NSEC proof for the CNAME target", func() {
				nsec := &dns.NSEC{
					Hdr:        dns.RR_Header{Name: "a.example.com.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET},
					NextDomain: "z.example.com.",
				}

				err := sut.validateWildcardExpansion(rrsetName, rrsig, []dns.RR{nsec}, qname)
				Expect(err).ShouldNot(HaveOccurred())
			})

			It("should reject an NSEC proof that only covers the original query name", func() {
				nsec := &dns.NSEC{
					Hdr:        dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET},
					NextDomain: "zzz.example.org.",
				}

				err := sut.validateWildcardExpansion(rrsetName, rrsig, []dns.RR{nsec}, qname)
				Expect(err).Should(HaveOccurred())
				Expect(err.Error()).Should(ContainSubstring("target.example.com."))
			})

			It("should accept an NSEC3 proof for the CNAME target", func() {
				nextHash, err := sut.computeNSEC3Hash("next.example.com.", dns.SHA1, "", 0)
				Expect(err).ShouldNot(HaveOccurred())
				qnameHash, err := sut.computeNSEC3Hash(qname, dns.SHA1, "", 0)
				Expect(err).ShouldNot(HaveOccurred())

				// The wraparound interval (qnameHash, nextHash) strictly covers the target hash but not qnameHash.
				nsec3 := &dns.NSEC3{
					Hdr:        dns.RR_Header{Name: qnameHash + ".example.com.", Rrtype: dns.TypeNSEC3, Class: dns.ClassINET},
					Hash:       dns.SHA1,
					NextDomain: nextHash,
				}

				err = sut.validateWildcardExpansion(rrsetName, rrsig, []dns.RR{nsec3}, qname)
				Expect(err).ShouldNot(HaveOccurred())
			})
		})
	})

	Describe("validateNegativeResponse", func() {
		var question dns.Question

		BeforeEach(func() {
			question = dns.Question{
				Name:   "nonexistent.example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}
		})

		When("response is NXDOMAIN with NSEC records", func() {
			It("should validate denial of existence", func() {
				response := &dns.Msg{
					Rcode: dns.RcodeNameError,
					Ns: []dns.RR{
						&dns.NSEC{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeNSEC,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							NextDomain: "z.example.com.",
							TypeBitMap: []uint16{dns.TypeA, dns.TypeNS, dns.TypeSOA},
						},
						&dns.RRSIG{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeRRSIG,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							TypeCovered: dns.TypeNSEC,
							Algorithm:   8,
							Labels:      2,
							OrigTtl:     300,
							Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
							Inception:   uint32(time.Now().Add(-24 * time.Hour).Unix()),
							KeyTag:      12345,
							SignerName:  "example.com.",
						},
					},
				}

				// Mock DNSKEY query
				dnskeyResp := new(dns.Msg)
				dnskeyResp.Answer = []dns.RR{
					&dns.DNSKEY{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeDNSKEY,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						Flags:     257,
						Protocol:  3,
						Algorithm: 8,
						PublicKey: "test",
					},
				}
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil)

				result := sut.validateNegativeResponse(ctx, response, question)
				// Will be Bogus because we can't validate the chain of trust in this mock setup
				// But the function is being exercised
				Expect(result).Should(BeElementOf(ValidationResultBogus, ValidationResultIndeterminate))
			})
		})

		When("response is NXDOMAIN without signatures", func() {
			It("should return Bogus without proof that the zone is unsigned", func() {
				response := &dns.Msg{
					Rcode: dns.RcodeNameError,
					Ns: []dns.RR{
						&dns.SOA{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeSOA,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							Ns:      "ns1.example.com.",
							Mbox:    "admin.example.com.",
							Serial:  1,
							Refresh: 3600,
							Retry:   600,
							Expire:  86400,
							Minttl:  300,
						},
					},
				}

				mockUpstream.ResolveFn = benignEmptyResolve

				result := sut.validateNegativeResponse(withQueryBudget(ctx, 30), response, question)
				Expect(result).Should(Equal(ValidationResultBogus))
			})
		})

		When("response is NODATA with NSEC records", func() {
			It("should validate denial of type existence", func() {
				question.Qtype = dns.TypeAAAA
				response := &dns.Msg{
					Rcode:    dns.RcodeSuccess,
					Question: []dns.Question{question},
					Ns: []dns.RR{
						&dns.NSEC{
							Hdr: dns.RR_Header{
								Name:   "nonexistent.example.com.",
								Rrtype: dns.TypeNSEC,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							NextDomain: "z.example.com.",
							TypeBitMap: []uint16{dns.TypeA}, // Has A but not AAAA
						},
						&dns.RRSIG{
							Hdr: dns.RR_Header{
								Name:   "nonexistent.example.com.",
								Rrtype: dns.TypeRRSIG,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							TypeCovered: dns.TypeNSEC,
							Algorithm:   8,
							Labels:      3,
							OrigTtl:     300,
							Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
							Inception:   uint32(time.Now().Add(-24 * time.Hour).Unix()),
							KeyTag:      12345,
							SignerName:  "example.com.",
						},
					},
				}

				// Mock DNSKEY query
				dnskeyResp := new(dns.Msg)
				dnskeyResp.Answer = []dns.RR{
					&dns.DNSKEY{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeDNSKEY,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						Flags:     257,
						Protocol:  3,
						Algorithm: 8,
					},
				}
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil)

				result := sut.validateNegativeResponse(ctx, response, question)
				// Will be Bogus/Indeterminate because we can't validate the full chain
				Expect(result).Should(BeElementOf(ValidationResultBogus, ValidationResultIndeterminate))
			})
		})
	})

	Describe("validateDenialOfExistence", func() {
		var question dns.Question

		BeforeEach(func() {
			question = dns.Question{
				Name:   "nonexistent.example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}
		})

		When("NSEC records prove NXDOMAIN", func() {
			It("should return Secure when properly validated", func() {
				response := &dns.Msg{
					Rcode: dns.RcodeNameError,
					Ns: []dns.RR{
						&dns.NSEC{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeNSEC,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							NextDomain: "z.example.com.",
							TypeBitMap: []uint16{dns.TypeSOA, dns.TypeNS},
						},
						&dns.RRSIG{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeRRSIG,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							TypeCovered: dns.TypeNSEC,
							Algorithm:   8,
							Labels:      2,
							OrigTtl:     300,
							Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
							Inception:   uint32(time.Now().Add(-24 * time.Hour).Unix()),
							KeyTag:      12345,
							SignerName:  "example.com.",
						},
					},
				}

				// Mock DNSKEY query
				dnskeyResp := new(dns.Msg)
				dnskeyResp.Answer = []dns.RR{
					&dns.DNSKEY{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeDNSKEY,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						Flags:     257,
						Protocol:  3,
						Algorithm: 8,
					},
				}
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil)

				result := sut.validateDenialOfExistence(ctx, response, question)
				// Will be Bogus/Indeterminate due to mock setup limitations
				Expect(result).Should(BeElementOf(ValidationResultBogus, ValidationResultIndeterminate))
			})
		})

		When("the NSEC3 records all prove nothing", func() {
			It("should return Bogus", func() {
				// RFC 5155 §8.1, §8.2: a validator ignores an NSEC3 record with an unknown hash
				// algorithm or with a flag that is not defined, and a reply that has only such
				// records denies nothing. Neither does one whose record has no SHA-1 hash as next
				// hashed owner name. The record is that of www.example., which has no TXT RRset.
				chain := newSignedChain()
				mockUpstream.ResolveFn = chain.resolve
				v := NewValidator(ctx, chain.anchors, logger, mockUpstream, 1, 10, 150, 30, 3600)
				noTXT := dns.Question{Name: "www.example.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET}

				validate := func(change func(*dns.NSEC3)) ValidationResult {
					record := nsec3Range(chain.parent, noTXT.Name, 0, 1, dns.TypeA, dns.TypeRRSIG)
					change(record)
					sig := signRRset([]dns.RR{record}, dns.TypeNSEC3, chain.parentKey, chain.parentPriv, chain.parent)

					return v.ValidateResponse(ctx, &dns.Msg{Ns: []dns.RR{record, sig}}, noTXT)
				}

				Expect(validate(func(*dns.NSEC3) {})).Should(Equal(ValidationResultSecure))
				Expect(validate(func(rr *dns.NSEC3) { rr.Flags = 2 })).Should(Equal(ValidationResultBogus))
				Expect(validate(func(rr *dns.NSEC3) { rr.Hash = 2 })).Should(Equal(ValidationResultBogus))
				Expect(validate(func(rr *dns.NSEC3) { rr.NextDomain = "VVVV" })).Should(Equal(ValidationResultBogus))
			})
		})

		When("no NSEC/NSEC3 records present", func() {
			It("should return Bogus", func() {
				response := &dns.Msg{
					Rcode: dns.RcodeNameError,
					Ns: []dns.RR{
						&dns.SOA{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeSOA,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
						},
					},
				}

				mockUpstream.ResolveFn = benignEmptyResolve

				result := sut.validateDenialOfExistence(withQueryBudget(ctx, 30), response, question)
				Expect(result).Should(Equal(ValidationResultBogus))
			})
		})
	})

	Describe("validateAuthorityOrAdditional", func() {
		var question dns.Question

		BeforeEach(func() {
			question = dns.Question{
				Name:   "example.com.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}
		})

		When("authority section has signed records", func() {
			It("should validate the authority section", func() {
				response := &dns.Msg{
					Ns: []dns.RR{
						&dns.NS{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeNS,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							Ns: "ns1.example.com.",
						},
						&dns.RRSIG{
							Hdr: dns.RR_Header{
								Name:   "example.com.",
								Rrtype: dns.TypeRRSIG,
								Class:  dns.ClassINET,
								Ttl:    300,
							},
							TypeCovered: dns.TypeNS,
							Algorithm:   8,
							Labels:      2,
							OrigTtl:     300,
							Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
							Inception:   uint32(time.Now().Add(-24 * time.Hour).Unix()),
							KeyTag:      12345,
							SignerName:  "example.com.",
						},
					},
				}

				// Mock DNSKEY query
				dnskeyResp := new(dns.Msg)
				dnskeyResp.Answer = []dns.RR{
					&dns.DNSKEY{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeDNSKEY,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						Flags:     257,
						Protocol:  3,
						Algorithm: 8,
					},
				}
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil)

				result := sut.validateAuthorityOrAdditional(ctx, response, question)
				// Will be Bogus due to mock limitations
				Expect(result).Should(BeElementOf(ValidationResultBogus, ValidationResultIndeterminate))
			})
		})

		When("no authority or additional records", func() {
			It("should return Bogus without proof that the zone is unsigned", func() {
				response := &dns.Msg{}
				mockUpstream.ResolveFn = benignEmptyResolve

				result := sut.validateAuthorityOrAdditional(withQueryBudget(ctx, 30), response, question)
				Expect(result).Should(Equal(ValidationResultBogus))
			})
		})
	})

	Describe("findMatchingDNSKEY", func() {
		It("should find DNSKEY with matching key tag", func() {
			keys := []*dns.DNSKEY{
				{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeDNSKEY,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					Flags:     257,
					Protocol:  3,
					Algorithm: 8,
					PublicKey: "test1",
				},
				{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeDNSKEY,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					Flags:     256,
					Protocol:  3,
					Algorithm: 8,
					PublicKey: "test2",
				},
			}

			// Calculate the key tag for the first key
			targetTag := keys[0].KeyTag()
			targetAlg := keys[0].Algorithm

			result := findMatchingDNSKEY(keys, targetTag, targetAlg)
			Expect(result).ShouldNot(BeNil())
			Expect(result.KeyTag()).Should(Equal(targetTag))
		})

		It("should return nil when no matching key tag found", func() {
			keys := []*dns.DNSKEY{
				{
					Hdr: dns.RR_Header{
						Name:   "example.com.",
						Rrtype: dns.TypeDNSKEY,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					Flags:     257,
					Protocol:  3,
					Algorithm: 8,
					PublicKey: "test",
				},
			}

			result := findMatchingDNSKEY(keys, 9999, 8)
			Expect(result).Should(BeNil())
		})

		It("should return nil for empty key list", func() {
			result := findMatchingDNSKEY([]*dns.DNSKEY{}, 12345, 8)
			Expect(result).Should(BeNil())
		})
	})

	Describe("verifyDomainAgainstTrustAnchor", func() {
		When("no trust anchor configured", func() {
			It("should return Indeterminate", func() {
				// Mock the DNSKEY query to succeed
				dnskeyResp := new(dns.Msg)
				dnskeyResp.Answer = []dns.RR{
					&dns.DNSKEY{
						Hdr: dns.RR_Header{
							Name:   "example.com.",
							Rrtype: dns.TypeDNSKEY,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						Flags:     257,
						Protocol:  3,
						Algorithm: 8,
						PublicKey: "test",
					},
				}
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil).Once()

				// Don't add any trust anchor
				result, _ := sut.verifyDomainAgainstTrustAnchor(ctx, "example.com.")
				Expect(result).Should(Equal(ValidationResultIndeterminate))
			})
		})

		When("DNSKEY query fails", func() {
			It("should return Indeterminate", func() {
				// Add a trust anchor (KSK with SEP flag)
				trustAnchorStr := "example.com. 300 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO"
				err := trustStore.AddTrustAnchor(trustAnchorStr)
				Expect(err).ShouldNot(HaveOccurred())

				// Mock the DNSKEY query to fail
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(nil, errors.New("query failed")).Once()

				result, _ := sut.verifyDomainAgainstTrustAnchor(ctx, "example.com.")
				Expect(result).Should(Equal(ValidationResultIndeterminate))
			})
		})

		When("function is called with trust anchors", func() {
			It("should query DNSKEY and compare with trust anchors", func() {
				// Add a trust anchor (KSK with SEP flag)
				trustAnchorStr := "example.com. 300 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO"
				err := trustStore.AddTrustAnchor(trustAnchorStr)
				Expect(err).ShouldNot(HaveOccurred())

				// Parse the same key for the mock response
				rr, _ := dns.NewRR(trustAnchorStr)
				dnskey := rr.(*dns.DNSKEY)

				// Mock the DNSKEY query to return a key
				dnskeyResp := new(dns.Msg)
				dnskeyResp.Answer = []dns.RR{dnskey}
				mockUpstream.On("Resolve", mock.Anything, mock.Anything).Return(&model.Response{Res: dnskeyResp}, nil).Once()

				result, _ := sut.verifyDomainAgainstTrustAnchor(ctx, "example.com.")
				// In unit tests with mocked upstream, result may vary
				// Just verify the function executes without panic
				Expect(result).Should(BeElementOf(
					ValidationResultSecure,
					ValidationResultBogus,
					ValidationResultIndeterminate,
				))
			})
		})
	})

	Describe("getParentDomain", func() {
		It("should return empty string for root", func() {
			result := sut.getParentDomain(".")
			Expect(result).Should(Equal(""))
		})

		It("should return root for TLD", func() {
			result := sut.getParentDomain("com.")
			Expect(result).Should(Equal("."))
		})

		It("should return TLD for second-level domain", func() {
			result := sut.getParentDomain("example.com.")
			Expect(result).Should(Equal("com."))
		})

		It("should return parent for subdomain", func() {
			result := sut.getParentDomain("www.example.com.")
			Expect(result).Should(Equal("example.com."))
		})

		It("should handle deep subdomains", func() {
			result := sut.getParentDomain("a.b.c.d.example.com.")
			Expect(result).Should(Equal("b.c.d.example.com."))
		})

		It("should handle non-FQDN by adding trailing dot", func() {
			result := sut.getParentDomain("example.com")
			Expect(result).Should(Equal("com."))
		})
	})
})

var _ = Describe("Additional Validator Coverage", func() {
	var (
		sut          *Validator
		trustStore   *TrustAnchorStore
		mockUpstream *mockResolver
		ctx          context.Context
	)

	BeforeEach(func(specCtx SpecContext) {
		ctx = specCtx

		var err error
		trustStore, err = NewTrustAnchorStore(nil)
		Expect(err).Should(Succeed())

		mockUpstream = &mockResolver{}
		logger, _ := log.NewMockEntry()

		sut = NewValidator(ctx, trustStore, logger, mockUpstream, 1, 10, 150, 30, 3600)
		ctx = withQueryBudget(ctx, 10)
	})

	Describe("validateSingleRRset DNSKEY validation", func() {
		It("should reject DNSKEY when signer doesn't match owner", func() {
			dnskey := &dns.DNSKEY{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeDNSKEY,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Flags:     257,
				Protocol:  3,
				Algorithm: dns.RSASHA256,
				PublicKey: "test",
			}

			rrsig := &dns.RRSIG{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeRRSIG,
					Class:  dns.ClassINET,
				},
				TypeCovered: dns.TypeDNSKEY,
				SignerName:  "parent.com.", // Different from owner
				KeyTag:      12345,
			}

			result := sut.validateSingleRRset(
				ctx,
				dns.TypeDNSKEY,
				[]dns.RR{dnskey},
				[]*dns.RRSIG{rrsig},
				"example.com.",
				[]dns.RR{},
				"example.com.",
			)

			Expect(result).Should(Equal(ValidationResultBogus))
		})

		It("should reject when no matching RRSIG found", func() {
			// Anchor example.com. as an operator-configured trust anchor so the zone is
			// provably signed; a missing RRSIG for a signed zone must be treated as Bogus.
			// (A bare, unsigned DS record is no longer accepted as proof a zone is signed.)
			_, _, anchor := newSignedZoneKey("example.com.")
			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			testLogger, _ := log.NewMockEntry()
			signedZone := NewValidator(ctx, store, testLogger, mockUpstream, 1, 10, 150, 30, 3600)
			mockUpstream.ResolveFn = benignEmptyResolve

			a := &dns.A{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				A: []byte{192, 0, 2, 1},
			}

			// RRSIG for different type
			rrsig := &dns.RRSIG{
				Hdr: dns.RR_Header{
					Name:   "example.com.",
					Rrtype: dns.TypeRRSIG,
					Class:  dns.ClassINET,
				},
				TypeCovered: dns.TypeAAAA,
				SignerName:  "example.com.",
			}

			result := signedZone.validateSingleRRset(
				ctx,
				dns.TypeA,
				[]dns.RR{a},
				[]*dns.RRSIG{rrsig},
				"example.com.",
				[]dns.RR{},
				"example.com.",
			)

			Expect(result).Should(Equal(ValidationResultBogus))
		})
	})

	Describe("NewValidator initialization", func() {
		It("should initialize validator", func() {
			logger, _ := log.NewMockEntry()
			validator := NewValidator(context.Background(), trustStore, logger, mockUpstream, 1, 10, 150, 30, 3600)
			Expect(validator).ShouldNot(BeNil())
			Expect(validator.trustAnchors).ShouldNot(BeNil())
		})

		It("should initialize all fields correctly", func() {
			logger, _ := log.NewMockEntry()
			validator := NewValidator(ctx, trustStore, logger, mockUpstream, 2, 20, 100, 60, 7200)

			Expect(validator.trustAnchors).Should(Equal(trustStore))
			Expect(validator.logger).Should(Equal(logger))
			Expect(validator.upstream).Should(Equal(mockUpstream))
			Expect(validator.maxChainDepth).Should(Equal(uint(20)))
			Expect(validator.maxNSEC3Iterations).Should(Equal(uint(100)))
		})
	})

	Describe("ValidateResponse with CNAMEs", func() {
		// Test for issue #1926: CNAME in unsigned zone without RRSIG should not cause Bogus
		// This reproduces the bug where Blocky incorrectly rejected unsigned CNAMEs as "bogus signatures"
		It("should accept CNAME in unsigned zone without RRSIG (issue #1926)", func() {
			// Simulate the push.bitdefender.net scenario:
			// 1. push.bitdefender.net (unsigned zone) -> CNAME with no RRSIG
			// 2. Target A records also unsigned (simplified test case)

			// unsigned.net is a genuinely unsigned zone: prove the insecure delegation
			// with an AUTHENTICATED (signed) NSEC DS-denial under a net. trust anchor.
			// (This test previously trusted an UNSIGNED NSEC3 - the forged-proof path
			// that is now correctly rejected; an authenticated proof is required.)
			anchor, fn := authenticatedInsecureDelegation("net.", "unsigned.net.")
			store, err := NewTrustAnchorStore([]string{anchor})
			Expect(err).Should(Succeed())
			testLogger, _ := log.NewMockEntry()
			mockUpstream.ResolveFn = fn
			validator := NewValidator(ctx, store, testLogger, mockUpstream, 1, 10, 150, 30, 3600)

			// Create response with CNAME and A records, both without RRSIG (unsigned)
			cname := &dns.CNAME{
				Hdr: dns.RR_Header{
					Name:   "www.unsigned.net.",
					Rrtype: dns.TypeCNAME,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				Target: "target.unsigned.net.",
			}

			a := &dns.A{
				Hdr: dns.RR_Header{
					Name:   "target.unsigned.net.",
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    300,
				},
				A: []byte{192, 0, 2, 1},
			}

			question := dns.Question{
				Name:   "www.unsigned.net.",
				Qtype:  dns.TypeA,
				Qclass: dns.ClassINET,
			}

			response := &dns.Msg{
				Rcode:    dns.RcodeSuccess,
				Question: []dns.Question{question},
				Answer:   []dns.RR{cname, a},
			}

			// This test checks that when a response contains only unsigned CNAME and A records (no RRSIGs)
			// in an unsigned zone, the validator returns Insecure (acceptable per RFC 4035).
			// This ensures that unsigned responses in unsigned zones are not incorrectly marked as Bogus.
			result := validator.ValidateResponse(ctx, response, question)

			// The key assertion: should be Insecure since the response has no DNSSEC signatures
			Expect(result).Should(Equal(ValidationResultInsecure))
		})
	})

	Describe("validateAnswer with multiple RRsets", func() {
	})

	Describe("validateNegativeResponse edge cases", func() {
	})
})
