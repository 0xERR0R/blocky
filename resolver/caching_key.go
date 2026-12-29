package resolver

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/miekg/dns"
)

// The key of an entry of the cache is
//
//	view | type | kind | 0x00 | name
//
// The view names the upstreams that gave the entry (see newUpstreamViews), in viewLength
// characters, and the type is the query type in two octets. The kind says what the entry is, and
// has no zero octet. The name of the query comes last.
const (
	viewLength = 32
	typeLength = 2
	endOfKind  = "\x00"

	// keySize is the room in which a key is written: of a constant size, it is not allocated
	keySize = 128

	// answerKind is the answer to a query that went to the upstream without a client subnet, and
	// indexKind the index of the subnets of a name and type (see subnetCache). Any other kind is
	// the name of the subnet whose query the entry answers (see subnetName).
	answerKind = ""
	indexKind  = "index"
)

// newUpstreamViews returns the view of every upstream group of cfg by the name of the group: a
// digest of the upstreams that the group asks. A kept answer is for the clients of the groups
// that have the view of the group that gave it. The name of a group does not say what it asks:
// with Redis the cache also has the answers of other instances and of this one before a restart.
func newUpstreamViews(cfg config.Upstreams) (map[string]string, error) {
	views := make(map[string]string, len(cfg.Groups)+1)

	// a cache without upstream groups has the view of a default group without upstreams
	for _, group := range append(slices.Collect(maps.Keys(cfg.Groups)), upstreamDefaultCfgName) {
		// Every field of an upstream says which server answers, which its text does not: that
		// leaves some out. With the strategy strict the order of the upstreams says it too.
		asked, err := json.Marshal([]any{cfg.Strategy, cfg.Groups[group]})
		if err != nil {
			return nil, fmt.Errorf("upstream group '%s': %w", group, err)
		}

		digest := sha256.Sum256(asked)
		views[group] = hex.EncodeToString(digest[:viewLength/2])
	}

	return views, nil
}

// cacheKey returns the key of the entry of that kind for question, from the upstreams of view
func cacheKey(view string, question dns.Question, kind string) string {
	name := strings.TrimSuffix(question.Name, ".")

	key := make([]byte, 0, keySize)
	key = append(key, view...)
	key = binary.BigEndian.AppendUint16(key, question.Qtype)
	key = append(key, kind...)
	key = append(key, endOfKind...)

	// two names are one where they differ in the case of ASCII letters alone (RFC 4343 §3)
	for i := range len(name) {
		octet := name[i]
		if 'A' <= octet && octet <= 'Z' {
			octet += 'a' - 'A'
		}

		key = append(key, octet)
	}

	return string(key)
}

// splitKey returns the parts of key, and false if key is not one of cacheKey: an entry that
// another version put into Redis
func splitKey(key string) (view string, question dns.Question, kind string, ok bool) {
	if len(key) < viewLength+typeLength {
		return "", question, "", false
	}

	view, qType, rest := key[:viewLength], key[viewLength:viewLength+typeLength], key[viewLength+typeLength:]

	kind, name, ok := strings.Cut(rest, endOfKind)
	question = dns.Question{Name: name + ".", Qtype: binary.BigEndian.Uint16([]byte(qType)), Qclass: dns.ClassINET}

	return view, question, kind, ok
}
