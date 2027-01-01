package server

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/0xERR0R/blocky/util"
	"github.com/miekg/dns"
)

const dnsJSONContentType = "application/dns-json"

// Only an explicit preference for JSON changes the default wire format.
func prefersDNSJSON(accept []string) bool {
	qualities := make(map[string]float64)

	for _, field := range accept {
		for field != "" {
			var item string
			item, field = cutMediaRange(field)
			mediaType, params, err := mime.ParseMediaType(item)
			if err != nil {
				continue
			}

			quality := 1.0
			if q, ok := params["q"]; ok {
				quality, err = strconv.ParseFloat(q, 64)
				if err != nil || !(quality >= 0 && quality <= 1) {
					continue
				}
			}

			switch mediaType {
			case dnsJSONContentType, dnsContentType, "application/*", "*/*":
				qualities[mediaType] = max(qualities[mediaType], quality)
			}
		}
	}

	// The most specific range sets the binary quality, even when it is zero.
	for _, mediaType := range []string{dnsContentType, "application/*", "*/*"} {
		if quality, ok := qualities[mediaType]; ok {
			return qualities[dnsJSONContentType] > quality
		}
	}

	return qualities[dnsJSONContentType] > 0
}

// A comma inside a quoted media parameter belongs to that parameter.
func cutMediaRange(field string) (string, string) {
	quoted := false
	for i := 0; i < len(field); i++ {
		switch field[i] {
		case '"':
			quoted = !quoted
		case '\\':
			if quoted {
				i++
			}
		case ',':
			if !quoted {
				return field[:i], field[i+1:]
			}
		}
	}

	return field, ""
}

func (s *Server) processDohJSON(rw http.ResponseWriter, req *http.Request, body []byte) {
	name, code := dnsJSONQuery(req, body)
	if _, known := dns.TypeToString[code]; !known || code == 0 {
		http.Error(rw, "invalid DNS question", http.StatusBadRequest)

		return
	}

	fqdn, ok := dnsJSONName(name)
	if !ok {
		http.Error(rw, "invalid DNS name", http.StatusBadRequest)

		return
	}

	// JSON ignores the unsupported do and cd parameters and requests neither AD nor DO.
	// normalizeResponse clears AD even for validated answers and echoes the unset CD bit.
	msg := util.NewMsgWithQuestion(fqdn, dns.Type(code))
	s.resolveDohMessage(rw, req, msg, jsonMsgWriter{rw: rw})
}

func dnsJSONName(name string) (string, bool) {
	fqdn := dns.Fqdn(name)
	if _, ok := dns.IsDomainName(fqdn); !ok || !utf8.ValidString(name) || strings.TrimSpace(name) == "" {
		return "", false
	}

	// The 255-octet limit includes the terminating root label.
	var wire [255]byte
	n, err := dns.PackDomainName(fqdn, wire[:], 0, nil, false)
	if err != nil {
		return "", false
	}

	// Use the same spelling for escaped labels as an unpacked upstream reply.
	fqdn, _, err = dns.UnpackDomainName(wire[:n], 0)

	return fqdn, err == nil
}

// dnsJSONQuery returns type zero for a malformed query. Only an omitted type defaults to A.
func dnsJSONQuery(req *http.Request, body []byte) (string, uint16) {
	if req.Method == http.MethodGet {
		params, err := url.ParseQuery(req.URL.RawQuery)
		if err != nil {
			return "", 0
		}
		if !params.Has("type") {
			return params.Get("name"), dns.TypeA
		}

		return params.Get("name"), dnsJSONType(params.Get("type"))
	}

	// Unmarshal would silently replace invalid bytes in the requested name.
	if !utf8.Valid(body) {
		return "", 0
	}

	var query struct {
		Name string          `json:"name"`
		Type json.RawMessage `json:"type"`
	}
	if err := json.Unmarshal(body, &query); err != nil {
		return "", 0
	}
	if query.Type == nil {
		return query.Name, dns.TypeA
	}

	var code uint16
	if query.Type[0] == '"' {
		var value string
		if err := json.Unmarshal(query.Type, &value); err != nil {
			return "", 0
		}

		code = dnsJSONType(value)
	} else if err := json.Unmarshal(query.Type, &code); err != nil {
		return "", 0
	}

	return query.Name, code
}

func dnsJSONType(value string) uint16 {
	if code, ok := dns.StringToType[strings.ToUpper(value)]; ok {
		return code
	}

	code, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0
	}

	return uint16(code)
}

type jsonMsgWriter struct {
	rw http.ResponseWriter
}

type dnsJSONQuestion struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
}

type dnsJSONAnswer struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  uint32 `json:"TTL"`
	Data string `json:"data"`
}

type dnsJSONResponse struct {
	Status   int               `json:"Status"`
	TC       bool              `json:"TC"`
	RD       bool              `json:"RD"`
	RA       bool              `json:"RA"`
	AD       bool              `json:"AD"`
	CD       bool              `json:"CD"`
	Question []dnsJSONQuestion `json:"Question"`
	Answer   []dnsJSONAnswer   `json:"Answer"`
}

func (w jsonMsgWriter) WriteMsg(msg *dns.Msg) error {
	// As with binary DoH, let handleReq send SERVFAIL if any section fails to pack.
	if _, err := msg.Pack(); err != nil {
		return fmt.Errorf("failed to pack DNS message for JSON DoH response: %w", err)
	}

	reply := dnsJSONResponse{
		Status:   msg.Rcode,
		TC:       msg.Truncated,
		RD:       msg.RecursionDesired,
		RA:       msg.RecursionAvailable,
		AD:       msg.AuthenticatedData,
		CD:       msg.CheckingDisabled,
		Question: make([]dnsJSONQuestion, len(msg.Question)),
		Answer:   make([]dnsJSONAnswer, len(msg.Answer)),
	}

	for i, q := range msg.Question {
		reply.Question[i] = dnsJSONQuestion{Name: dns.Fqdn(q.Name), Type: q.Qtype}
	}

	for i, rr := range msg.Answer {
		h := rr.Header()
		reply.Answer[i] = dnsJSONAnswer{
			Name: dns.Fqdn(h.Name),
			Type: h.Rrtype,
			TTL:  h.Ttl,
			Data: dnsJSONData(rr),
		}
	}

	body, err := json.Marshal(reply)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON DoH response: %w", err)
	}

	return writeDohResponse(w.rw, msg, dnsJSONContentType, body)
}

func dnsJSONData(rr dns.RR) string {
	var hexData string
	switch record := rr.(type) {
	case *dns.NULL:
		// Raw NULL bytes may be invalid UTF-8, which JSON would silently replace.
		hexData = hex.EncodeToString([]byte(record.Data))
	case *dns.RFC3597:
		// String uses a numeric CLASS/TYPE header that differs from Header().String().
		hexData = record.Rdata
	default:
		return strings.TrimPrefix(rr.String(), rr.Header().String())
	}

	if hexData == "" {
		return `\# 0`
	}

	return fmt.Sprintf(`\# %d %s`, len(hexData)/2, hexData)
}
