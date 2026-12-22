package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/0xERR0R/blocky/config"
	"github.com/invopop/jsonschema"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// qtypeNames returns the sorted DNS query-type names blocky accepts. It is the
// exact set QType.UnmarshalText looks up in dns.StringToType, so a schema enum
// built from it can never be a false-positive.
func qtypeNames() []string {
	names := make([]string, 0, len(dns.StringToType))
	for name := range dns.StringToType {
		names = append(names, name)
	}

	sort.Strings(names)

	return names
}

// --- small schema constructors (always fresh; see makeMapper) ---

func plain(t string) *jsonschema.Schema { return &jsonschema.Schema{Type: t} }

func arrayOf(items *jsonschema.Schema) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "array", Items: items}
}

func anyOf(schemas ...*jsonschema.Schema) *jsonschema.Schema {
	return &jsonschema.Schema{AnyOf: schemas}
}

// openMap is a JSON object with arbitrary keys and the given value schema.
func openMap(values *jsonschema.Schema) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "object", AdditionalProperties: values}
}

// stringSchema builds a {"type":"string"} schema with docs/examples.
func stringSchema(description string, examples ...string) *jsonschema.Schema {
	s := &jsonschema.Schema{Type: "string", Description: description}
	for _, e := range examples {
		s.Examples = append(s.Examples, e)
	}

	return s
}

// enumStringSchema builds a {"type":"string","enum":[...]} schema.
func enumStringSchema(names []string) *jsonschema.Schema {
	s := &jsonschema.Schema{Type: "string"}
	for _, n := range names {
		s.Enum = append(s.Enum, n)
	}

	return s
}

// bootstrappedUpstreamSchema accepts either a plain upstream string or the
// {upstream, ips} / {resolvFile} object forms (see BootstrappedUpstream.UnmarshalYAML).
func bootstrappedUpstreamSchema() *jsonschema.Schema {
	props := jsonschema.NewProperties()
	props.Set("upstream", plain("string"))
	props.Set("ips", arrayOf(plain("string")))
	props.Set("resolvFile", plain("string"))

	obj := &jsonschema.Schema{
		Type:                 "object",
		Properties:           props,
		AdditionalProperties: jsonschema.FalseSchema,
	}

	return anyOf(plain("string"), obj)
}

// --- registries ---
//
// MAINTENANCE: these registries are the manual extension point. When you add a
// new config type that does NOT serialize as a plain JSON object, register it
// here, otherwise the generated schema becomes stricter than blocky (a
// false-positive):
//   - custom UnmarshalText-from-string -> stringForms  (plain string)
//   - string-or-array / map / object   -> complexForms (the flexible shapes)
//
// go-enum string types need no registration: the generated EnumValues() method
// (see templates/enum_description.tmpl) is detected via the enumValuer
// interface in makeMapper, so the enum constraint is built automatically.
//
// A miss is not fatal: a divergence on an accepted config is logged as a
// warning, never a failed start. The safety net is the corpus test in
// config/schema, which validates docs/config.yml against the schema — so when
// you add a config option, add it to docs/config.yml and the test will catch a
// missing override here.

// stringSpec describes a loose string override (built fresh per use).
type stringSpec struct {
	description string
	examples    []string
}

// enumValuer is implemented by every go-enum string type through the generated
// EnumValues() method (see templates/enum_description.tmpl). Its values come
// from the same Names() the Go parser uses, so the enum constraint can never be
// a false-positive. (TLSVersion also implements it but is handled by
// complexForms first, since it may appear as an unquoted YAML number.)
type enumValuer interface {
	EnumValues() []string
}

// stringForms maps types that unmarshal from a *string* to a loose string
// schema spec. No narrow regex: the Go parser is their real validator, so a
// pattern risks false-positives (see spec, permissive-superset principle).
func stringForms() map[reflect.Type]stringSpec {
	return map[reflect.Type]stringSpec{
		reflect.TypeFor[config.Upstream](): {
			"Upstream DNS server: [net:]host[:port][/path][#commonName] or sdns://...",
			[]string{"tcp+udp:1.1.1.1", "https://dns.google/dns-query", "tcp-tls:1.1.1.1:853"},
		},
		reflect.TypeFor[config.BytesSource](): {
			"Source: an http(s) URL, a local file path, or an inline YAML block.",
			[]string{"https://example.com/list.txt", "/etc/blocky/list.txt"},
		},
		reflect.TypeFor[config.Weekday](): {
			"Day of week: mon, tue, wed, thu, fri, sat, sun.", []string{"mon", "sat"},
		},
		reflect.TypeFor[netip.Prefix](): {
			"CIDR network prefix.", []string{"64:ff9b::/96"},
		},
		reflect.TypeFor[config.ZoneFileDNS](): {
			"Inline DNS zone file content.", nil,
		},
		reflect.TypeFor[logrus.Level](): {
			"Log level: trace, debug, info, warn, error, fatal.", []string{"info", "debug"},
		},
	}
}

// complexForms maps the flexible container types (string-or-object,
// single-or-list, open maps, sets) to permissive schemas mirroring their
// custom UnmarshalYAML. Each entry is a constructor so every use site gets a
// fresh schema (see makeMapper).
func complexForms() map[reflect.Type]func() *jsonschema.Schema {
	return map[reflect.Type]func() *jsonschema.Schema{
		// Ports accept a string, a bare number, or an array of either.
		reflect.TypeFor[config.ListenConfig](): func() *jsonschema.Schema {
			return anyOf(plain("string"), plain("integer"),
				arrayOf(anyOf(plain("string"), plain("integer"))))
		},
		// Duration: "30s"/"5m"/"2h" string, or the deprecated bare-number
		// (minutes) form accepted by Duration.UnmarshalText.
		reflect.TypeFor[config.Duration](): func() *jsonschema.Schema {
			s := anyOf(plain("string"), plain("integer"))
			s.Description = "Duration, e.g. '30s', '5m', '2h'. A bare number is the deprecated minutes form."
			s.Examples = []any{"30s", "1h"}

			return s
		},
		// ECS masks: an unquoted number, or its quoted-string form. Both go
		// through (ECSv4Mask/ECSv6Mask).UnmarshalText, so the schema must
		// accept the string form too.
		reflect.TypeFor[config.ECSv4Mask](): func() *jsonschema.Schema {
			return anyOf(plain("integer"), plain("string"))
		},
		reflect.TypeFor[config.ECSv6Mask](): func() *jsonschema.Schema {
			return anyOf(plain("integer"), plain("string"))
		},
		// QTypeSet is built from a YAML list of query-type names; the names are
		// exactly dns.StringToType's keys (case-sensitive), so an enum is exact.
		reflect.TypeFor[config.QTypeSet](): func() *jsonschema.Schema {
			return arrayOf(enumStringSchema(qtypeNames()))
		},
		// minTlsServeVersion: "1.3" string or unquoted 1.3 number.
		reflect.TypeFor[config.TLSVersion](): func() *jsonschema.Schema {
			return anyOf(enumStringSchema(config.TLSVersionNames()), plain("number"))
		},
		// A bootstrap entry, or a list of them.
		reflect.TypeFor[config.BootstrapDNS](): func() *jsonschema.Schema {
			return anyOf(bootstrappedUpstreamSchema(), arrayOf(bootstrappedUpstreamSchema()))
		},
		reflect.TypeFor[config.BootstrappedUpstream](): bootstrappedUpstreamSchema,
		// conditional.mapping: domain -> comma-separated upstream string.
		reflect.TypeFor[config.ConditionalUpstreamMapping](): func() *jsonschema.Schema {
			return openMap(plain("string"))
		},
		// customDNS.mapping: domain -> IP string or list of IP strings.
		reflect.TypeFor[config.CustomDNSMapping](): func() *jsonschema.Schema {
			return openMap(anyOf(plain("string"), arrayOf(plain("string"))))
		},
	}
}

// makeMapper returns the Reflector.Mapper combining all registries. It MUST
// return a fresh *Schema on every call: invopop inlines the returned pointer at
// each use site (DoNotReference), so a shared pointer would let one field's
// mutation (e.g. flattenDeprecated, applyDefaults) leak into all others.
func makeMapper() func(reflect.Type) *jsonschema.Schema {
	strs := stringForms()
	complexes := complexForms()

	return func(t reflect.Type) *jsonschema.Schema {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}

		if ctor, ok := complexes[t]; ok {
			return ctor()
		}

		// go-enum string types are detected generically via EnumValues().
		if ev, ok := reflect.TypeAssert[enumValuer](reflect.New(t).Elem()); ok {
			return enumStringSchema(ev.EnumValues())
		}

		if spec, ok := strs[t]; ok {
			return stringSchema(spec.description, spec.examples...)
		}

		return nil
	}
}

// applyDefaults walks the schema and the Go type in parallel, copying each
// field's `default:"..."` tag into the schema property's Default and the
// values of an `examples:"a,b"` tag into its Examples.
func applyDefaults(s *jsonschema.Schema, t reflect.Type) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t.Kind() != reflect.Struct || s == nil || s.Properties == nil {
		return
	}

	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			// embedded / inline struct: recurse with the same schema node
			if f.Anonymous {
				applyDefaults(s, f.Type)
			}

			continue
		}

		prop, ok := s.Properties.Get(name)
		if !ok {
			continue
		}

		if def, hasDef := f.Tag.Lookup("default"); hasDef {
			prop.Default = typedDefault(def, prop.Type)
		}

		// the examples of a field that takes only some of the values of its type
		if examples, hasExamples := f.Tag.Lookup("examples"); hasExamples {
			prop.Examples = nil
			for example := range strings.SplitSeq(examples, ",") {
				prop.Examples = append(prop.Examples, example)
			}
		}

		applyDefaults(prop, f.Type) // recurse into nested structs
	}
}

// typedDefault converts a raw `default:"..."` tag into the JSON scalar matching
// the property's declared schema type, so a bool/int/float field yields
// `false`/`4`/`1.5` rather than the string "false"/"4"/"1.5". Enums and the
// custom string-scalars (Duration, TLSVersion, ECS masks) have schema type
// "string" or anyOf (empty Type), so they keep the string form. Any parse
// failure falls back to the string, never dropping the default.
func typedDefault(def, schemaType string) any {
	switch schemaType {
	case "boolean":
		if b, err := strconv.ParseBool(def); err == nil {
			return b
		}
	case "integer":
		if n, err := strconv.ParseInt(def, 10, 64); err == nil {
			return n
		}
	case "number":
		if f, err := strconv.ParseFloat(def, 64); err == nil {
			return f
		}
	}

	return def
}

// markDeprecated walks the schema and Go type in parallel, marking the fields
// of every inline `Deprecated` struct as deprecated. invopop flattens these
// `yaml:",inline"` blocks into their parent's properties (so blocky still
// accepts the keys) but does not carry the deprecation, so editors wouldn't
// strike them through. This covers the nested blocks (Blocking, HostsFile);
// the top-level Config.Deprecated is also re-marked here, idempotently with
// flattenDeprecated.
func markDeprecated(s *jsonschema.Schema, t reflect.Type) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t.Kind() != reflect.Struct || s == nil || s.Properties == nil {
		return
	}

	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")

		// Inline Deprecated struct: its fields are flattened into THIS node.
		if name == "" && f.Name == "Deprecated" {
			markFieldsDeprecated(s, f.Type)

			continue
		}

		if name == "" || name == "-" {
			if f.Anonymous {
				markDeprecated(s, f.Type)
			}

			continue
		}

		if prop, ok := s.Properties.Get(name); ok {
			markDeprecated(prop, f.Type) // recurse into nested structs
		}
	}
}

// markFieldsDeprecated marks each yaml-named field of struct type t as deprecated
// in schema node s, into which the inline block was flattened.
func markFieldsDeprecated(s *jsonschema.Schema, t reflect.Type) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t.Kind() != reflect.Struct {
		return
	}

	for field := range t.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}

		if prop, ok := s.Properties.Get(name); ok {
			prop.Deprecated = true
		}
	}
}

// enumDescriptioner is implemented by every go-enum type through the generated
// EnumDescriptions() method (see tools/schemagen/templates/enum_description.tmpl).
// It returns each value's description, taken verbatim from the `ENUM(...)`
// comments — the single source of truth.
type enumDescriptioner interface {
	EnumDescriptions() map[string]string
}

// applyEnumDescriptions walks the schema and Go type in parallel, appending a
// per-value markdown legend to the `description` of every property whose enum
// type provides EnumDescriptions(). Only values present in the generated `enum`
// are rendered, so a description for a removed value is simply dropped.
func applyEnumDescriptions(s *jsonschema.Schema, t reflect.Type) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if s == nil {
		return
	}

	if ed, ok := reflect.TypeAssert[enumDescriptioner](reflect.New(t).Elem()); ok {
		if legend := ed.EnumDescriptions(); len(legend) > 0 && len(s.Enum) > 0 {
			s.Description = withEnumLegend(s.Description, legend, s.Enum)
		}

		return
	}

	if t.Kind() != reflect.Struct || s.Properties == nil {
		return
	}

	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			if f.Anonymous {
				applyEnumDescriptions(s, f.Type)
			}

			continue
		}

		if prop, ok := s.Properties.Get(name); ok {
			applyEnumDescriptions(prop, f.Type)
		}
	}
}

// withEnumLegend appends a `- ` + "`value`: description" bullet per enum value
// (in enum order) to an existing description.
func withEnumLegend(existing string, legend map[string]string, enum []any) string {
	var b strings.Builder

	if existing != "" {
		b.WriteString(existing)
		b.WriteString("\n\n")
	}

	for _, e := range enum {
		v, ok := e.(string)
		if !ok {
			continue
		}

		if d, ok := legend[v]; ok {
			fmt.Fprintf(&b, "- `%s`: %s\n", v, d)
		}
	}

	return strings.TrimRight(b.String(), "\n")
}

// flattenDeprecated reflects Config's named `yaml:",inline"` Deprecated struct
// (which invopop does NOT flatten automatically — it only flattens embedded
// fields) and merges its fields into the root schema as deprecated top-level
// properties. yaml.v2 inlines them, so they are valid top-level keys; this
// keeps the schema a superset of what blocky accepts and lets editors strike
// them through.
func flattenDeprecated(r *jsonschema.Reflector, root *jsonschema.Schema) {
	depField, ok := reflect.TypeFor[config.Config]().FieldByName("Deprecated")
	if !ok {
		return
	}

	depSchema := r.Reflect(reflect.New(depField.Type).Interface())

	holder := resolvePropsHolder(depSchema)
	if holder == nil || holder.Properties == nil || root.Properties == nil {
		return
	}

	for pair := holder.Properties.Oldest(); pair != nil; pair = pair.Next() {
		pair.Value.Deprecated = true
		root.Properties.Set(pair.Key, pair.Value)
	}
}

// resolvePropsHolder returns the schema node that actually holds Properties,
// following a top-level $ref into Definitions if invopop referenced it.
func resolvePropsHolder(s *jsonschema.Schema) *jsonschema.Schema {
	if s == nil {
		return nil
	}

	if s.Properties != nil && s.Properties.Len() > 0 {
		return s
	}

	if s.Ref != "" && s.Definitions != nil {
		name := s.Ref[strings.LastIndex(s.Ref, "/")+1:]
		if def, ok := s.Definitions[name]; ok {
			return def
		}
	}

	return s
}
