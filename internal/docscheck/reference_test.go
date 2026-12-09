package docscheck

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/backend/aws"
	"github.com/cB-Sigma/wag-gateway/backend/entra"
	"github.com/cB-Sigma/wag-gateway/backend/gcp"
	"github.com/cB-Sigma/wag-gateway/backend/upstream"
	"github.com/cB-Sigma/wag-gateway/backend/vault"
	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/extpolicy"
	"github.com/cB-Sigma/wag-gateway/replay"
	"github.com/cB-Sigma/wag-gateway/wag"
	"github.com/cB-Sigma/wag-gateway/wag/keys"
)

const referencePath = "../../docs/reference/configuration.md"

// backendConfigs maps each backend type to the struct its config decodes
// into. Every registered type must be listed.
var backendConfigs = map[string]any{
	"jwt":      config.JWTConfig{},
	"vault":    vault.Config{},
	"openbao":  vault.Config{},
	"entra":    entra.Config{},
	"upstream": upstream.Config{},
	"keycloak": upstream.Config{},
	"hydra":    upstream.Config{},
	"aws":      aws.Config{},
	"gcp":      gcp.Config{},
}

func yamlName(f reflect.StructField) string {
	tag := f.Tag.Get("yaml")
	name, _, _ := strings.Cut(tag, ",")
	if name == "-" || !f.IsExported() {
		return ""
	}
	return name
}

var nodeType = reflect.TypeFor[yaml.Node]()

// fieldPaths lists the configuration paths of a struct type: "a.b" for
// nested mappings, "a[].b" inside lists.
func fieldPaths(t reflect.Type, prefix string) []string {
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name := yamlName(f)
		if name == "" {
			continue
		}
		p := prefix + name
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case ft.Kind() == reflect.Struct && ft != nodeType && ft != reflect.TypeFor[time.Duration]():
			out = append(out, fieldPaths(ft, p+".")...)
		case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct:
			out = append(out, fieldPaths(ft.Elem(), p+"[].")...)
		default:
			out = append(out, p)
		}
	}
	return out
}

// section returns the text from the heading line matching want up to the
// next heading of the same or a higher level.
func section(doc, want string, level int) (string, bool) {
	lines := strings.Split(doc, "\n")
	hashes := strings.Repeat("#", level) + " "
	for i, l := range lines {
		if !strings.HasPrefix(l, hashes) || !strings.Contains(l, want) {
			continue
		}
		var b strings.Builder
		for _, m := range lines[i+1:] {
			if h := strings.IndexFunc(m, func(r rune) bool { return r != '#' }); h > 0 && h <= level && strings.HasPrefix(m[h:], " ") {
				break
			}
			b.WriteString(m + "\n")
		}
		return b.String(), true
	}
	return "", false
}

var rowPath = regexp.MustCompile("^\\| `([a-z_.\\[\\]]+)` \\|")

// rows maps the path in each table row's first cell to the row.
func rows(text string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		if m := rowPath.FindStringSubmatch(l); m != nil {
			out[m[1]] = l
		}
	}
	return out
}

func readReference(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(referencePath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestReferenceCoversConfig fails when a configuration field is missing
// from docs/reference/configuration.md, or the page lists one that does
// not exist.
func TestReferenceCoversConfig(t *testing.T) {
	doc := readReference(t)
	// The gateway-wide fields: everything except backends' own config.
	general, _, _ := strings.Cut(doc, "\n## Backend configuration")
	known := map[string]bool{}
	documented := rows(general)
	for _, p := range fieldPaths(reflect.TypeFor[config.File](), "") {
		known[p] = true
		if _, ok := documented[p]; !ok {
			t.Errorf("configuration field %s is not documented in a table row of %s", p, referencePath)
		}
	}
	top := topLevelKeys()
	for p := range documented {
		first := strings.FieldsFunc(p, func(r rune) bool { return r == '.' || r == '[' })[0]
		if top[first] && !known[p] {
			t.Errorf("%s documents %s, which is not a configuration field", referencePath, p)
		}
	}

	// Each backend type's config.
	types := config.BackendTypes()
	for _, typ := range types {
		v, ok := backendConfigs[typ]
		if !ok {
			t.Errorf("backend type %q is registered but this test does not know its config struct", typ)
			continue
		}
		sec, ok := section(doc, "`"+typ+"`", 3)
		if !ok {
			t.Errorf("%s has no ### section naming backend type `%s`", referencePath, typ)
			continue
		}
		fields := map[string]bool{}
		docRows := rows(sec)
		for _, p := range fieldPaths(reflect.TypeOf(v), "config.") {
			fields[p] = true
			if _, ok := docRows[p]; !ok {
				t.Errorf("backend %s: field %s is not documented in its section of %s", typ, p, referencePath)
			}
		}
		for p := range docRows {
			if strings.HasPrefix(p, "config.") && !fields[p] {
				t.Errorf("backend %s: %s documents %s, which is not a field", typ, referencePath, p)
			}
		}
	}
	for typ := range backendConfigs {
		if !slices.Contains(types, typ) {
			t.Errorf("this test lists backend type %q, which is not registered", typ)
		}
	}
}

// dur writes a duration the way the reference does: 60s, 5m, 2h.
func dur(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0 && d >= 2*time.Minute:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return fmt.Sprintf("%ds", d/time.Second)
	}
}

// TestReferenceDefaults checks that the defaults and limits the reference
// states are the ones in the code.
func TestReferenceDefaults(t *testing.T) {
	doc := readReference(t)
	general, _, _ := strings.Cut(doc, "\n## Backend configuration")
	r := rows(general)
	cs := cimd.DefaultSettings("https://wag.example.com")
	want := map[string][]string{
		"listen":                                      {"`:8080`"},
		"token_path":                                  {"`/token`"},
		"clock_skew":                                  {"`" + dur(wag.DefaultClockSkew) + "`", "at most `" + dur(wag.MaxClockSkew) + "`"},
		"max_token_ttl":                               {"`10m`"},
		"max_downstream_token_ttl":                    {"`2h`"},
		"replay.type":                                 {"`memory`"},
		"replay.memory_capacity":                      {fmt.Sprintf("`%d`", replay.DefaultMemoryCapacity)},
		"issuers[].max_assertion_lifetime":            {"`" + dur(wag.DefaultMaxAssertionLifetime) + "`", "`" + dur(wag.DefaultClaudeTagMaxAssertionLifetime) + "`", "at most `" + dur(wag.MaxAssertionLifetimeCap) + "`"},
		"issuers[].keys.refresh_interval":             {"`" + dur(keys.DefaultRefreshInterval) + "`"},
		"issuers[].keys.min_refetch_interval":         {"`" + dur(keys.DefaultMinRefetchInterval) + "`"},
		"issuers[].keys.max_stale":                    {"`" + dur(keys.DefaultMaxStale) + "`"},
		"id_jag.max_assertion_lifetime":               {"`" + dur(wag.DefaultIDJAGMaxLifetime) + "`", "at most `" + dur(wag.MaxAssertionLifetimeCap) + "`"},
		"id_jag.max_client_assertion_lifetime":        {"`" + dur(wag.DefaultClientAssertionLifetime) + "`", "at most `" + dur(wag.MaxClientAssertionLifetime) + "`"},
		"external_policies[].timeout":                 {"`" + dur(extpolicy.DefaultTimeout) + "`", "at most `" + dur(extpolicy.MaxTimeout) + "`"},
		"external_policies[].cache_ttl":               {"at most `" + dur(extpolicy.MaxCacheTTL) + "`"},
		"external_policies[].max_concurrent":          {"`" + strconv.Itoa(extpolicy.DefaultMaxConcurrent) + "`", "`" + strconv.Itoa(extpolicy.MaxMaxConcurrent) + "`"},
		"cimd.max_document_bytes":                     {fmt.Sprintf("`%d`", cs.MaxDocumentBytes)},
		"cimd.fetch_timeout":                          {"`" + dur(cs.FetchTimeout) + "`"},
		"cimd.min_cache_ttl":                          {"`" + dur(cs.MinCacheTTL) + "`"},
		"cimd.max_cache_ttl":                          {"`" + dur(cs.MaxCacheTTL) + "`"},
		"identity_providers[].max_assertion_lifetime": {"at most `" + dur(wag.MaxAssertionLifetimeCap) + "`"},
	}
	for path, subs := range want {
		row, ok := r[path]
		if !ok {
			t.Errorf("%s: no row for %s", referencePath, path)
			continue
		}
		for _, s := range subs {
			if !strings.Contains(row, s) {
				t.Errorf("%s: the row for %s should say %s (the code's value)", referencePath, path, s)
			}
		}
	}
}
