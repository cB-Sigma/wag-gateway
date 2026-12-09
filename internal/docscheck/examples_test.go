package docscheck

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
	"github.com/cB-Sigma/wag-gateway/signing"
)

// TestMain points every proxy variable at a closed local port, so that
// building a configuration (which warms remote key sources) never reaches
// the network: those fetches fail at once and are only logged.
func TestMain(m *testing.M) {
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		_ = os.Setenv(k, "http://127.0.0.1:1")
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		_ = os.Unsetenv(k)
	}
	os.Exit(m.Run())
}

// block is a fenced YAML code block in a Markdown file.
type block struct {
	file string
	line int
	text string
}

var fenceOpen = regexp.MustCompile("^(\\s*)```ya?ml\\s*$")

// yamlBlocks returns the ```yaml blocks of a Markdown file, dedented when
// the fence is indented (inside a list item or an admonition).
func yamlBlocks(t *testing.T, path string) []block {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // test reads the repository's own docs
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []block
	sc := bufio.NewScanner(f)
	n := 0
	var cur *block
	indent := ""
	for sc.Scan() {
		n++
		line := sc.Text()
		if cur == nil {
			if m := fenceOpen.FindStringSubmatch(line); m != nil {
				cur, indent = &block{file: path, line: n + 1}, m[1]
			}
			continue
		}
		if strings.TrimSpace(line) == "```" {
			out = append(out, *cur)
			cur = nil
			continue
		}
		cur.text += strings.TrimPrefix(line, indent) + "\n"
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if cur != nil {
		t.Fatalf("%s:%d: unterminated code block", path, cur.line)
	}
	return out
}

// isFragment reports whether a block is marked as intentionally partial.
func isFragment(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		return strings.HasPrefix(strings.TrimSpace(l), "# fragment")
	}
	return false
}

// topLevelKeys are the yaml names of config.File's fields.
func topLevelKeys() map[string]bool {
	keys := map[string]bool{}
	ft := reflect.TypeFor[config.File]()
	for i := range ft.NumField() {
		if name := yamlName(ft.Field(i)); name != "" {
			keys[name] = true
		}
	}
	return keys
}

// fixtures writes stand-ins for the files a configuration names.
type fixtures struct {
	t       *testing.T
	dir     string
	n       int
	jwks    []byte
	cert    []byte
	certKey []byte
}

func newFixtures(t *testing.T) *fixtures {
	t.Helper()
	wip, err := mockissuer.New("https://issuer.example.com", []byte("docscheck"))
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixtures{t: t, dir: t.TempDir(), jwks: wip.JWKS()}
	fx.cert, fx.certKey = selfSigned(t)
	return fx
}

func (fx *fixtures) write(content []byte) string {
	fx.n++
	p := filepath.Join(fx.dir, fmt.Sprintf("f%d", fx.n))
	if err := os.WriteFile(p, content, 0o600); err != nil {
		fx.t.Fatal(err)
	}
	return p
}

// fileFor returns a stand-in for the file named by key under parent.
func (fx *fixtures) fileFor(parent, key string) string {
	switch {
	case parent == "signing" && (key == "key_file" || key == "published_key_files"):
		pemKey, err := signing.GeneratePEM("ES256")
		if err != nil {
			fx.t.Fatal(err)
		}
		return fx.write(pemKey)
	case key == "jwks_file":
		return fx.write(fx.jwks)
	case key == "ca_file" || key == "cert_file":
		return fx.write(fx.cert)
	case key == "key_file":
		return fx.write(fx.certKey)
	default: // secrets, tokens, ids: 64 hex characters
		return fx.write([]byte(strings.Repeat("0123456789abcdef", 4) + "\n"))
	}
}

// replaceFiles points every *_file and *_files value at a stand-in.
func (fx *fixtures) replaceFiles(n *yaml.Node, parent string) {
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			fx.replaceFiles(c, parent)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i].Value, n.Content[i+1]
			switch {
			case strings.HasSuffix(k, "_file") && v.Kind == yaml.ScalarNode && v.Value != "":
				v.Value, v.Tag, v.Style = fx.fileFor(parent, k), "!!str", 0
			case strings.HasSuffix(k, "_files") && v.Kind == yaml.SequenceNode:
				for _, item := range v.Content {
					item.Value, item.Tag, item.Style = fx.fileFor(parent, k), "!!str", 0
				}
			default:
				fx.replaceFiles(v, k)
			}
		}
	}
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// checkConfig runs what `wag-gateway check` runs (config.Parse, then
// config.Build) on a configuration, with stand-in files and environment.
func checkConfig(t *testing.T, fx *fixtures, text string) error {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return fmt.Errorf("YAML: %w", err)
	}
	fx.replaceFiles(&doc, "")
	b, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	for _, m := range envRef.FindAllStringSubmatch(string(b), -1) {
		t.Setenv(m[1], "docscheck-value")
	}
	f, err := config.Parse(b)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rt, err := config.Build(ctx, f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	rt.Close()
	return nil
}

// TestDocConfigs checks every gateway configuration shown in docs/.
func TestDocConfigs(t *testing.T) {
	top := topLevelKeys()
	var files []string
	err := filepath.WalkDir("../../docs", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".md") {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fx := newFixtures(t)
	checked := 0
	for _, file := range files {
		for _, b := range yamlBlocks(t, file) {
			if isFragment(b.text) {
				continue
			}
			var m map[string]any
			if yaml.Unmarshal([]byte(b.text), &m) != nil || m == nil {
				continue // not a mapping: not a gateway configuration
			}
			gateway := false
			for k := range m {
				gateway = gateway || top[k]
			}
			if !gateway {
				continue // e.g. Kubernetes or Docker Compose YAML
			}
			checked++
			if err := checkConfig(t, fx, b.text); err != nil {
				t.Errorf("%s:%d: configuration does not pass wag-gateway check (mark partial snippets with a first line \"# fragment\"): %v",
					b.file, b.line, err)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("only %d complete configurations found in docs/; is the extraction broken?", checked)
	}
	t.Logf("%d configurations in docs/ pass", checked)
}

// TestExampleConfigs checks the examples' gateway configurations.
func TestExampleConfigs(t *testing.T) {
	paths, err := filepath.Glob("../../examples/*/gateway.yaml")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no example configurations found (%v)", err)
	}
	paths = append(paths, "../../examples/config.yaml")
	fx := newFixtures(t)
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // repository file
		if err != nil {
			t.Fatal(err)
		}
		if err := checkConfig(t, fx, string(b)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func selfSigned(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "docscheck"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"docscheck"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}
