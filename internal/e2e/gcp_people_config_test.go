package e2e

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/mockissuer"
)

func TestGCPPeopleConfigEdges(t *testing.T) {
	idp, _ := mockissuer.New(idpIss, nil)
	cl, _ := mockissuer.New(keyClient, nil)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "idp.jwks"), idp.JWKS(), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "client.jwks"), cl.JWKS(), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "secret"), []byte(secret), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "wip.jwks"), idp.JWKS(), 0o600)
	t.Setenv("IDP_JWKS", filepath.Join(dir, "idp.jwks"))
	t.Setenv("CLIENT_JWKS", filepath.Join(dir, "client.jwks"))
	t.Setenv("CLIENT_SECRET", filepath.Join(dir, "secret"))
	t.Setenv("WIP_JWKS", filepath.Join(dir, "wip.jwks"))
	base := "issuer: " + gwIssuer + "\ninsecure_dev: true\nsigning:\n  generate: true\nissuers:\n  - name: acme\n    issuer: " + wipIss +
		"\n    keys:\n      jwks_file: ${WIP_JWKS}\npolicies:\n  - name: triage\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [" + mcp + "]\n"
	people := func() string {
		return strings.Replace(idjagYAML(""), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1)
	}
	long := strings.Repeat("b", 60)
	emailLong := strings.ReplaceAll(strings.ReplaceAll(people(), "corp", strings.Repeat("c", 64)), "bob", long)
	for name, tc := range map[string]struct{ yml, want string }{
		"email-linked listed": {emailLong + gcpBackends(false), "beyond google.subject's 127"},
		"email-linked all":    {strings.Replace(emailLong, "users: [alice, "+long+"]", "all_users: true", 1) + gcpBackends(false), "beyond google.subject's 127"},
		"hash mode ok":        {strings.Replace(emailLong, "users: [alice, "+long+"]", "all_users: true", 1) + gcpBackends(false) + "      google_subject_claim: wag_subject_hash\n", ""},
		"separate pools ok":   {strings.Replace(idjagYAML("  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [https://gcp.example.com]\n    backend: gcp-agents\n"), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1) + gcpBackends(false) + "  - name: gcp-agents\n    type: gcp\n    config:\n      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/agents/providers/wag-gateway\n      service_account: robots@proj-1.iam.gserviceaccount.com\n", ""},
		"shared, none opted":  {strings.Replace(idjagYAML("  - name: agents-gcp\n    issuer: acme\n    match:\n      workspace: [w]\n    resources: [https://gcp.example.com]\n    backend: gcp-agents\n"), "    resources: ["+docs+"]\n", "    resources: ["+docs+"]\n    backend: gcp\n    params:\n      gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com\n", 1) + gcpBackends(false) + "  - name: gcp-agents\n    type: gcp\n    config:\n      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/people/providers/agents2\n      service_account: robots@proj-1.iam.gserviceaccount.com\n", "own pool"},
		"sa with prefix":      {strings.Replace(people(), "gcp_person_service_account: docs-reader@", "gcp_person_service_account: serviceAccount:agents@", 1) + gcpBackends(false), "invalid"},
		"sa projects form":    {strings.Replace(people(), "gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com", "gcp_person_service_account: projects/-/serviceAccounts/agents@proj-1.iam.gserviceaccount.com", 1) + gcpBackends(false), "invalid"},
		"sa trailing space":   {strings.Replace(people(), "gcp_person_service_account: docs-reader@proj-1.iam.gserviceaccount.com", "gcp_person_service_account: \"agents@proj-1.iam.gserviceaccount.com \"", 1) + gcpBackends(false), "invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := config.Parse([]byte(base + tc.yml))
			if err == nil {
				_, err = config.Build(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v; want %q", err, tc.want)
			}
		})
	}
}
