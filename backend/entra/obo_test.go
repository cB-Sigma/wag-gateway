package entra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/signing"
	"github.com/cB-Sigma/wag-gateway/wag"
)

const (
	tTID = "11111111-2222-3333-4444-555555555555"
	tApp = "aaaaaaaa-0000-0000-0000-000000000001"
)

func oboBackend(t *testing.T, h http.HandlerFunc, size int) *Backend {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ks, err := signing.Generate("ES256")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewWithOptions("obo", Config{TenantID: tTID, ClientID: tApp, Mode: ModeOBO, Authority: srv.URL,
		Credential: Credential{Source: CredSelf}, OBOCacheSize: size}, Options{Issuer: "https://wag.example.com", Keys: ks, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func personReq(oid string) *backend.Request {
	return &backend.Request{Person: &backend.Person{User: "u", IdentityProvider: "contoso", Tenant: tTID, Subject: oid, ClientID: "c"},
		Policy: "p", Resource: "https://graph.microsoft.com", Params: map[string]string{"entra_scope": "https://graph.microsoft.com/User.Read"},
		SubjectToken: "subject", SubjectTokenExpiry: time.Now().Add(time.Hour)}
}

func TestOBORefusesAgentsAndMissingToken(t *testing.T) {
	b := oboBackend(t, func(http.ResponseWriter, *http.Request) { t.Fatal("Entra called") }, 0)
	if _, err := b.Issue(context.Background(), &backend.Request{Grant: &wag.Grant{}, Params: map[string]string{"entra_scope": "x"}}); err == nil {
		t.Fatal("agent request accepted")
	}
	r := personReq("o")
	r.SubjectToken = ""
	if _, err := b.Issue(context.Background(), r); err == nil {
		t.Fatal("no subject token accepted")
	}
	r = personReq("o")
	r.Person.Tenant = "99999999-2222-3333-4444-555555555555"
	if _, err := b.Issue(context.Background(), r); err == nil {
		t.Fatal("another tenant's person accepted")
	}
	if !b.SupportsPeople() || !b.PeopleOnly() || !b.UsesSubjectToken() {
		t.Fatal("mode flags")
	}
	if iss, app := b.OBOTarget(); iss != b.cfg.Authority+"/"+tTID+"/v2.0" || app != tApp {
		t.Fatal(iss, app)
	}
}

func TestOBOCheckPolicy(t *testing.T) {
	b := oboBackend(t, nil, 0)
	for scope, ok := range map[string]bool{
		"https://graph.microsoft.com/User.Read":           true,
		"https://graph.microsoft.com/User.Read Mail.Read": true,
		"":                            false,
		"User.Read offline_access":    false,
		"openid":                      false,
		"api://" + tApp + "/.default": false,
		tApp + "/access_as_user":      false,
		"User.Read  Mail.Read":        false,
	} {
		err := b.CheckPolicy("p", 0, map[string]string{"entra_scope": scope})
		if (err == nil) != ok {
			t.Errorf("%q: %v", scope, err)
		}
	}
	if b.CheckPolicy("p", 0, map[string]string{"entra_scope": "User.Read", "other": "x"}) == nil {
		t.Error("unknown param accepted")
	}
}

func TestOBOErrorsAndCache(t *testing.T) {
	n := 0
	b := oboBackend(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		_ = r.ParseForm()
		switch r.PostForm.Get("assertion") {
		case "bad-claims":
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"interaction_required","claims":"not json"}`))
		case "consent":
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_codes":[65001]}`))
		case "down":
			w.WriteHeader(503)
		default:
			_, _ = fmt.Fprintf(w, `{"token_type":"Bearer","access_token":"t-%d","expires_in":3600,"refresh_token":"r"}`, n)
		}
	}, 2)
	ctx := context.Background()
	for tok, want := range map[string]func(error) bool{
		"bad-claims": func(err error) bool { var be *backend.Error; return errors.As(err, &be) && be.Refused },
		"consent":    func(err error) bool { var be *backend.Error; return errors.As(err, &be) && be.Refused },
		"down":       func(err error) bool { var be *backend.Error; return errors.As(err, &be) && be.Temporary },
	} {
		r := personReq("o")
		r.SubjectToken = tok
		if _, err := b.Issue(ctx, r); !want(err) {
			t.Errorf("%s: %v", tok, err)
		}
	}
	// The cache is bounded.
	for _, oid := range []string{"a", "b", "c", "d"} {
		tok, err := b.Issue(ctx, personReq(oid))
		if err != nil || tok.AccessToken == "" || !tok.LifetimeSetDownstream {
			t.Fatal(err)
		}
	}
	if b.Len() > 2 {
		t.Fatalf("cache holds %d", b.Len())
	}
	// Disabled cache.
	calls := 0
	nc := oboBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"access_token":"x","expires_in":3600}`))
	}, -1)
	_, _ = nc.Issue(ctx, personReq("a"))
	_, _ = nc.Issue(ctx, personReq("a"))
	if calls != 2 {
		t.Fatalf("calls %d", calls)
	}
}
