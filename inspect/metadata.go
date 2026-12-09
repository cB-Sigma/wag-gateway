package inspect

import (
	"net/url"
	"strings"
)

// Well-known values.
const (
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	GrantProfileWAG    = "urn:ietf:params:oauth:grant-profile:wag"
)

// LintASMetadata checks an RFC 8414 authorization server metadata document
// for what WAG clients need. issuer is the identifier the document was
// fetched for ("" skips the comparison).
func LintASMetadata(md map[string]any, issuer string) []Finding {
	var out []Finding
	add := func(s Severity, code, msg string) { out = append(out, Finding{s, code, msg}) }
	iss, _ := md["issuer"].(string)
	switch {
	case iss == "":
		add(Error, "issuer_missing", "issuer is missing")
	case issuer != "" && iss != issuer:
		add(Error, "issuer_mismatch", "issuer is "+iss+" but the document was fetched for "+issuer+" (RFC 8414 section 3.3)")
	}
	te, _ := md["token_endpoint"].(string)
	if u, err := url.Parse(te); te == "" || err != nil || u.Scheme != "https" {
		add(Error, "token_endpoint", "token_endpoint must be an https URL")
	}
	if !contains(md["grant_types_supported"], GrantTypeJWTBearer) {
		add(Error, "grant_type", "grant_types_supported does not list "+GrantTypeJWTBearer+" (draft section 8, MCP extension: MUST)")
	}
	if !contains(md["authorization_grant_profiles_supported"], GrantProfileWAG) {
		add(Warning, "grant_profile", "authorization_grant_profiles_supported does not list "+GrantProfileWAG+" (draft: SHOULD; MCP extension: MUST)")
	}
	if methods, ok := md["token_endpoint_auth_methods_supported"]; ok && !contains(methods, "none") {
		add(Warning, "client_auth", "token_endpoint_auth_methods_supported does not include none; WAG clients send no client authentication")
	}
	if _, ok := md["authorization_endpoint"]; !ok {
		add(Info, "authorization_endpoint", "no authorization_endpoint; RFC 8414 allows that, but some MCP client SDKs reject such metadata")
	}
	return out
}

// LintProtectedResource checks an RFC 9728 document for an MCP server.
func LintProtectedResource(md map[string]any, resource string) []Finding {
	var out []Finding
	add := func(s Severity, code, msg string) { out = append(out, Finding{s, code, msg}) }
	res, _ := md["resource"].(string)
	switch {
	case res == "":
		add(Error, "resource_missing", "resource is missing")
	case resource != "" && strings.TrimSuffix(res, "/") != strings.TrimSuffix(resource, "/"):
		add(Error, "resource_mismatch", "resource is "+res+" but the document was fetched for "+resource)
	}
	as, _ := md["authorization_servers"].([]any)
	if len(as) == 0 {
		add(Error, "authorization_servers", "authorization_servers is empty; clients cannot find the token endpoint")
	} else if len(as) > 1 {
		add(Info, "authorization_servers", "several authorization servers are listed; Anthropic uses the first")
	}
	return out
}

func contains(v any, s string) bool {
	list, _ := v.([]any)
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
