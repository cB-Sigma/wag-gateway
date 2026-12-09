package wag

import (
	"errors"
	"maps"
	"net/url"
	"slices"
)

// Grant profile names for GrantMetadata.
const (
	GrantWAG   = "wag"
	GrantIDJAG = "idjag"
)

// GrantProfileWAG is the WAG grant profile identifier.
const GrantProfileWAG = "urn:ietf:params:oauth:grant-profile:wag"

// GrantTypeJWTBearer is the RFC 7523 grant type both profiles use.
const GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// GrantMetadata adds what the grant profiles need to RFC 8414 metadata
// (base, which is copied, not changed): issuer, token_endpoint, the
// jwt-bearer grant type and authorization_grant_profiles_supported. A WAG
// is presented without client authentication, so the WAG profile adds
// "none" to token_endpoint_auth_methods_supported; ID-JAG clients
// authenticate with the methods base lists. cimd adds
// client_id_metadata_document_supported. Trusted issuers are never listed.
//
// Pass every grant type and authentication method the server supports in
// base: members it lacks are written as if jwt-bearer (and, for WAG, "none")
// were the only ones, replacing RFC 8414's implicit defaults.
func GrantMetadata(base map[string]any, issuer, tokenEndpoint string, profiles []string, cimd bool) (map[string]any, error) {
	if len(profiles) == 0 {
		return nil, errors.New("invalid_argument: no grant profile")
	}
	for _, u := range []string{issuer, tokenEndpoint} {
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.Fragment != "" {
			return nil, errors.New("invalid_argument: issuer and token_endpoint must be absolute URLs")
		}
	}
	m := maps.Clone(base)
	if m == nil {
		m = map[string]any{}
	}
	m["issuer"], m["token_endpoint"] = issuer, tokenEndpoint
	grants := stringList(m["grant_types_supported"])
	if !slices.Contains(grants, GrantTypeJWTBearer) {
		grants = append(grants, GrantTypeJWTBearer)
	}
	m["grant_types_supported"] = grants
	var uris []string
	for _, p := range profiles {
		var uri string
		switch p {
		case GrantWAG:
			uri = GrantProfileWAG
			auth := stringList(m["token_endpoint_auth_methods_supported"])
			if !slices.Contains(auth, "none") {
				auth = append(auth, "none")
			}
			m["token_endpoint_auth_methods_supported"] = auth
		case GrantIDJAG:
			uri = GrantProfileIDJAG
		default:
			return nil, errors.New("invalid_argument: unknown grant profile " + p)
		}
		if !slices.Contains(uris, uri) {
			uris = append(uris, uri)
		}
	}
	m["authorization_grant_profiles_supported"] = uris
	if cimd {
		m["client_id_metadata_document_supported"] = true
	}
	return m, nil
}

func stringList(v any) []string {
	switch l := v.(type) {
	case []string:
		return slices.Clone(l)
	case []any:
		out := make([]string, 0, len(l))
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
