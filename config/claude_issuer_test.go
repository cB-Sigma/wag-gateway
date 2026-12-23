package config

import "testing"

func TestIsClaudeIssuer(t *testing.T) {
	for iss, want := range map[string]bool{
		"https://identity.anthropic.com/issuers/q8Zr2kT":    true,
		"https://identity.anthropic.com/issuers/q8Zr2kT/":   false,
		"https://identity.anthropic.com/issuers/":           false,
		"https://identity.anthropic.com/issuers/a/b":        false,
		"https://identity.anthropic.com/agents":             false,
		"https://identity.anthropic.com.evil.com/issuers/x": false,
		"https://IDENTITY.anthropic.com/issuers/x":          false,
		"https://identity.anthropic.com:443/issuers/x":      false,
		"https://identity.anthropic.com/issuers/x?y=1":      false,
		"https://u@identity.anthropic.com/issuers/x":        false,
		"https://identity.anthropic.com/issuers/%71":        false,
		"http://identity.anthropic.com/issuers/x":           false,
		"https://acme.okta.com/oauth2/default":              false,
		"http://127.0.0.1:8080/issuers/x":                   false, // only with insecure_dev
	} {
		if got := isClaudeIssuer(iss, false); got != want {
			t.Errorf("%s: %v, want %v", iss, got, want)
		}
	}
	if !isClaudeIssuer("http://127.0.0.1:8080/issuers/x", true) || !isClaudeIssuer("http://[::1]:8080/issuers/x", true) ||
		!isClaudeIssuer("http://localhost:8080/issuers/x", true) || isClaudeIssuer("http://10.0.0.1/issuers/x", true) ||
		isClaudeIssuer("http://127.0.0.2/issuers/x", true) || isClaudeIssuer("https://127.0.0.1/issuers/x", true) {
		t.Error("insecure_dev stand-in")
	}
}
