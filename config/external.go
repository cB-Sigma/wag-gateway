package config

import (
	"fmt"

	"github.com/cB-Sigma/wag-gateway/extpolicy"
)

// externalFor is the external policy a policy uses: its own setting, else
// the top-level default; "none" means none.
func externalFor(f *File, pc Policy) string {
	name := pc.ExternalPolicy
	if name == "" {
		name = f.ExternalPolicy
	}
	if name == "none" {
		return ""
	}
	return name
}

func buildExternalPolicies(f *File) (map[string]*extpolicy.Client, error) {
	out := map[string]*extpolicy.Client{}
	for _, ec := range f.ExternalPolicies {
		if !validName(ec.Name) || ec.Name == "none" || out[ec.Name] != nil {
			return nil, fmt.Errorf("config: external policy name %q: unique, letters, digits, '.', '_' or '-', and not none", ec.Name)
		}
		token := ""
		if ec.BearerTokenFile != "" {
			t, err := readSecretFile(ec.BearerTokenFile)
			if err != nil || t == "" {
				return nil, fmt.Errorf("config: external policy %q: bearer_token_file must be readable and not empty", ec.Name)
			}
			token = t
		}
		c, err := extpolicy.New(extpolicy.Options{
			Name: ec.Name, Kind: ec.Type, URL: ec.URL, Timeout: ec.Timeout, BearerToken: token,
			CAFile: ec.CAFile, CertFile: ec.CertFile, KeyFile: ec.KeyFile, CacheTTL: ec.CacheTTL, MaxConcurrent: ec.MaxConcurrent, AllowHTTP: f.InsecureDev,
		})
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		out[ec.Name] = c
	}
	check := func(where, name string) error {
		if name != "" && name != "none" && out[name] == nil {
			return fmt.Errorf("config: %s: external_policy %q is not in external_policies", where, name)
		}
		return nil
	}
	if err := check("top level", f.ExternalPolicy); err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, pc := range f.Policies {
		if err := check("policy "+pc.Name, pc.ExternalPolicy); err != nil {
			return nil, err
		}
		used[externalFor(f, pc)] = true
	}
	// A PDP no policy uses is most likely a forgotten external_policy: refuse
	// to start rather than run without it.
	for _, ec := range f.ExternalPolicies {
		if !used[ec.Name] {
			return nil, fmt.Errorf("config: external policy %q is not used by any policy (none names it, or all set external_policy: none); use it or remove it", ec.Name)
		}
	}
	return out, nil
}
