package config

import (
	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/backend/upstream"
)

func init() {
	// keycloak and hydra are aliases with the same configuration.
	for _, typ := range []string{"upstream", "keycloak", "hydra"} {
		RegisterBackend(typ, func(name string, node *yaml.Node, d *Deps) (backend.Backend, error) {
			var c upstream.Config
			if err := DecodeNode(node, &c); err != nil {
				return nil, err
			}
			return upstream.New(name, c, d.Issuer, d.Keys, d.InsecureDev)
		})
	}
}
