package config

import (
	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/backend/entra"
)

func init() {
	RegisterBackend("entra", func(name string, node *yaml.Node, d *Deps) (backend.Backend, error) {
		var c entra.Config
		if err := DecodeNode(node, &c); err != nil {
			return nil, err
		}
		return entra.New(name, c, d.Issuer, d.Keys)
	})
}
