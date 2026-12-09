package config

import (
	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/backend/gcp"
)

func init() {
	RegisterBackend("gcp", func(name string, node *yaml.Node, d *Deps) (backend.Backend, error) {
		var c gcp.Config
		if err := DecodeNode(node, &c); err != nil {
			return nil, err
		}
		c.AllowHTTP = d.InsecureDev // local fakes only
		return gcp.New(name, c, d.Issuer, d.Keys)
	})
}
