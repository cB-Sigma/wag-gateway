package config

import (
	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/backend/aws"
)

func init() {
	RegisterBackend("aws", func(name string, node *yaml.Node, d *Deps) (backend.Backend, error) {
		var c aws.Config
		if err := DecodeNode(node, &c); err != nil {
			return nil, err
		}
		c.AllowHTTP = d.InsecureDev // local STS emulators only
		return aws.New(name, c, d.Issuer, d.Keys)
	})
}
