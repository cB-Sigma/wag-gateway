package config

import (
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/cB-Sigma/wag-gateway/backend"
	"github.com/cB-Sigma/wag-gateway/backend/vault"
)

func init() {
	// "openbao" is an alias: OpenBao speaks the Vault API.
	for _, typ := range []string{"vault", "openbao"} {
		RegisterBackend(typ, func(name string, node *yaml.Node, d *Deps) (backend.Backend, error) {
			var c vault.Config
			if err := DecodeNode(node, &c); err != nil {
				return nil, err
			}
			b, err := vault.New(name, c, d.Issuer, d.Keys, d.InsecureDev)
			if err != nil {
				return nil, err
			}
			if b.Mode() == vault.ModeSSH {
				if _, dup := d.SSHSigners[name]; dup {
					return nil, fmt.Errorf("duplicate ssh backend %q", name)
				}
				d.SSHSigners[name] = b
			}
			return b, nil
		})
	}
}
