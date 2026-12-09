#!/usr/bin/with-contenv sh
# Fetches Vault's SSH CA public key; sshd_config.d/vault-ca.conf makes sshd
# trust certificates it signs.
until wget -qO /config/vault-ca.pub http://vault:8200/v1/ssh/public_key && [ -s /config/vault-ca.pub ]; do sleep 1; done
chmod 644 /config/vault-ca.pub
