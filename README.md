# demo-media

Demo videos for the wag-gateway docs, kept off `main` so the source tree stays small. The docs workflow copies
`video/` into the published site at `/media/video/`.

| File | Demo |
| --- | --- |
| `vault-ssh.*` | A grant becomes a Vault token, then an SSH certificate and a real login (examples/vault, examples/ssh-certs) |
| `mcp-keycloak.*` | A gateway-signed token into an MCP server, then a Keycloak token for the linked user (examples/mcp-server, examples/keycloak) |
| `refusals.*` | Replayed, expired, forged, tampered, misaddressed and out-of-policy grants refused (examples/mcp-server) |

Each has an `.mp4` (H.264/AAC, 1080p), a WebVTT caption track and a poster frame. The terminal output is captured
from real runs of the commands against the example stacks, then replayed in a terminal view. The narration is
synthesised (Kokoro, voice af_heart). The grants come from wag-gateway's mock issuer, in the format Anthropic
documents for Claude Managed Agents, not from Anthropic.

The first commit on this branch accidentally holds a copy of the source tree; the current tree has only the media.
