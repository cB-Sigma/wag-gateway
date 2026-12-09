# Install

wag-gateway ships three commands:

- `wag-gateway`: the gateway itself.
- `wag`: a command-line tool that mints test grants, decodes and verifies grants, and redeems them.
- `wag-conformance`: the conformance suite.

Each [release](https://github.com/cB-Sigma/wag-gateway/releases/latest) publishes all three as binaries for Linux, macOS
and Windows (amd64 and arm64), along with a container image. Every file has build provenance, so you can check that
GitHub Actions built it from this repository.

The commands below always fetch the latest release. To pin a version, use a tag from the
[releases page](https://github.com/cB-Sigma/wag-gateway/releases) as shown in each section.

## Install script (Linux and macOS)

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wag-gateway/main/scripts/install.sh | sh
```

It downloads the three commands for your system from the latest release and checks each one against the release's
`SHA256SUMS`; if any check fails, it installs nothing. It then puts them in `~/.local/bin`. Settings go after the
pipe, on the `sh` side:

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wag-gateway/main/scripts/install.sh | VERSION=v0.3.0 sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wag-gateway/main/scripts/install.sh | sudo env BINDIR=/usr/local/bin sh
```

The [script](https://github.com/cB-Sigma/wag-gateway/blob/main/scripts/install.sh) is short; read it first if you
prefer.

## Release binaries by hand

=== "Linux and macOS"

    Set `OS` to `linux` or `darwin`, and `ARCH` to `amd64` or `arm64`. To pin a release, set `V=v0.3.0` instead of
    the first line.

    ```sh
    V=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/cB-Sigma/wag-gateway/releases/latest); V=${V##*/}
    OS=linux ARCH=amd64
    base=https://github.com/cB-Sigma/wag-gateway/releases/download/$V
    curl -fsSLO "$base/SHA256SUMS"
    for c in wag-gateway wag wag-conformance; do curl -fsSLO "$base/${c}_${V}_${OS}_${ARCH}"; done
    grep "_${V}_${OS}_${ARCH}\$" SHA256SUMS > sums && [ "$(wc -l < sums)" -eq 3 ] &&
      { sha256sum -c sums 2>/dev/null || shasum -a 256 -c sums; } &&
      mkdir -p ~/.local/bin &&
      install -m 0755 "wag-gateway_${V}_${OS}_${ARCH}" ~/.local/bin/wag-gateway &&
      install -m 0755 "wag_${V}_${OS}_${ARCH}" ~/.local/bin/wag &&
      install -m 0755 "wag-conformance_${V}_${OS}_${ARCH}" ~/.local/bin/wag-conformance
    ```

    Unless all three files downloaded and match their checksums, nothing is installed. Make sure `~/.local/bin` is
    on your `PATH`, for example `export PATH="$HOME/.local/bin:$PATH"`.

=== "Windows (PowerShell)"

    ```powershell
    $ProgressPreference = 'SilentlyContinue'   # much faster downloads in Windows PowerShell 5.1
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    $V = (Invoke-RestMethod https://api.github.com/repos/cB-Sigma/wag-gateway/releases/latest).tag_name   # or $V = 'v0.3.0'
    $Arch = 'amd64'              # or arm64
    $base = "https://github.com/cB-Sigma/wag-gateway/releases/download/$V"
    Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS" -OutFile SHA256SUMS
    & {  # one statement: a failed check stops it before anything is renamed
      $cmds = 'wag-gateway','wag','wag-conformance'
      foreach ($c in $cmds) {
        $f = "${c}_${V}_windows_${Arch}.exe"
        Invoke-WebRequest -UseBasicParsing "$base/$f" -OutFile $f
        $want = (Select-String -Path SHA256SUMS -Pattern " \*?$([regex]::Escape($f))$").Line.Split(' ')[0]
        if ((Get-FileHash $f -Algorithm SHA256).Hash -ne $want) { throw "checksum mismatch for $f" }
      }
      foreach ($c in $cmds) { Move-Item -Force "${c}_${V}_windows_${Arch}.exe" "$c.exe" }
    }
    ```

    This leaves `wag-gateway.exe`, `wag.exe` and `wag-conformance.exe` in the current folder. Move them to a folder on
    your `PATH`.

The checksums catch a damaged download. To check that a binary is really this project's, use its build provenance
(signed by GitHub, which needs the [GitHub CLI](https://cli.github.com/)):

```sh
gh attestation verify wag-gateway_${V}_${OS}_${ARCH} --repo cB-Sigma/wag-gateway \
  --signer-workflow cB-Sigma/wag-gateway/.github/workflows/release.yml
```

`--signer-workflow` requires that the release workflow itself built the file, not just any workflow in the
repository. The same command works on an installed command, for example `~/.local/bin/wag-gateway`.

## Container

The image is `ghcr.io/cb-sigma/wag-gateway`, tagged with each version and `latest`, for linux/amd64 and linux/arm64. It
is distroless, runs as a non-root user (uid 65532), and by default runs
`wag-gateway serve -config /etc/wag-gateway/config.yaml`.

```sh
docker run --rm -p 8080:8080 -e WAG_LISTEN=:8080 \
  -v "$PWD/gateway.yaml:/etc/wag-gateway/config.yaml:ro" \
  -v "$PWD/signing.pem:/etc/wag-gateway/signing.pem:ro" \
  ghcr.io/cb-sigma/wag-gateway:latest
```

With Docker Compose:

```yaml
# fragment: a Docker Compose file, not a gateway configuration
services:
  wag-gateway:
    image: ghcr.io/cb-sigma/wag-gateway:latest    # pin a version, or a digest, in production
    ports: ["8080:8080"]
    environment:
      WAG_LISTEN: ":8080"
    volumes:
      - ./gateway.yaml:/etc/wag-gateway/config.yaml:ro
      - ./signing.pem:/etc/wag-gateway/signing.pem:ro
    read_only: true
    restart: unless-stopped
```

In the configuration, give file paths as the container sees them, for example
`key_file: /etc/wag-gateway/signing.pem`. The files must be readable by uid 65532, and must exist before the
container starts: otherwise Docker creates a directory in their place and the gateway reports `is a directory`. Inside a container the gateway must
listen on all interfaces: `listen: ":8080"`, or `WAG_LISTEN=:8080`, which overrides `listen`.

The other two commands are in the image too:

```sh
docker run --rm --entrypoint wag ghcr.io/cb-sigma/wag-gateway:latest version
```

Check the image's provenance with
`gh attestation verify oci://ghcr.io/cb-sigma/wag-gateway:latest --repo cB-Sigma/wag-gateway --signer-workflow cB-Sigma/wag-gateway/.github/workflows/release.yml`.
[Running in production](guides/production.md) covers TLS, several instances and key rotation.

## Go

With Go 1.26 or later:

```sh
go install github.com/cB-Sigma/wag-gateway/cmd/...@latest
```

This installs `wag-gateway`, `wag` and `wag-conformance` into `$(go env GOPATH)/bin`. For a single command, use for example
`go install github.com/cB-Sigma/wag-gateway/cmd/wag@latest`. The [Go validator](library.md) is the module
`github.com/cB-Sigma/wag-gateway`.

## Build from source

See [CONTRIBUTING.md](https://github.com/cB-Sigma/wag-gateway/blob/main/CONTRIBUTING.md).

## Check the install

```sh
wag-gateway version
wag version
```

Then follow the [quick start](quickstart.md).
