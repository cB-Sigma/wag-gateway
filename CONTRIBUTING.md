# Contributing

Thank you for helping. Report security issues as described in [SECURITY.md](SECURITY.md), not in public issues.

## Build from source

You need Go 1.26 or later (`go.mod` has the exact version), and `git`.

```sh
git clone https://github.com/cB-Sigma/wag-gateway
cd wag-gateway
make build                       # bin/wag-gateway, bin/wag, bin/wag-conformance
export PATH="$PWD/bin:$PATH"
```

The container image, built from your checkout:

```sh
docker build -t wag-gateway:dev --build-arg VERSION=dev .
```

To just use wag-gateway, [install a release](https://cb-sigma.github.io/wag-gateway/install/) instead.

## Checks

The pull-request CI runs these, and they should pass locally before you open a pull request:

```sh
make test                        # go test -race ./...; includes the documentation checks in internal/docscheck
make lint                        # golangci-lint
make vuln                        # govulncheck
scripts/quickstart-test.sh       # the quick start, step by step, with the commands in bin/
```

- **Documentation.** `pip install -r docs/requirements.txt`, then `mkdocs serve`. CI builds it with `mkdocs build --strict`.
  The configuration reference (`docs/reference/configuration.md`) must list every configuration field. Every complete
  YAML configuration in the docs must pass `wag-gateway check`. Start a partial snippet with `# fragment`.
- **Integration examples.** `examples/test-all.sh` runs each Docker Compose stack in `examples/`, with Docker.

## Pull requests

- Keep each pull request to one change, with tests, and update the docs in the same pull request.
- Changes to token validation, client authentication, policy or a backend need a test for each refusal, not only the
  successful path.
- Add a line for user-visible changes under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md).

## Releases

A maintainer runs the `release` workflow with a version, e.g. `v0.4.0`. Before that, rename `## Unreleased` in
`CHANGELOG.md` to that version. The workflow refuses a version without a `CHANGELOG.md` section. It tests, tags,
builds the binaries and the image, and attests their provenance. It then publishes the release with that section
above GitHub's generated notes.
