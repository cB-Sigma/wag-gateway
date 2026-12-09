#!/bin/sh
# Installs wag-gateway, wag and wag-conformance from a wag-gateway release on
# GitHub, after checking each file against the release's SHA256SUMS.
#
#   curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wag-gateway/main/scripts/install.sh | sh
#
# VERSION=v0.3.0 installs that release instead of the latest; BINDIR (default
# ~/.local/bin) is where the commands go. Linux and macOS, amd64 and arm64.
set -eu

repo=cB-Sigma/wag-gateway
bindir=${BINDIR:-$HOME/.local/bin}
version=${VERSION:-}

fail() { echo "install: $*" >&2; exit 1; }
command -v curl >/dev/null || fail "curl is required"

if [ -z "$version" ]; then
	# /releases/latest redirects to /releases/tag/<version>.
	version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")
	version=${version##*/}
fi
case $version in
v[0-9]*.[0-9]*.[0-9]*) ;;
*) fail "can't tell which version to install (got \"$version\"); set VERSION, e.g. VERSION=v0.3.0" ;;
esac

case $(uname -s) in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) fail "no release binaries for $(uname -s); see https://cb-sigma.github.io/wag-gateway/install/" ;;
esac
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) fail "no release binaries for $(uname -m)" ;;
esac

if command -v sha256sum >/dev/null; then
	sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null; then
	sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
	fail "sha256sum or shasum is required to check the downloads"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base=https://github.com/$repo/releases/download/$version

echo "Installing wag-gateway $version ($os/$arch) to $bindir"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || fail "can't download $base/SHA256SUMS"
for cmd in wag-gateway wag wag-conformance; do
	f=${cmd}_${version}_${os}_${arch}
	curl -fsSL -o "$tmp/$f" "$base/$f" || fail "can't download $base/$f"
	want=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
	[ -n "$want" ] || fail "$f is not listed in SHA256SUMS"
	[ "$(sha256 "$tmp/$f")" = "$want" ] || fail "checksum mismatch for $f"
done

mkdir -p "$bindir"
for cmd in wag-gateway wag wag-conformance; do
	f=${cmd}_${version}_${os}_${arch}
	chmod 0755 "$tmp/$f"
	mv -f "$tmp/$f" "$bindir/$cmd"
	echo "  $bindir/$cmd"
done

case ":$PATH:" in
*":$bindir:"*) ;;
*) echo "Add $bindir to your PATH, e.g. export PATH=\"$bindir:\$PATH\"" ;;
esac
echo "To check that GitHub Actions built them from $repo: gh attestation verify $bindir/wag-gateway --repo $repo"
