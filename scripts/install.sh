#!/bin/sh
# Installs wag-gateway, wag and wag-conformance from a wag-gateway release on
# GitHub, after checking each file against the release's SHA256SUMS.
#
#   curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wag-gateway/main/scripts/install.sh | sh
#
# Settings go on the sh side of the pipe:
#   ... | VERSION=v0.3.0 sh                        a given release instead of the latest
#   ... | sudo env BINDIR=/usr/local/bin sh        somewhere other than ~/.local/bin
# Linux and macOS, amd64 and arm64.
set -eu

repo=cB-Sigma/wag-gateway
signer=$repo/.github/workflows/release.yml
commands="wag-gateway wag wag-conformance"

fail() {
	echo "install: $*" >&2
	exit 1
}

get() { # get <url> <file>
	curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"
}

sha256() {
	if command -v sha256sum >/dev/null; then
		sha256sum <"$1" | cut -d' ' -f1
	else
		shasum -a 256 <"$1" | cut -d' ' -f1
	fi
}

# Everything runs from here, so a partly downloaded script does nothing.
main() {
	bindir=${BINDIR:-${HOME:?set HOME or BINDIR}/.local/bin}
	[ "$bindir" = / ] || bindir=${bindir%/}
	case $bindir in
	/*) ;;
	*) fail "BINDIR must be an absolute path (got \"$bindir\")" ;;
	esac
	command -v curl >/dev/null || fail "curl is required"
	command -v sha256sum >/dev/null || command -v shasum >/dev/null ||
		fail "sha256sum or shasum is required to check the downloads"

	version=${VERSION:-}
	if [ -z "$version" ]; then
		# /releases/latest redirects to /releases/tag/<version>.
		version=$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' \
			"https://github.com/$repo/releases/latest") ||
			fail "can't find the latest release; set VERSION, e.g. VERSION=v0.3.0"
		version=${version##*/}
	fi
	case $version in
	v*[!0-9A-Za-z.-]*) fail "invalid version \"$version\"" ;;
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

	tmp=$(mktemp -d)
	stage=
	trap 'rm -rf "$tmp" ${stage:+"$stage"}' EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM
	base=https://github.com/$repo/releases/download/$version

	echo "Installing wag-gateway $version ($os/$arch) to $bindir"
	get "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "can't download $base/SHA256SUMS"
	for cmd in $commands; do
		f=${cmd}_${version}_${os}_${arch}
		get "$base/$f" "$tmp/$f" || fail "can't download $base/$f"
		want=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")
		[ -n "$want" ] || fail "$f is not listed in SHA256SUMS"
		[ "$(sha256 "$tmp/$f")" = "$want" ] || fail "checksum mismatch for $f"
	done

	mkdir -p "$bindir" 2>/dev/null && [ -w "$bindir" ] ||
		fail "can't write to $bindir; set BINDIR, or: curl ... | sudo env BINDIR=$bindir sh"
	# Copy into a new private directory beside the destination first, then
	# rename: each command is replaced in one step, and only once all three
	# have been copied.
	for cmd in $commands; do
		[ ! -d "$bindir/$cmd" ] || fail "$bindir/$cmd is a directory"
	done
	stage=$(mktemp -d "$bindir/.wag-install.XXXXXX") || fail "can't write to $bindir"
	for cmd in $commands; do
		if ! cp "$tmp/${cmd}_${version}_${os}_${arch}" "$stage/$cmd" || ! chmod 0755 "$stage/$cmd"; then
			fail "can't copy to $bindir"
		fi
	done
	for cmd in $commands; do
		mv -f "$stage/$cmd" "$bindir/$cmd"
		echo "  $bindir/$cmd"
	done

	case ":$PATH:" in
	*":$bindir:"*) ;;
	*) echo "Add $bindir to your PATH, e.g. export PATH=\"$bindir:\$PATH\"" ;;
	esac
	echo "To check that this repository's release workflow built them:"
	echo "  for c in $commands; do gh attestation verify \"$bindir/\$c\" --repo $repo --signer-workflow $signer; done"
}

main "$@"
