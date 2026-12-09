#!/usr/bin/env bash
# Prints the CHANGELOG.md section for a version: the lines after its
# "## <version>" heading, up to the next "## " heading. Fails if there is
# no such section or it is empty, so a release can't go out without notes.
set -euo pipefail
version=${1:?usage: release-notes.sh <version> [changelog]}
file=${2:-CHANGELOG.md}
[ -f "$file" ] || { echo "release-notes: $file not found" >&2; exit 1; }
notes=$(awk -v h="## $version" '
  $0 == h || index($0, h " ") == 1 { on = 1; found = 1; next }
  on && /^## / { exit }
  on { print }
  END { if (!found) exit 2 }
' "$file") || { echo "release-notes: no \"## $version\" section in $file" >&2; exit 1; }
# Trim leading and trailing blank lines.
notes=$(printf '%s\n' "$notes" | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}')
[ -n "${notes//[[:space:]]/}" ] || { echo "release-notes: the $version section in $file is empty" >&2; exit 1; }
printf '%s\n' "$notes"
