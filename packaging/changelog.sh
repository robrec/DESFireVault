#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Print the CHANGELOG.md section of a version - or, with a previous
# version, every section from VERSION down to (not including) PREVIOUS.
# Fails if VERSION has no section: no release without a changelog.
#
#   packaging/changelog.sh 1.1.2
#   packaging/changelog.sh 1.2.0 1.1.0        # what is new since 1.1.0
#   CHANGELOG=path/to/CHANGELOG.md packaging/changelog.sh 1.1.2
#   packaging/changelog.sh --release 1.2.0 1.1.0   # text for a release page
#
# --release: for one version only its entries ("### New", ...), for several
# each version as "### <version>" with its entries one level deeper.

set -euo pipefail
release=0
if [ "${1:-}" = "--release" ]; then
    release=1
    shift
fi
version="${1:?version}"
previous="${2:-}"
file="${CHANGELOG:-$(dirname "$0")/../CHANGELOG.md}"

out=$(awk -v v="$version" -v prev="$previous" '
    /^## / {
        ver = $2
        if (on && (prev == "" || ver == prev)) exit
        if (ver == v) on = 1
    }
    on { print }' "$file")
# Only a heading, no entries: as good as missing.
if [ -z "$(printf '%s\n' "$out" | grep -v '^## ' | tr -d '[:space:]')" ]; then
    echo "CHANGELOG.md has no entries for ${version}: add a section \"## ${version} – <date>\"" >&2
    exit 1
fi
if [ "$release" = 0 ]; then
    printf '%s\n' "$out"
elif [ "$(printf '%s\n' "$out" | grep -c '^## ')" -le 1 ]; then
    printf '%s\n' "$out" | sed '1{/^## /d}' | sed '/./,$!d'
else
    printf '%s\n' "$out" | sed -e 's/^### /#### /' -e 's/^## /### /'
fi
