#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the DESFireVault RPM from the current git checkout.
# Usage: packaging/build-rpm.sh [build-number]
# Result: rpmbuild/RPMS/<arch>/desfirevault-*.rpm
#
# All Rust dependencies are vendored into a second source tarball, so the
# RPM itself builds offline and reproducibly from Cargo.lock.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

version=$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
build=${1:-0}
commit=$(git rev-parse --short HEAD)
topdir="$PWD/rpmbuild"

defines=(
    --define "_topdir $topdir"
    --define "pkg_version $version"
    --define "pkg_build $build"
    --define "pkg_commit $commit"
)

echo "Building desfirevault $version (build $build, commit $commit)"

mkdir -p "$topdir/SOURCES"
git archive --prefix="desfirevault-$version/" -o "$topdir/SOURCES/desfirevault-$version.tar.gz" HEAD

# Vendored crates (needs network once, here; the RPM build does not)
vendor="$(mktemp -d)"
trap 'rm -rf "$vendor"' EXIT
cargo vendor --locked --versioned-dirs "$vendor/vendor" > /dev/null
tar -C "$vendor" -czf "$topdir/SOURCES/desfirevault-$version-vendor.tar.gz" vendor

if command -v dnf >/dev/null && [ "$(id -u)" = 0 ]; then
    dnf -y -q builddep "${defines[@]}" packaging/desfirevault.spec
fi
rpmbuild -bb "${defines[@]}" packaging/desfirevault.spec

find "$topdir/RPMS" -name '*.rpm' -print
