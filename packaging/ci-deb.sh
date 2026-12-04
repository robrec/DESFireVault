#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# CI step of the deb-<distribution>-<arch> jobs: build the Debian packages
# (packaging/build-deb.sh, tests included). For a release tag first check
# that the tag matches Cargo.toml, that its CHANGELOG.md section exists and
# that the SBOM is up to date - as for the RPM (packaging/ci-rpm.sh).
#
#   packaging/ci-deb.sh <run-number> <git-ref> <ref-name>

set -euo pipefail
run="$1" ref="$2" ref_name="$3"

if [[ "$ref" == refs/tags/v* ]]; then
    version=$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
    if [ "v${version}" != "${ref_name}" ]; then
        echo "Tag ${ref_name} does not match version ${version} in Cargo.toml" >&2
        exit 1
    fi
    packaging/changelog.sh "$version" > /dev/null
    scripts/sbom.py --check
fi

packaging/build-deb.sh "$run"
