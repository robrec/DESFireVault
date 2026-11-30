#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# CI step of the rpm-<arch> jobs: build the RPM (tests run again in %check);
# for a release tag also check that the tag matches the version in
# Cargo.toml and sign the RPM (RPM_SIGNING_KEY in the environment).
#
#   packaging/ci-rpm.sh <run-number> <git-ref> <ref-name>

set -euo pipefail
run="$1" ref="$2" ref_name="$3"

if [[ "$ref" == refs/tags/v* ]]; then
    version=$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
    if [ "v${version}" != "${ref_name}" ]; then
        echo "Tag ${ref_name} does not match version ${version} in Cargo.toml" >&2
        exit 1
    fi
    # No release without its CHANGELOG.md section (fails here, before the build).
    packaging/changelog.sh "$version" > /dev/null
    # ... nor with an SBOM that does not match Cargo.lock and the spec.
    scripts/sbom.py --check
fi

packaging/build-rpm.sh "$run"

if [[ "$ref" == refs/tags/v* ]]; then
    packaging/sign-rpm.sh rpmbuild/RPMS/*/*.rpm
fi
