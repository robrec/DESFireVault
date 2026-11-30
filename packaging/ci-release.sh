#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# CI step of the release jobs (tags v* only): collect the signed RPMs of the
# run, write SHA256SUMS and sign it, upload the RPMs to the Gitea RPM
# registry and create the release with all files attached.
#
# Environment: RPM_SIGNING_KEY, PACKAGE_TOKEN, TOKEN (release API), API,
# SERVER_URL, OWNER, SHA, RUN, TAG; REQUIRE_X86=1 if an x86_64 RPM must be
# there too (it is built only on request, see pipeline.yml).
#
#   packaging/ci-release.sh <artifact-dir>

set -euo pipefail
artifacts="$1"

mkdir -p dist
find "$artifacts" -name '*.rpm' -exec cp {} dist/ \;
compgen -G 'dist/*.aarch64.rpm' >/dev/null || { echo "no aarch64 RPM" >&2; exit 1; }
if [ "${REQUIRE_X86:-0}" = 1 ]; then
    compgen -G 'dist/*.x86_64.rpm' >/dev/null || { echo "no x86_64 RPM" >&2; exit 1; }
fi
arches=$(for f in dist/*.rpm; do rpm -qp --qf '%{ARCH}\n' "$f"; done | sort -u | paste -sd, - | sed 's/,/, /g')
version=$(rpm -qp --qf '%{VERSION}' "$(ls dist/*.rpm | head -1)")
# Software bill of materials of this release (checked against Cargo.lock
# in the rpm job, scripts/sbom.py).
cp sbom/desfirevault.cdx.json "dist/desfirevault-${version}.cdx.json"

# Checksums, signed with the package key, and checked against the public key.
cp packaging/RPM-GPG-KEY-desfirevault dist/
(cd dist && sha256sum *.rpm *.cdx.json RPM-GPG-KEY-desfirevault > SHA256SUMS)
export GNUPGHOME="$(mktemp -d)"
gpg -q --batch --import <<<"$RPM_SIGNING_KEY"
gpg -q --batch --armor --detach-sign dist/SHA256SUMS
gpg -q --batch --import packaging/RPM-GPG-KEY-desfirevault
gpg -q --batch --verify dist/SHA256SUMS.asc dist/SHA256SUMS
rm -rf "$GNUPGHOME"
unset GNUPGHOME
ls -l dist

# dnf repository file and our public key, in the generic registry (public
# like the RPM registry, while the git repository may be private). Gitea's
# own .repo names only the registry key, which signs the metadata but not
# the packages: dnf then fails with "Import of the key didn't help, wrong
# key?" (issue #6). Ours names both keys. Before the RPM upload: if this
# fails, nothing is published yet and the job can simply be run again.
generic="${SERVER_URL}/api/packages/${OWNER}/generic/desfirevault-repo/1"
cat > dist/desfirevault.repo <<EOT
[gitea-${OWNER}-desfirevault]
name=DESFireVault (${OWNER}, Gitea)
baseurl=${SERVER_URL}/api/packages/${OWNER}/rpm/desfirevault
enabled=1
gpgcheck=1
repo_gpgcheck=1
# New releases show up within a minute (dnf's default is 48 h); the
# metadata is a few KiB, fetching it on every dnf run costs nothing.
metadata_expire=1m
gpgkey=${generic}/RPM-GPG-KEY-desfirevault ${SERVER_URL}/api/packages/${OWNER}/rpm/repository.key
EOT
publish_generic() {
    local file="$1" url="${generic}/$(basename "$1")"
    if curl -fsS -o current.tmp "$url" 2>/dev/null && cmp -s current.tmp "$file"; then
        echo "$(basename "$file") is up to date in the generic registry"
    else
        curl -sS -o /dev/null -X DELETE --user "${OWNER}:${PACKAGE_TOKEN}" "$url" || true
        echo "Uploading $(basename "$file") to ${url}"
        curl --fail-with-body -sS --user "${OWNER}:${PACKAGE_TOKEN}" --upload-file "$file" "$url"
    fi
    rm -f current.tmp
}
publish_generic dist/RPM-GPG-KEY-desfirevault
publish_generic dist/desfirevault.repo

# Package registry.
for rpm in dist/*.rpm; do
    echo "Uploading $(basename "$rpm")"
    curl --fail-with-body -sS --user "${OWNER}:${PACKAGE_TOKEN}" \
         --upload-file "$rpm" \
         "${SERVER_URL}/api/packages/${OWNER}/rpm/desfirevault/upload"
done

# Release.
# The changes of this version from CHANGELOG.md (without its heading).
changes=$(packaging/changelog.sh --release "$version")
fpr=$(gpg --with-colons --show-keys packaging/RPM-GPG-KEY-desfirevault | awk -F: '/^fpr/{print $10; exit}')
body=$(cat <<EOT
DESFireVault ${version} (${SHA:0:7}, pipeline run ${RUN}).

## Changes
${changes}

## Packages

RPMs for Fedora (${arches}), signed with the key \`DESFireVault package signing\`
(fingerprint \`${fpr}\`, attached as \`RPM-GPG-KEY-desfirevault\`).
\`SHA256SUMS\` is signed with the same key (\`SHA256SUMS.asc\`).
\`desfirevault-${version}.cdx.json\`: software bill of materials (CycloneDX 1.5)
of the Rust crates in the programs and the system packages they need.

Install via dnf from the package registry (the repository file names the
package key and the registry key; \`--overwrite\` replaces an older one):
\`\`\`
sudo dnf config-manager addrepo --overwrite --from-repofile=${generic}/desfirevault.repo
sudo dnf install desfirevault
\`\`\`
EOT
)
release_id=$(jq -n --arg tag "$TAG" --arg sha "$SHA" --arg name "DESFireVault ${version}" --arg body "$body" \
               '{tag_name: $tag, target_commitish: $sha, name: $name, body: $body, draft: false, prerelease: false}' \
             | curl -fsS -X POST "${API}/releases" -H "Authorization: token ${TOKEN}" \
                    -H "Content-Type: application/json" -d @- \
             | jq -r .id)
echo "Created release ${TAG} (id ${release_id})"
for file in dist/*; do
    echo "Attaching $(basename "$file")"
    curl -fsS -o /dev/null -X POST "${API}/releases/${release_id}/assets?name=$(basename "$file")" \
         -H "Authorization: token ${TOKEN}" -F "attachment=@${file}"
done
