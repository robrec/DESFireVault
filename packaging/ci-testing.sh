#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# CI step of the testing job (green pushes to main): sign the RPMs of the
# run and upload them to the Gitea RPM registry, group
# "desfirevault-testing" - a dnf repository of its own for trying out what
# is on main before the next release. Releases stay in the group
# "desfirevault" (packaging/ci-release.sh); nothing here touches them.
#
# The repository file desfirevault-testing.repo goes to the generic
# registry next to desfirevault.repo. Test builds carry the version of
# Cargo.toml and the run number (e.g. 1.2.2-1.34.git6e5cdef); the next
# release has a higher version and wins again.
#
# Environment: RPM_SIGNING_KEY, PACKAGE_TOKEN, SERVER_URL, OWNER, and for
# the Gitea test release TOKEN, API, SHA, RUN.
#
#   packaging/ci-testing.sh <artifact-dir>

set -euo pipefail
artifacts="$1"

mkdir -p dist
find "$artifacts" -name '*.rpm' -exec cp {} dist/ \;
compgen -G 'dist/*.rpm' >/dev/null || { echo "no RPM in the artifacts" >&2; exit 1; }
packaging/sign-rpm.sh dist/*.rpm

generic="${SERVER_URL}/api/packages/${OWNER}/generic/desfirevault-repo/1"
cat > dist/desfirevault-testing.repo <<EOT
[gitea-${OWNER}-desfirevault-testing]
name=DESFireVault test builds of main (${OWNER}, Gitea) - not a release
baseurl=${SERVER_URL}/api/packages/${OWNER}/rpm/desfirevault-testing
enabled=1
gpgcheck=1
repo_gpgcheck=1
metadata_expire=1m
gpgkey=${generic}/RPM-GPG-KEY-desfirevault ${SERVER_URL}/api/packages/${OWNER}/rpm/repository.key
EOT

# Same as in ci-release.sh: replace the file only if it changed.
url="${generic}/desfirevault-testing.repo"
if curl -fsS -o current.tmp "$url" 2>/dev/null && cmp -s current.tmp dist/desfirevault-testing.repo; then
    echo "desfirevault-testing.repo is up to date in the generic registry"
else
    curl -sS -o /dev/null -X DELETE --user "${OWNER}:${PACKAGE_TOKEN}" "$url" || true
    echo "Uploading desfirevault-testing.repo to ${url}"
    curl --fail-with-body -sS --user "${OWNER}:${PACKAGE_TOKEN}" --upload-file dist/desfirevault-testing.repo "$url"
fi
rm -f current.tmp

for rpm in dist/*.rpm; do
    echo "Uploading $(basename "$rpm") to the testing repository"
    curl --fail-with-body -sS --user "${OWNER}:${PACKAGE_TOKEN}" \
         --upload-file "$rpm" \
         "${SERVER_URL}/api/packages/${OWNER}/rpm/desfirevault-testing/upload"
done
echo "Test build published: sudo dnf config-manager addrepo --overwrite --from-repofile=${url}"

# Every green run also gets a Gitea release with its RPMs (pre-release,
# tag build-<run>), so each pipeline run has packages to download right
# away. The newest KEEP test builds stay, older ones are removed with
# their tags; real releases (v*) are never touched.
KEEP=5
version=$(rpm -qp --qf '%{VERSION}' "$(ls dist/*.rpm | head -1)")
cp packaging/RPM-GPG-KEY-desfirevault dist/
cp sbom/desfirevault.cdx.json "dist/desfirevault-${version}-build${RUN}.cdx.json"
(cd dist && sha256sum *.rpm *.cdx.json RPM-GPG-KEY-desfirevault > SHA256SUMS)
export GNUPGHOME="$(mktemp -d)"
gpg -q --batch --import <<<"$RPM_SIGNING_KEY"
gpg -q --batch --armor --detach-sign dist/SHA256SUMS
rm -rf "$GNUPGHOME"
unset GNUPGHOME
tag="build-${RUN}"
body=$(cat <<EOT
Test build of \`main\` (${SHA:0:7}, pipeline run ${RUN}) - not a release.
Version ${version}; RPM signed with the package key like a release.

\`\`\`
sudo dnf install ./desfirevault-${version}-*.rpm
\`\`\`
Or as a dnf repository: \`desfirevault-testing.repo\` (see README).
EOT
)
release_id=$(jq -n --arg tag "$tag" --arg sha "$SHA" --arg name "Test build ${version} (run ${RUN})" --arg body "$body" \
               '{tag_name: $tag, target_commitish: $sha, name: $name, body: $body, draft: false, prerelease: true}' \
             | curl -fsS -X POST "${API}/releases" -H "Authorization: token ${TOKEN}" \
                    -H "Content-Type: application/json" -d @- \
             | jq -r .id)
echo "Created test release ${tag} (id ${release_id})"
for file in dist/*.rpm dist/*.cdx.json dist/SHA256SUMS dist/SHA256SUMS.asc dist/RPM-GPG-KEY-desfirevault dist/desfirevault-testing.repo; do
    echo "Attaching $(basename "$file")"
    curl -fsS -o /dev/null -X POST "${API}/releases/${release_id}/assets?name=$(basename "$file")" \
         -H "Authorization: token ${TOKEN}" -F "attachment=@${file}"
done

# Keep only the newest test builds.
curl -fsS "${API}/releases?limit=50" -H "Authorization: token ${TOKEN}" \
  | jq -r '.[] | select(.tag_name | startswith("build-")) | "\(.id) \(.tag_name)"' \
  | sort -t- -k2 -n -r | tail -n +$((KEEP + 1)) \
  | while read -r id old; do
        echo "Removing old test build ${old}"
        curl -fsS -o /dev/null -X DELETE "${API}/releases/${id}" -H "Authorization: token ${TOKEN}" || true
        curl -fsS -o /dev/null -X DELETE "${API}/tags/${old}" -H "Authorization: token ${TOKEN}" || true
    done
