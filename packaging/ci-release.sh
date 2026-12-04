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
find "$artifacts" \( -name '*.rpm' -o -name '*.deb' \) -exec cp {} dist/ \;
compgen -G 'dist/*.aarch64.rpm' >/dev/null || { echo "no aarch64 RPM" >&2; exit 1; }
if [ "${REQUIRE_X86:-0}" = 1 ]; then
    compgen -G 'dist/*.x86_64.rpm' >/dev/null || { echo "no x86_64 RPM" >&2; exit 1; }
fi
# AlmaLinux / RHEL 10 build (#32): a Fedora RPM is tied to Fedora's Qt.
compgen -G 'dist/*.el10.*.rpm' >/dev/null || { echo "no EL10 RPM" >&2; exit 1; }
# Debian packages (#31): CLI and KDE app for every system of the family.
# The suffix of the version names the system and its suite in the
# package registry.
deb_suite() {
    case "$1" in
        *~kali_*) echo kali-rolling ;;
        *~deb13_*) echo trixie ;;
        *~ubuntu26.04_*) echo resolute ;;
        *~ubuntu26.10_*) echo stonking ;;
        *) return 1 ;;
    esac
}
for sys in kali deb13 ubuntu26.04 ubuntu26.10; do
    compgen -G "dist/desfirevault_*~${sys}_*.deb" >/dev/null || { echo "no .deb (CLI) for ${sys}" >&2; exit 1; }
    compgen -G "dist/desfirevault-gui_*~${sys}_*.deb" >/dev/null || { echo "no .deb (KDE app) for ${sys}" >&2; exit 1; }
done
deb_arches=$(for f in dist/*.deb; do dpkg-deb -f "$f" Architecture 2>/dev/null || ar p "$f" control.tar.xz | tar -xJO ./control | sed -n 's/^Architecture: //p'; done | sort -u | paste -sd, - | sed 's/,/, /g')
arches_of() { for f in "$@"; do rpm -qp --qf '%{ARCH}\n' "$f"; done | sort -u | paste -sd, - | sed 's/,/, /g'; }
arches_fedora=$(arches_of $(ls dist/*.rpm | grep -v '\.el10\.'))
arches_el10=$(arches_of dist/*.el10.*.rpm)
version=$(rpm -qp --qf '%{VERSION}' "$(ls dist/*.rpm | head -1)")
# Software bill of materials of this release (checked against Cargo.lock
# in the rpm job, scripts/sbom.py).
cp sbom/desfirevault.cdx.json "dist/desfirevault-${version}.cdx.json"

# Checksums, signed with the package key, and checked against the public key.
cp packaging/RPM-GPG-KEY-desfirevault dist/
(cd dist && sha256sum *.rpm *.deb *.cdx.json RPM-GPG-KEY-desfirevault > SHA256SUMS)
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
# The same for AlmaLinux / RHEL 10, from its own group: Fedora's packages
# never reach an EL10 system and the other way round. priority=10 (dnf's
# default is 99): if the Fedora repository was added on an EL10 machine
# too, dnf ignores its packages. Otherwise it would pick the Fedora RPM,
# because ".fc45" sorts as newer than ".el10", and fail on the missing Qt
# private API (#33).
sed -e 's/^\[gitea-\(.*\)-desfirevault\]/[gitea-\1-desfirevault-el10]/' \
    -e 's#^name=DESFireVault (\(.*\))#name=DESFireVault for EL10 (\1)#' \
    -e 's#/rpm/desfirevault$#/rpm/desfirevault-el10#' \
    -e 's#^metadata_expire=.*#&\npriority=10#' \
    dist/desfirevault.repo > dist/desfirevault-el10.repo
grep -q '/rpm/desfirevault-el10$' dist/desfirevault-el10.repo || { echo "EL10 repo file wrong" >&2; exit 1; }
grep -q '^priority=10$' dist/desfirevault-el10.repo || { echo "EL10 repo file without priority" >&2; exit 1; }
publish_generic dist/RPM-GPG-KEY-desfirevault
publish_generic dist/desfirevault.repo
publish_generic dist/desfirevault-el10.repo

# Package registry.
for rpm in dist/*.rpm; do
    group=desfirevault
    case "$rpm" in *.el10.*) group=desfirevault-el10 ;; esac
    echo "Uploading $(basename "$rpm") to ${group}"
    curl --fail-with-body -sS --user "${OWNER}:${PACKAGE_TOKEN}" \
         --upload-file "$rpm" \
         "${SERVER_URL}/api/packages/${OWNER}/rpm/${group}/upload"
done
# Debian registry: one suite per system, component main (Gitea signs the
# repository index with its registry key).
for deb in dist/*.deb; do
    suite=$(deb_suite "$(basename "$deb")") || { echo "$(basename "$deb"): unknown system" >&2; exit 1; }
    echo "Uploading $(basename "$deb") to debian ${suite}/main"
    curl --fail-with-body -sS --user "${OWNER}:${PACKAGE_TOKEN}" \
         --upload-file "$deb" \
         "${SERVER_URL}/api/packages/${OWNER}/debian/pool/${suite}/main/upload"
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

RPMs for Fedora (\`.fc*\`: ${arches_fedora}) and AlmaLinux / RHEL 10
(\`.el10\`: ${arches_el10}), Debian packages (${deb_arches}) for Kali
Linux (\`~kali\`), Debian 13 (\`~deb13\`), Ubuntu 26.04 LTS
(\`~ubuntu26.04\`) and Ubuntu 26.10 (\`~ubuntu26.10\`): \`desfirevault\` =
command line only, \`desfirevault-gui\` = KDE app,
signed with the key \`DESFireVault package signing\`
(fingerprint \`${fpr}\`, attached as \`RPM-GPG-KEY-desfirevault\`).
\`SHA256SUMS\` is signed with the same key (\`SHA256SUMS.asc\`).
\`desfirevault-${version}.cdx.json\`: software bill of materials (CycloneDX 1.5)
of the Rust crates in the programs and the system packages they need.

Install via dnf from the package registry (the repository file names the
package key and the registry key).

Fedora (dnf5; \`--overwrite\` replaces an older repository file):
\`\`\`
sudo dnf config-manager addrepo --overwrite --from-repofile=${generic}/desfirevault.repo
sudo dnf install desfirevault
\`\`\`

Kali Linux, Debian 13, Ubuntu 26.04 / 26.10 (apt; the registry signs the
index with its own key). Copy the lines as they are: the suite is the
system's code name from /etc/os-release (kali-rolling, trixie, resolute,
stonking), the second line fills it in:
\`\`\`
sudo curl -fsSL ${SERVER_URL}/api/packages/${OWNER}/debian/repository.key -o /etc/apt/keyrings/desfirevault.asc
echo "deb [signed-by=/etc/apt/keyrings/desfirevault.asc] ${SERVER_URL}/api/packages/${OWNER}/debian \$(. /etc/os-release && echo "\$VERSION_CODENAME") main" | sudo tee /etc/apt/sources.list.d/desfirevault.list
sudo apt update
sudo apt install desfirevault-gui    # or only: desfirevault (command line)
\`\`\`

AlmaLinux / RHEL 10 (dnf4; KDE comes from EPEL; running \`--add-repo\`
again replaces an older repository file):
\`\`\`
sudo dnf install epel-release
sudo dnf config-manager --set-enabled crb
sudo dnf config-manager --add-repo ${generic}/desfirevault-el10.repo
sudo dnf install desfirevault
\`\`\`
The Fedora repository does not belong on EL10. If it was added there, it can
be switched off with \`sudo dnf config-manager --set-disabled gitea-${OWNER}-desfirevault\`.
The EL10 repository takes precedence over it anyway.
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
