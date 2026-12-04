#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Copy one release to the private GitHub repository: the files of the tag
# as ONE commit without the development history (snapshot), the tag, and
# a GitHub release with the signed RPMs, SHA256SUMS(.asc) and the public
# key taken from the Gitea release of that tag.
#
# GitHub's main is a chain of these snapshots, one commit per copied
# release (parent = the previous snapshot). Author and committer are
# neutral ("DESFireVault release"), so no personal data from the Gitea
# history ends up on GitHub. Never forces: if GitHub's main is not a
# snapshot chain we made, the push fails and nothing is overwritten.
#
# Environment:
#   TAG            release tag, e.g. v1.1.0 (its Gitea release must exist)
#   GH_REPO        owner/name on GitHub
#   GH_DEPLOY_KEY  deploy key with write access (git push over SSH)
#   GH_PUSH_TOKEN  optional: fine-grained token, "Contents: Read and write"
#                  on that repository, for the GitHub release and its files.
#                  Without it, snapshot and tag are pushed and the release is
#                  skipped; a later run with the token adds it.
#   API, TOKEN     Gitea API of this repository and a token to read it
# Needs a clone with the tag (actions/checkout, fetch-depth: 0).

set -euo pipefail
for v in TAG GH_REPO GH_DEPLOY_KEY API TOKEN; do
    [ -n "${!v:-}" ] || { echo "$v is not set" >&2; exit 1; }
done
version="${TAG#v}"
# Secrets may carry a final newline or CRs; a token never has whitespace.
GH_PUSH_TOKEN=$(printf '%s' "${GH_PUSH_TOKEN:-}" | tr -d '[:space:]')

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Secrets may lose the final newline or carry CRs; ssh needs both right.
printf '%s\n' "$GH_DEPLOY_KEY" | tr -d '\r' > "$work/key"
chmod 600 "$work/key"
# GitHub's published host key (SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU).
echo 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/known_hosts -o StrictHostKeyChecking=yes"
url="git@github.com:${GH_REPO}.git"
gh_api="https://api.github.com/repos/${GH_REPO}"
gh() {
    curl -fsS -H "Authorization: Bearer ${GH_PUSH_TOKEN}" \
         -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" "$@"
}

# 1. Files of the Gitea release (fail early, before anything is pushed).
mkdir "$work/assets"
curl -fsS -H "Authorization: token ${TOKEN}" "${API}/releases/tags/${TAG}" > "$work/release.json" \
    || { echo "no Gitea release for ${TAG} - copy only released tags" >&2; exit 1; }
# Not the repository file: it names the project's own (internal) server.
jq -r '.assets[] | select(.name | endswith(".repo") | not) | "\(.name)\t\(.browser_download_url)"' "$work/release.json" |
while IFS=$'\t' read -r name link; do
    curl -fsSL -H "Authorization: token ${TOKEN}" -o "$work/assets/$name" "$link"
done
compgen -G "$work/assets/*.rpm" >/dev/null || { echo "the Gitea release has no RPMs" >&2; exit 1; }
# Nothing that goes to GitHub may carry the address of our own (internal)
# git server: not the files of the tag, not the release files, not the
# RPM's URL tag (the About page is checked with the files).
host=$(printf '%s' "$API" | sed -E 's#^https?://([^/]+).*#\1#')
if git grep -I -l -F "$host" "refs/tags/${TAG}" -- 2>/dev/null; then
    echo "files of ${TAG} name ${host} - not copied to GitHub" >&2
    exit 1
fi
if grep -l -F "$host" "$work/assets/"*.cdx.json "$work/assets/SHA256SUMS" 2>/dev/null; then
    echo "a release file names ${host} - not copied to GitHub" >&2
    exit 1
fi
for r in "$work/assets/"*.rpm; do
    if rpm -qp --qf '%{URL}\n' "$r" 2>/dev/null | grep -q -F "$host"; then
        echo "$(basename "$r") names ${host} - not copied to GitHub" >&2
        exit 1
    fi
done
(cd "$work/assets" && sha256sum -c --quiet SHA256SUMS)
# The token works for this repository (else stop before pushing).
if [ -n "${GH_PUSH_TOKEN:-}" ]; then
    # Say why: GitHub's answer (e.g. "Bad credentials" for an expired or
    # revoked token), never the token itself.
    code=$(curl -sS -o "$work/gh-check.json" -w '%{http_code}' \
                -H "Authorization: Bearer ${GH_PUSH_TOKEN}" \
                -H "Accept: application/vnd.github+json" "$gh_api" || true)
    # Which token is it? Type, length and a short hash - enough to compare
    # with the one just created (printf %s TOKEN | sha256sum), nothing to
    # reconstruct it from.
    kind=other
    case "$GH_PUSH_TOKEN" in github_pat_*) kind=fine-grained ;; ghp_*) kind=classic ;; esac
    echo "GH_PUSH_TOKEN: ${kind}, ${#GH_PUSH_TOKEN} characters, sha256 $(printf '%s' "$GH_PUSH_TOKEN" | sha256sum | cut -c1-8)"
    if [ "$code" != 200 ]; then
        msg=$(jq -r '.message // empty' "$work/gh-check.json" 2>/dev/null || true)
        echo "GH_PUSH_TOKEN does not give access to ${GH_REPO}: HTTP ${code}${msg:+ - ${msg}}" >&2
        [ "$code" = 401 ] && echo "401: GitHub does not accept the token itself - expired or revoked? Check it under Settings > Developer settings > Fine-grained tokens and renew the secret." >&2
        exit 1
    fi
else
    echo "::warning::GH_PUSH_TOKEN is not set: pushing snapshot and tag only, no GitHub release with the RPMs"
fi

# 2. Snapshot commit on top of the previous one.
# --force: actions/checkout replaces the checked-out annotated tag by a
# lightweight one; without it git refuses to "clobber" it (and with
# --quiet it did so silently, run #25).
git fetch --force --tags origin
tree=$(git rev-parse "refs/tags/${TAG}^{tree}")
parent=""
prev_version=""
if git fetch --quiet "$url" "+refs/heads/main:refs/remotes/github/main" 2>/dev/null; then
    parent=$(git rev-parse refs/remotes/github/main)
    prev_version=$(git log -1 --format=%s "$parent" | sed -n 's/^DESFireVault \([0-9][0-9.]*\)$/\1/p')
    if [ -z "$prev_version" ]; then
        echo "GitHub's main does not end in a release snapshot (\"DESFireVault X.Y.Z\"); not touching it" >&2
        exit 1
    fi
fi
if [ -n "$prev_version" ] && [ "$(printf '%s\n%s\n' "$prev_version" "$version" | sort -V | tail -1)" != "$version" ]; then
    echo "GitHub already has ${prev_version}, newer than ${version}" >&2
    exit 1
fi

# Copied before (a re-run, e.g. to add the release): the changes reach
# back to the snapshot before this one.
if [ -n "$prev_version" ] && [ "$prev_version" = "$version" ]; then
    prev_version=$(git log -1 --format=%s "${parent}~1" 2>/dev/null | sed -n 's/^DESFireVault \([0-9][0-9.]*\)$/\1/p')
fi
# CHANGELOG.md sections since the previous snapshot (of the checked-out
# tree: the pipeline's tag, or main for a later "GitHub copy" run).
packaging/changelog.sh --release "$version" "$prev_version" > "$work/changes"

if [ -n "$parent" ] && [ "$(git rev-parse "${parent}^{tree}")" = "$tree" ]; then
    commit="$parent"
    echo "GitHub's main already has the files of ${TAG}"
else
    date=$(git log -1 --format=%aI "refs/tags/${TAG}")
    msg=$(printf 'DESFireVault %s\n\nRelease snapshot, without the development history.\n\n%s\n' "$version" "$(sed 's/^#* *//' "$work/changes")")
    commit=$(GIT_AUTHOR_NAME="DESFireVault release" GIT_AUTHOR_EMAIL="release@desfirevault.invalid" \
             GIT_COMMITTER_NAME="DESFireVault release" GIT_COMMITTER_EMAIL="release@desfirevault.invalid" \
             GIT_AUTHOR_DATE="$date" GIT_COMMITTER_DATE="$date" \
             git commit-tree "$tree" ${parent:+-p "$parent"} -m "$msg")
fi
git push "$url" "${commit}:refs/heads/main" "${commit}:refs/tags/${TAG}"

# 3. GitHub release with the files (needs the token).
release_body() {
    local fpr
    fpr=$(gpg --with-colons --show-keys "$work/assets/RPM-GPG-KEY-desfirevault" 2>/dev/null | awk -F: '/^fpr/{print $10; exit}')
    printf 'DESFireVault %s.\n\n## Changes\n%s\n\n## Packages\nRPMs signed with the key `DESFireVault package signing` (fingerprint `%s`, attached as `RPM-GPG-KEY-desfirevault`). `SHA256SUMS` is signed with the same key (`SHA256SUMS.asc`). `desfirevault-%s.cdx.json`: software bill of materials (CycloneDX 1.5).\n\nPackages for Fedora (`.fc45` RPM), AlmaLinux / RHEL 10 (`.el10` RPM, KDE from EPEL) and Debian packages for Kali (`~kali`), Debian 13 (`~deb13`), Ubuntu 26.04 LTS (`~ubuntu26.04`) and 26.10 (`~ubuntu26.10`) (`desfirevault_*.deb` = command line only, `desfirevault-gui_*.deb` = KDE app) - take the one of your system (details: README, "Installation"):\n\n```\nsudo rpm --import RPM-GPG-KEY-desfirevault\nsudo dnf install ./desfirevault-*.fc45.$(uname -m).rpm    # Fedora\nsudo dnf install epel-release && sudo dnf install ./desfirevault-*.el10.$(uname -m).rpm    # AlmaLinux / RHEL 10\nsudo apt install ./desfirevault_*~kali_$(dpkg --print-architecture).deb ./desfirevault-gui_*~kali_$(dpkg --print-architecture).deb    # Kali; ~deb13 / ~ubuntu26.04 / ~ubuntu26.10 likewise\n```\n' \
        "$version" "$(cat "$work/changes")" "$fpr" "$version"
}
if [ -z "${GH_PUSH_TOKEN:-}" ]; then
    echo "GitHub release skipped (no GH_PUSH_TOKEN); run \"GitHub copy\" with ${TAG} again once it is set"
elif gh "${gh_api}/releases/tags/${TAG}" > "$work/gh-release.json" 2>/dev/null; then
    echo "GitHub release ${TAG} exists already; files not uploaded again, changelog brought up to date"
    rid=$(jq -r .id "$work/gh-release.json")
    jq -n --arg body "$(release_body)" '{body: $body}' | gh -X PATCH "${gh_api}/releases/${rid}" -d @- > /dev/null
else
    id=$(jq -n --arg tag "$TAG" --arg name "DESFireVault ${version}" --arg body "$(release_body)" \
            '{tag_name: $tag, name: $name, body: $body, draft: false, prerelease: false}' |
         gh -X POST "${gh_api}/releases" -d @- | jq -r .id)
    for f in "$work/assets"/*; do
        echo "Attaching $(basename "$f")"
        gh -X POST -H "Content-Type: application/octet-stream" --data-binary @"$f" -o /dev/null \
           "https://uploads.github.com/repos/${GH_REPO}/releases/${id}/assets?name=$(basename "$f")"
    done
fi
echo "Copied ${TAG} to github.com/${GH_REPO} (snapshot $(git rev-parse --short "$commit"))"
