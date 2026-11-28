#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Signs RPMs with the DESFireVault package signing key and verifies the
# result against packaging/RPM-GPG-KEY-desfirevault.
#
# Usage: RPM_SIGNING_KEY="$(cat private-key.asc)" packaging/sign-rpm.sh file.rpm...
set -euo pipefail

if [[ -z "${RPM_SIGNING_KEY:-}" ]]; then
    echo "RPM_SIGNING_KEY is not set" >&2
    exit 1
fi

pubkey="$(git rev-parse --show-toplevel)/packaging/RPM-GPG-KEY-desfirevault"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg -q --batch --import <<<"$RPM_SIGNING_KEY"
fingerprint=$(gpg --with-colons --list-secret-keys | awk -F: '/^fpr/{print $10; exit}')

# The key in the secret must be the one whose public part is in the repository
if ! gpg --with-colons --show-keys "$pubkey" | grep -q "^fpr:.*:$fingerprint:"; then
    echo "RPM_SIGNING_KEY does not match $pubkey" >&2
    exit 1
fi

# rpmsign sets GPG_TTY from stdin if it is unset and warns when stdin is no
# terminal (CI). The key has no passphrase, gpg needs no terminal.
export GPG_TTY="${GPG_TTY:-$(tty 2>/dev/null || echo /dev/null)}"

rpmsign --addsign \
    --define "_openpgp_sign_id $fingerprint" \
    --define "_gpg_name $fingerprint" \
    "$@"

# Verify against the public key only, in a throwaway rpm database
mkdir "$work/rpmdb"
rpmkeys --dbpath "$work/rpmdb" --import "$pubkey"
for rpm in "$@"; do
    # Fails (and with it the script) if the signature does not verify
    rpmkeys --dbpath "$work/rpmdb" --checksig "$rpm"
done

# Detached signature for the checksum file of a release, if present
if [[ -n "${SIGN_SUMS:-}" && -f "$SIGN_SUMS" ]]; then
    gpg -q --batch --yes --armor --local-user "$fingerprint" --detach-sign "$SIGN_SUMS"
    gpg -q --batch --verify "$SIGN_SUMS.asc" "$SIGN_SUMS"
fi
