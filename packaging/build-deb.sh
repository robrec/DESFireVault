#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the Debian packages (Kali Linux / Debian) from the current checkout:
#
#   desfirevault      the command line program and the udev rule - no Qt,
#                     no KDE: works without a desktop (#31)
#   desfirevault-gui  the KDE app; needs desfirevault and Qt/KDE
#
# Usage: DEB_SUFFIX=~deb13 packaging/build-deb.sh [build-number]
# Result: debbuild/*.deb
#
# DEB_SUFFIX marks the system the packages are built for (~kali, ~deb13,
# ~ubuntu26.04, ...): each needs its own build, and the suffix keeps the
# file names of one release apart.
#
# Only Debian's own tools (dpkg-deb, dpkg-shlibdeps): the library
# dependencies come from the binaries, the QML modules are listed below.
# Like the RPM, the app is bound to the Qt of the system it was built on
# (its QML is compiled against Qt's private API): build on the target.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

version=$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
build=${1:-0}
commit=$(git rev-parse --short HEAD)
debver="${version}-1+${build}.git${commit}${DEB_SUFFIX:-}"
arch=$(dpkg --print-architecture)
out="$PWD/debbuild"
rm -rf "$out" && mkdir -p "$out"

echo "Building desfirevault ${debver} (${arch})"
cargo build --release --locked
cargo test --release --locked --workspace

# QML modules the app imports (crates/gui/qml) and the SVG plugin for the
# tray icons; dpkg-shlibdeps cannot see these.
qml_deps="qml6-module-qtquick, qml6-module-qtquick-layouts, qml6-module-qtquick-controls,
 qml6-module-qtquick-dialogs, qml6-module-qtquick-templates, qml6-module-qtquick-window,
 qml6-module-qtqml-workerscript, qml6-module-qtcore, qml6-module-qt-labs-platform,
 qml6-module-org-kde-kirigami, qml6-module-org-kde-kirigamiaddons-formcard,
 qml6-module-org-kde-desktop, qt6-svg-plugins"

# dpkg-shlibdeps wants a debian/control to read; a throwaway one will do.
shlibs() {
    local tmp
    tmp=$(mktemp -d)
    mkdir -p "$tmp/debian"
    printf 'Source: desfirevault\n\nPackage: x\nArchitecture: any\n' > "$tmp/debian/control"
    cp "$1" "$tmp/bin"
    (cd "$tmp" && dpkg-shlibdeps -O bin 2>/dev/null) | sed -n 's/^shlibs:Depends=//p'
    rm -rf "$tmp"
}

control() { # package root
    local root="$1"
    mkdir -p "$root/DEBIAN"
    {
        cat
        printf 'Version: %s\nArchitecture: %s\nMaintainer: DESFireVault project <noreply@desfirevault.invalid>\n' "$debver" "$arch"
        printf 'Homepage: https://github.com/robrec/DESFireVault\nSection: utils\nPriority: optional\n'
        printf 'Installed-Size: %s\n' "$(du -sk --exclude=DEBIAN "$root" | cut -f1)"
    } > "$root/DEBIAN/control"
}

docs() { # package root, package name
    local d="$1/usr/share/doc/$2"
    install -Dm0644 LICENSE "$d/copyright"
    install -Dm0644 README.md "$d/README.md"
    install -Dm0644 CHANGELOG.md "$d/CHANGELOG.md"
}

# ---- desfirevault (CLI) ----------------------------------------------------
cli="$out/desfirevault"
install -Dm0755 target/release/desfirevault "$cli/usr/bin/desfirevault"
install -Dm0644 packaging/70-desfirevault-proxmark3.rules "$cli/usr/lib/udev/rules.d/70-desfirevault-proxmark3.rules"
docs "$cli" desfirevault
install -Dm0644 DESIGN.md "$cli/usr/share/doc/desfirevault/DESIGN.md"
install -Dm0644 sbom/desfirevault.cdx.json "$cli/usr/share/doc/desfirevault/desfirevault.cdx.json"
control "$cli" <<EOT
Package: desfirevault
Depends: $(shlibs target/release/desfirevault), udev
Suggests: desfirevault-gui, network-manager, openssh-client
Description: secrets encrypted on MIFARE DESFire cards and implants (CLI)
 Stores BIP39 seeds, passphrases and other secrets password-encrypted on
 MIFARE DESFire EV1/EV2/EV3 cards and NFC implants, through a Proxmark3.
 Unlock with password, FIDO2 security key or recovery key, also two-factor.
 .
 This package is the command line program "desfirevault" with the udev
 rule for the Proxmark3; it needs no desktop. The KDE app is in
 desfirevault-gui.
EOT
cat > "$cli/DEBIAN/postinst" <<'EOT'
#!/bin/sh
set -e
if [ "$1" = configure ] && command -v udevadm >/dev/null; then
    udevadm control --reload-rules || true
    udevadm trigger --subsystem-match=tty || true
fi
EOT
cp "$cli/DEBIAN/postinst" "$cli/DEBIAN/postrm"
chmod 0755 "$cli/DEBIAN/postinst" "$cli/DEBIAN/postrm"

# ---- desfirevault-gui (KDE app) ---------------------------------------------
gui="$out/desfirevault-gui"
install -Dm0755 target/release/desfirevault-gui "$gui/usr/bin/desfirevault-gui"
install -Dm0644 packaging/org.desfirevault.DESFireVault.desktop "$gui/usr/share/applications/org.desfirevault.DESFireVault.desktop"
docs "$gui" desfirevault-gui
control "$gui" <<EOT
Package: desfirevault-gui
Depends: desfirevault (= ${debver}), $(shlibs target/release/desfirevault-gui),
 ${qml_deps}
Description: secrets encrypted on MIFARE DESFire cards and implants (KDE app)
 The KDE app of DESFireVault: set up and unlock vaults on MIFARE DESFire
 cards and NFC implants, add and show entries, vault and card settings,
 warning about onlookers, SSH agent, start in the tray.
EOT

for root in "$cli" "$gui"; do
    find "$root" -type d -exec chmod 0755 {} +
    dpkg-deb --root-owner-group -Zxz --build "$root" "$out/" >/dev/null
    rm -rf "$root"
done
ls -l "$out"/*.deb
