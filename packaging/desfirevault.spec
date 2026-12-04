# DESFireVault - seeds and passphrases, password/FIDO2-encrypted on MIFARE
# DESFire cards and implants. Built by .gitea/workflows/package.yml.
#
# Pass on the rpmbuild command line:
#   --define "pkg_version 1.0.0"    version from Cargo.toml
#   --define "pkg_build 42"         CI run number, makes every build unique
#   --define "pkg_commit abc1234"   short git commit

%{!?pkg_version: %global pkg_version 0}
%{!?pkg_build: %global pkg_build 0}
%{!?pkg_commit: %global pkg_commit local}

# Rust binaries: no debug packages from the stripped release build
%global debug_package %{nil}

Name:    desfirevault
Summary: Store seeds and passphrases encrypted on MIFARE DESFire cards and implants
Version: %{pkg_version}
Release: 1.%{pkg_build}.git%{pkg_commit}%{?dist}
License: GPL-3.0-or-later
URL:     https://github.com/robrec/DESFireVault

# git archive of the checkout, and the vendored Rust crates (cargo vendor)
Source0: %{name}-%{version}.tar.gz
Source1: %{name}-%{version}-vendor.tar.gz

ExcludeArch: %{ix86}

BuildRequires: cargo >= 1.85
BuildRequires: rust >= 1.85
BuildRequires: gcc
BuildRequires: gcc-c++
# qt-build-utils links with lld (GNU ld.bfd is known to fail with Qt objects)
BuildRequires: lld
BuildRequires: systemd-rpm-macros
BuildRequires: desktop-file-utils
# GUI (cxx-qt)
BuildRequires: cmake(Qt6Core)
BuildRequires: cmake(Qt6Gui)
BuildRequires: cmake(Qt6Widgets)
BuildRequires: cmake(Qt6Qml)
BuildRequires: cmake(Qt6Quick)
BuildRequires: cmake(Qt6QuickControls2)

# Proxmark3 access for the logged-in user (udev uaccess rule)
Requires: systemd-udev
# GUI runtime: Kirigami and KDE's Qt Quick style
Requires: kf6-kirigami
Requires: kf6-kirigami-addons
Requires: kf6-qqc2-desktop-style
Requires: qt6-qtdeclarative
# Tray icons are SVG files.
Requires: qt6-qtsvg
# "Network off while the vault is open" switches networking with nmcli.
Recommends: NetworkManager

%description
DESFireVault keeps the most important secrets - BIP39 seeds, passphrases,
crypto master seeds, SSH keys - encrypted on MIFARE DESFire EV2/EV3 cards or
NFC implants. The vault opens with a password, a FIDO2 security key
(hmac-secret, e.g. YubiKey) and/or a recovery key. Talks to a Proxmark3
directly over USB; all cryptography runs on the host.

%prep
%autosetup -n %{name}-%{version} -p1
tar -xzf %{SOURCE1}
mkdir -p .cargo
cat > .cargo/config.toml <<CFG
[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "vendor"
CFG

%build
cargo build --release --locked --offline

%check
cargo test --release --locked --offline --workspace

%install
install -Dm0755 target/release/desfirevault %{buildroot}%{_bindir}/desfirevault
install -Dm0755 target/release/desfirevault-gui %{buildroot}%{_bindir}/desfirevault-gui
install -Dm0644 packaging/org.desfirevault.DESFireVault.desktop %{buildroot}%{_datadir}/applications/org.desfirevault.DESFireVault.desktop
desktop-file-validate %{buildroot}%{_datadir}/applications/org.desfirevault.DESFireVault.desktop
install -Dm0644 packaging/70-desfirevault-proxmark3.rules %{buildroot}%{_udevrulesdir}/70-desfirevault-proxmark3.rules

%post
%udev_rules_update

%postun
%udev_rules_update

%files
%license LICENSE
%doc README.md DESIGN.md CHANGELOG.md sbom/desfirevault.cdx.json
%{_bindir}/desfirevault
%{_bindir}/desfirevault-gui
%{_datadir}/applications/org.desfirevault.DESFireVault.desktop
%{_udevrulesdir}/70-desfirevault-proxmark3.rules

%changelog
* Sat Dec 05 2026 bartzi - 1.3.0-1
- Several Proxmark3 readers, chosen by USB socket and remembered (#26)
- README rewritten; Flipper One app as a preview (not packaged)
* Thu Dec 03 2026 bartzi - 1.2.12-1
- Removed security keys registered in advance (#35)
* Thu Dec 03 2026 bartzi - 1.2.11-1
- EL10 repository takes precedence over the Fedora one (#33)
- apt instructions without a placeholder for the suite (#34)
* Thu Dec 03 2026 bartzi - 1.2.10-1
- Debian packages for Kali, Debian 13, Ubuntu 26.04 and 26.10 (#31)
* Thu Dec 03 2026 bartzi - 1.2.9-1
- Packages for AlmaLinux / RHEL 10 (#32)
* Mon Nov 30 2026 bartzi - 1.2.8-1
- Documentation for the public repository (README, DESIGN)
* Mon Nov 30 2026 bartzi - 1.2.7-1
- Onlooker warning and log name the capturing program, binary and PID
* Mon Nov 30 2026 bartzi - 1.2.6-1
- Clipboard read counter starts with the first real paste
- No internal git server address in SBOM, RPM, About page and README;
  issue links to GitHub
* Mon Nov 30 2026 bartzi - 1.2.5-1
- Security keys registered in advance, added without the key (#30)
- Onlooker log with unseen counter; copy to the clipboard for 15 s
- Ctrl-C no longer crashes; fewer console warnings (#25)
- Every green push to main gives a Gitea test release with the RPM
* Mon Nov 30 2026 bartzi - 1.2.4-1
- Unlock page keeps the password when the security key asks for its PIN;
  PIN field in place from the start (open if every key needs it)
- Card information marks a switched-on random UID as used
* Mon Nov 30 2026 bartzi - 1.2.3-1
- Card with a hidden application list: settings read with the PICC key,
  AES key no longer taken for DES, CLI keeps the real settings (#28)
- Card settings page redesigned; changed PICC key locks it until unlocked
- SBOM (CycloneDX) in the repository, the releases and the package
- README demo as animated GIF
- Random-UID cards recognised by their vault ID (no more lock loop);
  radio glitches such as ILLEGAL_COMMAND_CODE retried
* Sun Nov 29 2026 bartzi - 1.2.2-1
- Docs in English (README, DESIGN, CHANGELOG, docs/CRYPTO.md,
  docs/SECURITY-FEATURES.md) (#27)
- Start page shows a card being placed on a reader; Matrix room as
  contact; clone dialog preselects the factory key

* Sun Nov 29 2026 bartzi - 1.2.1-1
- Card settings: formatting / settings / random UID no longer fail with
  "at least 12 characters"; PICC keys as passwords by default, the
  factory key preselected on factory cards

* Sun Nov 29 2026 bartzi - 1.2.0-1
- Version 1.2 (milestone v1.2): about page (#22); rename entries, warning
  before a BIP39 seed is shown, footer with card type and free memory,
  card features explained, better SSH icons (#23); GitHub copy fixed
- Includes 1.1.4: copy to a second card (#15), SSH agent mode (#17),
  backup file (#18), docs (#19, #20, #21)

* Sun Nov 29 2026 bartzi - 1.1.4-1
- Copy the vault to a second, empty card, optionally with the card
  protection (#15); backup file and restore onto an empty card (#18)
- SSH agent mode: keys loaded per entry, the vault is locked for reading
  while the agent runs, own tray icon (#17)
- Docs: cryptography and formats with a Python reference and test
  vectors (#21), security features per card type (#20), memory use (#19)
- Includes 1.1.3 (not released): PIN on every unlock switchable (#14)

* Sun Nov 29 2026 bartzi - 1.1.3-1
- Security keys: PIN on every unlock can be switched on and off
  afterwards (#14); a slot's name stays when the password changes

* Sun Nov 29 2026 bartzi - 1.1.2-1
- "Touch your security key" and "Working with the card" show above open
  dialogs (switching two-factor off seemed to do nothing) (#13)

* Sun Nov 29 2026 bartzi - 1.1.1-1
- Tray icon shows the state (reader, card, locked/unlocked, problems)
  with a tooltip; KDE notifications while the window is not in front (#12)
- dnf repository file: metadata expires after a minute

* Sun Nov 29 2026 bartzi - 1.1.0-1
- Version 1.1 (milestone v1.1): start at login, in the tray (#10);
  clearer change-password and rename dialogs in the vault settings (#9);
  documentation brought up to date (#11); every release X.Y.0 is copied
  to the private GitHub repository (#7)

* Sun Nov 29 2026 bartzi - 1.0.4-1
- SSH keys from the vault in the SSH agent while the vault is open and
  the card is on the reader; out again when the card is away or the
  vault locks (#2)

* Sat Nov 28 2026 bartzi - 1.0.3-1
- Per-vault option: the network is switched off (NetworkManager) while
  the vault is open, after a confirmation, and back on when it locks;
  restored after a crash, logout or Ctrl-C (#1)
- Includes 1.0.2: dnf repository file with the package and registry
  keys (#6)

* Sat Nov 28 2026 bartzi - 1.0.2-1
- dnf: own repository file that names the package key and the registry
  key; Gitea's names only the registry key and dnf refused our signed
  packages (#6)

* Sat Nov 28 2026 bartzi - 1.0.1-1
- PICC master key can be derived from a password (Argon2id, documented
  in DESIGN.md for other tools) (#5)
- The vault stays open when the card is away; reads and writes wait for
  it; the vault locks on a locked screen
- README: screenshots, section on the watch warning and its limits
- Build: lld, no Qt header / GPG_TTY warnings; CI: x86_64 only on request

* Sat Nov 28 2026 bartzi - 1.0.0-1
- Version 1: vault settings in the app (unlock methods with names, "which
  key is this?", password, recovery key, backup security keys, wipe)
- Two-factor: any two of the unlock methods (2-of-n sharing), switched on
  and off with two methods, every method kept
- Passwords from 8 characters with a warning below 12
- German translation (follows LANGUAGE / LANG)
- Full OpenSSH key check; card info shows the vault's unlock methods
- p256 0.14 (constant-time fix of RUSTSEC-2026-0387); cargo deny in CI
- Warns when someone may be watching (screen sharing/recording, remote
  desktop, X11, keystroke readers) and asks before showing a secret

* Sat Nov 28 2026 bartzi - 0.1.0-1
- First package: CLI and KDE app, DESFire EV2/EV3 (EV1 fallback), FIDO2 over USB
