# DESFireVault

Stores your most important secrets – BIP39 seeds, passphrases, crypto master
seeds – password-encrypted on MIFARE DESFire cards and DESFire NFC implants.
Meant as a backup or, with an implant, as a vault you always carry with you.

> **Status:** version 1.2 – CLI and KDE app, DESFire EV2/EV3 (EV1 with
> limitations, tested on a real EV1 key fob), password, FIDO2 security key
> over USB (also registered in advance, for a backup key kept elsewhere)
> and recovery key, two-factor (2 of n), warning about onlookers with a
> log, clipboard copy that clears itself, network disconnect and SSH agent
> as opt-ins, start in the tray. A young project: please store **test
> seeds only** for now.

Concept and decisions: [DESIGN.md](DESIGN.md). Cryptography and data formats
byte by byte, for other tools and auditors: [docs/CRYPTO.md](docs/CRYPTO.md)
(with an independent reference implementation `scripts/dfv_open.py` and test
vectors). Which security features DESFireVault uses and which card types
(DESFire EV1–EV3, MIFARE Classic for comparison) have them:
[docs/SECURITY-FEATURES.md](docs/SECURITY-FEATURES.md). Memory needed per
entry and feature: section "Memory usage on the card" below. Changes per
version: [CHANGELOG.md](CHANGELOG.md).

## Requirements

- Linux (x86_64 or aarch64), later Flipper One
- Proxmark3 (tested: Proxmark3 Easy 512 KB) with **matching firmware**, see below
- MIFARE DESFire EV2 or EV3 (tested: EV3 8K); EV1 with limitations
  (tested: EV1 key fob 8K; the app shows what is missing, see DESIGN.md)
- Rust ≥ 1.85 (`rustup`) to build it yourself
- Access to the Proxmark3: the udev rule from the RPM grants it to the
  logged-in user; when building without the RPM, the `dialout` group
- Optional: NetworkManager (network disconnect), `ssh-agent` and
  `ksshaskpass` (SSH keys in the agent)

## Updating the Proxmark3 firmware

DESFireVault talks to the Proxmark3 firmware directly. The firmware has to
match the local proxmark3 sources (capabilities v13, new 14a reader format).
`desfirevault probe` recognises older firmware by the message
`Capabilities: v6 (driver expects v13)` and by finding no card.

The helper script [`scripts/firmware_updater`](scripts/firmware_updater)
builds bootloader, firmware and pm3 client from the proxmark3 checkout and
flashes them:

```sh
scripts/firmware_updater                 # check, build, ask, flash
scripts/firmware_updater --install-deps  # install missing build packages (sudo)
scripts/firmware_updater --build-only    # build only
scripts/firmware_updater --pull          # update the proxmark3 checkout first
scripts/firmware_updater --skip-env-check  # skip the environment check (false alarm)
scripts/firmware_updater --help          # all options
```

What the script does:

1. Finds the proxmark3 checkout: `--pm3-dir`, `$PM3_DIR`, `./proxmark3` or
   `../proxmark3`.
2. Checks the build environment with `configure_environment.sh` from the
   proxmark3 repo. With `--install-deps` it installs missing packages.
3. Builds for `PLATFORM=PM3GENERIC` (Proxmark3 Easy), other devices via
   `--platform`.
4. Checks before flashing:
   - whether an Iceman bootloader is present,
   - whether the udev rule is installed,
   - whether **ModemManager** is running. On request ModemManager is stopped
     while flashing and started again afterwards. If it interferes while the
     bootloader is being flashed, only JTAG can save the Proxmark3.
5. Flashes only after confirmation and then checks with `hw version`.

The script does not touch any card; it only writes to the Proxmark3.
`--no-bootrom` flashes only the firmware, not the bootloader.

## Building and trying it out

```sh
cargo build --release
cargo test
./target/release/desfirevault probe            # default: /dev/ttyACM0
./target/release/desfirevault probe --port /dev/ttyACM1
```

`probe` shows the firmware, UID/ATQA/SAK/ATS and the generation, memory size
and EV2 support of the DESFire card on the reader.

### Positioning a card or implant

```sh
./target/release/desfirevault watch
./target/release/desfirevault watch --aes-check <AID>   # is there enough power for AES as well?
```

Shows live (about 3 times a second) whether a chip has contact, with a
stability indicator over the last 10 attempts and a beep on first contact.
Read-only. Useful for implants, which are very sensitive to position.

## Installation (Fedora)

Every [release](https://github.com/robrec/DESFireVault/releases) carries
signed RPMs for **x86_64 and aarch64**, the public key
`RPM-GPG-KEY-desfirevault`, `SHA256SUMS` with its signature
`SHA256SUMS.asc`, and the SBOM `desfirevault-<version>.cdx.json`.

Check the download, then install:

```sh
gpg --import RPM-GPG-KEY-desfirevault
gpg --verify SHA256SUMS.asc SHA256SUMS      # "Good signature" from the key below
sha256sum -c --ignore-missing SHA256SUMS    # the files you downloaded: OK

sudo rpm --import RPM-GPG-KEY-desfirevault
sudo dnf install ./desfirevault-*.x86_64.rpm   # or .aarch64.rpm
```

**Updating:** download the new release and install it the same way
(`sudo dnf install ./desfirevault-<new version>-*.rpm`); dnf replaces the
older version.

Signing key: `packaging/RPM-GPG-KEY-desfirevault`, fingerprint
`93DA 4BAD DF47 A67B 9E33 0CB0 0F36 2AD6 49BE E59A`. The package ships a
udev rule that grants the logged-in user access to the Proxmark3 (no
`dialout` group needed).

## KDE app

<table>
  <tr>
    <td align="center"><img src="pictures/01-no_card.png" width="260" alt="Start: place a card or implant"><br>Start: place a card or implant</td>
    <td align="center"><img src="pictures/02-card_found_2fa.png" width="260" alt="Card detected: unlock a two-factor vault"><br>Card detected: two-factor vault,<br>any two methods</td>
  </tr>
  <tr>
    <td align="center"><img src="pictures/10-auth-fido2.png" width="260" alt="Touch the security key"><br>Unlocking with password + FIDO2 key:<br>"Touch your security key"</td>
    <td align="center"><img src="pictures/20-vault-multiple_entrys.png" width="260" alt="Unlocked vault with entries"><br>Unlocked: BIP39 seed, SSH key and password</td>
  </tr>
</table>

The screenshots and the demo show the German version of the app.

**Demo** (animated): place the card, unlock with password and security key
("Touch your security key"), the unlocked vault with its entries, vault
settings. The red warning stays at the top the whole time – the screen was
being recorded, after all ("Protection against onlookers").

<img src="pictures/demo.gif" width="432" alt="Demo: place the card, unlock with password and security key, entries, vault settings">

```sh
desfirevault-gui            # or ./target/release/desfirevault-gui
desfirevault-gui /dev/ttyACM1   # another Proxmark3 port
desfirevault-gui --tray     # start as a tray icon only
```

**Start at login:** menu → "Start at login, in the tray". This creates
`~/.config/autostart/org.desfirevault.DESFireVault.desktop` (visible in the
Plasma system settings under Autostart), which starts the app with `--tray`:
only the tray icon, no window. While the option is on, closing the window
hides the app in the tray instead of quitting it; "Quit" is in the tray menu.
An open vault stays open and locks as usual (inactivity, screen lock, lock in
the tray menu).

Place a card: the app detects it and offers to set up an empty card
(password, security key, recovery key, optionally two-factor), otherwise to
unlock it. Add entries with a choice of type, BIP39 word suggestions, checks
and verification questions. An open vault stays open when the card is gone
for a moment; reading and writing wait for it. The vault locks by hand, after
5 minutes of inactivity (not while SSH keys are in the agent and the card is
on the reader), when the screen is locked and when another card is placed.

**Tray icon** – the shield shows the vault, the badge the rest; the tooltip
says it in words (plus SSH keys in the agent, network off, warnings):

| Icon | Meaning |
|---|---|
| grey shield, red ✕ | no reader connected |
| grey shield | reader ready, no card |
| grey shield, blue + | empty card – set up a vault |
| grey shield, red ! | not a DESFire card, or setup not finished |
| green shield, closed lock | vault locked, card on the reader |
| orange shield, open lock | vault unlocked |
| … with grey – | unlocked, card not on the reader right now |
| … with red ! | unlocked, but a warning (onlookers, back online, SSH agent problem) |
| blue shield with key | SSH agent mode (see below) |

When the window is not in front, the app reports through KDE notifications:
reader disconnected/connected, card placed (a click opens the window to
unlock), locked automatically, network back, SSH keys into or out of the
agent, possible onlooker. Tray menu: Show, Lock, Quit.

Menu on the left:
- **Vault settings:** view, name and remove unlock methods, "Which key is
  this?", change the password, add a recovery key and more security keys,
  two-factor on/off (confirmed with two methods, all methods stay), turn the
  PIN of a security key on/off later, **register a security key in
  advance** and add it to vaults later without having it at hand (e.g. a
  backup key in a deposit box; only public data is kept), copy to a second
  card, backup to a file, disconnect the network while open, delete the
  vault. An empty card
  can also be set up from a backup file. SSH keys go into the SSH agent with
  a button in the entry list.
- **Card information:** generation, features (with explanations), memory,
  authenticity (NXP).
- **Card settings:** PICC opt-ins with explanations (master key – derived
  from a password, random, or your own hex value –, directory, free
  applications, random UID, format). On a card with a changed PICC master
  key the settings are locked (greyed out) until you unlock them once with
  the current key; the app keeps it only while the page is open and the
  card stays on the reader. How the key is derived from the password is
  documented in DESIGN.md for other tools.
- **Onlooker log:** when a screen recorder, screen sharing, remote access
  or a program reading the keyboard showed up, with the program, its
  process ID and the time; new events are counted at the top of the window
  until marked as seen.
- **Start at login, in the tray** (see above).
- **About DESFireVault:** version, licence, contact, links to the source code
  and documentation.

A bar at the bottom of the window shows card type, UID and free memory.
Entries can be renamed (pencil); before showing a BIP39 seed the app asks
explicitly. Passwords and notes can be **copied to the clipboard** without
showing them: a bar counts down 15 seconds and says how often it was read
since, then the clipboard is cleared (also when the vault locks or the app
quits) – only if it still holds the secret. It is marked as a password for
KDE's clipboard history; clipboard-history programs such as CopyQ are
named as a warning. Seeds and SSH keys are not copied. On EV1 and other non-EV3 cards a short orange banner points to
the card information, which explains what the card lacks.

The app is in English and German; it follows the system language
(`LANGUAGE=de desfirevault-gui` to try it).

### Protection against onlookers

Before a secret appears on the screen, DESFireVault checks every 2 seconds
whether someone could be watching or reading along:

| Warning | Detected |
|---|---|
| **Red** – do not show or type secrets now | The screen is shared or recorded (video call sharing, streaming, recording – with the app's name); remote access is running (KDE desktop sharing/krfb, KDE RDP, x11vnc, AnyDesk, TeamViewer, RustDesk, Sunshine …); an X11 session, in which any program can read screen and keyboard unnoticed; the app itself runs as an X11 program; the user is in the `input` group (any program can read the keyboard directly); a library is injected with `LD_PRELOAD` |
| **Yellow** – caution | A recording program is running (OBS, SimpleScreenRecorder, Kooha …); the camera is in use; another program reads input devices directly (possible keylogger) |
| Info | Microphone in use, video call app open |

On red or yellow a banner shows at the top, "Show" asks first ("Show
anyway"), and a secret on screen disappears at once when sharing starts. In
the CLI `desfirevault show` warns the same way and asks you to type `SHOW`.

**Limits – this is why the app never says "safe", it only warns:**

- It sees only what a normal user process can see. **Malware with root
  rights, kernel keyloggers** or manipulated system programs stay invisible.
- It does not see **hardware**: HDMI grabbers, KVM switches, hardware
  keyloggers in the keyboard cable, a **camera or phone filming the screen**,
  or someone looking over your shoulder.
- It recognises recording programs and remote access by their **program
  name**; a renamed program only stands out if it grabs the screen through
  PipeWire (the only way without root under Wayland) or opens input devices.
- A **running video call app** does not mean the screen is shared – hence
  only a notice. Conversely, the warning appears only once sharing is active,
  not while the window is being chosen.
- **Under X11** any program can read screen and keyboard without being
  detectable; there the app warns permanently. Detection works in a
  **Plasma Wayland session**.
- The check runs every 2 seconds: a recording that starts at exactly that
  moment can see a fraction of a second before the secret disappears.
- The best protection against onlookers is to show secrets only briefly (the
  app hides them after 30 s) and, where possible, not to show them at all but
  to use them directly.

### Disconnecting the network while the vault is open

Can be switched on per vault (Vault settings → "Disconnect the network while
this vault is open", CLI: `desfirevault offline on`). The option is stored
encrypted in the vault on the card, so it applies on every computer.

- After unlocking, **nothing is shown yet**. A window explains that the
  network will be disconnected; only "Continue – disconnect network" makes
  the app switch networking off in NetworkManager (like "Enable networking"
  in the network applet: Wi-Fi, Ethernet, VPN, mobile) and check that no
  route to the internet is left. "Lock vault" cancels.
- On **locking** (by hand, after inactivity, on screen lock, on quitting)
  the network comes back on – but only if the app switched it off. If it was
  off already, it stays off.
- If the computer is online again anyway (switched on by hand, or through a
  connection NetworkManager does not manage), the app warns at the top with
  "Lock now".
- If the network cannot be disconnected, the window says why and offers
  "Lock vault" or, deliberately, "Open anyway".
- In the CLI, `desfirevault show` disconnects the network only while the
  secret is shown (Enter brings it back).

NetworkManager remembers the switch across reboots. So that a crash does not
leave the computer offline, the app notes in
`~/.local/state/desfirevault/network-off` that it switched the network off;
on the next start (app or CLI) it switches it on again, as it does on logout
(SIGTERM) and on Ctrl-C. If all else fails: `nmcli networking on`.

**Limits:** connections NetworkManager does not manage (some VPNs, container
networks) are not disconnected – but the app names them if they still lead to
the internet. Bluetooth stays on. Malware that reads a secret can send it as
soon as the network is back; the disconnect only prevents it from leaking
in the meantime.

### SSH keys in the SSH agent

An SSH key goes into the running SSH agent (`SSH_AUTH_SOCK`, on Fedora/KDE
the systemd `ssh-agent`) **only** when you start it at the entry in the
unlocked vault: button "Load into the SSH agent". `ssh`, `git` and all other
programs can then use it.

- **Agent mode:** from that moment the vault is **locked for reading**.
  Instead of the entries the app shows the "SSH agent" page with the names of
  the SSH entries – more keys can be added or taken out there, but no secret
  can be shown, added or changed; vault and card settings are locked. The
  tray icon becomes the blue shield with a key.
- **"End SSH agent"** takes all keys out and locks the vault; it has to be
  unlocked again for reading.
- **Card gone** (not detected for about 10 s, 5 polls in a row) → keys out of
  the agent, the read lock stays; card back → keys back in. **Locking** (by
  hand, screen lock, another card, quitting) → keys out.
- In agent mode the app does not lock after 5 minutes of inactivity while the
  card is on the reader – the card on the reader is the presence. The screen
  lock still locks.
- For keys with a passphrase `ksshaskpass` asks when loading (every time,
  including when the card comes back). Cancelling keeps the key out until
  the card is placed again.
- The key goes to `ssh-add` over stdin, never through a file. As a safety
  net the agent forgets it by itself after 8 hours (the app puts it back in
  before that). After a crash, on logout or on Ctrl-C the app takes its keys
  out (list in `~/.local/state/desfirevault/agent-keys`).
- **gpg-agent** as SSH agent is refused: it stores added keys permanently
  under `~/.gnupg`.

**Limits:** while a key is in the agent, every program of this user can sign
with it (that is how every SSH agent works), but cannot read the key. There
is no confirmation per use (`ssh-add -c`) yet.

## Memory usage on the card

Measured with `cargo run -p vault --example sizes` (the real code against a
software card; the value "160 B free after creation" matches a real EV3 8K).

**The application** takes almost all free memory when it is created, so that
nothing has to grow later: a header file of 768 B and a body file, both as
backup files (the card keeps each of them twice, for tear-proof writes), plus
about 128 B for the application and 128 B reserve.

| Card (free memory) | Body (room for entries) |
|---|---|
| 8 KiB (8192 B) | 3168 B |
| 4 KiB (4096 B) | 1120 B |
| 2 KiB (2048 B) | too small for a vault |

**In the body** (encrypted):

| What | Bytes |
|---|---|
| Base (length, nonce, tag, header, counter) | 51 |
| per unlock method (key for switching two-factor) | 64 |
| name of an unlock method | 33 + length of the name |
| per entry, bookkeeping | 16 + length of the label |
| BIP39 seed 12 / 24 words | 16 / 32 (stored as entropy) |
| BIP39 passphrase, password, note | length in UTF-8 |
| SSH key Ed25519 / ECDSA P-256 | ≈ 400 / ≈ 505 (with passphrase ≈ 445 / ≈ 560) |
| SSH key RSA 2048 / 3072 / 4096 | ≈ 1810 / ≈ 2590 / ≈ 3370 |
| options (network off) | 1 |

Examples (measured, including bookkeeping): BIP39 seed with 12 words and the
label "Ledger" 38 B, with 24 words 54 B; password with 16 characters 36 B;
Ed25519 key 421 B; RSA 2048 key 1833 B.

**What fits on an 8 KiB card** with password and recovery key (≈ 2990 B for
entries)? About 55 BIP39 seeds with 24 words (or 78 with 12 words), or 7
Ed25519 keys, or one RSA 2048 key and 20 seeds with 24 words. An RSA 4096 key
(≈ 3390 B) does not fit; use Ed25519 instead. The bar at the bottom of the
app shows how much is free.

**In the header** (768 B, readable by anyone): base 24 B, password 103 B,
recovery key 91 B, FIDO2 key 109 B + length of its credential ID. Password,
recovery key and several security keys fit.

## Using a vault (CLI)

```sh
desfirevault init --recovery-key             # password + recovery key
desfirevault init --fido2 --recovery-key     # FIDO2 key (USB) + recovery key
desfirevault init --fido2 --password         # key or password
desfirevault init --fido2 --password --recovery-key --two-factor
                                             # 2FA: any two of them needed
desfirevault two-factor on                   # switch 2FA on (or off) later
desfirevault add-fido2 --name "YubiKey blue" # add a spare key
desfirevault add --kind bip39 --label "Test" # add an entry
desfirevault list
desfirevault show <id>
desfirevault offline on                      # network off while a secret is shown
desfirevault rename 3 "Ledger cold"          # rename an entry
desfirevault backup ~/vault.dfvbak           # backup file (encrypted like the card)
desfirevault restore ~/vault.dfvbak          # write a backup to an empty card
```

Secrets, passwords and PINs are always asked for hidden, never as arguments.
If a registered security key is plugged in, it is used to unlock, otherwise
the password. `--fido2-pin` additionally asks for the key's PIN on every
unlock (opt-in). `desfirevault fido-info` shows what a key can do
(read-only).

## Development: hardware self-test

```sh
./target/release/desfirevault dev-selftest --i-understand-this-writes-to-the-card
```

Creates a temporary test application (`F0DF7E`) on the card on the reader and
checks AES authentication, key change, access rights and encrypted backup
files; then the application is deleted again. The PICC master key is not
touched. Each run uses about 290 bytes of card memory, which only a
`FormatPICC` frees again, so use it on test cards only. If a run is
interrupted, `--cleanup <key 0>` deletes the leftover test application (key 0
is printed during the run).

`dev-vault-selftest --i-understand-this-writes-to-the-card` tests the whole
vault workflow in a test AID (`F0DF57`–`F0DF5F`) and cleans up on errors.

Both tests write **only to cards whose UID is in `dev-cards.local`** (repo
root, not in Git), one UID per line. That way they can never change an
implant or a card with real data by accident.

## How releases are made

Development happens in a separate working repository; this repository gets
**one snapshot commit per release** (no development history), with its tag
and a release carrying the packages.

Every release is built by the CI from its tag, and only if everything is
green: formatting, `clippy -D warnings` and all tests on aarch64 (and
x86_64 for releases built for both), `cargo deny` (security advisories,
licences, sources), the RPM build with the tests again, signing. The tag
has to match the version in `Cargo.toml`, and every version needs its
section in [CHANGELOG.md](CHANGELOG.md) (`## <version> – <date>`), which
becomes the release text (`packaging/changelog.sh`). RPMs are built offline
from vendored crates (`cargo vendor`).

**SBOM:** [`sbom/desfirevault.cdx.json`](sbom/desfirevault.cdx.json) is the
software bill of materials of the current version (CycloneDX 1.5): every
Rust crate in `desfirevault` and `desfirevault-gui` with version, licence,
SHA-256 from `Cargo.lock` and the dependency graph, build-only crates marked
`excluded`, plus the system packages the RPM requires. `scripts/sbom.py`
writes it (standard library and `cargo metadata` only, deterministic); a
release stops if it does not match `Cargo.lock` (`scripts/sbom.py
--check`). Each release carries it as `desfirevault-<version>.cdx.json` (in
`SHA256SUMS`), and the RPM installs it under `/usr/share/doc/desfirevault/`.

## Layout

```
crates/desfire   DESFire protocol over an abstract transport (trait)
crates/pm3       Proxmark3 USB driver (NG frames, no pm3 client needed)
crates/fido2     FIDO2/CTAP2 client (hmac-secret), USB and NFC
crates/vault     vault: format, key slots, entries, hardened memory
crates/observers warning about onlookers: screen sharing, recording, remote access, keyloggers
crates/netguard  network off (NetworkManager) while a vault is open, and reliably back on
crates/sshagent  SSH keys from the vault into the SSH agent while the vault is open and the card present
crates/cli       command line `desfirevault`
crates/gui       KDE app `desfirevault-gui` (Kirigami via cxx-qt), German catalogue in i18n/
packaging/       RPM spec, signing, CI helper scripts, udev rule, .desktop
pictures/        screenshots for this README
scripts/         firmware_updater, format_dev_card, dfv_open.py, make_tray_icons.py
docs/            CRYPTO.md, SECURITY-FEATURES.md, test vectors
```

## Contact

- Matrix room: [#desfirevault:hbme.sh](https://matrix.to/#/%23desfirevault:hbme.sh)
- Problems and ideas: [issues](https://github.com/robrec/DESFireVault/issues)

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE).
