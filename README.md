# DESFireVault

**A hardware vault for your most important secrets – on a MIFARE DESFire
card or an NFC implant under your skin.**

DESFireVault stores BIP39 seeds, passphrases, passwords and SSH keys
encrypted on a DESFire card or implant. Read and write it with a Proxmark3
from a Linux desktop (KDE app and CLI), and soon from the
[Flipper One](#flipper-one-preview). Lose the card and the finder holds
nothing but ciphertext. Carry an implant and your seed backup is always with
you and never on a computer.

> **Status:** version 1.3 – a young project. Please store **test seeds
> only** for now.

## Highlights

- **Two independent layers of encryption.** The card's own AES-128
  access control *and* XChaCha20-Poly1305 with a random 256-bit key on top.
  Breaking one layer alone gives an attacker nothing.
- **Expensive to guess.** Passwords go through Argon2id with 256 MiB and
  three passes, about a second per guess. The minimum cost is enforced, so a
  manipulated card cannot lower it.
- **Flexible unlock methods.** Password, FIDO2 security key (YubiKey &
  co., the secret never leaves the key) and a 160-bit recovery key on paper.
  Optional **two-factor**: any 2 of your methods, with Shamir secret sharing.
- **Works with real hardware.** DESFire EV2/EV3 (EV1 with limitations), a
  Proxmark3 Easy is enough. Implants too – with a live positioning helper.
- **Onlooker protection.** Warns about screen sharing, recording, remote
  desktop and keylogger hints before a secret appears, and hides it the
  moment sharing starts.
- **Network off while open** (opt-in per vault): nothing can leak while
  your seed is on screen; the network comes back when you lock.
- **SSH keys straight into the SSH agent** – use them without ever
  showing them; the vault locks for reading meanwhile.
- **Self-clearing clipboard**, automatic locking (inactivity, screen
  lock, another card), copy to a second card, encrypted backup file.
- **Auditable.** Every byte format is documented, with an independent
  Python implementation and test vectors. Signed releases with an SBOM,
  packages for Fedora, AlmaLinux / RHEL 10, Debian, Ubuntu and Kali.
- **Flipper One app in the making** – runs in the emulator with a real
  Proxmark3 and a real card already.

## Screenshots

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

**Demo** (animated): place the card, unlock with password and security key,
the unlocked vault with its entries, vault settings. The red warning stays at
the top the whole time – the screen was being recorded, after all.

<img src="pictures/demo.gif" width="432" alt="Demo: place the card, unlock with password and security key, entries, vault settings">

The screenshots and the demo show the German version of the app (it follows
the system language: English or German).

And on the Flipper One (emulator, see [below](#flipper-one-preview)):

<img src="pictures/30-flipper-one-emulator.png" width="560" alt="DESFireVault on the Flipper One display in the emulator: vault found on a DESFire EV3 with random UID">

## How much fits on a card?

The vault takes the card's free memory once, when it is created, so nothing
has to grow later. Room for entries, after the vault's own bookkeeping:

| Card | Unlock methods | Room for entries | 24-word seeds | 12-word seeds | Passwords (16 chars) | Ed25519 SSH keys |
|---|---|---|---|---|---|---|
| DESFire 8 KiB | password + recovery key | 2989 B | **55** | **78** | **83** | **7** |
| DESFire 8 KiB | password + recovery key + 2 FIDO2 keys | 2861 B | 52 | 75 | 79 | 6 |
| DESFire 4 KiB | password + recovery key | 941 B | 17 | 24 | 26 | 2 |
| DESFire 4 KiB | password + recovery key + 2 FIDO2 keys | 813 B | 15 | 21 | 22 | 1 |
| DESFire 2 KiB | – | too small for a vault | | | | |

Each column assumes only that kind of entry, with a short label (6
characters). Mixed is fine, too: an 8 KiB card holds **2 Ed25519 keys,
20 seeds with 24 words and 10 passwords** (2282 of 2989 B), a 4 KiB card
**1 Ed25519 key, 5 seeds and 5 passwords** (871 of 941 B). The app shows the
exact free space at the bottom of the window.

<details>
<summary>Sizes in detail (measured)</summary>

Measured with `cargo run -p vault --example sizes` (the real code against a
software card; "160 B free after creation" matches a real EV3 8K).

**The application:** a header file of 768 B and a body file, both as backup
files (the card keeps each twice, for tear-proof writes), plus about 128 B
for the application and 128 B reserve.

| Card (free memory) | Body (room for vault + entries) |
|---|---|
| 8 KiB (8192 B) | 3168 B |
| 4 KiB (4096 B) | 1120 B |
| 2 KiB (2048 B) | too small for a vault |

**In the body** (encrypted):

| What | Bytes |
|---|---|
| Base (length, nonce, tag, header, counter) | 51 |
| per unlock method (key for switching two-factor) | 64 |
| name of an unlock method (optional) | 33 + length of the name |
| per entry, bookkeeping | 16 + length of the label |
| BIP39 seed 12 / 24 words | 16 / 32 (stored as entropy) |
| BIP39 passphrase, password, note | length in UTF-8 |
| SSH key Ed25519 / ECDSA P-256 | ≈ 400 / ≈ 505 (with passphrase ≈ 445 / ≈ 560) |
| SSH key RSA 2048 / 3072 / 4096 | ≈ 1810 / ≈ 2590 / ≈ 3370 |
| options (network off) | 1 |

Examples (including bookkeeping): BIP39 seed with 12 words and the label
"Ledger" 38 B, with 24 words 54 B; password with 16 characters 36 B;
Ed25519 key 421 B; RSA 2048 key 1833 B. An RSA 4096 key does not fit on
8 KiB next to the vault – use Ed25519.

**In the header** (768 B, readable by anyone): base 24 B, password 103 B,
recovery key 91 B, FIDO2 key 109 B + length of its credential ID. Password,
recovery key and several security keys fit.

</details>

## Why it is hard to break

DESFireVault assumes the card **will** get lost, stolen or read out – and is
built so that this gives an attacker nothing useful.

### Two layers

```
 password ───Argon2id─┐
 recovery key ────────┼─HKDF─► KEK (per method) ──XChaCha20-Poly1305──► DEK
 FIDO2 hmac-secret ───┘                                (with 2-of-n: share)
                                                                 │
                              ┌──────────────────────HKDF────────┘
                              ▼
       body key (XChaCha20-Poly1305 over the entries)
       card keys 0/1/2 (AES-128 of the DESFire application)
```

1. **Our own encryption.** All entries are encrypted with a random 256-bit
   key (DEK). The DEK is stored only wrapped – once per unlock method, under
   a key derived from the password, the recovery key or the security key.
2. **The card.** The AES keys of the card application are themselves derived
   from the DEK. Without the DEK nobody can even *read* the encrypted
   entries from the card; the radio link is encrypted and protected against
   replay (EV2 secure messaging).

### What an attacker gets

| The attacker has … | … and gets | Why |
|---|---|---|
| your card (lost, stolen, read out) | the public header only | The entries need AES authentication with keys derived from the DEK. |
| the card and lots of GPUs | a guessing game against your password | Every guess costs Argon2id with 256 MiB and 3 passes; the costs are bound to the header and minimums are enforced, so they cannot be lowered. See the table below. |
| a recording of the radio traffic | nothing | AES-128 secure messaging with fresh random session keys and a command counter. |
| a manipulated card (lower KDF costs, swapped methods, changed threshold) | a refusal | Every wrapped key is authenticated together with all its parameters (AEAD with associated data). |
| one of two factors (two-factor vault) | nothing | Shamir 2-of-n: a single share reveals nothing about the key. |
| your security key without the card | nothing | It holds no vault data – only the secret it computes `hmac-secret` with. |
| your encrypted backup file | the same guessing game as with the card | Encrypted exactly like the card. |
| malware running as your user | a hard time | No core dumps or ptrace, keys in locked memory and zeroed after use, entries stay encrypted in RAM until shown, onlooker warnings, network off. |

**How long guessing takes**, on average, for an attacker who manages a
generous **one million Argon2id guesses per second** (thousands of GPUs –
with 256 MiB per guess a single high-end GPU manages a few hundred at most):

| Password | Strength | Average time |
|---|---|---|
| 8 random lowercase letters | 38 bit | ≈ 1 day – **too weak** |
| 12 random letters and digits | 71 bit | ≈ 51 million years |
| 6 random diceware words | 78 bit | ≈ 3.5 billion years |
| recovery key | 160 bit | ≈ 2 × 10³⁴ years |

So the password matters: the app accepts 8 characters with a warning and
recommends 12 or more. A FIDO2 key or two-factor takes guessing off the
table entirely.

**What DESFireVault cannot protect against** – and therefore never claims to
be "safe": a weak password; malware with root rights or a kernel keylogger;
a camera or a person watching your screen; someone forcing you to unlock.

### Cryptography at a glance

| Purpose | Algorithm |
|---|---|
| password → key | Argon2id (RFC 9106), 256 MiB, t = 3, p = 1 |
| key derivation | HKDF-SHA-256 |
| wrapping keys and encrypting entries | XChaCha20-Poly1305, 256-bit key, random 192-bit nonce |
| two-factor | Shamir secret sharing 2-of-n over GF(2⁸) |
| security key | FIDO2 CTAP2 `hmac-secret` (HMAC-SHA-256 inside the key) |
| card | AES-128, AES-CMAC, EV2 secure messaging |
| randomness | kernel CSPRNG (`getrandom`) |

More: every byte of the formats in [docs/CRYPTO.md](docs/CRYPTO.md), with
an independent reference implementation
([`scripts/dfv_open.py`](scripts/dfv_open.py), written from that document
only) and test vectors. Which security features of the card are used, and
which card generations have them:
[docs/SECURITY-FEATURES.md](docs/SECURITY-FEATURES.md). Design decisions:
[DESIGN.md](DESIGN.md).

## Installation

### Requirements

- Linux, x86_64 or aarch64: packages for Fedora, AlmaLinux / RHEL 10, Kali,
  Debian 13 and Ubuntu 26.04 / 26.10 (KDE Plasma under Wayland for the full
  onlooker protection)
- Proxmark3 (tested: Proxmark3 Easy 512 KB) with **matching firmware**, see
  below
- MIFARE DESFire EV2 or EV3 (tested: EV3 8K); EV1 with limitations (tested:
  EV1 key fob 8K; the app shows what is missing)
- Optional: a FIDO2 security key with `hmac-secret`; NetworkManager
  (network off); `ssh-agent` and `ksshaskpass` (SSH agent)

### Packages

Every [release](https://github.com/robrec/DESFireVault/releases) carries
packages for **x86_64 and aarch64**:

| System | Files | Contents |
|---|---|---|
| Fedora | `desfirevault-<version>-….fc45.<arch>.rpm` | command line and KDE app |
| AlmaLinux / RHEL 10 | `desfirevault-<version>-….el10.<arch>.rpm` | command line and KDE app |
| Kali Linux | `desfirevault_<version>-…~kali_<arch>.deb` | command line only (no desktop needed) |
| | `desfirevault-gui_<version>-…~kali_<arch>.deb` | KDE app (needs the one above) |
| Debian 13 | `…~deb13_<arch>.deb` | the same two packages |
| Ubuntu 26.04 LTS | `…~ubuntu26.04_<arch>.deb` | the same two packages |
| Ubuntu 26.10 | `…~ubuntu26.10_<arch>.deb` | the same two packages |

Plus the public key `RPM-GPG-KEY-desfirevault`, `SHA256SUMS` with its
signature `SHA256SUMS.asc`, and the SBOM `desfirevault-<version>.cdx.json`.

**Take the package of your system:** the app's QML is compiled against the
exact Qt of the distribution it was built on, so a Fedora package does not
install on AlmaLinux, Debian or Ubuntu and the other way round (`<arch>`:
`x86_64` / `aarch64` for RPMs, `amd64` / `arm64` for Debian packages; see
`uname -m`).

**Check the download** (all systems):

```sh
gpg --import RPM-GPG-KEY-desfirevault
gpg --verify SHA256SUMS.asc SHA256SUMS      # "Good signature" from the key below
sha256sum -c --ignore-missing SHA256SUMS    # the files you downloaded: OK
```

**Fedora:**

```sh
sudo rpm --import RPM-GPG-KEY-desfirevault
sudo dnf install ./desfirevault-*.fc45.x86_64.rpm     # or .aarch64.rpm
```

**AlmaLinux / RHEL 10** – Qt comes from the system, KDE (Kirigami, Plasma
style) from EPEL:

```sh
sudo dnf install epel-release
sudo dnf config-manager --set-enabled crb
sudo rpm --import RPM-GPG-KEY-desfirevault
sudo dnf install ./desfirevault-*.el10.x86_64.rpm     # or .aarch64.rpm
```

**Kali Linux, Debian 13, Ubuntu 26.04 LTS / 26.10** – take the two packages
with the suffix of your system (`~kali`, `~deb13`, `~ubuntu26.04`,
`~ubuntu26.10`); both for the KDE app, only the first for the command line:

```sh
sudo apt install ./desfirevault_*~kali_amd64.deb ./desfirevault-gui_*~kali_amd64.deb   # or _arm64
```

Kali is a rolling distribution: when it moves to a newer Qt, the KDE app
needs the package of a newer release; apt refuses the old one rather than
installing something broken (the command line package is not affected).

**Updating:** download the new release and install it the same way; the
package manager replaces the older version. Signing key:
`packaging/RPM-GPG-KEY-desfirevault`, fingerprint
`93DA 4BAD DF47 A67B 9E33 0CB0 0F36 2AD6 49BE E59A`. The package ships a udev
rule that gives the logged-in user access to the Proxmark3 (no `dialout`
group needed).

### Building it yourself

Rust ≥ 1.85, plus Qt 6 development packages for the KDE app.

```sh
cargo build --release
cargo test
./target/release/desfirevault probe            # default: /dev/ttyACM0
./target/release/desfirevault probe --port /dev/ttyACM1
```

`probe` shows the firmware, UID/ATQA/SAK/ATS and the generation, memory size
and EV2 support of the card on the reader. Without the RPM's udev rule, put
your user into the `dialout` group to reach the Proxmark3.

### Proxmark3 firmware

DESFireVault talks to the Proxmark3 firmware directly – no pm3 client in
between, so no key ever lands in a command line or a history file. The
firmware has to match (capabilities v13, new 14a reader format);
`desfirevault probe` recognises an older one by
`Capabilities: v6 (driver expects v13)`.

[`scripts/firmware_updater`](scripts/firmware_updater) builds bootloader,
firmware and pm3 client from a local proxmark3 checkout and flashes them:

```sh
scripts/firmware_updater                 # check, build, ask, flash
scripts/firmware_updater --install-deps  # install missing build packages (sudo)
scripts/firmware_updater --build-only    # build only
scripts/firmware_updater --pull          # update the proxmark3 checkout first
scripts/firmware_updater --help          # all options
```

It finds the checkout (`--pm3-dir`, `$PM3_DIR`, `./proxmark3`,
`../proxmark3`), checks the build environment, builds for `PM3GENERIC`
(Proxmark3 Easy; others with `--platform`), checks for an Iceman bootloader,
the udev rule and **ModemManager** (it can stop it while flashing – if it
interferes while the bootloader is flashed, only JTAG saves the Proxmark3),
flashes only after confirmation and verifies with `hw version`. It never
touches a card. `--no-bootrom` flashes only the firmware.

## Using it

### KDE app

```sh
desfirevault-gui                 # or ./target/release/desfirevault-gui
desfirevault-gui /dev/ttyACM1    # another Proxmark3 port
desfirevault-gui --tray          # start as a tray icon only
```

Place a card: the app offers to set up an empty card (password, security
key, recovery key, optionally two-factor) or to unlock a vault. Add entries
with a choice of type, BIP39 word suggestions and verification questions.
An open vault stays open when the card is gone for a moment; reading and
writing wait for it. It locks by hand, after 5 minutes of inactivity, when
the screen locks and when another card is placed.

- **Vault settings:** name and remove unlock methods, "Which key is this?",
  change the password, add recovery and security keys, two-factor on/off,
  PIN of a security key on/off, copy to a second card, backup to a file,
  network off while open, delete the vault. An empty card can be set up from
  a backup file.
- **Card information:** generation, features with explanations, memory,
  authenticity (NXP originality signature).
- **Card settings:** PICC master key (derived from a password, random or
  your own), directory, free applications, random UID, format – every
  permanent change explained and confirmed first.
- **Onlooker log**, **start at login in the tray**, **About**.
- **Clipboard:** passwords and notes are copied without showing them; a bar
  counts down 15 seconds, then the clipboard is cleared (also on lock and
  quit). Seeds and SSH keys are never copied. Before showing a BIP39 seed
  the app asks explicitly; shown secrets disappear after 30 s.

**Tray icon** – the shield shows the vault, the badge the rest:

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
| blue shield with key | SSH agent mode |

**Several readers:** menu → "Reader" lists the Proxmark3 connected, named
by the USB socket they are plugged into (stable across restarts, unlike
`ttyACM0`/`ttyACM1`); the choice is saved. For several readers at once,
start one window per reader with its port – the title and the tray tooltip
then name the reader, and "Start at login" remembers it per window.

**Start at login:** menu → "Start at login, in the tray" creates
`~/.config/autostart/org.desfirevault.DESFireVault.desktop`, which starts
the app with `--tray`. Closing the window then hides it in the tray; "Quit"
is in the tray menu.

### Protection against onlookers

Before a secret appears, DESFireVault checks every 2 seconds whether someone
could be watching or reading along:

| Warning | Detected |
|---|---|
| **Red** – do not show or type secrets now | screen shared or recorded (with the app's name); remote access (krfb, KDE RDP, x11vnc, AnyDesk, TeamViewer, RustDesk, Sunshine …); an X11 session or the app running under X11; the user in the `input` group; `LD_PRELOAD` |
| **Yellow** – caution | a recording program running (OBS, Kooha …); camera in use; another program reading input devices (possible keylogger) |
| Info | microphone in use, video call app open |

On red or yellow a banner stays at the top, "Show" asks first, and a secret
on screen disappears at once when sharing starts. The CLI warns the same way
and asks you to type `SHOW`.

<details>
<summary>Limits of the onlooker protection</summary>

- It sees only what a normal user process can see: malware with root
  rights, kernel keyloggers or manipulated system programs stay invisible.
- It does not see hardware: HDMI grabbers, KVM switches, hardware
  keyloggers, a camera filming the screen, someone behind you.
- Recording programs and remote access are recognised by name; a renamed
  one stands out only if it grabs the screen through PipeWire (the only way
  without root under Wayland) or opens input devices.
- A running video call app does not mean the screen is shared – hence only
  a notice. The warning appears once sharing is active.
- Under X11 any program can read screen and keyboard undetectably; there the
  app warns permanently. Full detection needs a Plasma Wayland session.
- The check runs every 2 seconds: a recording starting at exactly that
  moment can catch a fraction of a second.

</details>

### Network off while the vault is open

Opt-in per vault (Vault settings, CLI `desfirevault offline on`), stored
encrypted on the card so it applies on every computer. After unlocking,
**nothing is shown yet**: the app explains, switches networking off in
NetworkManager (Wi-Fi, Ethernet, VPN, mobile) and checks that no route to
the internet is left. Locking brings the network back – only if the app
switched it off. If it cannot disconnect, it says why and offers "Lock" or,
deliberately, "Open anyway"; if the computer comes back online, it warns with
"Lock now". A crash does not leave you offline: the next start (or logout,
or Ctrl-C) restores the network; if all else fails, `nmcli networking on`.

Limits: connections NetworkManager does not manage are not disconnected (but
named if they reach the internet); Bluetooth stays on; malware that read a
secret can send it once the network is back.

### SSH keys in the SSH agent

"Load into the SSH agent" at an SSH entry puts the key into the running
agent (`SSH_AUTH_SOCK`) – `ssh`, `git` and everything else can use it, and
from that moment the vault is **locked for reading** (agent mode, blue tray
icon). Card gone for about 10 s → keys out of the agent; card back → keys
back in; locking or quitting → keys out. Keys go to `ssh-add` over stdin,
never through a file, and expire after 8 hours as a safety net. gpg-agent is
refused (it stores keys permanently). While a key is in the agent, programs
of your user can sign with it, but not read it.

### Command line

```sh
desfirevault init --recovery-key             # password + recovery key
desfirevault init --fido2 --recovery-key     # FIDO2 key (USB) + recovery key
desfirevault init --fido2 --password --recovery-key --two-factor
                                             # 2FA: any two of them needed
desfirevault add-fido2 --name "YubiKey blue" # add a spare key
desfirevault add --kind bip39 --label "Test" # add an entry
desfirevault list
desfirevault show <id>
desfirevault rename 3 "Ledger cold"
desfirevault backup ~/vault.dfvbak           # backup file (encrypted like the card)
desfirevault restore ~/vault.dfvbak          # write a backup to an empty card
desfirevault watch                           # live contact indicator for implants
```

Secrets, passwords and PINs are always asked for hidden, never as
arguments. `watch` shows about 3 times a second whether a chip has contact,
with a stability indicator and a beep – implants are very sensitive to
position (`--aes-check <AID>`: enough power for AES as well?).

## Flipper One (preview)

<img src="pictures/30-flipper-one-emulator.png" width="560" alt="DESFireVault on the Flipper One display in the emulator">

DESFireVault is getting a native app for the
[Flipper One](https://flipper.net/pages/flipper-one)'s built-in display.
**Not released yet** – this is where we stand:

**Working today** (in the emulator, with a real Proxmark3 and a real card):

- Reader and card detection, also for cards with **random UIDs** (recognised
  by their vault ID, as in the desktop app).
- The vault's public header: unlock methods and whether it needs one factor
  or two (2FA).
- **Unlocking with the password** on the Flipper's own on-screen keyboard,
  the entry list, locking, automatic lock after 5 minutes and on another
  card, and "network off" before anything of the vault is shown.

**How it is built**

- A native app in the Flipper's own style, written in Rust with Slint and
  Flipper's `flipctl-app` widgets, sharing the core crates (`vault`,
  `desfire`, `pm3`) with the desktop app. Code: [`flipper/`](flipper/).
- Delivered as a single `.fap.AppImage` in `~/Apps/NFC/`.
- The Proxmark3 (and later a security key) connects over the USB-C port – a
  USB-C hub carries both.
- In the Flipper OS **Desktop profile** (HDMI, keyboard) the regular KDE app
  will run as well.

**What we learned on the way**

- The panel is 256 × 144 pixels and its pixel fonts know only printable
  ASCII – so the Flipper app is English-only, and names like "Schlüssel"
  are written "Schluessel".
- The password must not take the usual route: flipctl's text field would
  show it in clear (and the panel is streamed to the network for its remote
  view), and its keyboard service would hand it through another process.
  The app therefore draws the keyboard itself in keys-only mode, keeps the
  password in a zeroed buffer and shows only stars.
- That remote view is also why "network off" and a check for connected
  viewers matter more on the Flipper than on a desktop.
- The official Flipper OS image runs in QEMU/KVM with the community tool
  [f1emu](https://github.com/VSHT3/flipper-one-emu) – on an aarch64 host at
  native speed. The emulator has no USB, but the Proxmark3 can be passed in
  as a virtio console, which the guest sees as an ordinary serial port.
- Building on an aarch64 Fedora/EL host needed small fixes to the AppImage
  tooling (SELinux labels in the squashfs made flipctl skip the app
  silently).

**Next:** showing secrets (with the onlooker check), adding entries, FIDO2
over a hub, setup and card settings – everything the desktop app does except
the SSH agent. Details and decisions: [DESIGN.md](DESIGN.md), "User
interface (Flipper One)".

## Development

### Hardware self-test

```sh
./target/release/desfirevault dev-selftest --i-understand-this-writes-to-the-card
./target/release/desfirevault dev-vault-selftest --i-understand-this-writes-to-the-card
```

The first creates a temporary application (`F0DF7E`) and checks AES
authentication, key change, access rights and backup files; the second runs
the whole vault workflow in test AIDs (`F0DF57`–`F0DF5F`). Both clean up
after themselves (an interrupted `dev-selftest`: `--cleanup <key 0>`, the
key is printed during the run), but use card memory that only `FormatPICC`
frees – and
both write **only to cards whose UID is in `dev-cards.local`** (repo root,
not in Git), so they can never touch an implant or a card with real data by
accident.

### Releases and SBOM

Development happens in a separate working repository; this one gets **one
snapshot commit per release**, with its tag and a release carrying the
packages. The CI builds every release from its tag, and only if everything
is green: formatting, `clippy -D warnings`, all tests on aarch64 (and
x86_64), `cargo deny` (advisories, licences, sources), the RPM build with
the tests again, signing. Every version has its section in
[CHANGELOG.md](CHANGELOG.md), which becomes the release text. RPMs are built
offline from vendored crates.

[`sbom/desfirevault.cdx.json`](sbom/desfirevault.cdx.json) is the software
bill of materials (CycloneDX 1.5): every Rust crate with version, licence,
SHA-256 and the dependency graph, plus the system packages the RPM needs.
`scripts/sbom.py` writes it deterministically; a release stops if it does
not match `Cargo.lock`.

### Layout

```
crates/desfire   DESFire protocol over an abstract transport (trait)
crates/pm3       Proxmark3 USB driver (NG frames, no pm3 client needed)
crates/fido2     FIDO2/CTAP2 client (hmac-secret), USB and NFC
crates/vault     vault: format, key slots, entries, hardened memory
crates/observers warning about onlookers: screen sharing, recording, remote access, keyloggers
crates/netguard  network off (NetworkManager) while a vault is open, and reliably back on
crates/sshagent  SSH keys from the vault into the SSH agent
crates/cli       command line `desfirevault`
crates/gui       KDE app `desfirevault-gui` (Kirigami via cxx-qt), German catalogue in i18n/
flipper/         Flipper One app (preview; a workspace of its own)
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
