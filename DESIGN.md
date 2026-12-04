# DESFireVault – Design

As of version 1.3.0 (2026-12-05) – CLI, KDE app, FIDO2 over USB and CI/CD
working; open points at the end. Byte-exact formats: [docs/CRYPTO.md](docs/CRYPTO.md).

## Purpose

DESFireVault stores a person's most important secrets – BIP39 seeds,
passphrases, crypto master seeds – password-protected on a MIFARE DESFire
card or a DESFire NFC implant. Use cases:

- a **backup card** that is kept in a safe place;
- an **implant** that you always carry with you.

Target platforms:

- Linux x86_64 and aarch64 (desktop/laptop).
- **Flipper One** (aarch64, Flipper OS / Debian). The Flipper One has no NFC;
  a Proxmark3 is connected over USB-C. Two ways to use it: the built-in
  display gets an interface of its own in the Flipper style, and Flipper
  OS's Desktop profile (HDMI, keyboard) runs the KDE app like any aarch64
  Linux; see "User interface (Flipper One)".

Reference hardware: Proxmark3 Easy (512 KB), MIFARE DESFire EV3 8K.

## Principles

1. **The user is responsible, not the tool.** Everything that permanently
   changes a card is opt-in, explained beforehand and has to be confirmed.
2. **No hard-coded keys.** The tool never uses a default or manufacturer key
   on its own. The card keys are derived from the random vault key (DEK),
   which only the user's key slots (password, FIDO2 key, recovery key)
   release; a PICC master key always comes from the user (on a factory card
   the factory key is preselected in the dialog, but the card is asked only
   after the user confirms). The only exception is the zero key of a
   *freshly created* application (NXP specification), which is replaced at
   once in the same flow.
3. **Two layers of protection.** The card (AES-128) controls access; the
   content is additionally encrypted on the host with 256 bits. A flaw in or
   an attack on one layer alone does not expose the seed.
4. **Secrets never leave memory uncontrolled.** No logs, no command-line
   arguments, no history; memory is zeroed after use.
5. **Logic and user interface are separate**, so that CLI, TUI and later the
   Flipper One interface share the same core.

## Architecture

### Rust workspace

```
crates/
  desfire/      DESFire protocol over the trait `Transport`:
                AuthenticateEV2First + EV2 secure messaging, AuthenticateAES +
                EV1 secure messaging (fallback), applications, keys, files,
                transactions; software card (`mock`) for tests
  pm3/          Proxmark3 USB driver (NG frames), implements `Transport`
  fido2/        CTAP2 client (hmac-secret): USB HID (CTAPHID over hidraw) and
                NFC (ISO 7816, the same `Transport`); software authenticator
  vault/        vault format, key slots, KDF, entries, FIDO2 slots, hardened
                memory, card flows with retries
  observers/    warning about onlookers (screen sharing, keyloggers …)
  netguard/     network off while a vault is open (NetworkManager)
  sshagent/     SSH keys into the running SSH agent and out again
  cli/          command line `desfirevault`
  gui/          KDE app `desfirevault-gui` (Kirigami/QML via cxx-qt)
packaging/      RPM spec, build/signing scripts, udev rule, .desktop
scripts/        firmware_updater, format_dev_card, dfv_open.py, make_tray_icons.py
docs/           CRYPTO.md, SECURITY-FEATURES.md, test vectors
plasma/         (planned) Plasma applet modelled on plasma-vault
```

Why not remote-control the pm3 client? Keys would be in `argv` (`ps`), in
the pm3 history and in the logs, and output would have to be parsed from
text. The Proxmark3 firmware only passes ISO 14443-4 APDUs through
(`CMD_HF_ISO14443A_READER` + `ISO14A_APDU`); the DESFire crypto runs on the
host anyway. The pm3 client only serves as an independent cross-check when
testing.

### User interface (KDE)

The model is plasma-vault: an applet in the system tray, wizards and dialogs
in KDE style (Kirigami / Plasma components).

```
 plasmashell                         desfirevault (own, hardened process)
┌──────────────────────┐   D-Bus    ┌──────────────────────────────────────────┐
│ Plasma applet (QML)  │◄──────────►│ service: Proxmark3, card detection,       │
│ - card state         │ only state │          vault logic, crypto              │
│ - entry names        │ + commands │ windows (Kirigami):                       │
│ - "Unlock",          │ NEVER      │  - password / FIDO2 PIN                   │
│   "Add", ...         │ secrets    │  - show, add, verify entries              │
└──────────────────────┘            └──────────────────────────────────────────┘
```

- **Difference from plasma-vault:** there, passwords go from the applet to
  the service over D-Bus. Any program of the same user can read the session
  bus (`dbus-monitor`). Here, passwords, PINs and secrets are therefore only
  entered and shown in windows of the DESFireVault process. The applet only
  sees state and entry names.
- Without KDE the same Kirigami interface runs as a normal window without
  the applet. All flows work without much typing (choice lists, word
  suggestions, yes/no questions). On the Flipper One it runs in the Desktop
  profile; the built-in display gets an interface of its own, see "User
  interface (Flipper One)".
- Recommendation: run under Wayland. Under X11 other programs can read
  keyboard and screen.

#### Implementation (current state)

- **cxx-qt 0.10** connects Rust and QML; `#[auto_cxx_name]` gives camelCase
  names in QML. A small C++ file creates the `QApplication` (not just a
  `QGuiApplication`), because KDE's Qt Quick style (`qqc2-desktop-style`)
  does not apply otherwise.
- **One worker thread** owns the Proxmark3, the card and the unlocked vault.
  The interface only sends commands and gets state (card state, UID, entry
  names, capacity) and results back. Secrets go to the interface only when
  an entry is opened (shown for 30 s, then discarded).
- **Card gone ≠ locked:** an unlocked vault stays open when card or reader
  are missing; the card is only needed for reading/writing. A notice shows at
  the top. A read or write waits up to 15 s for the card ("Place the card
  …") and, with a vault open, accepts only that vault's own card (UID
  comparison).
- **Automatic locking:** "Lock", 5 minutes of inactivity (counted across
  suspend as well; paused while SSH keys are in the agent and the card is on
  the reader), a locked screen (`org.freedesktop.ScreenSaver.GetActive` or
  logind `LockedHint`; Plasma also locks when the lid is closed) and another
  card on the reader.
- **Messages** always appear as a banner at the top (success fades out,
  errors stay); "touch the key" and card work appear as a centred, modal
  popup in the overlay layer above all dialogs (as a plain element of the
  window it was behind open dialogs, issue #13).
- **Tray icon** via `Qt.labs.platform` (a StatusNotifierItem on Plasma);
  optionally start at login in the tray only (see below). Own SVG icons
  (`crates/gui/icons`, generated by `scripts/make_tray_icons.py`, via
  `qrc_resources` next to the QML files): shield grey/green/orange/blue for
  no vault/locked/unlocked/SSH agent mode, badges for no reader (✕), empty
  card (+), problem (!), card away (–). Tooltip with the state in words.
  Notifications via `SystemTrayIcon.showMessage` (org.freedesktop.Notifications
  on Plasma), only while the window is not in front and not in the first 4 s
  after start; a click opens the window (issue #12). Needs `qt6-qtsvg` at
  runtime. The same script draws the start page picture for "reader ready,
  no card" (`place-card.svg`: a card coming down onto a reader).
- **Limits:** text from Qt input fields exists internally as a copy that
  cannot be zeroed. `PR_SET_DUMPABLE=0` keeps the app from registering with
  the desktop portal (message "Could not register app ID") – intended.
  Remaining console warnings: issue #25.
- **Translation:** one catalogue `crates/gui/i18n/de.txt` for all QML texts
  (a `QTranslator` in `cpp/app.cpp` asks the Rust side through cxx) and for
  the messages from Rust, error texts of the libraries and card data.
  Messages with values are in the catalogue as templates with `{}`; the
  values are translated as well. Language: `DESFIREVAULT_LANG`, `LANGUAGE`,
  `LC_ALL`, `LC_MESSAGES`, `LANG` (the first one set counts, `de*` =
  German). Tests check that every `qsTr` text is translated and the
  placeholders match. No Qt Linguist needed (not in the CI either).

### User interface (Flipper One)

Planned, not implemented. Flipper OS is Debian with several profiles
(No-Graphics, Minimal, Router, TV-Media-Box, Desktop), so there are two ways
to use DESFireVault on the device:

- **Panel app** on the built-in display, in every profile with flipctl: an
  interface of its own in the style of the device; the Kirigami interface is
  not ported. It shares the core (`vault`, `desfire`, `pm3`) like CLI and
  KDE app (principle 5). Everything below is about this app unless it says
  otherwise.
- **Desktop profile** (HDMI monitor, keyboard): the KDE app unchanged, with
  all its functions and protections, as on any aarch64 Linux. Needs a
  `.deb` for Debian trixie (aarch64), since we only ship RPMs so far.
- Only one of the two may use the Proxmark3 at a time (same topic as
  several readers, issue #26).

#### Panel app

- **Device:** display 256×144 px, grey levels only; D-pad, OK, Back and five
  soft keys whose meaning the app sets (Escape/Close, View, Power, Edit,
  Run). No keyboard.
- **Framework:** `flipctl-app` from
  [flipctl-slint](https://github.com/flipperdevices/flipctl-slint) – Rust +
  Slint, the widgets flipctl's own screens are built from (detail rows, menu,
  log, canvas, modal, on-screen keyboard, status bar, soft keys). An app is
  a Wayland client that flipctl puts on the panel. A crate of its own
  (where it lives: see "Build and CI" below); flipctl-slint is pinned to a
  commit, because it is at an early stage and its API still changes.
- **Delivery:** `desfirevault-aarch64.fap.AppImage` with `app.toml`
  (`name = "DESFireVault"`), in `~/Apps/NFC/` – the Apps list shows the
  folder "NFC" with DESFireVault inside; no `.deb` for the panel app. Apps started by flipctl may open USB
  serial devices, so the Proxmark3 works.
- **English only:** the panel fonts cover printable ASCII (32–126) only;
  umlauts, `ß`, dashes and `…` would be drawn as `?`.
- **Secrets stay in our process:** passwords and PINs are entered with
  `TextInputBody` drawn by our own app, never with `type_text`, which runs
  flipctl's keyboard and hands the text over flipctl's socket through the
  flipctl process (same rule as for the applet).
- **License:** a binary that links Slint is GPL-3.0-only; compatible with
  our GPL-3.0-or-later.
- **Toolchain:** Slint 1.17 needs Rust ≥ 1.92, the workspace says 1.85.
  Built natively on an aarch64 host.
- **Development without a device:** headless render tests (`render`
  feature, 256×144 grey images); the official Flipper OS image in QEMU/KVM
  with the community tool f1emu. The emulator has no USB, so flows run
  against the software card (`desfire::mock`).
- **Scope (decided 2026-12-04):** everything the KDE app does – set up,
  unlock, show, add, rename, remove, clone, backup file, card information,
  card and vault settings, FIDO2 – except the SSH agent.
- **FIDO2 is included** (decided 2026-12-04): the USB-C port is a full
  port, so a USB-C hub carries the Proxmark3 and a security key side by
  side. Creating and using FIDO2 slots works as in the KDE app; the PIN is
  entered with the on-screen keyboard like a password, "Touch your security
  key" is a screen of its own. Without a hub the app says that a key is
  needed rather than offering a dead end. Still to check on the device:
  access to `/dev/hidraw*`. On the desktop it comes from `uaccess` (logind
  seat ACL); flipctl's apps run in a system unit without a seat session and
  its groups grant no hidraw access, so a udev rule for FIDO devices is
  probably needed – which an AppImage cannot install itself.
- **Password entry:** `TextInputBody`, flipctl's on-screen keyboard, drawn
  by our own app (see above). The same for recovery keys and PICC key
  passwords. Where the KDE app already avoids typing (choice lists, BIP39
  word suggestions, yes/no), the Flipper does the same with the D-pad.
- **Protection:** `observers` and `netguard` are both integrated.
  - `observers`, with the checks that concern the whole system, not only a
    screen: a program holding `/dev/input/event*` open and the user in the
    `input` group (the Flipper's buttons are input devices, so this reads
    the password as it is entered with the D-pad; note that flipctl's unit
    itself puts the app's user in `input` for the buttons, so on the
    Flipper that check must look at other programs holding the button
    device, not at the group), remote access running
    (possible in the Desktop profile), `LD_PRELOAD`. Screen recording over
    PipeWire concerns the HDMI screen only and is not checked by the panel
    app.
  - **New check, panel app only:** a flipctl remote viewer is connected.
    flipctl streams the panel to the network
    (`remote view http://[::]:8899/`), so anyone who can reach that port
    may see what the display shows – the onlooker case `observers` exists
    for.
  - While a remote viewer is connected the app warns and shows no secrets
    (seeds, passwords, keys stay hidden until it is gone).
  - `netguard` is used, as on the desktop a per-vault option (decided
    2026-12-04; the setting travels with the card, and always cutting the
    network would break the Router profile for the devices behind it).
    With the network off the stream cannot be reached either.
  - Still to check on the device: whether the stream asks for
    authentication, how a connected viewer can be detected from an app,
    and whether `nmcli networking off` is allowed to the user flipctl runs
    apps as.
- **Build and CI (decided 2026-12-04):** the panel app's code lives in this
  repository, in `flipper/` with a `[workspace]` and `Cargo.lock` of its
  own and `rust-version = "1.92"`; it takes `vault`, `desfire`, `pm3` and
  `fido2` by path. The main workspace stays at 1.85, and RPM vendoring,
  `cargo deny` and the existing CI jobs do not see Slint. A separate
  tooling repository holds the emulator setup, the AppImage build chain and
  the CI/CD that checks out DESFireVault, builds the AppImage and tests it
  in the emulator (needs a runner with `/dev/kvm`, e.g. an aarch64 runner).
  It is kept general, so other Flipper apps can use it too.

### Flow

1. **Place the card.** The app detects it and reads the freely readable
   header.
   - No vault: offer "Set up vault" (choose key slots, see below) or restore
     a backup file.
   - Vault present: unlock with one of the configured key slots (two with
     two-factor).
2. **After unlocking:** list of entries (name, type, date). Empty the first
   time, with "Add secret".
3. **Adding:** choose a type → enter the data (with plausibility checks) →
   answer verification questions → write to the card → read back and compare
   → only then "saved".
4. **Showing:** content only when an entry is opened, hidden automatically
   after a short time, no clipboard by default.
5. **Removing the card** does not lock (see "Card gone ≠ locked"); locking
   wipes all secrets from memory.

### Entry types

| Type | Input / check | Verification questions |
|---|---|---|
| BIP39 | 12/15/18/21/24 words, word suggestions after 3–4 letters, word list + checksum | "Which word is at position n?", 4 answers to choose from, 3 questions |
| BIP39 passphrase | separate entry (hint: not storing it with the seed is safer) | enter twice |
| Text / passphrase | length, enter twice | – |
| SSH key | OpenSSH format, show fingerprint | "Is this the right fingerprint?" |

Possible later (issue #24): SLIP39 shares, Electrum seeds, TOTP seeds,
recovery codes, xprv. A new entry kind needs care: older versions refuse a
vault with an unknown kind, so tolerance for unknown kinds has to ship
first. BIP39 is stored compactly as entropy (16–32 bytes), not as a word
list.

Capacity: backup files take twice their size internally. On an EV3 8K this
leaves about 3 KB for entries (many seeds and Ed25519 keys, but hardly
several RSA keys; numbers in the README, "Memory usage on the card").

#### Who is watching? (issue #3)

Crate `observers`, every 2 s in the background (≈ 40 ms), and before `show`
in the CLI. It checks what a normal user process can see:

| Level | Finding |
|---|---|
| danger (red) | active PipeWire video source that is not a camera (the screen is shared/recorded – under Wayland every recording goes through portal + PipeWire), with the app that takes it; remote access running (krfb, krdpserver, x11vnc, wayvnc, AnyDesk, TeamViewer, RustDesk, Sunshine …); X11 session or the app as an X11 program (`QT_QPA_PLATFORM=xcb`); user in the `input` group; `LD_PRELOAD` |
| caution (yellow) | recording program running (OBS, SimpleScreenRecorder, Kooha …); camera in use; a program of this user holds `/dev/input/event*` open |
| info | microphone in use, video call app open |

The app shows danger/caution as a permanent banner at the top, asks for a
deliberate "Show anyway" before showing, and hides an open secret at once
when a danger appears. **Limits:** root malware, kernel keyloggers, hardware
capture or a phone camera are not seen – which is why the app never says
"safe", it only warns.

#### Network off while the vault is open (issue #1)

Opt-in per vault: bit `FLAG_OFFLINE` in an optional options byte at the end
of the encrypted body (after the KEK table and the names). The option thus
travels with the card, and nobody without the vault key can change it.
Older versions still read the body (they ignore the byte, but lose it when
saving).

Flow in the app (`worker.rs`): after unlocking, the worker holds the vault
as `pending` – no entries in the view. The view reports
`offlineStep = "confirm"`, `Main.qml` shows a window that cannot be clicked
away. "Continue" → `netguard::disconnect()` (`nmcli networking off`; polkit
allows this to the logged-in user by default) → `wait_offline(10 s)`: no
default route left in `/proc/net/route` and `/proc/net/ipv6_route` (except
`lo` and IPv6 reject routes). Only then is the vault open. If that fails,
`offlineStep = "failed"` with the reason, choice of "Lock" or "Open anyway".
While the vault is open, the worker checks the routes every 2 s and reports
`networkBack`. Every close (lock, inactivity, screen lock, another card,
delete, format) releases the `Offline` object.

Recovery (`netguard`): NetworkManager stores the switch permanently, so a
crash must not leave the computer offline. Before switching off, the process
registers as "pid starttime" in `$XDG_STATE_HOME/desfirevault/network-off`
(the start time tells reused PIDs apart). Releasing removes the entry; the
last living entry switches the network back on (several instances share the
lock). If the network was off already and there is no marker, it stays off.
`restore_stale()` at the start of app and CLI cleans up entries of dead
processes and switches on; `release()` at the end of `main` (the app does
not wait for the worker thread); `release_on_termination()` blocks SIGTERM,
SIGINT and SIGHUP in all threads and handles them in a thread of its own
(logout, Ctrl-C). With `panic = "abort"` or SIGKILL only the next start
helps.

CLI: `desfirevault offline on|off`; `show` disconnects the network only for
the display (asks first, Enter brings it back).

Limits: NetworkManager only (without it: error message, "Open anyway");
unmanaged interfaces are only detected, not disconnected; Bluetooth stays
on. Tested: the logic of `netguard` against a software switch, the options
byte against a software card and a real EV3 (`dev-vault-selftest`).
The real switching off is not tested automatically (it would disconnect the
test machine).

#### SSH keys in the SSH agent (issues #2, #17)

A key goes into the agent only when the user starts it at the entry in the
unlocked vault (`Cmd::AgentStart`); this switches on **agent mode**: the
vault is locked for reading until the agent ends. The interface then shows
the page `AgentPage.qml` (only names of the SSH entries, add or take out
keys, "end and lock"), vault and card settings are locked; on top of that
the worker refuses every command except lock, agent commands and the
read-only card info. `AgentStop` locks the vault completely – otherwise
anyone at the computer could end the agent and then read. The earlier
permanent selection in the body (list of entry IDs, 1.0.4) is no longer
used; the format still reads it.

Worker (`sync_agent`, after every command and every 2 s): target state = the
keys chosen in agent mode if the vault is open (not `pending`, i.e. only
after the network disconnect) **and** the card is present; otherwise none.
"Card present" for the agent: reader connected and fewer than 5 failed polls
in a row (`AGENT_MISSES`, ≈ 10 s) – more generous than the display (3),
because single polls miss, especially with implants. A key that did not go
in (passphrase cancelled or wrong) is only tried again after the card is
placed again or the key is switched on again; otherwise `ksshaskpass` would
ask every 2 s. While keys are loaded and the card is present, the
inactivity lock is suspended (in agent mode only); screen lock and a card
change still lock.

Crate `sshagent`: adding with `ssh-add -q -t 28800 -` (key over stdin,
`SSH_ASKPASS_REQUIRE=force`, `ksshaskpass` if `SSH_ASKPASS` is missing);
listing and removing directly over the agent protocol
(`SSH_AGENTC_REQUEST_IDENTITIES`, `SSH_AGENTC_REMOVE_IDENTITY`) with the
public key that an OpenSSH key file contains unencrypted
(`entry::ssh_key_info().public`). Lifetime 8 h as a safety net against
stuck keys; the worker puts the key back in 10 min before. List
`$XDG_STATE_HOME/desfirevault/agent-keys` ("pid starttime public-key", as
with `netguard`): entry before adding, `release()` on lock/quit/signal,
`restore_stale()` at the start of app and CLI for keys of dead processes.
gpg-agent (socket under `gnupg/`) is refused because it stores added SSH
keys permanently.

Tested: public key against `ssh-keygen -y`, add/list/remove against a
`ssh-agent` of its own per test (never the user's), the list. Not yet: the
whole flow with a real card. Open: confirmation per use (`ssh-add -c` needs
askpass in the agent itself).

#### Start at login, in the tray (issue #10)

`gui/src/autostart.rs`: XDG autostart entry
`$XDG_CONFIG_HOME/autostart/org.desfirevault.DESFireVault.desktop` with
`Exec=desfirevault-gui --tray` (installed) or the quoted full path
(development build). `Hidden=true` (set by the desktop) counts as off. With
`--tray` the window stays hidden at start (`visible: false`, shown only
without `--tray` in `Component.onCompleted`). While the option is on,
`onClosing` is intercepted and the window only hidden; quitting is in the
tray menu. The app reads its arguments (port, `--tray`) itself from
`std::env::args` – Qt only gets the program name, so
`Qt.application.arguments` was always empty (the port parameter had no
effect before 1.1).

## Cryptography

### Key slots

As with plasma-vault and LUKS: a random **vault key (DEK, 32 bytes)** is
created at setup and stored wrapped per key slot in the card's header.
Without 2FA each slot alone unlocks the vault; slots can be added and
removed later without re-encrypting the content.

| Slot | KEK (wrapping key) | Note |
|---|---|---|
| password | Argon2id(password, salt) | an attacker with the card can guess offline → Argon2id is the brake |
| FIDO2 | hmac-secret(credential, salt) from the security key | no offline attack possible; NFC tap = presence; optional PIN (retry counter in the key) |
| FIDO2 + password (old) | HKDF(hmac-secret ‖ Argon2id(password)) | still read, but no longer created – replaced by 2FA |
| recovery key (opt-in) | HKDF(recovery key) | 160 random bits, shown once (`XXXX-XXXX-…`), verification question at setup |

- Several FIDO2 keys (e.g. a spare key) each get a slot of their own.
- **Slot kind 4 is retired.** 1.2.5 to 1.2.11 had "security key registered
  in advance" (#30): a slot added while the key was elsewhere, through a
  P-256 key agreement whose public values sit in the readable header. A
  quantum computer could compute the KEK from them, and with it the DEK,
  without the key (#35). Removed in 1.2.12; such a slot is now read as an
  unknown kind, opens nothing, blocks switching two-factor and can be
  removed. The number 4 stays taken. Every slot kind needs the factor
  itself to derive its KEK; no public-key wrapping in the readable header.
- **Names** ("YubiKey blue", "paper in the safe") are stored encrypted in
  the vault content (slot fingerprint → name), not in the readable header.
  "Which key is this?" asks the plugged-in key for its slot
  (`fido::find_key`) and highlights it.
- **Password:** at least 8 characters; below 12 characters app and CLI warn
  clearly (guessable offline for someone with the card) and recommend 2FA.

### Two-factor (2 of n)

Opt-in at setup or later in the vault settings
(`desfirevault two-factor on|off`). Then **any two** of the configured
methods open the vault (password + key, recovery + password, recovery +
key, key 1 + key 2), one alone – the recovery key included – does not.

- **Shamir 2-of-n over GF(2⁸)**, byte by byte: `f(x) = DEK ⊕ a·x`. Slot *i*
  wraps (with its KEK as above) only the share `f(xᵢ)` with a public
  `xᵢ ≠ 0`. One share reveals nothing about the DEK, two yield DEK and `a`.
  Branch-free multiplication (`vault/src/share.rs`).
- **Header format:** vaults without 2FA stay byte-identical version 1. With
  2FA version 2: a byte `threshold` (= 2) after the vault ID, a byte `x` per
  slot before the public parameters. The AAD binds version, vault ID,
  `threshold`, `x` and the parameters – a rewritten header (e.g.
  `threshold` 1) unwraps nothing.
- **Adding another method** in 2FA mode needs only the new method: the
  unlocked vault holds `a` (locked memory) and creates the next share.
- **Switching on/off** is **confirmed with two methods** and keeps **all**
  methods (`Vault::set_threshold`): each slot is rewrapped with its KEK, with
  a new `a`. For this the vault content (encrypted with the body key) stores
  a table slot fingerprint (SHA-256 of the public parameters) → KEK. Whoever
  can read the body has the DEK anyway; a KEK reveals neither password nor
  recovery key, and guessing stays as expensive as at the slot itself
  (Argon2id). Slots of an older version whose KEK is still missing (not used
  since) are named by the app; they are entered once as well – nothing is
  deleted. If the table no longer fits into the body, it is dropped (then
  the app asks). The DEK stays, the content is not re-encrypted.
- **Removing** always leaves at least two slots in 2FA mode.
- A removed share can still be combined with old copies of the header (as
  with any key slot). To rule that out, switch 2FA off and on again: then
  there is a new `a`.
- **If all key slots are lost** (password forgotten, all keys gone, no
  recovery key), the vault is lost. Setup points this out and recommends a
  second FIDO2 key or the recovery key.
- **FIDO2 over USB** (CTAPHID over `/dev/hidraw`, without root): card on the
  Proxmark, security key in the USB port, both at the same time. This is the
  standard way.
- **FIDO2 over NFC** (CTAP2 over ISO 7816-4) runs over the same transport as
  the card. With a Proxmark3 Easy + YubiKey the coupling is very weak,
  though (measured: antenna voltage 13.5 V → 7.7 V, garbled answers, ~2 %
  contact), so for now only for readers that detect the key reliably. A
  reader can talk to only one chip at a time: card → key → card.
- **PIN:** opt-in when unlocking (`--fido2-pin`); the default is just a
  touch. Can be switched later (vault settings, issue #14): hmac-secret
  returns a different secret with PIN ("CredRandomWithUV") than without, so
  `fido::set_pin_required` rewrites the slot with a new salt and the new
  secret (switching on needs the PIN, switching off a touch; a foreign key
  fails with `NoCredential`). `Vault::replace_slot` keeps position and name
  – also when changing the password. Old "key and password" slots are not
  converted. At *setup*, CTAP 2.0 keys with a PIN set ask for it once (option
  `makeCredUvNotRqd` missing, e.g. YubiKey 5 with FW 5.2–5.4). Before every
  PIN use the retry counter is read (below 5 → abort); each operation gets
  exactly one attempt.
- Credentials are **non-resident**: nothing is stored on the key.

### Card generations

| Card | Authentication / channel | Note |
|---|---|---|
| DESFire EV2, EV3 | `AuthenticateEV2First` + EV2 secure messaging | default |
| DESFire EV1 | `AuthenticateAES` + EV1 secure messaging | automatic fallback; risks are **always** shown, `init` asks for confirmation |
| DESFire EV0 (MF3ICD40) | – | refused (protection broken) |

Risks of EV1 compared with EV2/EV3 (text kept centrally in
`CardVersion::security_notes`): no command counter/transaction ID (weaker
protection against replayed, reordered or dropped commands), weaker session
key derivation (8 random bytes per side instead of CMAC over 32), older
certification (EAL4+ instead of EAL5+). The secrets themselves stay
encrypted by DESFireVault. The app shows the first sentence as a short
orange banner and links to the card information, which explains every
feature. Overview of all card types: [docs/SECURITY-FEATURES.md](docs/SECURITY-FEATURES.md).

State: EV1 tested against the software card and on real hardware (EV1 key
fob, see open points).

### Derivation

```
DEK (32 B, random)
   │  HKDF-SHA256, separate contexts
   ├─ K_enc    32 B   XChaCha20-Poly1305 over the vault content
   ├─ K_app    16 B   AES-128, application master key (key 0)
   ├─ K_read   16 B   AES-128, read (key 1)
   └─ K_write  16 B   AES-128, write (key 2)
```

- Communication with the card: AuthenticateEV2First + EV2 secure messaging,
  CommMode Full (encrypted + MAC, command counter against replay).
- Wrapping the DEK: XChaCha20-Poly1305; the immutable part of the header
  (magic, version, vault ID) is AAD. KDF parameters are part of the slot and
  authenticated with it; the client enforces minimum values.
- Password change / new FIDO2 key: only the affected slot is rewrapped. Card
  keys and content stay.

### Protection in memory

No measure fully helps against root or the kernel. The common side channels
are closed:

- `PR_SET_DUMPABLE = 0`: no ptrace by other processes of the same user, no
  core dumps.
- Secrets in locked memory pages (`mlock`, `MADV_DONTDUMP`), zeroed after
  use (`zeroize`).
- Unlocked entries stay encrypted in RAM (session key in locked memory);
  only the entry being shown is decrypted.
- Automatic lock after a timeout, on screen lock and with another card.
- Limit: Qt keeps text from input fields internally as copies that cannot be
  zeroed. Hence choices instead of free text where possible, no clipboard,
  an own hardened process.

## Cloning to a second card (issue #15)

`Vault::clone_to` creates on an empty card the same application as `create`
– but with the keys of the open vault – and writes the same header and
body: same vault ID, same unlock methods (two-factor included), entries,
names, options, KEK table. Every unlock method opens both cards; later
changes on one card do not reach the other (to copy again: delete the copy
first).

Target only if `check_clone_target` says `Ready`: **not a single
application** (factory-new or formatted/erased with DESFireVault), readable
application directory, enough memory. A card with applications
(`NotEmpty`), a hidden directory (`Hidden`) or too little room is refused
without anything being written. If saving fails, the new application is
deleted again (as with `create`).

App (worker mode "clone"): step 1 remembers PICC key type, settings and
random UID (4 bytes, starting with 0x08) of the original; if the card
protection is to be copied, the entered original PICC key is checked against
the original at once. Step 2: while the mode runs, another card does not
lock the vault but is checked and shown as the target. Step 3: copy the
vault; then optionally, with the current key of the new card (on factory
cards preselected as the factory key and only used after confirmation,
never tried automatically), set and verify the PICC master key, copy the
settings, random UID only after confirmation. "Done" ends the mode; if
another card is on the reader then, the vault locks as always. The refresh
after each command reads only the card whose UID the view shows.

Tested: software cards (the twin opens with the same methods, name, option,
two-factor; full card, foreign application and too small a card refused,
nothing written). On real hardware: `dev-clone-selftest` (two cards from
`dev-cards.local`, with a card swap) passed on 2026-11-29 from an EV1 key
fob to an EV3 (clone in 0.5 s, copy opened with the same password); a
non-empty card was rightly refused.

## Backup file (issue #18)

`Vault::backup` writes what the card holds: `DFVBAK01`, header and body size
of the application, header (unlock methods, public as on the card) and body
– freshly sealed with the vault's body key, as `save` writes it to the card
– plus SHA-256 over everything (only against damaged or truncated files;
header and body are authenticated themselves). The file is thus worth as
much as the card without its unlock methods: whoever has it can guess
passwords offline, as with the header on the card (Argon2id slows this
down); the card keys of the application are missing from it entirely, they
are derived from the DEK. App and CLI write it with mode 600; the CLI never
overwrites an existing file.

Restoring: `Backup::parse` → unlock methods against the header from the
file (as when unlocking a card, including two-factor and FIDO2) →
`Backup::open` (shared path with unlocking: `vault_from_sealed`) →
`Vault::clone_to` onto an **empty** card (the same check as when cloning).
Afterwards the vault is open. Tested against software cards (damaged,
truncated, foreign files refused; non-empty card refused); writing to real
cards is the same path as cloning.

## Card layout

Application `F0DF56` (tests: `F0DF57`–`F0DF5F`), 3 AES keys:

| File | Type | Access | Content |
|---|---|---|---|
| `00` | **backup data file**, MAC | read: free, write: `K_write` | header: magic, version, vault ID, key slots (wrapped DEKs) |
| `01` | **backup data file**, CommMode Full | read: `K_read`, write: `K_write` | AEAD ciphertext of the entries |

Both files are backup data files: `CommitTransaction` applies all changes of
an application **together and atomically**. If the card is removed during a
write, the old state of header *and* content is kept. This matters
especially when changing key slots.

### Secure deletion

"Delete vault":
1. Overwrite the content (file `01`) twice with zeros and commit. A backup
   file has two storage areas internally; twice covers both.
2. Overwrite the header (file `00`) the same way, so that no wrapped DEKs
   remain.
3. Delete the application. Only `FormatPICC` frees the memory (the user's
   decision, with their PICC master key).

The keys are no longer replaced before deleting: after the application is
deleted this protects nothing, but it created an intermediate state from
which an interrupted run could not recover.

### Robustness against radio dropouts

A card held in the hand or an implant keeps losing contact briefly. The
card then forgets its session and answers secured commands with `AE`
(authentication lost).

- Every card flow reconnects automatically after a dropout and retries (up
  to 4 attempts). If the card is gone entirely, the tool says "place the
  card again" and the flow can continue.
- **Saving** is atomic (backup files + `CommitTransaction`).
- **Setup** can be repeated: each step recognises what is already done
  (existing files, key version 1 = already set, key 0 is changed last). If
  it is aborted for good before the first save, `probe` reports "unfinished
  vault"; as long as key 0 is still the zero key, the tool can remove the
  leftovers.
- **Deleting** can be repeated (writing zeros and deleting are idempotent).
- Tested with the software card: for setup, saving and deleting a radio
  dropout is simulated at **every** single command position.

### Findings from the real card (EV3 8K)

- **New applications have zero keys.** According to the NXP specification
  all keys of a freshly created application are 16 × `00`. That is not a
  default of the tool but the card's initial state. `init` authenticates
  with it exactly once and replaces all keys in the same flow, key 0 last.
- **Memory use (measured):** application with 3 AES keys 96–128 bytes,
  backup file 2 × size + 32 bytes, standard file = size. Writing, commit and
  key changes take no extra memory.
- **Deleted memory is not freed.** `DeleteApplication` and `DeleteFile` free
  memory only with `FormatPICC` (measured: about 290 bytes per test
  application). The vault is therefore overwritten in place and never
  deleted and recreated for a change.
- **Access denied = `AE` or `9D`.** If the current authentication is not
  sufficient, the card answers `AUTHENTICATION_ERROR` (`AE`), not
  `PERMISSION_DENIED` (`9D`).
- **Frame size:** the EV3 reports FSC = 64 bytes, but refuses native
  commands one byte earlier (61-byte APDU → `LENGTH_ERROR`, 60 bytes work).
  The tool therefore uses FSC − 4. A `WriteData` carries at most 39 payload
  bytes (MAC mode), 31 (EV2 Full) or 28 (EV1 Full); longer data is split
  (still atomic for backup files thanks to the commit).
- **Native commands:** reading/writing uses `BD`/`3D`, which EV1, EV2 and
  EV3 understand. The ISO chaining variants `AD`/`8D` exist only from EV2.
- **Rollback at setup:** if the first save fails for good, `create` deletes
  the application with the keys still in memory. Otherwise an application
  would be left behind that nobody can open or delete any more.

## PICC master key (card level)

Default behaviour: DESFireVault **only creates its own application** and
does not change the card level. This requires that the card allows
creating applications without PICC authentication (factory state). If it
does not, the tool asks the user for the current PICC master key – it never
tries a default key by itself. Since 1.2.1, on a card with the factory key
type (DES) the factory key (16 zero bytes) is **preselected and visible** in
the dialog; the card is only asked once the user confirms. Otherwise
"password" is preselected (a hex key as the exception), and a new key is
derived from a password by default.

Changing the PICC master key is an **opt-in** in the settings.

### Settings text (draft)

> **Settings → Card → Advanced → Change PICC master key** (off by default)
>
> **What is the PICC master key?**
> Every DESFire card has a master key for the whole card. Whoever knows it
> can format the card and thereby delete *all* applications – your vault
> included. It does **not** let them read your vault; that still needs your
> password.
>
> **Without a change (default)**
> - The card or implant stays unchanged and usable for other applications.
> - On cards in factory state the PICC master key is publicly known. Anyone
>   who brings a reader within a few centimetres of the card can format it
>   and **delete** your vault.
>
> **With a change**
> - Advantage: nobody without your PICC master key can format the card or
>   delete your vault through the card level.
> - Disadvantage: if you lose this key, the card can **never be formatted or
>   reset again**. With a card that is annoying, with an **implant it is
>   permanent**.
> - Other programs can still create their own applications as long as "free
>   creation of applications" stays enabled (default: on).
>
> **Consequences and responsibility**
> - You alone are responsible for this key. DESFireVault does not store it
>   and cannot recover it.
> - It is **not** derived from your vault password, so that a forgotten
>   password does not make the card unusable as well.
> - Write the key down (or remember its password) and keep it separate from
>   the card.
>
> **Steps**
> 1. Current PICC master key: on a factory card the factory key is
>    preselected; otherwise enter its password (or, as the exception, the
>    hex key).
> 2. New key: derive it from a password (recommended), have it generated at
>    random (shown exactly once) or enter your own hex key.
> 3. Enter the new password or key again to confirm.
> 4. Choose options: "free creation of applications" (on/off), "application
>    list visible without authentication" (on/off).
> 5. Explicit confirmation, then writing and verifying.

### Implementation

- The manufacturer PICC key is a **DES key (16 zero bytes, 2TDEA with equal
  halves)**. Authentication with `AuthenticateISO` (0x1A) and EV1 secure
  messaging with triple DES (8-byte CMAC, constant 0x1B).
- **Measured on an EV3:** for a key with equal halves the card forms a
  *single DES* session key (RndA[0..4] ‖ RndB[0..4]); with the 2-key formula
  the first response MAC does not match. (The pm3 client uses the 2-key
  formula and reports the wrong MAC only as a warning.)
- The new PICC key is always **AES-128** (`ChangeKey` with key no. `0x80`);
  afterwards all PICC commands run over EV2 secure messaging.
- CLI: `desfirevault picc info | change-key | settings | random-uid | format`;
  app: menu → "Card information" / "Card settings". Every change explains
  what it does and is confirmed (key change, format and random UID with a
  word: `CHANGE`, `FORMAT`, `RANDOM-UID-FOREVER`).
- App, card settings: a card with a changed PICC master key is **locked**;
  its settings are shown greyed out until the user unlocks them with the
  current key. The card checks the key (authentication, then the settings
  and the application list are read in that session – also on a card that
  hides them). The worker keeps the key (zeroized on drop) for that card UID
  only and forgets it when the card changes or is gone (3 missed polls), on
  "Lock" and when the page closes. A card with the factory key type is open:
  each action uses the factory key only after the user confirmed it; if the
  card refuses it, the page switches to locked.
- A card that hides its settings (directory listing off) does not tell the
  type of its PICC master key: a hex key is then tried as AES first and as
  Triple DES second (only the key the user typed, never a default key).

### PICC key from a password

Instead of 32 hex digits, the PICC master key can be derived from a password
– this is the default since 1.2.1 (CLI: `picc change-key`, Enter = password;
app: card settings → "Derive from a password"). So that **other tools**
arrive at the same key, the derivation is fixed:

```
PICC key (AES-128) = Argon2id(
    password    = the password as UTF-8 bytes, exactly as typed
                  (no Unicode normalisation, no trimming of spaces),
    salt        = ASCII "DESFireVault PICC master key v1"  (31 bytes),
    version     = 0x13,
    memory      = 262144 KiB (256 MiB),
    iterations  = 3,
    parallelism = 1,
    tag length  = 16 bytes)
```

The 16 bytes are the AES key, for `hf mfdes` in the pm3 client as 32 hex
digits. **Test vector** (cross-checked with `argon2-cffi`, the C reference):

```
password "correct horse battery staple"  →  C9BCED66A8F0561231A3238CE3827ABC
```

To recompute it, e.g. in Python with `argon2-cffi`:

```python
from argon2.low_level import hash_secret_raw, Type
key = hash_secret_raw(b"correct horse battery staple",
                      b"DESFireVault PICC master key v1",
                      time_cost=3, memory_cost=262144, parallelism=1,
                      hash_len=16, type=Type.ID, version=19)
print(key.hex().upper())   # C9BCED66A8F0561231A3238CE3827ABC
```

or with the `argon2` command-line program (package `argon2`; `-m 18` =
2^18 KiB; invocation per argon2(1), not cross-checked here – the Python way
is):

```sh
echo -n 'correct horse battery staple' | \
  argon2 'DESFireVault PICC master key v1' -id -t 3 -m 18 -p 1 -l 16 -r
```

**Trade-off:** the salt is fixed and not the UID, because with a random UID
the real UID can only be read *after* authentication. Consequences: the same
password gives the same key on every card, and tables could be precomputed
for common passwords. Whoever records an authentication with the card can
try passwords offline. Against this help the expensive Argon2id (≈ 1 s and
256 MiB per guess) and the minimum length of **12 characters**; 4 or more
random words are recommended. A random hex key remains the strongest
choice. The "v1" in the salt allows a different derivation later without
confusing existing cards.

### Card information

Reads without a key: generation, HW/SW version, total/free memory,
production, certification, UID (fixed/random), ATS/frame size, type and
settings of the PICC key, applications (unless hidden) and a **feature
table** of the generation (what the chip can do, what DESFireVault uses of
it, with an explanation per feature). **Originality check:** `Read_Sig`
(answers with status `0x90`), ECDSA secp224r1 over the raw UID against the
public NXP keys – a development card verified as a genuine EV3.

### Further opt-ins at card level

- **Random UID (random ID):** the card can no longer be recognised by its
  UID. **Irreversible.** Systems that use the UID (e.g. some door systems)
  stop working afterwards. Separate confirmation by typing a confirmation
  word.

## Tests

- **Without hardware** (run everywhere, in the CI as well): NXP test vectors
  (AN12343) for EV2 session keys, IVs and MACs; RFC 4493/NIST vectors for
  CMAC/CBC; RFC 8949 examples for CBOR; BIP39 vectors; the published test
  vectors of docs/CRYPTO.md. The **software card** (EV3 and EV1 mode) and the
  **software authenticator** (PIN protocol 1/2) cover all vault flows.
  **Fault injection:** setup, saving and deleting are interrupted by a
  simulated radio dropout at *every* command position and still have to
  finish correctly.
- **With hardware** (manual, development cards only): `dev-selftest`
  (low level: application, auth, keys, files), `dev-vault-selftest`
  (complete vault flow in a test AID) and `dev-clone-selftest` (two cards).
  They write only to cards from `dev-cards.local` and never change the PICC
  master key.

## CI/CD

Development happens in a separate working repository with its own CI;
this public repository gets one snapshot commit per release. The workflow
(`.gitea/workflows/pipeline.yml`, GitHub-Actions syntax) runs on aarch64 by
default; x86_64 is added for releases built for both:

```
aarch64:  test-aarch64 → rpm-aarch64 ─┐
deny                                 ─┼→ release (tag v* only) → public copy
x86_64:   test-x86_64  → rpm-x86_64  ─┘  (when requested)

test-<arch>  fmt --check, clippy -D warnings, all tests, release build
rpm-<arch>   RPM build (tests again in %check, packaging/ci-rpm.sh); on a
             release tag: the tag has to match Cargo.toml, the CHANGELOG.md
             section and an up-to-date SBOM have to exist, the RPM is signed
deny         security advisories (RustSec), GPL-3-compatible licences,
             duplicate crates, crates.io as the only source (deny.toml)
release      only when all RPMs of the run and deny are green: release
             <tag> with the RPMs, SHA256SUMS and its signature, the SBOM
             and the CHANGELOG.md section as text (packaging/ci-release.sh)
```

Publishing happens only in the release job – if a test fails, nothing is
signed, published or released. Pushes to branches only build and test; a
release is made only from a tag `v<version>` that matches `Cargo.toml`.

- **Signing key:** RSA 4096 "DESFireVault package signing", fingerprint
  `93DA 4BAD DF47 A67B 9E33 0CB0 0F36 2AD6 49BE E59A`; public part in
  `packaging/RPM-GPG-KEY-desfirevault`. The private part exists only as a
  CI secret and in an offline backup.
- **Package:** built offline from vendored crates (`cargo vendor`), contains
  CLI, KDE app, `.desktop` file, a udev rule (Proxmark3 for the logged-in
  user via `uaccess`, ignored by ModemManager), and as documentation the
  README, DESIGN, CHANGELOG and the SBOM.

### Public copy

The public repository only gets releases. `packaging/ci-github.sh <tag>`:

1. downloads the files of the release in the working repository (RPMs,
   `SHA256SUMS(.asc)`, key, SBOM) and verifies the checksums;
2. refuses the copy if the files of the tag, the release files or the
   RPMs' URL tag name the address of the working repository's server;
3. creates **one snapshot commit**: the file tree of the tag, without the
   development history, parent = the previous snapshot. `main` is thus a
   chain "DESFireVault 1.1.0" → "1.2.0" → … Author and committer are
   neutral (`DESFireVault release`), date of the tag; the message contains
   the CHANGELOG.md sections since the previous snapshot;
4. pushes `main` and the tag over SSH with a deploy key (host key pinned),
   never with force; if `main` does not end in a snapshot of its own or a
   newer version is already there, it stops without changing anything;
5. creates the release and attaches the files. Running it again is
   harmless: an existing release only gets its text brought up to date.

## Development cards

- `dev-cards.local` (not in Git): allow list of the UIDs that tests may
  write to and that `scripts/format_dev_card` may format. Implants and cards
  with real data are never on it.
- `cards.local.md` (not in Git): shared reference label ↔ UID ↔ state
  (several EV3 cards, an EV1 key fob whose other applications stay
  untouched).
- Tests use their own AIDs (`F0DF7E` low level, `F0DF57`–`F0DF5F` vault),
  never the real vault AID `F0DF56`; failed runs clean up their test vault
  themselves.
- `desfirevault watch [--notify]` shows live whether card/implant/key have
  contact (for positioning). Long polling runs strain the USB port (the
  Proxmark draws a lot of current with the field on; a laptop's USB-C port
  once shut down) – hence one connection attempt per poll, ~2 polls/s.

## Open points

Version 1.2 is done (see milestones). Open, in this order:

0. **Check on real hardware what 1.1 and 1.2 brought:** network disconnect
   (real `nmcli networking off`), SSH agent mode with a real card (card
   away/back), start in the tray under Plasma, the new dialogs, About page,
   PICC dialog with password and factory key. Everything is tested
   automatically, but not by hand with a card.
1. ✅ **EV1 tested on real hardware** (2026-11-29, EV1 key fob, HW
   01.00 / SW 01.04, 8 KiB): `dev-selftest` (AES with EV1 secure messaging,
   encrypted backup file with transaction, ChangeKey, access rights) and
   `dev-vault-selftest` (create vault, unlock, change password and recovery
   key, two-factor on/off, offline option, delete) passed, as did
   `dev-clone-selftest` (EV1 → EV3). AES authentication with this key fob
   occasionally fails on the radio side ("reader did not answer in time");
   the retries in the vault code catch it. Open: the app with a real vault
   on EV1.
2. **Plasma applet** modelled on plasma-vault (state over D-Bus).
3. **Flipper One:** panel app with `flipctl-app` as an AppImage, and a
   `.deb` of the KDE app for the Desktop profile; see "User interface
   (Flipper One)".
4. **FIDO2 over NFC** is implemented, but not usable with a Proxmark3 Easy +
   YubiKey because of the weak coupling; needs a better reader.
5. **CI:** hardware-in-the-loop job (Proxmark3 + development card at the
   aarch64 runner), reproducible builds. Raise `p224` to 0.14 once stable
   (then drop the RUSTSEC-2026-0387 exception in `deny.toml`).
6. **Random UID** is tested only against the software card – deliberately,
   because it is irreversible. The tool cannot go back to a DES PICC key
   (AES only); the pm3 client could.
7. **Console warnings** (Wayland popup, Kirigami, portal): issue #25.
8. **Several readers** at once: works with one instance per port; details in
   issue #26.
9. **Later:** PC/SC readers, more entry types (issue #24), MIFARE Classic
   (issue #4), optional FIPS profile (issue #16).
10. **BIP39 in other languages** (today English only, `entry.rs`): the
    language has to be stored per entry, which touches the vault format.
    Czech, Italian and Portuguese are plain ASCII. Spanish (334 words) and
    French (366) have accents, but stay unique without them, so the
    Flipper shows and accepts `abaco` for `ábaco`; the seed is still derived
    from the real word. Japanese, Korean and Chinese cannot be shown with
    the Flipper's fonts – desktop only there.

## Milestones

1. ✅ Repo, pm3 transport, `GetVersion` on a real card, firmware updater.
2. ✅ DESFire EV2 secure messaging (AES-128), hardware self-test.
3. ✅ Vault core: header and key slots, entries, hardened memory, robustness
   against radio dropouts, CLI `init` / `add` / `list` / `show` / `remove` /
   `passwd` / `add-recovery` / `wipe`.
4. ✅ FIDO2 (hmac-secret) as a key slot – tested over USB on real hardware
   (YubiKey 5); NFC implemented, but see open points.
5. ✅ KDE app (Kirigami, tray icon) with setup, unlock, entries, adding with
   verification questions, card information, card settings (PICC opt-ins,
   tested on real EV3s) and vault settings.
6. ✅ CI/CD: staged pipeline, signed RPMs, registry, releases only by tag,
   `cargo deny`.
7. ✅ **Version 1.0.0:** two-factor (2 of n, tested on a real EV3), named
   unlock methods and "Which key is this?", passwords from 8 characters with
   a warning, German translation, full SSH validation.
8. ✅ **1.0.3:** network off while the vault is open (issue #1); dnf repo
   file with both keys (issue #6). **1.0.4:** SSH keys in the SSH agent
   while the vault is open and the card present (issue #2).
9. ✅ **Version 1.1.0** (milestone v1.1): everything from 1.0.1–1.0.4, plus
   start at login in the tray (issue #10), clearer dialogs for changing the
   password and renaming (issue #9), copy of every release `X.Y.0` to GitHub
   (issue #7).
10. ✅ **Version 1.2.0** (milestone v1.2): cloning to a second card (#15),
    SSH agent mode (#17), backup file (#18), documentation of memory use,
    security features and cryptography (#19–#21), About page (#22), UI
    changes (#23); EV1 tested on real hardware. 1.2.1: PICC keys as
    passwords, factory key preselected.
11. ✅ **Version 1.3.0** (milestone v1.3): documentation in English
    (#27), several readers chosen by USB socket (#26), README rewritten,
    Flipper One app as a preview (`flipper/`, not released).
12. ⏳ v1.4: more entry types (#24), console warnings to watch (#25),
    panic password (#36), YubiKey challenge-response (#37).
13. ⏳ v1.5: MIFARE Classic and an overview of all card types in the app
    (issue #4), optional FIPS profile (#16); applet, Flipper One.
