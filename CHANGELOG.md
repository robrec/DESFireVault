# Changelog

All changes per version. Every new version gets a section
`## <version> – <date>` here; the release pipeline puts it into the release
text and stops if it is missing. Changes that are not released yet go under
`## Unreleased`. Numbers like (#12) are issues of the working repository,
not of the public GitHub repository.

## 1.3.0 – 2026-12-05

### Added
- Several Proxmark3 readers (#26): menu → "Reader" lists the Proxmark3
  connected now, named by the USB socket they are plugged into
  (`/dev/serial/by-path`; `ttyACM0`/`ttyACM1` depend on the plugging
  order, and two Proxmark3 share one `by-id` name). The choice applies at
  once and is saved (`~/.config/desfirevault/settings`). Which reader a
  window uses: the port on the command line, else the saved one, else the
  only Proxmark3 connected, else `/dev/ttyACM0`. Changing the reader with
  the vault open locks it first.
- One window per reader: with more than one reader connected, the window
  title, the menu and the tray tooltip name the reader; "Start at login"
  in a window started with a port creates an entry of its own that starts
  it with that reader again.
- Flipper One (preview, not released): a native app for the built-in
  display in `flipper/` – reader and card detection (also random UIDs),
  unlocking with the password on the device's keyboard, the entry list,
  "network off", automatic locking. See README, "Flipper One (preview)".

### Documentation
- README rewritten: highlights, screenshots, how much fits on a card,
  why it is hard to break (attacker table, guessing times), the Flipper
  One preview.

## 1.2.12 – 2026-12-03

### Security
- **Removed: security keys registered in advance** (added in 1.2.5, #30).
  Such a slot was made without the key through a P-256 key agreement whose
  public values are stored in the card's header, which anyone can read
  without a key (and in every backup file). A future quantum computer could
  compute the vault key from a copy of that header, without the security
  key. Every remaining unlock method needs the factor itself (password,
  recovery key, security key) to open its slot. (#35)
- A vault that has such a slot still opens with its other methods. The
  slot is listed as "security key registered in advance (no longer
  supported)", opens nothing, and blocks switching two-factor until it is
  removed. Remove it in the app's vault settings and add the key again as
  a normal security key when you have it at hand.
  The vault key itself stays the same: a copy of the header made while
  that slot existed still contains it.
- Gone: the commands `register-key`, `registered-keys` and
  `add-fido2 --registered`, and the section in the vault settings. Files
  saved by `register-key` (`~/.config/desfirevault/keys/`, public data only)
  are no longer read and can be deleted.

## 1.2.11 – 2026-12-03

### Fixed
- AlmaLinux / RHEL 10: `dnf install desfirevault` picked the Fedora package
  and failed ("nothing provides libQt6Qml.so.6(Qt_6.11_PRIVATE_API)") when
  the Fedora repository had also been added on that machine, because
  `.fc45` sorts as newer than `.el10`. The EL10 repository file now has
  `priority=10`, so dnf takes the EL10 package. The release text says how
  to refresh the repository file and how to switch the Fedora one off. (#33)
- Kali Linux, Debian 13, Ubuntu: the apt instructions in the release text
  had a placeholder `SUITE` in the repository line, so pasting them as they
  were failed with "404 Not Found" / "does not have a Release file". The
  line now fills in the system's code name from `/etc/os-release` itself;
  checked on all four systems. (#34)

## 1.2.10 – 2026-12-03

### New
- Debian packages for **Kali Linux, Debian 13, Ubuntu 26.04 LTS and
  Ubuntu 26.10** (x86_64 / arm64), each built on its system, in every
  release and in the package registry (one suite per system):
  `desfirevault` is the command line program alone – no Qt, no desktop,
  it needs little more than the C library – and `desfirevault-gui` the
  KDE app on top. (#31)

### Documentation
- README "Installation": which package for which system, checking the
  download, and the commands for Fedora, AlmaLinux / RHEL 10 and the
  Debian family. (#31)

## 1.2.9 – 2026-12-03

### New
- Packages for **AlmaLinux / RHEL 10** (`.el10`, built on EL10 with its Qt
  6.10 and KDE from EPEL), next to the Fedora packages, in every release
  and in a repository of their own (`desfirevault-el10.repo`). The Fedora
  RPM could not be installed there: the app's QML is compiled against the
  exact Qt of the system ("nothing provides
  libQt6Qml.so.6(Qt_6.11_PRIVATE_API)"). (#32)

### Documentation
- Installation for Fedora and AlmaLinux / RHEL 10, with the dnf4
  (`--add-repo`) and dnf5 (`addrepo`) way to add the repository. (#32)

## 1.2.8 – 2026-11-30

### Documentation
- README and DESIGN rewritten for the public repository: installation
  from the releases (x86_64 and aarch64, checking checksums and signature),
  how releases are made, the features since 1.2.3; internal infrastructure
  details removed.

## 1.2.7 – 2026-11-30

### Changed
- Onlooker warning and log name who is capturing the screen (or using the
  camera or microphone): program name, program file and process ID, also
  for programs that put their name only on their PipeWire client (e.g.
  Spectacle, browsers sharing through the desktop portal). The process ID
  comes from the socket credentials and cannot be faked by the program.

## 1.2.6 – 2026-11-30

### Changed
- The address of the project's own git server is gone from everything
  public: the SBOM, the About page (source code, issues and documentation
  now link to the GitHub repository), the RPM's URL and the README
  (install instructions refer to the repository file attached to every
  release). The GitHub copy leaves out the repository file and stops if
  the address shows up anywhere it would copy.

### Fixed
- Clipboard: the bar said "Pasted 3×" right after copying, without any
  pasting. The desktop itself reads a new clipboard entry at once (Qt,
  KDE's clipboard history, KWin's bridge to X11 programs), and every text
  format asked for counted on its own. Now reads in the first second do
  not count and reads close together count once: the number starts at 1
  with the first real paste or another program reading it.

## 1.2.5 – 2026-11-30

### New
- Security keys registered in advance (#30): register a backup key once
  (Vault settings → "Register a key for later …", CLI
  `desfirevault register-key <name>`) and add it to vaults later without
  having it at hand ("Add to this vault", CLI `add-fido2 --registered
  <name>`). Only public data is kept (`~/.config/desfirevault/keys`): a
  public key derived from the key's hmac-secret; the vault slot is made
  with an ephemeral P-256 key agreement and opens only with the key.
  Two-factor can be switched without fetching the key. All vaults with the
  same registered key share one secret of the key – the price of not
  needing it at hand; the app says so.
- Unlock methods of a kind this version does not know (from a newer
  DESFireVault) are kept unchanged and skipped instead of making the vault
  unreadable.
- Every green push to `main` gives a Gitea pre-release `build-<run>` with
  the signed RPM, SBOM and checksums (the newest five are kept).
- Onlooker log: every time a screen recorder, screen sharing, remote access
  or a program reading the keyboard shows up while DESFireVault runs, it is
  logged with the program and the time it started and ended (menu
  "Onlooker log", kept in `~/.local/state/desfirevault/observers.log`).
  New events are counted at the top of the window until marked as seen.
- Copy to the clipboard (entry list and the shown secret), without showing
  it on screen: cleared after 15 seconds, when the vault locks and when the
  app quits – only if it still holds the secret. A bar at the top counts
  down and says how often it was pasted. Marked as a password for KDE's
  clipboard history (Klipper does not keep it); clipboard-history programs
  such as CopyQ or cliphist are named as a warning. Not for seeds and SSH
  keys.

### Fixed
- The app crashed (segmentation fault) when ended with Ctrl-C or SIGTERM:
  the signal thread exited the process while Qt was still running. Now
  the signal ends Qt's event loop and the app cleans up as on "Quit"
  (network back, SSH agent and clipboard emptied). (#25)
- Console warnings: "Created graphical object was not placed in the
  graphics scene" at every page change (pages now get the page stack as
  parent), and the desktop portal warning at start, which is a wanted
  effect of the process hardening and is no longer printed. (#25)

## 1.2.4 – 2026-11-30

### Fixed
- Unlocking with a password and a security key with PIN (two-factor): when
  the key asked for its PIN, the password was cleared and had to be typed
  again. The page now keeps what was typed and only asks for the PIN.
- Card information: "Random UID" was not marked as used on a card that has
  it switched on (DESFireVault recognises such a card by its vault ID);
  it now shows "used" and "switched on for this card", also in
  `desfirevault picc info`.

### Changed
- Unlock page: the PIN field of the security key is in place from the
  start. If every key of the vault asks for its PIN on every unlock (known
  from the vault header), it is open right away; otherwise it stays greyed
  out until the key asks for it.

## 1.2.3 – 2026-11-30

### New
- SBOM (software bill of materials, CycloneDX 1.5) in the repository
  (`sbom/desfirevault.cdx.json`, written by `scripts/sbom.py`), attached to
  every release as `desfirevault-<version>.cdx.json` and installed with the
  RPM. The pipeline stops at a release tag whose SBOM does not match
  `Cargo.lock`.
- Test builds: every green push to `main` is published as a signed RPM
  in a dnf repository of its own (`desfirevault-testing.repo`), so a fix
  can be tried before the next release. Releases are not affected.

### Changed
- Card settings page redesigned (KDE form cards): card and key state at the
  top, then "Directory and applications", "PICC master key" and "Erase and
  irreversible", each with a short explanation instead of long paragraphs.
- A card with a changed PICC master key is locked: its settings are shown
  greyed out with "Unlock …". Enter the current key once (password or hex);
  the card checks it, and the settings – also hidden ones – can be seen and
  changed without typing the key for every action. It is forgotten when the
  card is taken away, on "Lock" and when you leave the page. A card with the
  factory key type stays open; the factory key is used only for an action
  you confirm.
- The RPM requires `kf6-kirigami-addons`.
- Card settings: the PICC master key row has an icon like the others.

### Fixed
- Random UID: the card answers every reader contact with a new UID, and
  the app took it for a different card each time – it locked the vault
  every few seconds and would not unlock it ("not the same card"). A card
  with random UIDs is now recognised by its vault ID (public, no key
  needed); switching a card to random UID keeps it recognised.
- "ILLEGAL_COMMAND_CODE" now and then (a radio glitch: a command reached
  the card out of order): such errors are retried automatically, with up to
  five attempts and longer pauses, also for the card information and the
  PICC master key. A change itself is never repeated blindly.
- A vault was shown as "unfinished setup" after a single failed read; the
  header is now read again several times first, and the card of an open
  vault is never shown as unfinished.
- A card that hides its application list: the card settings showed the
  factory defaults instead of the real settings, and "Apply …" stayed
  disabled. The card only shows its settings with the PICC master key; the
  page now says so and reads them with the key ("Show with the PICC key
  …"). The card information shows "hidden" instead of guessing. (#28)
- On such a card an AES PICC master key was taken for a DES key and
  refused as wrong – changing the key or the settings, the random UID and
  formatting failed. The key is now tried as AES and as Triple DES. (#28)
- CLI `desfirevault picc settings` on such a card started from the factory
  settings and could have reset the other setting; it now reads the real
  settings with the PICC master key first. (#28)
- Copy to a second card: an original or a new card hiding its applications
  is recognised (the original only stopped with a card error, a hidden
  new card was checked again and again).

### Documentation
- README: the demo is now an animated GIF of the five main steps (GitHub
  does not play a video embedded from the repository); the video file is
  gone.

## 1.2.2 – 2026-11-29

### Changed
- Start page with the reader ready and no card: a picture of a card being
  placed on a reader instead of the green shield.
- Copy to a second card: on a new card of the factory key type the factory
  key is preselected (used only when "Copy now" is pressed), and PICC keys
  are asked as passwords by default – as in the card settings since 1.2.1.
- About page and README: contact only through the Matrix room
  `#desfirevault:hbme.sh` (no e-mail address any more).

### Documentation
- README, DESIGN, CHANGELOG and the documents in `docs/` are now in English.
  `docs/KRYPTO.md` is now `docs/CRYPTO.md`, `docs/SICHERHEITSFUNKTIONEN.md`
  is now `docs/SECURITY-FEATURES.md` (the old names point to the new ones).
  The app itself stays English and German. (#27)

## 1.2.1 – 2026-11-29

### Fixed
- Card settings: format, change settings and random UID reported "at least
  12 characters" although a valid key had been entered. The dialog checked a
  new key that these actions do not have.

### Changed
- PICC master key: passwords are now the normal case. On a card with the
  factory key type the current key is preselected and visible as the factory
  key (16 zero bytes), otherwise as a password; hex only as the exception. A
  new key is derived from a password by default. The same in the CLI (Enter
  = factory key or password).

## 1.2.0 – 2026-11-29

Milestone v1.2. Includes 1.1.4.

### New
- Menu item "About DESFireVault": version, licence, author and contact,
  links to source code, issues and documentation. (#22)
- Rename entries (pencil in the entry list; CLI `desfirevault rename <id>
  <label>`). (#23)
- Before a BIP39 seed is shown, a dialog warns that nobody may watch; the
  words appear only after confirmation. (#23)
- Footer on all pages with card type, UID and free memory. (#23)
- Card information explains every card feature (info button). (#23)

### Changed
- Better icons for SSH keys (key) and the SSH agent (terminal). (#23)
- On cards without EV2 security the warning banner shows only the first
  sentence and points to the card information. (#23)
- Memory display: free instead of used memory.

### Fixed
- The copy to GitHub silently stopped on release tags (the checkout replaces
  the annotated tag; `git fetch --tags` refused to overwrite it).

### Documentation
- Demo video in the README; screenshots cropped to the window and brought to
  a uniform size.

## 1.1.4 – 2026-11-29

Also includes 1.1.3, which was not released: switching "PIN on every
unlock" for security keys on and off later (#14).

### New
- Copy a vault to a second card (Vault settings → "Copy to a second card
  …"): an exact twin with all unlock methods, two-factor, entries, names and
  options. Optionally the PICC master key, the card settings and – after
  explicit confirmation – the random UID are copied as well. Only empty cards
  are accepted (factory-new or erased with DESFireVault), so nothing else is
  overwritten. Tested on real hardware (EV1 → EV3). (#15)

- Backup file: save the vault as a file (Vault settings → "Save backup to a
  file …", CLI `desfirevault backup <file>`) and later write it to a new,
  empty card (setup of an empty card → "Restore from backup …", CLI
  `desfirevault restore <file>`). The file is encrypted just like the card
  and opens only with the vault's unlock methods. (#18)

### Changed
- SSH agent: a key goes into the agent only when you load it at the entry in
  the unlocked vault ("Load into the SSH agent") – no longer automatically on
  unlock. While the agent runs, the vault is locked for reading: its own "SSH
  agent" page (add/take out keys), its own tray icon (blue shield with key);
  "End SSH agent" locks the vault. (#17)

### Documentation
- Cryptography and data formats byte by byte for other tools and auditors
  (`docs/KRYPTO.md`, now `docs/CRYPTO.md`), with an independent Python
  reference (`scripts/dfv_open.py`, opens backup files) and test vectors.
  (#21)
- Security features and which card types have them, with MIFARE Classic for
  comparison (`docs/SICHERHEITSFUNKTIONEN.md`, now
  `docs/SECURITY-FEATURES.md`). (#20)
- Memory usage per entry and feature in the README, measured with
  `cargo run -p vault --example sizes`. (#19)

### Tested
- DESFire EV1 on real hardware (EV1 key fob 8K): hardware and vault
  self-tests passed – EV1 secure messaging, backup files, key change,
  two-factor, secure deletion.

## 1.1.3 – 2026-11-29 (not released, included in 1.1.4)

### New
- Security keys: switch "PIN on every unlock" on and off later (Vault
  settings, button in the key's row). The key is asked once; switching on
  needs its PIN. (#14)

### Fixed
- Changing the password lost the name given to the method.

## 1.1.2 – 2026-11-29

### Fixed
- "Touch your security key" and "Working with the card …" now appear above
  open dialogs. When switching two-factor off (and in all other dialogs that
  work with the card or the key) the prompt was behind the dialog and nothing
  seemed to happen. (#13)

## 1.1.1 – 2026-11-29

### New
- The tray icon shows the state: no reader, no card, empty card, problem,
  vault locked, unlocked, unlocked without card, warning. The tooltip says
  it in words. (#12)
- KDE notifications while the window is not in front: reader
  disconnected/connected, card placed, locked automatically, network back,
  SSH keys into/out of the agent, possible onlooker. (#12)

### Changed
- dnf repo file: repo data expires after one minute, so new versions show up
  in `dnf upgrade` at once.
- The RPM requires `qt6-qtsvg` (SVG tray icons).

## 1.1.0 – 2026-11-29

Milestone v1.1. Includes everything from 1.0.1 to 1.0.4.

### New
- Start at login, in the tray only (menu). Closing the window then keeps the
  app running in the tray. (#10)
- Copy of every release `X.Y.0` to the GitHub repo: one snapshot without
  development history, tag and release with RPMs. (#7)

### Fixed
- Vault settings: its own "Change password …" dialog; the rename dialog says
  that it only changes the name; errors appear in the dialog instead of
  hidden behind it. (#9)
- The app's port parameter (`desfirevault-gui /dev/ttyACM1`) had no effect.

### Documentation
- README and DESIGN brought up to date with 1.1. (#11)

## 1.0.4 – 2026-11-29 (not released, included in 1.1.0)

### New
- SSH keys from the vault in the SSH agent while the vault is open and the
  card is on the reader; out when the card has been gone for about 10 s or
  the vault locks. Crash-safe, gpg-agent is refused. (#2)

## 1.0.3 – 2026-11-28

### New
- Opt-in per vault: disconnect the network while the vault is open (after
  asking, through NetworkManager); back on when locking, also after a crash,
  logout or Ctrl-C. (#1)

### Fixed
- Includes 1.0.2: own dnf repo file with package and registry key. (#6)

## 1.0.2 – 2026-11-28 (not released, included in 1.0.3)

### Fixed
- dnf rejected the signed packages ("wrong key?"): Gitea's repo file names
  only the registry key. Own repo file with both keys. (#6)

## 1.0.1 – 2026-11-28 (not released, included in 1.0.3)

### New
- Derive the PICC master key from a password (Argon2id, described in
  DESIGN.md for other tools). (#5)

### Changed
- The vault stays open when the card is gone for a moment; reading and
  writing wait for it. It locks when the screen is locked.
- README: screenshots, section on the onlooker warning and its limits.
- Build without linker/Qt/GPG_TTY warnings; x86_64 only on request.

## 1.0.0 – 2026-11-28

### New
- Vault settings in the app: unlock methods with names, "Which key is
  this?", password, recovery key, spare security keys, delete.
- Two-factor: any two unlock methods (2-of-n), switched on and off with two
  methods, all methods stay.
- Passwords from 8 characters, with a warning below 12.
- German translation (follows LANGUAGE/LANG).
- Full validation of OpenSSH keys; card information shows the unlock
  methods.
- Warning when someone could be watching (screen sharing, recording, remote
  access, X11, keyboard readers), confirmation before showing. (#3)

### Security
- p256 0.14 (constant time, RUSTSEC-2026-0387); `cargo deny` in the CI.

## 0.1.0 – 2026-11-28

- First package: CLI and KDE app, DESFire EV2/EV3 (EV1 fallback), FIDO2 over
  USB.
