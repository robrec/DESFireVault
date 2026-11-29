# Changelog

All changes per version. Every new version gets a section
`## <version> – <date>` here; the release pipeline puts it into the Gitea and
the GitHub release and stops if it is missing. Changes that are not released
yet go under `## Unreleased`. Numbers like (#12) are Gitea issues.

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
