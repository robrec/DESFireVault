# DESFireVault – Flipper One panel app

The interface for the Flipper One's built-in display (256×144), built with
`flipctl-app` from [flipctl-slint](https://github.com/flipperdevices/flipctl-slint).
Design and decisions: [DESIGN.md](../DESIGN.md), "User interface (Flipper One)".

Status: reader and card are watched; a one-factor vault with a password is
unlocked to its entry list (names and kinds, no secrets shown yet), with the
"network off" option honoured and a lock after 5 minutes without a key.
The Proxmark3 port is `/dev/ttyACM0`, or `DESFIREVAULT_PM3`.

This directory is a Cargo workspace of its own (Slint needs Rust ≥ 1.92); the core
crates (`vault`, `desfire`, `pm3`, `fido2`) are taken by path. The main workspace
excludes it.

## Build and test (aarch64 host)

    cargo test
    DESFIREVAULT_RENDER=1 cargo test      # leaves target/render/start.png
    cargo build --release

Packaging as `desfirevault-aarch64.fap.AppImage` into `~/Apps/NFC/` and testing in
the emulator is done by a separate tooling repository (emulator setup, AppImage build
chain, CI).

All texts are English and printable ASCII only: the panel fonts have no other
glyphs.
