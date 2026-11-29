# Security features and card types

Which security features exist, which ones DESFireVault uses and which card
types have them. MIFARE Classic is listed for comparison – in preparation
for version 1.5 (issue #4); DESFireVault does not support it yet. For the
card on the reader the app shows the same overview under **Card
information** (DESFire), with a "used" mark.

Symbols: ✅ present · ⚠️ present, but weak or limited · ❌ not present ·
**used** = DESFireVault uses it.

## 1. Features of the card

| Feature | MIFARE Classic (1K/4K, EV1) | DESFire EV1 | DESFire EV2 | DESFire EV3 | DESFireVault |
|---|---|---|---|---|---|
| Card cryptography | ⚠️ Crypto1, 48 bit – broken | ✅ AES-128 (also DES/3DES) | ✅ AES-128 | ✅ AES-128 | **used**: AES-128 for all keys |
| Mutual authentication card ↔ reader | ⚠️ Crypto1 (keys can be recovered from the card in seconds to minutes) | ✅ | ✅ | ✅ | **used** |
| Encrypted radio link | ⚠️ Crypto1 stream – recorded data can be decrypted | ✅ EV1 scheme (AES, running MAC) | ✅ EV2 secure messaging | ✅ EV2 secure messaging | **used**: body fully encrypted, header with MAC |
| Protection against replaying and reordering commands | ❌ | ⚠️ only through the running MAC | ✅ command counter + transaction ID | ✅ like EV2 | **used** (EV2/EV3) |
| Session keys | ⚠️ Crypto1 | ⚠️ from 2 × 8 random bytes | ✅ AES-CMAC from 2 × 16 random bytes | ✅ like EV2 | **used** |
| Tear-proof writes (transactions) | ❌ (value blocks only) | ✅ backup files + commit | ✅ | ✅ | **used**: header and body as backup files |
| Access rights | ⚠️ per sector, keys A/B | ✅ per file, up to 14 keys per application | ✅ | ✅ | **used**: read key 1, write key 2 |
| Separate applications on one card | ⚠️ only through sectors | ✅ up to 28 applications | ✅ | ✅ | **used**: own application `F0DF56` |
| Authenticity check (NXP originality signature) | ✅ (Classic EV1) | ❌ | ✅ | ✅ | **used**: checked in the card information |
| Random UID (privacy) | ❌ | ✅ | ✅ | ✅ | optional (card settings, irreversible) |
| PICC master key (protects the whole card) | ❌ (sector keys only) | ✅ (factory state DES) | ✅ | ✅ | optional: set an AES key (card settings) |
| Several key sets / key rolling | ❌ | ❌ | ✅ | ✅ | not needed (the vault rewraps its own keys) |
| Transaction MAC files | ❌ | ❌ | ✅ | ✅ | not used (for payment systems) |
| Delegated applications | ❌ | ❌ | ✅ | ✅ | not used (for card issuers) |
| Virtual card / proximity check against relay attacks | ❌ | ❌ | ✅ | ✅ | not used (for access control) |
| Secure Dynamic Messaging (SUN/SDM) | ❌ | ❌ | ❌ | ✅ | not used (tap URLs) |
| Transaction timer | ❌ | ❌ | ❌ | ✅ | not used |
| Certification | – | Common Criteria EAL4+ | EAL5+ | EAL5+ | – |
| Usable memory | 1K: 752 B, 4K: 3440 B | 2/4/8 KiB | 2/4/8 KiB (among others) | 2/4/8 KiB | vault from 4 KiB (see README, memory usage) |
| Supported by DESFireVault | ❌ (planned for v1.5) | ✅ with limitations, tested on real hardware | ✅ | ✅ tested on real hardware | |

**Assessment for a vault**

* **EV2/EV3** – recommended. All protection layers of the card apply.
* **EV1** – usable. The command counter and the stronger session key
  derivation are missing; the app points this out. The vault's own
  encryption (section 2) is the same.
* **MIFARE Classic** – the card itself protects practically nothing: its
  keys can be recovered from the card with simple hardware, the radio traffic
  can be decrypted, there are no transactions. A vault on it would be
  protected only by its own encryption (section 2) – that is enough for
  confidentiality, but anyone with a reader can copy the encrypted data and
  guess passwords offline, and an interrupted write can destroy data (so
  always keep a backup there). The memory is also small (1K: 752 B).

## 2. Features of DESFireVault (on the computer – the same for every card)

| Feature | Effect | Details |
|---|---|---|
| Own encryption of the entries | secrets stay confidential even if the card is read out | XChaCha20-Poly1305 with a random 256-bit DEK ([CRYPTO.md](CRYPTO.md)) |
| Password with Argon2id | each guess costs ≈ 1 s and 256 MiB | minimum costs are enforced when reading |
| Recovery key | 160-bit random key on paper, with checksum | |
| FIDO2 security key | the secret stays in the key (`hmac-secret`), optional PIN | PIN can be switched on/off later |
| Two-factor (2 of n) | one stolen method alone is worthless | Shamir over GF(2⁸) |
| Tamper protection | changed header parameters or bodies are detected | AAD, Poly1305 |
| Hardened memory | keys cannot be swapped out, wiped after use, no core dumps | limit: root/kernel |
| Read back after writing | write errors show up at once | |
| Warning about onlookers | screen sharing, recording, remote access, keylogger hints | limits in the README |
| Disconnect the network (opt-in per vault) | nothing leaks over the network while the vault is open | NetworkManager |
| SSH agent mode | keys usable without being shown; vault locked for reading meanwhile | |
| Automatic locking | inactivity, screen lock, another card | |
| Clone / backup file | a copy in case of loss; only to empty cards | |
| No default keys | the app never tries a factory key by itself (on a factory card it is only preselected; the card is asked only after confirmation) and sets no well-known keys | |
