# DESFireVault – cryptography and data formats

For other tools that want to read or write DESFireVault data, and for
auditors who want to follow what the measures achieve. Byte by byte; all
numbers little-endian unless stated otherwise. An independent reference
implementation in Python, written from this document only, is in
[`scripts/dfv_open.py`](../scripts/dfv_open.py); it opens the test vectors in
[`docs/vectors`](vectors/README.md).

Covers: header version 1/2, body version 1, backup `DFVBAK01` (DESFireVault
1.1.4 and later).

## 1. Overview

Two independent layers protect the secrets:

1. **Own encryption** (this document): the entries are encrypted with a
   random 256-bit key (DEK). The DEK is stored in the header only in wrapped
   form – once per unlock method, under a key (KEK) derived from the
   password, the recovery key or the FIDO2 security key.
2. **The card**: the data lives in a DESFire application whose AES keys are
   derived from the DEK. Reading and writing the body requires AES
   authentication with the card and runs encrypted over the radio link
   (EV2/EV3: EV2 secure messaging; EV1: EV1 scheme).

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

Layer 1 alone is enough for confidentiality; layer 2 additionally makes it
harder to read out the encrypted entries (no body without the DEK) and to
modify the card.

## 2. Algorithms

| Purpose | Algorithm | Parameters |
|---|---|---|
| password → key | Argon2id v1.3 (RFC 9106) | default m = 262144 KiB (256 MiB), t = 3, p = 1, 32-byte output; stored per method |
| key derivation | HKDF-SHA-256 (RFC 5869) | extract + expand, salt and info see below |
| wrapping and body | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) | 256-bit key, random 192-bit nonce, 128-bit tag |
| two-factor | Shamir 2-of-n over GF(2⁸) | polynomial x⁸+x⁴+x³+x+1 (AES), byte by byte |
| checksums/fingerprints | SHA-256 | |
| card | AES-128, AES-CMAC (DESFire) | application keys from HKDF |
| security key | FIDO2 CTAP2 `hmac-secret` | HMAC-SHA-256 inside the key, ECDH P-256 to the key |
| randomness | `getrandom` (kernel CSPRNG) | DEK, salts, nonces, recovery key |

Argon2id limits when reading: at least m = 65536 KiB, t = 2, p = 1 (a
manipulated header cannot lower the costs unnoticed – such methods are
refused), at most m = 4 GiB, t ≤ 64, p ≤ 16.

## 3. Header (card file 00, readable without authentication)

```
"DFV1" | len u16 | body
body (version 1):  01 | vault_id [16] | n u8 | slot*n
body (version 2):  02 | vault_id [16] | threshold u8 | n u8 | slot*n
slot:              kind u8 | len u16 | slot_body (len bytes)
slot_body (V1):    public | nonce [24] | wrapped [48]
slot_body (V2):    x u8 | public | nonce [24] | wrapped [48]
```

`len` counts the bytes that follow. Version 1 = each method opens on its own
(threshold 1), version 2 with `threshold` 2 = any two methods (section 7).
`vault_id` is random. `wrapped` = 32 bytes of plaintext + 16-byte tag.

`public` per method (`kind`):

| kind | method | public |
|---|---|---|
| 1 | password | salt [16] \| m_kib u32 \| t u32 \| p u32 |
| 2 | recovery key | salt [16] |
| 3 | FIDO2 | cid_len u8 \| credential_id \| hmac_salt [32] \| flags u8 \| (pw_salt [16] \| m_kib u32 \| t u32 \| p u32, only if flags & 2) |

FIDO2 `flags`: bit 0 = PIN on every unlock (the key then returns its "with
UV" secret), bit 1 = older variant "key and password" (both needed).

**Fingerprint** of a method (links names and the KEK table in the body to
the method): `SHA-256("DFV slot fingerprint" ‖ kind ‖ public)`.

## 4. KEK per method

All KEKs are 32 bytes.

* **Password**: `a = Argon2id(pw, salt, m, t, p, 32 bytes)`;
  `KEK = HKDF(ikm = a, salt = vault_id, info = "DFV1 kek password")`.
  The password is its UTF-8 bytes exactly as typed.
* **Recovery key**: 20 random bytes `rk`.
  `KEK = HKDF(ikm = rk, salt = salt ‖ vault_id, info = "DFV1 kek recovery")`.
  Written form: `rk ‖ SHA-256("DFV1 recovery checksum" ‖ rk)[0..2]` (22
  bytes) in Base32 (RFC 4648, without padding, 36 characters), in groups of
  four separated by `-` (9 groups). When reading, only letters and digits
  count, upper-cased, with `0→O`, `1→I`, `8→B`.
* **FIDO2**: the key holds a non-discoverable credential (`rk: false`,
  relying party `"desfirevault"`); nothing is stored on the key. On unlock it
  returns, through the `hmac-secret` extension with `salt1 = hmac_salt`, the
  value `h = HMAC-SHA-256(CredRandom, hmac_salt)` (32 bytes; with the PIN
  bit the UV secret). `ikm = h`, with bit 1 additionally `‖ Argon2id(pw,
  pw_salt, …)`. `KEK = HKDF(ikm, salt = vault_id, info = "DFV1 kek fido2")`.

## 5. Wrapping and AAD

```
wrapped = XChaCha20-Poly1305-Encrypt(KEK, nonce, payload, AAD)
AAD (V1) = "DFV1" | 01 | vault_id | kind | public
AAD (V2) = "DFV1" | 02 | vault_id | threshold | x | kind | public
```

With threshold 1 `payload` is the DEK, with threshold 2 the share of method
`x` (section 7). Because the AAD contains version, vault ID, threshold,
coordinate and all public parameters, unwrapping fails as soon as someone
copies a method into another vault, lowers the Argon2 costs, clears the PIN
bit or changes the threshold.

## 6. Keys derived from the DEK

All with `HKDF(ikm = DEK, salt = vault_id, info = …)`:

| info | length | use |
|---|---|---|
| `DFV1 body` | 32 | body encryption |
| `DFV1 card key 0 (app master)` | 16 | AES key 0 of the application |
| `DFV1 card key 1 (read)` | 16 | AES key 1: read the body |
| `DFV1 card key 2 (write)` | 16 | AES key 2: write header and body |

## 7. Two-factor (2-of-n)

For each byte `i` of the DEK a polynomial `f_i(x) = DEK_i ⊕ a_i·x` over
GF(2⁸) (multiplication with the AES polynomial 0x11B), `a` being 32 random
bytes. The method with the public coordinate `x ≠ 0` (unique in the header)
wraps the share `y = f(x)`. Combining two shares `(x1, y1)`, `(x2, y2)` with
`x1 ≠ x2`:

```
a   = (y1 ⊕ y2) · (x1 ⊕ x2)⁻¹
DEK = y1 ⊕ a · x1
```

One share alone is compatible with every DEK (for every DEK there is a
matching `a`) and reveals nothing. The multiplication is branch-free in the
code.

## 8. Body (card file 01)

```
sealed = len u16 | nonce [24] | XChaCha20-Poly1305(K_body, plaintext, AAD)
AAD    = "DFV1" ‖ " body" ‖ vault_id
plaintext = 01 | next_id u32 | n u16 | entry*n
            | [kek_n u8 | (fingerprint [32] | KEK [32])*kek_n]
            | [name_n u8 | (fingerprint [32] | len u8 | name)*name_n]
            | [flags u8]
            | [agent_n u8 | entry_id u32 * agent_n]
entry  = kind u8 | id u32 | created u64 (Unix time) | label_len u8 | label | len u16 | payload
```

The sections in square brackets are optional (older bodies end earlier); a
reader takes what is there.

| entry `kind` | type | `payload` |
|---|---|---|
| 1 | BIP39 seed | entropy (16–32 bytes) of the English word list |
| 2 | BIP39 passphrase | UTF-8 |
| 3 | text (password, PIN, note) | UTF-8 |
| 4 | SSH key | OpenSSH private key as text |

* **KEK table**: the KEKs of the methods, so that the open vault can rewrap
  the methods (two-factor on/off) without asking for every method again. It
  lives only in the encrypted body – whoever can read it has the DEK anyway.
* **Names**: names the user gave the methods.
* **flags**: bit 0 = disconnect the network while open.
* **agent**: from version 1.0.4, no longer used.

The body is sealed again with a fresh nonce on every save.

## 9. Card layout

* Application **`F0DF56`** (tests: `F0DF57`–`F0DF5F`), 3 AES keys, key
  settings `0x0B` (keys changeable with key 0, configuration changeable, no
  free file creation, directory freely readable).
* **File 00** – header: backup data file, communication MAC, read free,
  write key 2, change key 0. Default size 768 bytes.
* **File 01** – body: backup data file, communication **fully encrypted**,
  read key 1, write key 2, change key 0.
* Writes only with `CommitTransaction` (backup files: a tear in the middle of
  a write leaves the old state in place); afterwards DESFireVault reads back
  and compares.
* Creation: new application (keys = 16 zero bytes, per NXP), files, then
  keys 1, 2 and finally 0 set to the derived values (version 1). An
  interrupted creation is recognised by key 0 = zero key and cleaned up.
* Radio: EV2/EV3 `AuthenticateEV2First` with EV2 secure messaging (AES-CMAC,
  command counter, transaction ID); EV1 `AuthenticateAES` with the EV1
  scheme.
* With the keys from section 6 the card can be read with any DESFire tool
  (`scripts/dfv_open.py --show-card-keys` prints them).

The card's PICC master key is not part of the vault; one derived from a
password is described with a test vector in [DESIGN.md](../DESIGN.md)
("PICC key from a password").

## 10. Backup file (`.dfvbak`)

```
"DFVBAK01" | header_size u32 | body_size u32
          | header_len u32 | header (as file 00)
          | sealed_len u32 | sealed (as file 01)
          | SHA-256 over everything before [32]
```

`header_size`/`body_size` are the file sizes of the card application. The
checksum detects damage; header and body are authenticated anyway.

## 11. What the measures achieve (for auditors)

| Attack | Measure | Effect / limit |
|---|---|---|
| card or backup stolen, guessing the password | Argon2id 256 MiB, t = 3 per guess; minimum costs enforced when reading | ≈ 1 s and 256 MiB per guess on a laptop; a weak password stays weak (the app warns below 12 characters; two-factor) |
| guessing the recovery key | 160 random bits | practically impossible |
| FIDO2 method without the key | secret only in the security key (`hmac-secret`), optional PIN with retry counter in the key | worthless without the physical key |
| one method is not enough (two-factor) | 2-of-n split | one share reveals nothing about the DEK |
| manipulating the header (lower costs, swap a method, remove the PIN bit) | all public parameters in the AAD; cost floor | unwrapping fails or is refused |
| manipulating or swapping the body | Poly1305 tag, vault ID in the AAD | reading fails ("damaged") |
| recording the radio link / reading the body without the DEK | DESFire: reading only with key 1, body fully encrypted over the air | a recording shows only card encryption; no key 1 without the DEK |
| tear during a write | backup files with transaction, read-back | old or new state, never half |
| process memory | keys in locked, non-swappable memory, wiped after use, no core dumps | root/kernel still sees everything |

**Deliberately not protected**: whoever controls the computer or operating
system while the vault is open sees the secrets (see "Protection against
onlookers" in the README). The header is public: number and kind of the
methods and their parameters are readable. The algorithms are not FIPS
approved and not certified as a module (issues #8, #16).

## 12. Verifying

```sh
dnf install python3-cryptography python3-argon2-cffi
scripts/dfv_open.py docs/vectors/single.dfvbak --password
scripts/dfv_open.py docs/vectors/two-factor.dfvbak --password --recovery
```

Credentials and expected content of the test vectors:
[`docs/vectors/README.md`](vectors/README.md). To generate them again:
`cargo run -p vault --example test_vectors -- docs/vectors` (new random
values, so new files).

## 13. Versions

* Header version 1 (each method alone) and 2 (threshold, coordinates).
* Body version 1; new fields only as optional sections at the end.
* Backup `DFVBAK01`; another format would get a new digit.
* The prefix `DFV1` in magic and HKDF labels stays; a new crypto version
  would get new labels.
