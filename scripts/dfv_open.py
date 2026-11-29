#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent reference implementation of the DESFireVault format
(docs/KRYPTO.md): opens a backup file (.dfvbak) with the password and/or the
recovery key and prints the entries. Written from the specification, not
from the Rust code, so that other tools and auditors can check it.

Needs: python3-cryptography and python3-argon2-cffi (Fedora packages).

    scripts/dfv_open.py backup.dfvbak --password
    scripts/dfv_open.py backup.dfvbak --recovery          # asks for the key
    scripts/dfv_open.py backup.dfvbak --password --recovery   # two-factor
    scripts/dfv_open.py backup.dfvbak --password --show-card-keys

--show-card-keys prints the DESFire application keys (for reading the card
with other DESFire tools: key 1 reads file 01, full encryption). Secrets are
printed in plain text - mind who is watching.
"""
import argparse
import base64
import datetime
import getpass
import hashlib
import struct
import sys

try:
    from argon2.low_level import Type, hash_secret_raw
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as e:  # pragma: no cover
    sys.exit(f"missing Python package: {e.name} (dnf install python3-cryptography python3-argon2-cffi)")

MAGIC = b"DFV1"
BACKUP_MAGIC = b"DFVBAK01"
KIND_PASSWORD, KIND_RECOVERY, KIND_FIDO2 = 1, 2, 3
ENTRY_KINDS = {1: "BIP39 seed", 2: "BIP39 passphrase", 3: "text", 4: "SSH key"}


# ---- primitives -------------------------------------------------------------

def hkdf(ikm: bytes, salt: bytes, info: bytes, n: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)


def argon2id(password: bytes, salt: bytes, m_kib: int, t: int, p: int) -> bytes:
    return hash_secret_raw(password, salt, time_cost=t, memory_cost=m_kib,
                           parallelism=p, hash_len=32, type=Type.ID, version=19)


def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """HChaCha20 (draft-irtf-cfrg-xchacha): subkey for XChaCha20."""
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))

    def qr(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xchacha20poly1305_decrypt(key: bytes, nonce24: bytes, ct: bytes, aad: bytes) -> bytes:
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).decrypt(b"\0\0\0\0" + nonce24[16:], ct, aad)


def gf_mul(a: int, b: int) -> int:
    """GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def gf_inv(x: int) -> int:
    r = 1
    for _ in range(254):
        r = gf_mul(r, x)
    return r


# ---- parsing ----------------------------------------------------------------

class Reader:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError("truncated")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack("<H", self.take(2))[0]
    def u32(self): return struct.unpack("<I", self.take(4))[0]
    def u64(self): return struct.unpack("<Q", self.take(8))[0]
    def done(self): return self.i == len(self.b)


def parse_backup(data: bytes):
    if data[:8] != BACKUP_MAGIC:
        raise ValueError("not a DESFireVault backup file")
    body, digest = data[:-32], data[-32:]
    if hashlib.sha256(body).digest() != digest:
        raise ValueError("checksum wrong: the file is damaged")
    r = Reader(body[8:])
    header_size, body_size = r.u32(), r.u32()
    header = r.take(r.u32())
    sealed = r.take(r.u32())
    assert r.done()
    return header_size, body_size, header, sealed


def parse_params(r):
    return {"m_kib": r.u32(), "t": r.u32(), "p": r.u32()}


def encode_public(kind, s) -> bytes:
    """The slot's public parameters, exactly as in the header (for the AAD)."""
    out = b""
    if kind == KIND_PASSWORD:
        out += s["salt"] + struct.pack("<III", s["m_kib"], s["t"], s["p"])
    elif kind == KIND_RECOVERY:
        out += s["salt"]
    elif kind == KIND_FIDO2:
        out += bytes([len(s["credential_id"])]) + s["credential_id"] + s["hmac_salt"]
        out += bytes([int(s["pin_required"]) | (2 if s["password"] else 0)])
        if s["password"]:
            pw = s["password"]
            out += pw["salt"] + struct.pack("<III", pw["m_kib"], pw["t"], pw["p"])
    return out


def parse_header(h: bytes):
    if h[:4] != MAGIC:
        raise ValueError("not a DESFireVault header")
    (length,) = struct.unpack("<H", h[4:6])
    r = Reader(h[6:6 + length])
    version = r.u8()
    if version not in (1, 2):
        raise ValueError(f"unsupported header version {version}")
    vault_id = r.take(16)
    threshold = r.u8() if version == 2 else 1
    slots = []
    for _ in range(r.u8()):
        kind = r.u8()
        sr = Reader(r.take(r.u16()))
        s = {"kind": kind, "x": sr.u8() if version == 2 else 0}
        if kind == KIND_PASSWORD:
            s["salt"] = sr.take(16)
            s.update(parse_params(sr))
        elif kind == KIND_RECOVERY:
            s["salt"] = sr.take(16)
        elif kind == KIND_FIDO2:
            s["credential_id"] = sr.take(sr.u8())
            s["hmac_salt"] = sr.take(32)
            flags = sr.u8()
            s["pin_required"] = bool(flags & 1)
            s["password"] = None
            if flags & 2:
                pw = {"salt": sr.take(16)}
                pw.update(parse_params(sr))
                s["password"] = pw
        else:
            raise ValueError(f"unknown slot type {kind}")
        s["nonce"] = sr.take(24)
        s["wrapped"] = sr.take(48)
        assert sr.done()
        slots.append(s)
    assert r.done()
    return {"version": version, "vault_id": vault_id, "threshold": threshold, "slots": slots}


def aad(hdr, s) -> bytes:
    a = MAGIC + bytes([hdr["version"]]) + hdr["vault_id"]
    if hdr["version"] == 2:
        a += bytes([hdr["threshold"], s["x"]])
    return a + bytes([s["kind"]]) + encode_public(s["kind"], s)


# ---- factors ----------------------------------------------------------------

def recovery_secret(text: str) -> bytes:
    norm = "".join({"0": "O", "1": "I", "8": "B"}.get(c, c) for c in text.upper() if c.isalnum())
    raw = base64.b32decode(norm + "=" * (-len(norm) % 8))
    secret, check = raw[:20], raw[20:]
    if len(raw) != 22 or hashlib.sha256(b"DFV1 recovery checksum" + secret).digest()[:2] != check:
        raise ValueError("recovery key invalid (typo?)")
    return secret


def kek_for(hdr, s, password, recovery):
    vid = hdr["vault_id"]
    if s["kind"] == KIND_PASSWORD and password is not None:
        a = argon2id(password, s["salt"], s["m_kib"], s["t"], s["p"])
        return hkdf(a, vid, b"DFV1 kek password", 32)
    if s["kind"] == KIND_RECOVERY and recovery is not None:
        return hkdf(recovery, s["salt"] + vid, b"DFV1 kek recovery", 32)
    return None  # FIDO2 slots need the security key (hmac-secret), see KRYPTO.md


def open_slots(hdr, password, recovery):
    opened = []
    for s in hdr["slots"]:
        kek = kek_for(hdr, s, password, recovery)
        if kek is None:
            continue
        try:
            payload = xchacha20poly1305_decrypt(kek, s["nonce"], s["wrapped"], aad(hdr, s))
        except Exception:
            continue
        opened.append((s["x"], payload))
    return opened


def combine(hdr, opened) -> bytes:
    if hdr["threshold"] == 1:
        return opened[0][1]
    for i, (x1, y1) in enumerate(opened):
        for x2, y2 in opened[i + 1:]:
            if x1 != x2:
                inv = gf_inv(x1 ^ x2)
                coef = bytes(gf_mul(a ^ b, inv) for a, b in zip(y1, y2))
                return bytes(y ^ gf_mul(c, x1) for y, c in zip(y1, coef))
    raise SystemExit("this vault needs two unlock methods (e.g. --password --recovery)")


# ---- body -------------------------------------------------------------------

def open_body(dek: bytes, vault_id: bytes, sealed: bytes):
    key = hkdf(dek, vault_id, b"DFV1 body", 32)
    (n,) = struct.unpack("<H", sealed[:2])
    assert len(sealed) == 2 + n
    plain = xchacha20poly1305_decrypt(key, sealed[2:26], sealed[26:], MAGIC + b" body" + vault_id)
    r = Reader(plain)
    if r.u8() != 1:
        raise ValueError("unsupported body version")
    next_id = r.u32()
    entries = []
    for _ in range(r.u16()):
        kind, eid, created = r.u8(), r.u32(), r.u64()
        label = r.take(r.u8()).decode()
        payload = r.take(r.u16())
        entries.append((eid, kind, label, created, payload))
    extra = {"keks": 0, "names": [], "flags": 0, "agent": []}
    if not r.done():
        n = r.u8()
        r.take(64 * n)
        extra["keks"] = n
    if not r.done():
        for _ in range(r.u8()):
            r.take(32)
            extra["names"].append(r.take(r.u8()).decode())
    if not r.done():
        extra["flags"] = r.u8()
    if not r.done():
        extra["agent"] = [r.u32() for _ in range(r.u8())]
    return next_id, entries, extra


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("file")
    ap.add_argument("--password", action="store_true", help="ask for the vault password")
    ap.add_argument("--recovery", action="store_true", help="ask for the recovery key")
    ap.add_argument("--show-card-keys", action="store_true", help="print the DESFire application keys")
    args = ap.parse_args()

    _, _, header, sealed = parse_backup(open(args.file, "rb").read())
    hdr = parse_header(header)
    kinds = {1: "password", 2: "recovery key", 3: "FIDO2 security key"}
    print(f"vault {hdr['vault_id'].hex()}  header v{hdr['version']}, "
          f"{hdr['threshold']} method(s) needed: " + ", ".join(kinds[s["kind"]] for s in hdr["slots"]))

    password = getpass.getpass("password: ").encode() if args.password else None
    recovery = recovery_secret(getpass.getpass("recovery key: ")) if args.recovery else None
    opened = open_slots(hdr, password, recovery)
    if not opened:
        raise SystemExit("no slot opened: wrong password / recovery key")
    dek = combine(hdr, opened)

    if args.show_card_keys:
        for label, name in [(b"DFV1 card key 0 (app master)", "key 0 (master)"),
                            (b"DFV1 card key 1 (read)", "key 1 (read)"),
                            (b"DFV1 card key 2 (write)", "key 2 (write)")]:
            print(f"AES {name}: {hkdf(dek, hdr['vault_id'], label, 16).hex().upper()}")

    _, entries, extra = open_body(dek, hdr["vault_id"], sealed)
    for eid, kind, label, created, payload in entries:
        when = datetime.datetime.fromtimestamp(created, datetime.timezone.utc).strftime("%Y-%m-%d")
        kind_name = ENTRY_KINDS.get(kind, f"type {kind}")
        value = payload.hex() if kind == 1 else payload.decode("utf-8", "replace")
        note = "  (BIP39 entropy, hex)" if kind == 1 else ""
        print(f"#{eid} {kind_name} \"{label}\" ({when}): {value}{note}")
    if extra["names"]:
        print("method names:", ", ".join(extra["names"]))
    if extra["flags"] & 1:
        print("option: network off while open")


if __name__ == "__main__":
    main()
