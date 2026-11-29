# DESFireVault – Kryptographie und Datenformate

Für andere Werkzeuge, die DESFireVault-Daten lesen oder schreiben wollen, und
für Auditoren, die die Wirkung der Maßnahmen nachvollziehen. Byte-genau; alle
Zahlen little-endian, wenn nicht anders gesagt. Eine unabhängige
Referenzimplementierung in Python, die nur nach diesem Dokument geschrieben
ist, liegt in [`scripts/dfv_open.py`](../scripts/dfv_open.py); sie öffnet die
Testvektoren in [`docs/vectors`](vectors/README.md).

Stand: Header-Version 1/2, Body-Version 1, Backup `DFVBAK01` (DESFireVault
1.1.4).

## 1. Überblick

Zwei unabhängige Schichten schützen die Geheimnisse:

1. **Eigene Verschlüsselung** (dieses Dokument): Die Einträge sind mit einem
   zufälligen 256-Bit-Schlüssel (DEK) verschlüsselt. Der DEK steht nur
   „eingewickelt“ (wrapped) im Header – einmal pro Entsperrmethode, unter einem
   Schlüssel (KEK), der aus Passwort, Recovery-Key oder FIDO2-Security-Key
   abgeleitet wird.
2. **Die Karte**: Die Daten liegen in einer DESFire-Anwendung, deren
   AES-Schlüssel aus dem DEK abgeleitet werden. Lesen und Schreiben des Bodys
   verlangt eine AES-Anmeldung an der Karte und läuft verschlüsselt über Funk
   (EV2/EV3: EV2 Secure Messaging; EV1: EV1-Verfahren).

```
 Passwort ──Argon2id──┐
 Recovery-Key ────────┼─HKDF─► KEK (je Methode) ──XChaCha20-Poly1305──► DEK
 FIDO2 hmac-secret ───┘                                (bei 2-von-n: Anteil)
                                                                 │
                              ┌──────────────────────HKDF────────┘
                              ▼
       Body-Schlüssel (XChaCha20-Poly1305 über die Einträge)
       Karten-Schlüssel 0/1/2 (AES-128 der DESFire-Anwendung)
```

Die Schicht 1 allein genügt für die Vertraulichkeit; Schicht 2 erschwert
zusätzlich das Auslesen der verschlüsselten Einträge (ohne DEK kein Body) und
das Verändern der Karte.

## 2. Verfahren

| Zweck | Verfahren | Parameter |
|---|---|---|
| Passwort → Schlüssel | Argon2id v1.3 (RFC 9106) | Standard m = 262144 KiB (256 MiB), t = 3, p = 1, 32 Byte Ausgabe; je Methode gespeichert |
| Schlüsselableitung | HKDF-SHA-256 (RFC 5869) | Extract + Expand, Salt und Info siehe unten |
| Einwickeln (Wrap) und Body | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) | 256-Bit-Schlüssel, 192-Bit-Nonce zufällig, 128-Bit-Tag |
| Zwei-Faktor | Shamir 2-von-n über GF(2⁸) | Polynom x⁸+x⁴+x³+x+1 (AES), byteweise |
| Prüfsummen/Fingerabdrücke | SHA-256 | |
| Karte | AES-128, AES-CMAC (DESFire) | Anwendungsschlüssel aus HKDF |
| Security-Key | FIDO2 CTAP2 `hmac-secret` | HMAC-SHA-256 im Key, ECDH P-256 zum Key |
| Zufall | `getrandom` (Kernel-CSPRNG) | DEK, Salze, Nonces, Recovery-Key |

Argon2id-Grenzen beim Lesen: mindestens m = 65536 KiB, t = 2, p = 1 (ein
manipulierter Header kann die Kosten nicht unbemerkt senken – solche Methoden
werden verweigert), höchstens m = 4 GiB, t ≤ 64, p ≤ 16.

## 3. Header (Kartendatei 00, ohne Anmeldung lesbar)

```
"DFV1" | len u16 | body
body (Version 1):  01 | vault_id [16] | n u8 | slot*n
body (Version 2):  02 | vault_id [16] | threshold u8 | n u8 | slot*n
slot:              kind u8 | len u16 | slot_body (len Bytes)
slot_body (V1):    public | nonce [24] | wrapped [48]
slot_body (V2):    x u8 | public | nonce [24] | wrapped [48]
```

`len` zählt die folgenden Bytes. Version 1 = jede Methode öffnet allein
(threshold 1), Version 2 mit `threshold` 2 = zwei beliebige Methoden (Kap. 7).
`vault_id` ist zufällig. `wrapped` = 32 Byte Klartext + 16 Byte Tag.

`public` je Methode (`kind`):

| kind | Methode | public |
|---|---|---|
| 1 | Passwort | salt [16] \| m_kib u32 \| t u32 \| p u32 |
| 2 | Recovery-Key | salt [16] |
| 3 | FIDO2 | cid_len u8 \| credential_id \| hmac_salt [32] \| flags u8 \| (pw_salt [16] \| m_kib u32 \| t u32 \| p u32, nur wenn flags & 2) |

FIDO2-`flags`: Bit 0 = PIN bei jedem Entsperren (der Key liefert dann sein
„with UV“-Geheimnis), Bit 1 = ältere Variante „Key und Passwort“ (beide
nötig).

**Fingerabdruck** einer Methode (verbindet Namen und KEK-Tabelle im Body mit
der Methode): `SHA-256("DFV slot fingerprint" ‖ kind ‖ public)`.

## 4. KEK je Methode

Alle KEKs sind 32 Byte.

* **Passwort**: `a = Argon2id(pw, salt, m, t, p, 32 Byte)`;
  `KEK = HKDF(ikm = a, salt = vault_id, info = "DFV1 kek password")`.
  Das Passwort sind die UTF-8-Bytes genau wie eingegeben.
* **Recovery-Key**: 20 zufällige Byte `rk`.
  `KEK = HKDF(ikm = rk, salt = salt ‖ vault_id, info = "DFV1 kek recovery")`.
  Schreibweise: `rk ‖ SHA-256("DFV1 recovery checksum" ‖ rk)[0..2]` (22 Byte)
  in Base32 (RFC 4648, ohne Auffüllung, 36 Zeichen), in Vierergruppen mit
  `-` (9 Gruppen). Beim Einlesen zählen nur Buchstaben und Ziffern, in
  Großschreibung, dabei `0→O`, `1→I`, `8→B`.
* **FIDO2**: Der Key hält einen nicht auffindbaren Credential (`rk: false`,
  Relying Party `"desfirevault"`); nichts wird auf dem Key gespeichert. Beim
  Entsperren liefert er per Erweiterung `hmac-secret` mit `salt1 = hmac_salt`
  den Wert `h = HMAC-SHA-256(CredRandom, hmac_salt)` (32 Byte; mit PIN-Bit
  das UV-Geheimnis). `ikm = h`, bei Bit 1 zusätzlich `‖ Argon2id(pw, pw_salt,
  …)`. `KEK = HKDF(ikm, salt = vault_id, info = "DFV1 kek fido2")`.

## 5. Einwickeln und AAD

```
wrapped = XChaCha20-Poly1305-Encrypt(KEK, nonce, payload, AAD)
AAD (V1) = "DFV1" | 01 | vault_id | kind | public
AAD (V2) = "DFV1" | 02 | vault_id | threshold | x | kind | public
```

`payload` ist bei threshold 1 der DEK, bei threshold 2 der Anteil von Methode
`x` (Kap. 7). Weil die AAD Version, Tresor-ID, Schwelle, Koordinate und alle
öffentlichen Parameter enthält, schlägt das Auspacken fehl, sobald jemand
eine Methode in einen anderen Tresor kopiert, die Argon2-Kosten senkt, das
PIN-Bit löscht oder die Schwelle ändert.

## 6. Vom DEK abgeleitete Schlüssel

Alle mit `HKDF(ikm = DEK, salt = vault_id, info = …)`:

| info | Länge | Verwendung |
|---|---|---|
| `DFV1 body` | 32 | Body-Verschlüsselung |
| `DFV1 card key 0 (app master)` | 16 | AES-Schlüssel 0 der Anwendung |
| `DFV1 card key 1 (read)` | 16 | AES-Schlüssel 1: Body lesen |
| `DFV1 card key 2 (write)` | 16 | AES-Schlüssel 2: Header und Body schreiben |

## 7. Zwei-Faktor (2-von-n)

Je Byte `i` des DEK ein Polynom `f_i(x) = DEK_i ⊕ a_i·x` über GF(2⁸)
(Multiplikation mit dem AES-Polynom 0x11B), `a` 32 zufällige Byte. Methode mit
der öffentlichen Koordinate `x ≠ 0` (eindeutig im Header) wickelt den Anteil
`y = f(x)` ein. Zusammensetzen aus zwei Anteilen `(x1, y1)`, `(x2, y2)` mit
`x1 ≠ x2`:

```
a   = (y1 ⊕ y2) · (x1 ⊕ x2)⁻¹
DEK = y1 ⊕ a · x1
```

Ein Anteil allein ist mit jedem DEK verträglich (zu jedem DEK gibt es ein
passendes `a`) und verrät nichts. Die Multiplikation ist im Code
verzweigungsfrei.

## 8. Body (Kartendatei 01)

```
sealed = len u16 | nonce [24] | XChaCha20-Poly1305(K_body, plaintext, AAD)
AAD    = "DFV1" ‖ " body" ‖ vault_id
plaintext = 01 | next_id u32 | n u16 | entry*n
            | [kek_n u8 | (fingerprint [32] | KEK [32])*kek_n]
            | [name_n u8 | (fingerprint [32] | len u8 | name)*name_n]
            | [flags u8]
            | [agent_n u8 | entry_id u32 * agent_n]
entry  = kind u8 | id u32 | created u64 (Unix-Zeit) | label_len u8 | label | len u16 | payload
```

Die Abschnitte in eckigen Klammern sind optional (ältere Bodys enden früher);
ein Leser nimmt, was da ist.

| Eintrag `kind` | Typ | `payload` |
|---|---|---|
| 1 | BIP39-Seed | Entropie (16–32 Byte) der englischen Wortliste |
| 2 | BIP39-Passphrase | UTF-8 |
| 3 | Text (Passwort, PIN, Notiz) | UTF-8 |
| 4 | SSH-Key | OpenSSH-Privatschlüssel als Text |

* **KEK-Tabelle**: Die KEKs der Methoden, damit der geöffnete Tresor die
  Methoden neu einwickeln kann (Zwei-Faktor an/aus) ohne jede Methode erneut
  zu verlangen. Sie liegt nur im verschlüsselten Body – wer sie lesen kann,
  hat den DEK ohnehin.
* **Namen**: vom Nutzer vergebene Namen der Methoden.
* **flags**: Bit 0 = Netzwerk trennen, solange offen.
* **agent**: aus Version 1.0.4, nicht mehr benutzt.

Der Body wird bei jedem Speichern mit frischer Nonce neu versiegelt.

## 9. Kartenlayout

* Anwendung **`F0DF56`** (Tests: `F0DF57`–`F0DF5F`), 3 AES-Schlüssel,
  Schlüsseleinstellungen `0x0B` (Schlüssel mit Schlüssel 0 änderbar,
  Konfiguration änderbar, kein freies Anlegen von Dateien, Verzeichnis frei
  lesbar).
* **Datei 00** – Header: Backup-Datendatei, Kommunikation MAC, Lesen frei,
  Schreiben Schlüssel 2, Ändern Schlüssel 0. Standardgröße 768 Byte.
* **Datei 01** – Body: Backup-Datendatei, Kommunikation **voll
  verschlüsselt**, Lesen Schlüssel 1, Schreiben Schlüssel 2, Ändern
  Schlüssel 0.
* Schreiben nur mit `CommitTransaction` (Backup-Dateien: ein Abriss mitten im
  Schreiben lässt den alten Stand stehen); danach liest DESFireVault zurück
  und vergleicht.
* Anlegen: neue Anwendung (Schlüssel = 16 Nullbytes laut NXP), Dateien,
  dann Schlüssel 1, 2 und zuletzt 0 auf die abgeleiteten Werte (Version 1).
  Ein abgebrochenes Anlegen erkennt DESFireVault an Schlüssel 0 = Nullschlüssel
  und räumt es weg.
* Funk: EV2/EV3 `AuthenticateEV2First` mit EV2 Secure Messaging (AES-CMAC,
  Befehlszähler, Transaktions-ID); EV1 `AuthenticateAES` mit EV1-Verfahren.
* Mit den Schlüsseln aus Kap. 6 lässt sich die Karte mit jedem
  DESFire-Werkzeug lesen (`scripts/dfv_open.py --show-card-keys` gibt sie aus).

Der PICC-Masterkey der Karte gehört nicht zum Tresor; ein aus einem Passwort
abgeleiteter ist in [DESIGN.md](../DESIGN.md) („PICC-Key aus einem Passwort“)
mit Testvektor beschrieben.

## 10. Backup-Datei (`.dfvbak`)

```
"DFVBAK01" | header_size u32 | body_size u32
          | header_len u32 | header (wie Datei 00)
          | sealed_len u32 | sealed (wie Datei 01)
          | SHA-256 über alles davor [32]
```

`header_size`/`body_size` sind die Dateigrößen der Kartenanwendung. Die
Prüfsumme erkennt Beschädigung; Header und Body sind ohnehin authentisiert.

## 11. Was die Maßnahmen bewirken (für Auditoren)

| Angriff | Maßnahme | Wirkung / Grenze |
|---|---|---|
| Karte oder Backup gestohlen, Passwort raten | Argon2id 256 MiB, t = 3 je Versuch; Mindestkosten beim Lesen erzwungen | ≈ 1 s und 256 MiB pro Versuch auf einem Laptop; ein schwaches Passwort bleibt schwach (App warnt unter 12 Zeichen; Zwei-Faktor) |
| Recovery-Key raten | 160 Bit Zufall | praktisch unmöglich |
| FIDO2-Methode ohne den Key | Geheimnis nur im Security-Key (`hmac-secret`), optional PIN mit Fehlversuchszähler im Key | ohne den physischen Key wertlos |
| Eine Methode reicht nicht (Zwei-Faktor) | 2-von-n-Teilung | ein Anteil verrät nichts über den DEK |
| Header manipulieren (Kosten senken, Methode tauschen, PIN-Bit entfernen) | alle öffentlichen Parameter in der AAD; Kosten-Untergrenze | Auspacken schlägt fehl bzw. wird verweigert |
| Body manipulieren oder vertauschen | Poly1305-Tag, Tresor-ID in der AAD | Lesen schlägt fehl („beschädigt“) |
| Funk mitschneiden / Body ohne DEK lesen | DESFire: Lesen nur mit Schlüssel 1, Body voll verschlüsselt über Funk | Mitschnitt zeigt nur Kartenverschlüsselung; ohne DEK kein Schlüssel 1 |
| Abriss beim Schreiben | Backup-Dateien mit Transaktion, Zurücklesen | alter oder neuer Stand, nie halb |
| Speicher des Prozesses | Schlüssel in gesperrtem, nicht auslagerbarem Speicher, gelöscht nach Gebrauch, keine Core-Dumps | Root/Kernel sieht dennoch alles |

**Bewusst nicht geschützt**: Wer Rechner oder Betriebssystem kontrolliert,
während der Tresor offen ist, sieht die Geheimnisse (siehe „Schutz vor
Mitschauen“ in der README). Der Header ist öffentlich: Anzahl und Art der
Methoden sowie ihre Parameter sind lesbar. Die Algorithmen sind nicht
FIPS-zugelassen und nicht als Modul zertifiziert (Issues #8, #16).

## 12. Nachprüfen

```sh
dnf install python3-cryptography python3-argon2-cffi
scripts/dfv_open.py docs/vectors/single.dfvbak --password
scripts/dfv_open.py docs/vectors/two-factor.dfvbak --password --recovery
```

Zugangsdaten und erwarteter Inhalt der Testvektoren:
[`docs/vectors/README.md`](vectors/README.md). Neu erzeugen:
`cargo run -p vault --example test_vectors -- docs/vectors` (neue Zufallswerte,
also neue Dateien).

## 13. Versionen

* Header Version 1 (jede Methode allein) und 2 (Schwelle, Koordinaten).
* Body Version 1; neue Felder nur als optionale Abschnitte am Ende.
* Backup `DFVBAK01`; ein anderes Format bekäme eine neue Ziffer.
* Das Präfix `DFV1` in Magic und HKDF-Bezeichnern bleibt; eine neue
  Kryptoversion bekäme neue Bezeichner.
