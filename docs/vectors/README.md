# Testvektoren

Backup-Dateien (Format in [../KRYPTO.md](../KRYPTO.md)) mit **öffentlichen**
Zugangsdaten – nur zum Prüfen anderer Implementierungen, nie für Echtes.

| Datei | Methoden | öffnet mit |
|---|---|---|
| `single.dfvbak` | Passwort, Recovery-Key (jede allein) | Passwort **oder** Recovery-Key |
| `two-factor.dfvbak` | Passwort, Recovery-Key (Zwei-Faktor) | Passwort **und** Recovery-Key |

* Passwort: `correct horse battery staple` (Argon2id m = 262144 KiB, t = 3,
  p = 1, Salz `DFV test salt 01`)
* Recovery-Key: `HWOD-ATIE-N3UI-ZFPS-MFGE-FTGQ-UCAW-JMGJ-FV7A` (Salz
  `DFV test salt 02`)

Erwarteter Inhalt von `single.dfvbak`:

| id | Typ | Bezeichnung | Inhalt |
|---|---|---|---|
| 1 | BIP39-Seed | test seed | Entropie `7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f` („legal winner thank year wave sausage worth useful legal winner thank yellow“) |
| 2 | BIP39-Passphrase | test passphrase | `TREZOR` |
| 3 | Text | test note | `Grüße – ünïcödé` |

Name der Recovery-Methode: `paper in the drawer`. Kartenschlüssel (Kap. 6):
Schlüssel 0 `D606ADB17B1C3CEF8D16C92CB37F8E51`, Schlüssel 1
`2AA84F74D6DD27A92C2F840BDFC314F9`, Schlüssel 2
`5AA7CC2C52AEC21DCF17CB789A2E4333`.

`two-factor.dfvbak`: ein Text „two-factor note“ mit Inhalt `needs both`.

```sh
scripts/dfv_open.py docs/vectors/single.dfvbak --password --show-card-keys
scripts/dfv_open.py docs/vectors/two-factor.dfvbak --password --recovery
```
