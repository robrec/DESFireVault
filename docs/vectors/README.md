# Test vectors

Backup files (format in [../CRYPTO.md](../CRYPTO.md)) with **public**
credentials – only for checking other implementations, never for real data.

| File | Methods | opens with |
|---|---|---|
| `single.dfvbak` | password, recovery key (each alone) | password **or** recovery key |
| `two-factor.dfvbak` | password, recovery key (two-factor) | password **and** recovery key |

* Password: `correct horse battery staple` (Argon2id m = 262144 KiB, t = 3,
  p = 1, salt `DFV test salt 01`)
* Recovery key: `HWOD-ATIE-N3UI-ZFPS-MFGE-FTGQ-UCAW-JMGJ-FV7A` (salt
  `DFV test salt 02`)

Expected content of `single.dfvbak`:

| id | type | label | content |
|---|---|---|---|
| 1 | BIP39 seed | test seed | entropy `7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f` ("legal winner thank year wave sausage worth useful legal winner thank yellow") |
| 2 | BIP39 passphrase | test passphrase | `TREZOR` |
| 3 | text | test note | `Grüße – ünïcödé` (deliberately non-ASCII) |

Name of the recovery method: `paper in the drawer`. Card keys (section 6):
key 0 `D606ADB17B1C3CEF8D16C92CB37F8E51`, key 1
`2AA84F74D6DD27A92C2F840BDFC314F9`, key 2
`5AA7CC2C52AEC21DCF17CB789A2E4333`.

`two-factor.dfvbak`: one text "two-factor note" with the content
`needs both`.

```sh
scripts/dfv_open.py docs/vectors/single.dfvbak --password --show-card-keys
scripts/dfv_open.py docs/vectors/two-factor.dfvbak --password --recovery
```
