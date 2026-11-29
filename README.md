# DESFireVault

Speichert die wichtigsten Geheimnisse – BIP39-Seeds, Passphrasen,
Krypto-Master-Seeds – passwortverschlüsselt auf MIFARE-DESFire-Karten und
DESFire-NFC-Implantaten. Gedacht als Backup oder, beim Implantat, als
Tresor, den man immer dabei hat.

> **Status:** Version 1.2 – CLI und KDE-App, DESFire EV2/EV3 (EV1 mit
> Einschränkungen, auf einem echten EV1-Keyfob geprüft), Passwort,
> FIDO2-Security-Key per USB und Recovery-Key, Zwei-Faktor (2 von n),
> Warnung vor Mitschauen, Netzwerk-Trennung und SSH-Agent als Opt-in, Start
> im Tray. Junges Projekt: bitte vorerst **nur Test-Seeds** speichern.

Konzept und Entscheidungen: [DESIGN.md](DESIGN.md). Kryptographie und
Datenformate byte-genau, für andere Werkzeuge und Auditoren:
[docs/KRYPTO.md](docs/KRYPTO.md) (mit unabhängiger Referenzimplementierung
`scripts/dfv_open.py` und Testvektoren). Welche Sicherheitsfunktionen
DESFireVault nutzt und welche Kartentypen (DESFire EV1–EV3, zum Vergleich
MIFARE Classic) sie können: [docs/SICHERHEITSFUNKTIONEN.md](docs/SICHERHEITSFUNKTIONEN.md).
Speicherbedarf pro Eintrag und Funktion: Abschnitt „Speicherbedarf auf der
Karte“ unten.

## Voraussetzungen

- Linux (x86_64 oder aarch64), später Flipper One
- Proxmark3 (getestet: Proxmark3 Easy 512 KB) mit **passender Firmware**, siehe unten
- MIFARE DESFire EV2 oder EV3 (getestet: EV3 8K); EV1 mit Einschränkungen
  (getestet: EV1-Keyfob 8K)
  (Hinweise werden angezeigt, siehe DESIGN.md)
- Rust ≥ 1.85 (`rustup`) zum Selbstbauen
- Zugriff auf den Proxmark3: die udev-Regel aus dem RPM gibt ihn dem
  angemeldeten Benutzer; beim Selbstbauen ohne RPM die Gruppe `dialout`
- Optional: NetworkManager (Netzwerk-Trennung), `ssh-agent` und
  `ksshaskpass` (SSH-Keys im Agent)

## Proxmark3-Firmware aktualisieren

DESFireVault spricht direkt mit der Proxmark3-Firmware. Die Firmware muss zum
Stand der lokalen proxmark3-Quellen passen (Capabilities v13, neues
14a-Reader-Format). Eine ältere Firmware erkennt `desfirevault probe` an der
Meldung `Capabilities: v6 (driver expects v13)` und daran, dass keine Karte
gefunden wird.

Das Hilfsskript [`scripts/firmware_updater`](scripts/firmware_updater) baut
Bootloader, Firmware und pm3-Client aus dem proxmark3-Checkout und flasht sie:

```sh
scripts/firmware_updater                 # prüfen, bauen, nachfragen, flashen
scripts/firmware_updater --install-deps  # fehlende Build-Pakete installieren (sudo)
scripts/firmware_updater --build-only    # nur bauen
scripts/firmware_updater --pull          # vorher proxmark3-Checkout aktualisieren
scripts/firmware_updater --skip-env-check  # Umgebungsprüfung überspringen (bei Fehlalarm)
scripts/firmware_updater --help          # alle Optionen
```

Was das Skript tut:

1. Sucht den proxmark3-Checkout: `--pm3-dir`, `$PM3_DIR`, `./proxmark3` oder
   `../proxmark3`.
2. Prüft die Build-Umgebung mit `configure_environment.sh` aus dem
   proxmark3-Repo. Mit `--install-deps` installiert es fehlende Pakete.
3. Baut für `PLATFORM=PM3GENERIC` (Proxmark3 Easy), andere Geräte über
   `--platform`.
4. Prüft vor dem Flashen:
   - ob ein Iceman-Bootloader vorhanden ist,
   - ob die udev-Regel installiert ist,
   - ob **ModemManager** läuft. ModemManager wird auf Nachfrage während des
     Flashens gestoppt und danach wieder gestartet. Funkt er beim Flashen des
     Bootloaders dazwischen, ist der Proxmark3 nur noch per JTAG zu retten.
5. Flasht erst nach Bestätigung und prüft danach mit `hw version`.

Das Skript verändert keine Karten, es schreibt nur auf den Proxmark3.
Mit `--no-bootrom` wird nur die Firmware geflasht, nicht der Bootloader.

## Bauen und ausprobieren

```sh
cargo build --release
cargo test
./target/release/desfirevault probe            # Standard: /dev/ttyACM0
./target/release/desfirevault probe --port /dev/ttyACM1
```

`probe` zeigt Firmware, UID/ATQA/SAK/ATS sowie Generation, Speichergröße und
EV2-Unterstützung der aufgelegten DESFire-Karte.

### Karte oder Implantat ausrichten

```sh
./target/release/desfirevault watch
./target/release/desfirevault watch --aes-check <AID>   # reicht die Energie auch für AES?
```

Zeigt live (etwa 3× pro Sekunde), ob ein Chip Kontakt hat, mit Stabilitätsanzeige
über die letzten 10 Versuche und einem Piepton beim ersten Kontakt. Nur lesend.
Hilfreich bei Implantaten, die sehr positionsempfindlich sind.

## Installation (Fedora)

Signierte RPMs aus der Gitea-Registry (aarch64; x86_64 wird nur auf
Anfrage gebaut, s. CI/CD):

```sh
sudo dnf config-manager addrepo --overwrite \
  --from-repofile=https://git.63656e63307265.dev/api/packages/bartzi/generic/desfirevault-repo/1/desfirevault.repo
sudo dnf install desfirevault
```

Bitte diese Repo-Datei nehmen, nicht die von Gitea erzeugte
(`…/rpm/desfirevault.repo`): Die nennt nur den Schlüssel der Registry, der die
Metadaten signiert, nicht die Pakete; dnf bricht dann mit „Import of the key
didn't help, wrong key?“ ab. Unsere nennt beide Schlüssel und prüft auch die
Metadaten (`repo_gpgcheck=1`). `--overwrite` ersetzt eine schon angelegte
Gitea-Repo-Datei.

**Aktualisieren:** `sudo dnf upgrade --refresh desfirevault`. Ohne `--refresh`
nimmt dnf zwischengespeicherte Repo-Daten; die Repo-Datei (ab dem nächsten
Release nach 1.1.0) lässt sie nach einer Minute verfallen, ältere nach dnfs
Standard von 48 Stunden. Eine schon angelegte Repo-Datei bekommt das mit
`sudo dnf config-manager setopt gitea-bartzi-desfirevault.metadata_expire=1m`.

Signierschlüssel: `packaging/RPM-GPG-KEY-desfirevault`, Fingerprint
`93DA 4BAD DF47 A67B 9E33 0CB0 0F36 2AD6 49BE E59A`. Das Paket bringt eine
udev-Regel mit, die dem angemeldeten Benutzer den Proxmark3 freigibt (keine
`dialout`-Gruppe nötig).

## KDE-App

<table>
  <tr>
    <td align="center"><img src="pictures/01-no_card.png" width="260" alt="Start: Karte oder Implantat auflegen"><br>Start: Karte oder Implantat auflegen</td>
    <td align="center"><img src="pictures/02-card_found_2fa.png" width="260" alt="Karte erkannt: Zwei-Faktor-Tresor entsperren"><br>Karte erkannt: Zwei-Faktor-Tresor,<br>zwei beliebige Methoden geben</td>
  </tr>
  <tr>
    <td align="center"><img src="pictures/10-auth-fido2.png" width="260" alt="Security-Key berühren"><br>Entsperren mit Passwort + FIDO2-Key:<br>„Berühren Sie Ihren Security-Key“</td>
    <td align="center"><img src="pictures/20-vault-multiple_entrys.png" width="260" alt="Entsperrter Tresor mit Einträgen"><br>Entsperrt: BIP39-Seed, SSH-Key und Passwort,<br>unten der belegte Platz auf der Karte</td>
  </tr>
</table>

**Demo-Video** (52 s): Karte auflegen, mit Passwort und Security-Key
entsperren, Einträge, Menü und Tresor-Einstellungen. Oben steht die ganze Zeit
die rote Warnung – der Bildschirm wird ja gerade aufgenommen
(„Schutz vor Mitschauen“).

<video src="pictures/demo.webm" poster="pictures/demo-poster.png" controls width="432">
  <a href="pictures/demo.webm"><img src="pictures/demo-poster.png" width="432" alt="Demo-Video: DESFireVault entsperren und benutzen (Klick öffnet das Video)"></a>
</video>

```sh
desfirevault-gui            # bzw. ./target/release/desfirevault-gui
desfirevault-gui /dev/ttyACM1   # anderer Proxmark3-Port
desfirevault-gui --tray     # nur als Tray-Symbol starten
```

**Beim Anmelden starten:** Menü → „Bei der Anmeldung starten, im Tray“. Das
legt `~/.config/autostart/org.desfirevault.DESFireVault.desktop` an (in den
Plasma-Systemeinstellungen unter Autostart sichtbar), das die App mit
`--tray` startet: nur das Tray-Symbol, kein Fenster. Solange die Option an
ist, versteckt das Schließen des Fensters die App im Tray, statt sie zu
beenden; „Beenden“ steht im Tray-Menü. Ein offener Tresor bleibt dabei offen
und sperrt wie sonst (Inaktivität, Bildschirmsperre, Sperren im Tray-Menü).

Karte auflegen: Die App erkennt sie, bietet bei einer leeren Karte das
Einrichten an (Passwort, Security-Key, Recovery-Key, optional Zwei-Faktor)
und sonst das Entsperren. Einträge hinzufügen mit Typwahl,
BIP39-Wortvorschlägen, Prüfung und Kontrollfragen. Ein offener Tresor bleibt
offen, wenn die Karte kurz weg ist; Lesen und Schreiben warten auf sie.
Gesperrt wird von Hand, nach 5 Minuten Inaktivität (nicht, solange SSH-Keys
im Agent sind und die Karte aufliegt), bei gesperrtem Bildschirm und wenn
eine andere Karte aufgelegt wird.

**Tray-Symbol** – das Schild zeigt den Tresor, das Abzeichen den Rest; der
Tooltip sagt es in Worten (dazu SSH-Keys im Agent, Netzwerk aus, Warnungen):

| Symbol | Bedeutung |
|---|---|
| graues Schild, rotes ✕ | kein Leser angeschlossen |
| graues Schild | Leser bereit, keine Karte |
| graues Schild, blaues + | leere Karte – Tresor einrichten |
| graues Schild, rotes ! | keine DESFire-Karte oder unfertige Einrichtung |
| grünes Schild, geschlossenes Schloss | Tresor gesperrt, Karte liegt auf |
| oranges Schild, offenes Schloss | Tresor entsperrt |
| … mit grauem – | entsperrt, Karte gerade nicht auf dem Leser |
| … mit rotem ! | entsperrt, aber Warnung (Mitschauen, wieder online, SSH-Agent-Problem) |

Ist das Fenster nicht im Vordergrund, meldet die App per KDE-Benachrichtigung:
Leser getrennt/angeschlossen, Karte aufgelegt (Klick öffnet das Fenster zum
Entsperren), automatisch gesperrt, Netzwerk wieder da, SSH-Keys in den bzw.
aus dem Agent, möglicher Zuschauer. Im Tray-Menü: Zeigen, Sperren, Beenden.

Menü links:
- **Tresor-Einstellungen:** Entsperrmethoden ansehen, benennen und entfernen,
  „Welcher Key ist das?“, Passwort ändern, Recovery-Key und weitere
  Security-Keys hinzufügen, Zwei-Faktor ein/aus (mit zwei Methoden bestätigt,
  alle Methoden bleiben), PIN eines Security-Keys nachträglich an/aus,
  auf eine zweite Karte kopieren, Backup in eine Datei, Netzwerk trennen
  solange offen, Tresor löschen. Eine leere Karte lässt sich auch aus einer
  Backup-Datei einrichten.
  SSH-Keys kommen per Schalter in der Eintragsliste in den SSH-Agent.
- **Karteninformation:** Generation, Funktionen, Speicher, Echtheit (NXP).
- **Karteneinstellungen:** PICC-Opt-ins mit Erklärung (Masterkey – zufällig,
  eigener Hex-Wert oder aus einem Passwort abgeleitet –, Verzeichnis, freie
  Anwendungen, zufällige UID, Formatieren). Wie aus dem Passwort der
  Schlüssel wird, steht für andere Werkzeuge in DESIGN.md.
- **Bei der Anmeldung starten, im Tray** (s. unten).
- **Über DESFireVault:** Version, Lizenz, Kontakt, Links zu Quellcode und
  Dokumentation.

Unten im Fenster zeigt eine Leiste Kartentyp, UID und freien Speicher.
Einträge lassen sich umbenennen (Stift); vor dem Anzeigen eines BIP39-Seeds
fragt die App ausdrücklich nach.

Die App ist englisch und deutsch; sie folgt der Systemsprache
(`LANGUAGE=de desfirevault-gui` zum Ausprobieren).

### Schutz vor Mitschauen

Bevor ein Geheimnis auf dem Bildschirm erscheint, prüft DESFireVault alle
2 Sekunden, ob jemand mitschauen oder mitlesen könnte:

| Warnung | Erkannt wird |
|---|---|
| **Rot** – jetzt keine Geheimnisse zeigen oder tippen | Der Bildschirm wird geteilt oder aufgenommen (Videocall-Freigabe, Streaming, Aufnahme – mit Namen der App); Fernwartung läuft (KDE-Desktopfreigabe/krfb, KDE-RDP, x11vnc, AnyDesk, TeamViewer, RustDesk, Sunshine …); X11-Sitzung, in der jedes Programm Bildschirm und Tastatur unbemerkt mitlesen kann; die App selbst läuft als X11-Programm; der Benutzer ist in der Gruppe `input` (jedes Programm kann die Tastatur direkt lesen); eine Bibliothek wird per `LD_PRELOAD` eingeschleust |
| **Gelb** – Vorsicht | Ein Aufnahmeprogramm läuft (OBS, SimpleScreenRecorder, Kooha …); die Kamera ist in Benutzung; ein anderes Programm liest Eingabegeräte direkt (möglicher Keylogger) |
| Info | Mikrofon in Benutzung, Videocall-App offen |

Bei Rot oder Gelb steht oben ein Banner, „Anzeigen“ fragt vorher nach
(„Trotzdem anzeigen“), und ein angezeigtes Geheimnis verschwindet sofort,
wenn eine Freigabe beginnt. In der CLI warnt `desfirevault show` ebenso und
verlangt die Eingabe `SHOW`.

**Grenzen – die App zeigt deshalb nie „sicher“ an, nur Warnungen:**

- Sie sieht nur, was ein normaler Benutzerprozess sehen kann. **Schadsoftware
  mit Root-Rechten, Kernel-Keylogger** oder manipulierte Systemprogramme
  bleiben unsichtbar.
- **Hardware** sieht sie nicht: HDMI-Grabber, KVM-Switches, Hardware-Keylogger
  im Tastaturkabel, eine **Kamera oder ein Handy, das den Bildschirm abfilmt**,
  oder jemand, der über die Schulter schaut.
- Aufnahmeprogramme und Fernwartung erkennt sie am **Programmnamen**; ein
  umbenanntes Programm fällt nur auf, wenn es den Bildschirm über PipeWire
  abgreift (unter Wayland der einzige Weg ohne Root) oder Eingabegeräte
  öffnet.
- Eine **laufende Videocall-App** heißt noch nicht, dass der Bildschirm geteilt
  wird – deshalb nur ein Hinweis. Umgekehrt erscheint die Warnung erst, wenn
  die Freigabe aktiv ist, nicht schon beim Auswählen des Fensters.
- **Unter X11** kann jedes Programm Bildschirm und Tastatur lesen, ohne dass
  es sich erkennen ließe; dort warnt die App dauerhaft. Wirksam ist die
  Erkennung in einer **Plasma-Wayland-Sitzung**.
- Geprüft wird alle 2 Sekunden: Eine Aufnahme, die genau in diesem Moment
  beginnt, kann einen Bruchteil davon sehen, bevor das Geheimnis verschwindet.
- Gegen Mitschauen hilft am besten, Geheimnisse nur kurz anzuzeigen (die App
  blendet sie nach 30 s aus) und sie nach Möglichkeit gar nicht anzuzeigen,
  sondern direkt zu verwenden.

### Netzwerk trennen, solange der Tresor offen ist

Pro Tresor einschaltbar (Tresor-Einstellungen → „Netzwerk trennen, solange
dieser Tresor offen ist“, CLI: `desfirevault offline on`). Die Option steht
verschlüsselt im Tresor auf der Karte und gilt damit an jedem Computer.

- Nach dem Entsperren wird **noch nichts angezeigt**. Ein Fenster erklärt,
  dass das Netzwerk getrennt wird; erst mit „Weiter – Netzwerk trennen“
  schaltet die App das Netzwerk in NetworkManager aus (wie „Netzwerk
  aktivieren“ im Netzwerk-Applet: WLAN, Ethernet, VPN, Mobilfunk) und prüft,
  dass keine Route ins Internet übrig ist. „Tresor sperren“ bricht ab.
- Beim **Sperren** (von Hand, nach Inaktivität, bei gesperrtem Bildschirm,
  beim Beenden) geht das Netzwerk wieder an – aber nur, wenn die App es
  ausgeschaltet hat. War es schon aus, bleibt es aus.
- Ist der Computer trotzdem wieder online (von Hand eingeschaltet, oder über
  eine Verbindung, die NetworkManager nicht verwaltet), warnt die App oben
  mit „Jetzt sperren“.
- Lässt sich das Netzwerk nicht trennen, sagt das Fenster warum und bietet
  „Tresor sperren“ oder bewusst „Trotzdem öffnen“.
- In der CLI trennt `desfirevault show` das Netzwerk nur, solange das
  Geheimnis angezeigt wird (Enter bringt es zurück).

NetworkManager merkt sich den Schalter über Neustarts hinweg. Damit ein
Absturz den Computer nicht offline lässt, merkt sich die App in
`~/.local/state/desfirevault/network-off`, dass sie das Netzwerk
ausgeschaltet hat; beim nächsten Start (App oder CLI) schaltet sie es dann
wieder ein, ebenso beim Abmelden (SIGTERM) und bei Strg-C. Notfalls:
`nmcli networking on`.

**Grenzen:** Verbindungen, die NetworkManager nicht verwaltet (manche VPNs,
Container-Netze), trennt die App nicht – sie nennt sie aber, wenn sie noch ins
Internet führen. Bluetooth bleibt an. Schadsoftware, die ein Geheimnis
mitliest, kann es senden, sobald das Netzwerk wieder da ist; die Trennung
verhindert nur, dass es währenddessen abfließt.

### SSH-Keys im SSH-Agent

Ein SSH-Key kommt **nur** in den laufenden SSH-Agent (`SSH_AUTH_SOCK`,
unter Fedora/KDE der systemd-`ssh-agent`), wenn Sie ihn im entsperrten
Tresor beim Eintrag starten: Button „In den SSH-Agent laden“. `ssh`, `git`
und alle anderen Programme können ihn dann benutzen.

- **Agent-Modus:** Ab diesem Moment ist der Tresor **zum Lesen gesperrt**.
  Statt der Einträge zeigt die App die Seite „SSH-Agent“ mit den Namen der
  SSH-Einträge – weitere Keys lassen sich dort hinzunehmen oder
  herausnehmen, aber kein Geheimnis anzeigen, hinzufügen oder ändern; Tresor-
  und Karteneinstellungen sind gesperrt. Das Tray-Symbol wird zum blauen
  Schild mit Schlüssel.
- **„SSH-Agent beenden“** nimmt alle Keys heraus und sperrt den Tresor; zum
  Lesen muss er neu entsperrt werden.
- **Karte weg** (etwa 10 s nicht erkannt, 5 Abfragen in Folge) → Keys raus aus
  dem Agent, die Leseschranke bleibt; Karte wieder da → Keys wieder rein.
  **Sperren** (von Hand, Bildschirmsperre, andere Karte, Beenden) → Keys raus.
- Im Agent-Modus sperrt die App nicht nach 5 Minuten Inaktivität, solange die
  Karte aufliegt – die Karte auf dem Leser ist die Anwesenheit. Die
  Bildschirmsperre sperrt weiterhin.
- Keys mit Passphrase fragt `ksshaskpass` beim Laden ab (bei jedem Laden,
  also auch, wenn die Karte zurückkommt). Abbrechen lässt den Key draußen, bis
  die Karte neu aufgelegt wird.
- Der Key geht über stdin an `ssh-add`, nie über eine Datei. Als
  Sicherheitsnetz vergisst der Agent ihn nach 8 Stunden selbst (die App legt
  ihn vorher neu hinein). Nach einem Absturz, beim Abmelden oder bei Strg-C
  nimmt die App ihre Keys heraus (Merkliste in
  `~/.local/state/desfirevault/agent-keys`).
- **gpg-agent** als SSH-Agent wird abgelehnt: Er speichert hinzugefügte Keys
  dauerhaft unter `~/.gnupg`.

**Grenzen:** Solange ein Key im Agent ist, kann jedes Programm dieses Benutzers
damit signieren (so funktioniert jeder SSH-Agent), aber den Key nicht
auslesen. Eine Bestätigung pro Benutzung (`ssh-add -c`) gibt es noch nicht.

## Speicherbedarf auf der Karte

Gemessen mit `cargo run -p vault --example sizes` (der echte Code gegen eine
Software-Karte; der Wert „160 B frei nach dem Anlegen“ stimmt mit einer
echten EV3 8K überein).

**Die Anwendung** belegt beim Anlegen fast den ganzen freien Speicher, damit
später nichts mehr wachsen muss: eine Header-Datei mit 768 B und eine
Body-Datei, beide als Backup-Dateien (die Karte hält jede doppelt, für
abrissfeste Schreibvorgänge), dazu rund 128 B für die Anwendung und 128 B
Reserve.

| Karte (freier Speicher) | Body (Platz für Einträge) |
|---|---|
| 8 KiB (8192 B) | 3168 B |
| 4 KiB (4096 B) | 1120 B |
| 2 KiB (2048 B) | zu klein für einen Tresor |

**Im Body** (verschlüsselt) belegen:

| Was | Bytes |
|---|---|
| Grundbedarf (Länge, Nonce, Tag, Kopf, Zähler) | 51 |
| je Entsperrmethode (Schlüssel für Zwei-Faktor-Umschalten) | 64 |
| Name einer Entsperrmethode | 33 + Länge des Namens |
| je Eintrag Verwaltung | 16 + Länge der Bezeichnung |
| BIP39-Seed 12 / 24 Wörter | 16 / 32 (als Entropie gespeichert) |
| BIP39-Passphrase, Passwort, Notiz | Länge in UTF-8 |
| SSH-Key Ed25519 / ECDSA P-256 | ≈ 400 / ≈ 505 (mit Passphrase ≈ 445 / ≈ 560) |
| SSH-Key RSA 2048 / 3072 / 4096 | ≈ 1810 / ≈ 2590 / ≈ 3370 |
| Optionen (Netzwerk aus) | 1 |

Beispiele (gemessen, inklusive Verwaltung): BIP39-Seed mit 12 Wörtern und
Bezeichnung „Ledger“ 38 B, mit 24 Wörtern 54 B; Passwort mit 16 Zeichen 36 B;
Ed25519-Key 421 B; RSA-2048-Key 1833 B.

**Was passt auf eine 8-KiB-Karte** mit Passwort und Recovery-Key (≈ 2990 B
für Einträge)? Rund 55 BIP39-Seeds mit 24 Wörtern (oder 78 mit 12 Wörtern),
oder 7 Ed25519-Keys, oder ein RSA-2048-Key und 20 Seeds mit 24 Wörtern. Ein RSA-4096-Key (≈ 3390 B) passt nicht;
dafür Ed25519 nehmen. Die App zeigt unter der Eintragsliste, wie viel belegt
ist.

**Im Header** (768 B, öffentlich lesbar): Grundbedarf 24 B, Passwort 103 B,
Recovery-Key 91 B, FIDO2-Key 109 B + Länge seiner Credential-ID. Damit
passen Passwort, Recovery-Key und mehrere Security-Keys.

## Tresor benutzen (CLI)

```sh
desfirevault init --recovery-key             # Passwort + Recovery-Key
desfirevault init --fido2 --recovery-key     # FIDO2-Key (USB) + Recovery-Key
desfirevault init --fido2 --password         # Key oder Passwort
desfirevault init --fido2 --password --recovery-key --two-factor
                                             # 2FA: zwei beliebige davon nötig
desfirevault two-factor on                   # 2FA später ein- (oder aus-)schalten
desfirevault add-fido2 --name "YubiKey blau" # Ersatz-Key hinzufügen
desfirevault add --kind bip39 --label "Test" # Eintrag hinzufügen
desfirevault list
desfirevault show <id>
desfirevault offline on                      # Netzwerk aus, solange ein Geheimnis angezeigt wird
desfirevault rename 3 "Ledger cold"          # Eintrag umbenennen
desfirevault backup ~/tresor.dfvbak          # Backup-Datei (verschlüsselt wie die Karte)
desfirevault restore ~/tresor.dfvbak         # Backup auf eine leere Karte übertragen
```

Geheimnisse, Passwörter und PINs werden immer verdeckt abgefragt, nie als
Argument. Steckt ein registrierter Security-Key, wird er zum Entsperren
benutzt, sonst das Passwort. `--fido2-pin` verlangt zusätzlich bei jedem
Entsperren die PIN des Keys (Opt-in). `desfirevault fido-info` zeigt, was ein
Key kann (nur lesend).

## Entwicklung: Hardware-Selbsttest

```sh
./target/release/desfirevault dev-selftest --i-understand-this-writes-to-the-card
```

Legt auf der aufgelegten Karte eine temporäre Testanwendung (`F0DF7E`) an und
prüft AES-Authentifizierung, Schlüsselwechsel, Zugriffsrechte und verschlüsselte
Backup-Dateien, dann wird die Anwendung wieder gelöscht. Der PICC-Masterkey
wird nicht angefasst. Jeder Lauf belegt etwa 290 Byte Kartenspeicher, die erst
ein `FormatPICC` wieder freigibt, also nur auf Testkarten verwenden. Bricht ein
Lauf ab, löscht `--cleanup <Key 0>` die übrig gebliebene Testanwendung (Key 0
wird während des Laufs ausgegeben).

`dev-vault-selftest --i-understand-this-writes-to-the-card` testet den ganzen
Tresor-Ablauf in einer Test-AID (`F0DF57`–`F0DF5F`) und räumt bei Fehlern auf.

Beide Tests schreiben **nur auf Karten, deren UID in `dev-cards.local`**
(Repo-Wurzel, nicht im Git) steht, eine UID pro Zeile. So können sie nie
versehentlich ein Implantat oder eine Karte mit echten Daten verändern.

## CI/CD

`.gitea/workflows/pipeline.yml`: Tests auf aarch64 plus `cargo deny`
(Sicherheitsmeldungen, Lizenzen) → signiertes RPM → Release. x86_64 läuft nur
auf Anfrage mit (Variable `BUILD_X86`, `[x86]` in der Commit-Nachricht oder
Häkchen „x86“ bei „Run workflow“) und kommt dann mit ins Release. Pushes
bauen und testen nur; ein Release entsteht ausschließlich durch einen Tag
`v<version>` (passend zu `Cargo.toml`) und nur, wenn alle Tests grün sind
(Details in DESIGN.md).

Jede Version braucht einen Abschnitt in [CHANGELOG.md](CHANGELOG.md)
(`## <Version> – <Datum>`); fehlt er, bricht die Pipeline beim Tag ab. Der
Abschnitt steht dann im Gitea- und im GitHub-Release
(`packaging/changelog.sh`).

Kopie auf GitHub (privat, `robrec/DESFireVault`): Jedes Release `X.Y.0`
kopiert die Pipeline nach dem Release dorthin – als **ein Commit pro Release
ohne Entwicklungshistorie**, mit Tag und GitHub-Release samt signierten RPMs.
Andere Versionen auf Wunsch: beim Start der Pipeline („Run workflow“) das
Häkchen „github“ setzen, oder für ein schon erschienenes Release den Workflow
„GitHub copy“ mit dem Tag starten. Secrets: `GH_DEPLOY_KEY` (Deploy-Key mit
Schreibrecht; reicht für Stand und Tag), optional `GH_PUSH_TOKEN`
(Fine-grained Token, „Contents: Read and write“, nur dieses Repo) für das
GitHub-Release mit den RPMs – ohne ihn wird das Release übersprungen und
kann später mit „GitHub copy“ nachgeholt werden. Das GitHub-Repo muss beim
ersten Mal leer sein.

## Aufbau

```
crates/desfire   DESFire-Protokoll über einen abstrakten Transport (Trait)
crates/pm3       Proxmark3-USB-Treiber (NG-Frames, kein pm3-Client nötig)
crates/fido2     FIDO2/CTAP2-Client (hmac-secret), USB und NFC
crates/vault     Tresor: Format, Schlüsselplätze, Einträge, gehärteter Speicher
crates/observers Warnung vor Mitschauen: Bildschirmfreigabe, Aufnahme, Fernwartung, Keylogger
crates/netguard  Netzwerk aus (NetworkManager), solange ein Tresor offen ist, und zuverlässig wieder an
crates/sshagent  SSH-Keys aus dem Tresor in den SSH-Agent, solange Tresor offen und Karte da
crates/cli       Kommandozeile `desfirevault`
crates/gui       KDE-App `desfirevault-gui` (Kirigami über cxx-qt), deutscher Katalog in i18n/
packaging/       RPM-Spec, Signierung, CI-Hilfsskript, udev-Regel, .desktop
pictures/        Screenshots für diese README
scripts/         firmware_updater, format_dev_card
```

## Lizenz

GPL-3.0-or-later, siehe [LICENSE](LICENSE).
