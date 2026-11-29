# DESFireVault – Design

Stand: 2026-11-28 – CLI, KDE-App, FIDO2 per USB und CI/CD lauffähig; offene
Punkte am Ende.

## Zweck

DESFireVault speichert die wichtigsten Geheimnisse eines Menschen – BIP39-Seeds,
Passphrasen, Krypto-Master-Seeds – passwortgeschützt auf einer MIFARE DESFire
Karte oder einem DESFire-NFC-Implantat. Einsatzfälle:

- **Backup-Karte**, die sicher verwahrt wird.
- **Implantat**, das man immer bei sich trägt.

Zielplattformen:

- Linux x86_64 und aarch64 (Desktop/Laptop).
- **Flipper One** (aarch64, Flipper OS / Debian). Der Flipper One hat kein NFC;
  ein Proxmark3 wird per USB-C angeschlossen. Später soll die App über das
  Display des Flipper One bedienbar sein.

Referenz-Hardware: Proxmark3 Easy (512 KB), MIFARE DESFire EV3 8K.

## Grundsätze

1. **Der Nutzer ist verantwortlich, nicht das Tool.** Alles, was eine Karte
   dauerhaft verändert, ist Opt-in, wird vorher erklärt und muss bestätigt werden.
2. **Keine fest einprogrammierten Schlüssel.** Das Tool verwendet nie
   selbstständig einen Default- oder Hersteller-Key. Die Kartenschlüssel werden
   aus dem zufälligen Tresor-Schlüssel (DEK) abgeleitet, den nur die
   Schlüsselplätze des Nutzers (Passwort, FIDO2-Key, Recovery-Key) freigeben;
   ein PICC-Masterkey wird immer vom Nutzer eingegeben. Einzige Ausnahme ist der
   Null-Schlüssel einer *frisch angelegten* Anwendung (NXP-Spezifikation), der
   im selben Ablauf sofort ersetzt wird.
3. **Zwei Schutzschichten.** Die Karte (AES-128) regelt den Zugriff; der Inhalt
   ist zusätzlich auf dem Host mit 256 Bit verschlüsselt. Ein Fehler oder Angriff
   auf eine Schicht allein legt den Seed nicht offen.
4. **Geheimnisse verlassen nie unkontrolliert den Speicher.** Keine Logs, keine
   Kommandozeilen-Argumente, keine History; Speicher wird nach Gebrauch genullt.
5. **Logik und Oberfläche sind getrennt**, damit CLI, TUI und später die
   Flipper-One-Oberfläche denselben Kern nutzen.

## Architektur

### Rust-Workspace

```
crates/
  desfire/      DESFire-Protokoll über den Trait `Transport`:
                AuthenticateEV2First + EV2 Secure Messaging, AuthenticateAES +
                EV1 Secure Messaging (Fallback), Anwendungen, Schlüssel,
                Dateien, Transaktionen; Software-Karte (`mock`) für Tests
  pm3/          Proxmark3-USB-Treiber (NG-Frames), implementiert `Transport`
  fido2/        CTAP2-Client (hmac-secret): USB-HID (CTAPHID über hidraw) und
                NFC (ISO 7816, derselbe `Transport`); Software-Authenticator
  vault/        Tresor-Format, Schlüsselplätze, KDF, Einträge, FIDO2-Plätze,
                gehärteter Speicher, Kartenabläufe mit Wiederholung
  observers/    Warnung vor Mitschauen (Bildschirmfreigabe, Keylogger …)
  netguard/     Netzwerk aus, solange ein Tresor offen ist (NetworkManager)
  sshagent/     SSH-Keys in den laufenden SSH-Agent und wieder heraus
  cli/          Kommandozeile `desfirevault`
  gui/          KDE-App `desfirevault-gui` (Kirigami/QML über cxx-qt)
packaging/      RPM-Spec, Build-/Signier-Skripte, udev-Regel, .desktop
scripts/        firmware_updater, format_dev_card
plasma/         (geplant) Plasma-Applet nach Vorbild plasma-vault
```

Warum nicht den pm3-Client fernsteuern? Schlüssel stünden in `argv` (`ps`),
in der pm3-History und in den Logs, und Ausgaben müssten aus Text geparst werden.
Die Proxmark3-Firmware reicht nur ISO 14443-4 APDUs durch
(`CMD_HF_ISO14443A_READER` + `ISO14A_APDU`); die DESFire-Krypto läuft ohnehin
auf dem Host. Der pm3-Client dient nur als unabhängige Gegenprobe beim Testen.

### Oberfläche (KDE)

Vorbild ist plasma-vault: ein Applet im System-Tray, Assistenten und Dialoge
im KDE-Stil (Kirigami / Plasma-Komponenten).

```
 plasmashell                         desfirevault (eigener, gehärteter Prozess)
┌──────────────────────┐   D-Bus    ┌──────────────────────────────────────────┐
│ Plasma-Applet (QML)  │◄──────────►│ Dienst: Proxmark3, Kartenerkennung,       │
│ - Kartenstatus       │  nur Status│         Tresor-Logik, Krypto              │
│ - Eintragsnamen      │  + Befehle │ Fenster (Kirigami):                       │
│ - "Entsperren",      │  NIE       │  - Passwort / FIDO2-PIN                   │
│   "Hinzufügen", ...  │  Geheimnisse│  - Einträge anzeigen, hinzufügen, prüfen │
└──────────────────────┘            └──────────────────────────────────────────┘
```

- **Abweichung von plasma-vault:** Dort gehen Passwörter vom Applet per D-Bus
  an den Dienst. Den Session-Bus kann jedes Programm desselben Benutzers
  mitlesen (`dbus-monitor`). Bei uns werden Passwort, PIN und Geheimnisse
  deshalb ausschließlich in Fenstern des DESFireVault-Prozesses eingegeben und
  angezeigt. Das Applet sieht nur Status und Eintragsnamen.
- Ohne KDE (oder auf dem Flipper One) läuft dieselbe Kirigami-Oberfläche als
  normales bzw. Vollbild-Fenster ohne Applet. Kirigami ist für kleine und
  mobile Displays gebaut; alle Abläufe sind ohne viel Tippen bedienbar
  (Auswahllisten, Wortvorschläge, Ja/Nein-Fragen).
- Empfehlung: unter Wayland betreiben. Unter X11 können andere Programme
  Tastatur und Bildschirm mitlesen.

#### Umsetzung (Stand)

- **cxx-qt 0.10** verbindet Rust und QML; `#[auto_cxx_name]` sorgt für
  camelCase-Namen in QML. Eine kleine C++-Datei erzeugt die `QApplication`
  (nicht nur `QGuiApplication`), weil KDEs Qt-Quick-Stil
  (`qqc2-desktop-style`) sonst nicht greift.
- **Ein Worker-Thread** besitzt Proxmark3, Karte und entsperrten Tresor. Die
  Oberfläche schickt nur Befehle und bekommt Zustand (Kartenzustand, UID,
  Eintragsnamen, Kapazität) und Ergebnisse zurück. Geheimnisse gehen nur beim
  Öffnen eines Eintrags an die Oberfläche (Anzeige 30 s, dann verworfen).
- **Karte weg ≠ gesperrt:** Ein entsperrter Tresor bleibt offen, wenn
  Karte oder Leser fehlen; die Karte wird nur zum Lesen/Schreiben gebraucht.
  Oben steht dann ein Hinweis. Ein Schreib- oder Lesezugriff wartet bis zu
  15 s auf die Karte („Legen Sie die Karte auf …“) und nimmt mit offenem
  Tresor nur dessen eigene Karte an (UID-Vergleich).
- **Automatisch sperren:** „Sperren“, 5 Minuten Inaktivität (auch über einen
  Ruhezustand hinweg gezählt; ausgesetzt, solange SSH-Keys im Agent sind und
  die Karte aufliegt), gesperrter Bildschirm
  (`org.freedesktop.ScreenSaver.GetActive` bzw. logind `LockedHint`, Plasma
  sperrt auch beim Zuklappen) und eine andere Karte auf dem Leser.
- **Meldungen** stehen immer oben als Banner (Erfolg blendet aus, Fehler
  bleiben); „Key berühren“ und Kartenarbeit erscheinen als zentriertes,
  modales Popup in der Overlay-Ebene über allen Dialogen (als einfaches
  Element des Fensters lag es hinter offenen Dialogen, Issue #13).
- **Tray-Icon** über `Qt.labs.platform` (auf Plasma ein StatusNotifierItem);
  optional Start bei der Anmeldung nur im Tray (s. unten). Eigene
  SVG-Symbole (`crates/gui/icons`, erzeugt von `scripts/make_tray_icons.py`,
  per `qrc_resources` neben den QML-Dateien): Schild grau/grün/orange für
  kein Tresor/gesperrt/entsperrt, Abzeichen für kein Leser (✕), leere Karte
  (+), Problem (!), Karte weg (–). Tooltip mit Zustand in Worten.
  Benachrichtigungen über `SystemTrayIcon.showMessage` (auf Plasma
  org.freedesktop.Notifications), nur wenn das Fenster nicht im Vordergrund
  ist und nicht in den ersten 4 s nach dem Start; Klick öffnet das Fenster
  (Issue #12). Laufzeit braucht `qt6-qtsvg`.
- **Grenzen:** Text aus Qt-Eingabefeldern liegt intern als nicht nullbare
  Kopie vor. `PR_SET_DUMPABLE=0` verhindert, dass sich die App beim
  Desktop-Portal registriert (Meldung „Could not register app ID“) – gewollt.
  Kirigami-Warnungen beim Seitenwechsel stammen aus Kirigami selbst.
- **Übersetzung:** ein Katalog `crates/gui/i18n/de.txt` für alle QML-Texte
  (ein `QTranslator` in `cpp/app.cpp` fragt über cxx den Rust-Teil) und für
  die Meldungen aus Rust, Fehlertexte der Bibliotheken und Kartendaten.
  Meldungen mit Werten stehen als Vorlage mit `{}` im Katalog; die Werte
  werden mitübersetzt. Sprache: `DESFIREVAULT_LANG`, `LANGUAGE`, `LC_ALL`,
  `LC_MESSAGES`, `LANG` (erste gesetzte zählt, `de*` = Deutsch). Tests
  prüfen, dass jeder `qsTr`-Text übersetzt ist und die Platzhalter passen.
  Kein Qt Linguist nötig (auch nicht in der CI).

### Ablauf

1. **Karte auflegen.** Der Dienst erkennt sie und liest den frei lesbaren Kopf.
   - Kein Tresor: Angebot „Tresor einrichten“ (Schlüsselplätze wählen, s. u.).
   - Tresor vorhanden: Entsperren mit einem der eingerichteten Schlüsselplätze.
2. **Nach dem Entsperren:** Liste der Einträge (Name, Typ, Datum). Beim ersten
   Mal leer, mit „Secret hinzufügen“.
3. **Hinzufügen:** Typ wählen → Daten eingeben (mit Plausibilitätsprüfung) →
   Kontrollfragen beantworten → auf die Karte schreiben → zurücklesen und
   vergleichen → erst dann „gespeichert“.
4. **Anzeigen:** Inhalt erst beim Öffnen eines Eintrags, automatisches
   Ausblenden nach kurzer Zeit, keine Zwischenablage als Standard.
5. **Karte entfernen** sperrt sofort und löscht alle Geheimnisse aus dem Speicher.

### Eintragstypen

| Typ | Eingabe / Prüfung | Kontrollfragen |
|---|---|---|
| BIP39 | 12/15/18/21/24 Wörter, Wortvorschlag nach 3–4 Buchstaben, Wortliste + Prüfsumme | „Welches Wort steht an Position n?“, 4 Antworten zur Auswahl, 3 Fragen |
| BIP39-Passphrase | getrennter Eintrag (Hinweis: nicht zusammen mit dem Seed ablegen ist sicherer) | zweimal eingeben |
| Text / Passphrase | Länge, zweimal eingeben | – |
| SSH-Key | OpenSSH-Format, Fingerprint anzeigen; Ed25519 kompakt gespeichert | „Stimmt dieser Fingerprint?“ |

Später möglich: SLIP39-Shares, xprv, TOTP-Seeds. BIP39 wird kompakt als
Entropie (16–32 Byte) gespeichert, nicht als Wortliste.

Kapazität: Backup-Dateien belegen intern den doppelten Platz. Auf einer EV3 8K
bleiben damit gut 3,5 KB für Einträge (viele Seeds und Ed25519-Keys, aber kaum
mehrere RSA-Keys).

#### Wer schaut zu? (Issue #3)

Crate `observers`, alle 2 s im Hintergrund (≈ 40 ms), und vor `show` in der
CLI. Es prüft, was ein normaler Benutzerprozess sehen kann:

| Stufe | Befund |
|---|---|
| Gefahr (rot) | aktive PipeWire-Videoquelle, die keine Kamera ist (Bildschirm wird geteilt/aufgenommen – unter Wayland läuft jede Aufnahme über Portal + PipeWire), samt der App, die sie abnimmt; Fernwartung läuft (krfb, krdpserver, x11vnc, wayvnc, AnyDesk, TeamViewer, RustDesk, Sunshine …); X11-Sitzung oder App als X11-Programm (`QT_QPA_PLATFORM=xcb`); Benutzer in Gruppe `input`; `LD_PRELOAD` |
| Vorsicht (gelb) | Aufnahmeprogramm läuft (OBS, SimpleScreenRecorder, Kooha …); Kamera in Benutzung; ein Programm dieses Benutzers hält `/dev/input/event*` offen |
| Info | Mikrofon in Benutzung, Videocall-App offen |

Die App zeigt Gefahr/Vorsicht als dauerhaftes Banner oben, verlangt vor dem
Anzeigen ein bewusstes „Trotzdem anzeigen“ und blendet ein offenes
Geheimnis sofort aus, wenn Gefahr auftaucht. **Grenzen:** Root-Schadsoftware,
Kernel-Keylogger, Hardware-Aufnahme oder eine Handykamera sieht das nicht –
deshalb zeigt die App nie „sicher“ an, nur Warnungen.

#### Netzwerk aus, solange der Tresor offen ist (Issue #1)

Opt-in pro Tresor: Bit `FLAG_OFFLINE` in einem optionalen Optionsbyte am
Ende des verschlüsselten Bodys (nach KEK-Tabelle und Namen). Damit reist die
Option mit der Karte, und niemand ohne Tresorschlüssel kann sie ändern.
Ältere Versionen lesen den Body weiter (sie ignorieren das Byte, verlieren
es aber beim Speichern).

Ablauf in der App (`worker.rs`): Nach dem Entsperren hält der Worker den
Tresor als `pending` – keine Einträge in der Ansicht. Die Ansicht meldet
`offlineStep = "confirm"`, `Main.qml` zeigt ein nicht wegklickbares Fenster.
„Weiter“ → `netguard::disconnect()` (`nmcli networking off`; Polkit erlaubt
das dem angemeldeten Benutzer standardmäßig) → `wait_offline(10 s)`: keine
Default-Route mehr in `/proc/net/route` und `/proc/net/ipv6_route` (außer
`lo` und IPv6-Reject-Routen). Erst dann ist der Tresor offen. Scheitert das,
`offlineStep = "failed"` mit Grund, Auswahl „Sperren“ oder „Trotzdem öffnen“.
Während der Tresor offen ist, prüft der Worker alle 2 s die Routen und meldet
`networkBack`. Jedes Schließen (Sperren, Inaktivität, Bildschirmsperre,
andere Karte, Löschen, Formatieren) gibt das `Offline`-Objekt frei.

Wiederherstellung (`netguard`): NetworkManager speichert den Schalter
dauerhaft, also darf ein Absturz den Rechner nicht offline lassen. Vor dem
Ausschalten trägt sich der Prozess als „pid starttime“ in
`$XDG_STATE_HOME/desfirevault/network-off` ein (die Startzeit unterscheidet
wiederverwendete PIDs). Freigabe entfernt den Eintrag; der letzte lebende
Eintrag schaltet das Netzwerk wieder ein (mehrere Instanzen teilen sich die
Sperre). War das Netzwerk schon aus und gibt es keine Markierung, bleibt es
aus. `restore_stale()` beim Start von App und CLI räumt Einträge toter
Prozesse auf und schaltet ein; `release()` am Ende von `main` (die App wartet
nicht auf den Worker-Thread); `release_on_termination()` blockiert SIGTERM,
SIGINT, SIGHUP in allen Threads und behandelt sie in einem eigenen Thread
(Abmelden, Strg-C). Bei `panic = "abort"` oder SIGKILL hilft nur der nächste
Start.

CLI: `desfirevault offline on|off`; `show` trennt das Netzwerk nur für die
Anzeige (Rückfrage, Enter bringt es zurück).

Grenzen: nur NetworkManager (ohne ihn: Fehlermeldung, „Trotzdem öffnen“);
nicht verwaltete Schnittstellen werden nur erkannt, nicht getrennt;
Bluetooth bleibt an. Getestet: Logik von `netguard` gegen einen
Software-Schalter, Optionsbyte gegen Software- und echte EV3 (#1dev,
`dev-vault-selftest`). Das echte Ausschalten nicht automatisch (es trennt
den Testrechner).

#### SSH-Keys im SSH-Agent (Issues #2, #17)

Ein Key kommt nur in den Agent, wenn der Nutzer ihn im entsperrten Tresor
beim Eintrag startet (`Cmd::AgentStart`); das schaltet den **Agent-Modus**
ein: Der Tresor ist zum Lesen gesperrt, bis der Agent endet. Die Oberfläche
zeigt dann die Seite `AgentPage.qml` (nur Namen der SSH-Einträge, Keys dazu-
oder herausnehmen, „beenden und sperren“), Tresor- und Karteneinstellungen
sind gesperrt; der Worker lehnt zusätzlich jeden Befehl außer Sperren,
Agent-Befehlen und der lesenden Karteninfo ab. `AgentStop` sperrt den
Tresor ganz – sonst könnte jeder am Rechner den Agent beenden und dann lesen.
Die frühere dauerhafte Auswahl im Body (Liste der Eintrags-IDs, 1.0.4) wird
nicht mehr benutzt; das Format liest sie weiter.

Worker (`sync_agent`, nach jedem Befehl und alle 2 s): Soll-Zustand = die im
Agent-Modus gewählten Keys, wenn der Tresor offen ist (nicht `pending`, also
erst nach der Netzwerktrennung) **und** die Karte da ist; sonst keiner. „Karte da“
für den Agent: Leser verbunden und weniger als 5 Fehlversuche in Folge
(`AGENT_MISSES`, ≈ 10 s) – großzügiger als die Anzeige (3), weil einzelne
Abfragen, besonders bei Implantaten, danebengehen. Ein Key, der nicht
hinzukam (Passphrase abgebrochen, falsch), wird erst nach Wiederauflegen der
Karte oder erneutem Einschalten wieder versucht, sonst fragte `ksshaskpass`
alle 2 s. Solange Keys geladen sind und die Karte da ist, entfällt die
Inaktivitätssperre (nur im Agent-Modus); Bildschirmsperre und Kartenwechsel
sperren weiter.

Crate `sshagent`: Hinzufügen mit `ssh-add -q -t 28800 -` (Key über stdin,
`SSH_ASKPASS_REQUIRE=force`, `ksshaskpass` falls `SSH_ASKPASS` fehlt);
auflisten und entfernen direkt über das Agent-Protokoll
(`SSH_AGENTC_REQUEST_IDENTITIES`, `SSH_AGENTC_REMOVE_IDENTITY`) mit dem
öffentlichen Schlüssel, den eine OpenSSH-Schlüsseldatei unverschlüsselt
enthält (`entry::ssh_key_info().public`). Lebensdauer 8 h als Netz gegen
hängengebliebene Keys; der Worker legt den Key 10 min vorher neu hinein.
Merkliste `$XDG_STATE_HOME/desfirevault/agent-keys` („pid starttime
öffentlicher-Schlüssel“, wie bei `netguard`): Eintrag vor dem Hinzufügen,
`release()` beim Sperren/Beenden/Signal, `restore_stale()` beim Start von App
und CLI für Keys toter Prozesse. gpg-agent (Socket unter `gnupg/`) wird
abgelehnt, weil er hinzugefügte SSH-Keys dauerhaft speichert.

Getestet: Speichern der Auswahl gegen die Software-Karte, öffentlicher
Schlüssel gegen `ssh-keygen -y`, Hinzufügen/Auflisten/Entfernen gegen einen
eigenen `ssh-agent` je Test (nie den des Benutzers), Merkliste. Noch nicht:
der ganze Ablauf mit echter Karte. Offen: Bestätigung pro Benutzung
(`ssh-add -c` braucht Askpass im Agent selbst).

#### Start bei der Anmeldung, im Tray (Issue #10)

`gui/src/autostart.rs`: XDG-Autostart-Eintrag
`$XDG_CONFIG_HOME/autostart/org.desfirevault.DESFireVault.desktop` mit
`Exec=desfirevault-gui --tray` (installiert) bzw. dem zitierten vollen Pfad
(Entwicklungsbuild). `Hidden=true` (vom Desktop gesetzt) zählt als aus. Mit
`--tray` bleibt das Fenster beim Start verborgen (`visible: false`, gezeigt
nur ohne `--tray` in `Component.onCompleted`). Ist die Option an, wird
`onClosing` abgefangen und das Fenster nur versteckt; beendet wird über das
Tray-Menü. Die App liest ihre Argumente (Port, `--tray`) selbst aus
`std::env::args` – Qt bekommt nur den Programmnamen, `Qt.application.arguments`
war deshalb immer leer (der Port-Parameter wirkte vor 1.1 nicht).

## Kryptographie

### Schlüsselplätze

Wie bei plasma-vault und LUKS: Ein zufälliger **Tresor-Schlüssel (DEK, 32 Byte)**
wird beim Einrichten erzeugt und pro Schlüsselplatz verpackt im Kopf der Karte
abgelegt. Ohne 2FA entsperrt jeder Platz allein den Tresor; Plätze lassen sich
später hinzufügen und entfernen, ohne den Inhalt neu zu verschlüsseln.

| Platz | KEK (Schlüssel zum Verpacken) | Hinweis |
|---|---|---|
| Passwort | Argon2id(Passwort, Salt) | Angreifer mit der Karte kann offline raten → Argon2id ist die Bremse |
| FIDO2 | hmac-secret(Credential, Salt) vom Security-Key | kein Offline-Angriff möglich; NFC-Antippen = Anwesenheit; optional PIN (Fehlversuchszähler im Key) |
| FIDO2 + Passwort (alt) | HKDF(hmac-secret ‖ Argon2id(Passwort)) | wird noch gelesen, aber nicht mehr angelegt – ersetzt durch 2FA |
| Recovery-Key (Opt-in) | HKDF(Recovery-Key) | 160 Bit zufällig, einmal angezeigt (`XXXX-XXXX-…`), Kontrollfrage beim Einrichten |

- Mehrere FIDO2-Keys (z. B. ein Ersatz-Key) bekommen je einen eigenen Platz.
- **Namen** („YubiKey blau“, „Papier im Safe“) liegen verschlüsselt im
  Tresor-Inhalt (Platz-Fingerabdruck → Name), nicht im lesbaren Kopf.
  „Welcher Key ist das?“ fragt den eingesteckten Key nach seinem Platz
  (`fido::find_key`) und hebt ihn hervor.
- **Passwort:** mindestens 8 Zeichen; unter 12 Zeichen warnen App und CLI
  deutlich (offline ratbar für jemanden mit der Karte) und empfehlen 2FA.

### Zwei-Faktor (2 von n)

Opt-in beim Einrichten oder später in den Tresor-Einstellungen
(`desfirevault two-factor on|off`). Dann öffnen **zwei beliebige** der
eingerichteten Methoden den Tresor (Passwort + Key, Recovery + Passwort,
Recovery + Key, Key 1 + Key 2), eine allein – auch der Recovery-Key – nicht.

- **Shamir 2-aus-n über GF(2⁸)**, byteweise: `f(x) = DEK ⊕ a·x`. Platz *i*
  verpackt (mit seinem KEK wie oben) nur den Anteil `f(xᵢ)` mit öffentlichem
  `xᵢ ≠ 0`. Ein Anteil verrät nichts über den DEK, zwei ergeben DEK und `a`.
  Multiplikation ohne Verzweigungen (`vault/src/share.rs`).
- **Kopfformat:** Tresore ohne 2FA bleiben byte-genau Version 1. Mit 2FA
  Version 2: nach der Tresor-ID ein Byte `threshold` (= 2), pro Platz ein
  Byte `x` vor den öffentlichen Parametern. Die AAD bindet Version,
  Tresor-ID, `threshold`, `x` und die Parameter – ein umgeschriebener Kopf
  (z. B. `threshold` 1) entpackt nichts.
- **Weitere Methode hinzufügen** braucht im 2FA-Modus nur die neue Methode:
  der entsperrte Tresor hält `a` (gesperrter Speicher) und erzeugt den
  nächsten Anteil.
- **Ein-/Ausschalten** wird mit **zwei Methoden bestätigt** und behält
  **alle** Methoden (`Vault::set_threshold`): Jeder Platz wird mit seinem
  KEK neu verpackt, mit neuem `a`. Dafür speichert der Tresor-Inhalt
  (verschlüsselt mit dem Body-Schlüssel) eine Tabelle Platz-Fingerabdruck
  (SHA-256 der öffentlichen Parameter) → KEK. Wer den Body lesen kann, hat
  ohnehin den DEK; ein KEK verrät weder Passwort noch Recovery-Key, und
  Raten bleibt so teuer wie am Platz selbst (Argon2id). Plätze einer älteren
  Version, deren KEK noch fehlt (seitdem nicht benutzt), nennt die App; sie
  werden einmal mit eingegeben – gelöscht wird nichts. Passt die Tabelle
  nicht mehr in den Body, entfällt sie (dann wird nachgefragt).
  Der DEK bleibt, der Inhalt wird nicht neu verschlüsselt.
- **Entfernen** lässt im 2FA-Modus immer mindestens zwei Plätze übrig.
- Ein entfernter Anteil bleibt mit alten Kopien des Kopfs kombinierbar (wie
  bei jedem Schlüsselplatz). Wer das ausschließen will, schaltet 2FA aus und
  wieder ein: dann gibt es ein neues `a`.
- **Gehen alle Schlüsselplätze verloren** (Passwort vergessen, alle Keys weg,
  kein Recovery-Key), ist der Tresor verloren. Das Einrichten weist darauf hin
  und empfiehlt einen zweiten FIDO2-Key oder den Recovery-Key.
- **FIDO2 per USB** (CTAPHID über `/dev/hidraw`, ohne root): Karte auf dem
  Proxmark, Security-Key im USB-Port, beide gleichzeitig. Das ist der
  Standardweg.
- **FIDO2 per NFC** (CTAP2 über ISO 7816-4) läuft mit demselben Transport wie
  die Karte. Mit Proxmark3 Easy + YubiKey ist die Kopplung aber sehr schwach
  (gemessen: Antennenspannung 13,5 V → 7,7 V, gestörte Antworten, ~2 %
  Kontakt), daher vorerst nur für Leser, die den Key stabil erkennen. Ein Leser
  kann nur mit einem Chip gleichzeitig sprechen: Karte → Key → Karte.
- **PIN:** Beim Entsperren Opt-in (`--fido2-pin`), Standard ist nur Antippen.
  Nachträglich umschaltbar (Tresor-Einstellungen, Issue #14): hmac-secret
  liefert mit PIN ein anderes Geheimnis („CredRandomWithUV“) als ohne, also
  schreibt `fido::set_pin_required` den Eintrag mit neuem Salz und neuem
  Geheimnis neu (Einschalten braucht die PIN, Ausschalten eine Berührung;
  ein fremder Key scheitert mit `NoCredential`). `Vault::replace_slot`
  behält dabei Position und Namen – auch beim Passwortwechsel. Einträge
  „Key und Passwort“ (alt) werden nicht umgestellt.
  Beim *Einrichten* verlangen CTAP-2.0-Keys mit gesetzter PIN sie einmal
  (Option `makeCredUvNotRqd` fehlt, z. B. YubiKey 5 mit FW 5.2–5.4).
  Vor jeder PIN-Verwendung wird der Fehlversuchszähler gelesen (unter 5 →
  Abbruch), pro Vorgang gibt es genau einen Versuch.
- Credentials sind **nicht-resident**: auf dem Key wird nichts gespeichert.

### Kartengenerationen

| Karte | Anmeldung / Kanal | Hinweis |
|---|---|---|
| DESFire EV2, EV3 | `AuthenticateEV2First` + EV2 Secure Messaging | Standard |
| DESFire EV1 | `AuthenticateAES` + EV1 Secure Messaging | automatischer Fallback; Risiken werden **immer** angezeigt, `init` verlangt Bestätigung |
| DESFire EV0 (MF3ICD40) | – | abgelehnt (Schutz gebrochen) |

Risiken von EV1 gegenüber EV2/EV3 (Text zentral in `CardVersion::security_notes`):
kein Befehlszähler/Transaktions-ID (schwächerer Schutz gegen wiederholte,
umsortierte oder verworfene Befehle), schwächere Session-Key-Ableitung (8
Zufallsbytes je Seite statt CMAC über 32), ältere Zertifizierung (EAL4+ statt
EAL5+). Die Geheimnisse selbst bleiben durch DESFireVault verschlüsselt.

Stand: EV1 ist gegen die Software-Karte getestet, auf echter Hardware noch
nicht (das EV1-Implantat bekam zu wenig Feldenergie für AES).

### Ableitung

```
DEK (32 B, zufällig)
   │  HKDF-SHA256, getrennte Kontexte
   ├─ K_enc    32 B   XChaCha20-Poly1305 über den Tresor-Inhalt
   ├─ K_app    16 B   AES-128, Anwendungs-Masterkey (Key 0)
   ├─ K_read   16 B   AES-128, Lesen (Key 1)
   └─ K_write  16 B   AES-128, Schreiben (Key 2)
```

- Kommunikation mit der Karte: AuthenticateEV2First + EV2 Secure Messaging,
  CommMode Full (verschlüsselt + MAC, Befehlszähler gegen Replay).
- Verpacken des DEK: XChaCha20-Poly1305; der unveränderliche Teil des Kopfes
  (Magic, Version, Tresor-ID) ist AAD. KDF-Parameter sind Teil des Platzes und
  werden mitauthentifiziert; der Client erzwingt Mindestwerte.
- Passwortwechsel / neuer FIDO2-Key: nur der betroffene Platz wird neu
  verpackt. Kartenschlüssel und Inhalt bleiben.

### Schutz im Arbeitsspeicher

Gegen root oder den Kernel hilft keine Maßnahme vollständig. Die häufigen
Nebenwege werden geschlossen:

- `PR_SET_DUMPABLE = 0`: kein ptrace durch andere Prozesse desselben Benutzers,
  keine Core-Dumps.
- Geheimnisse in gesperrten Speicherseiten (`mlock`, `MADV_DONTDUMP`), nach
  Gebrauch genullt (`zeroize`).
- Entsperrte Einträge bleiben im RAM verschlüsselt (Sitzungsschlüssel in
  gesperrtem Speicher); entschlüsselt wird nur der gerade angezeigte Eintrag.
- Auto-Sperre beim Entfernen der Karte und nach Zeitablauf.
- Grenze: Qt legt Text aus Eingabefeldern intern als Kopien ab, die sich nicht
  nullen lassen. Deshalb möglichst Auswahl statt Freitext, keine
  Zwischenablage, eigener gehärteter Prozess.

## Klonen auf eine zweite Karte (Issue #15)

`Vault::clone_to` legt auf einer leeren Karte dieselbe Anwendung an wie
`create` – aber mit den Schlüsseln des offenen Tresors – und schreibt
denselben Header und Body: gleiche Tresor-ID, gleiche Entsperrmethoden
(auch Zwei-Faktor), Einträge, Namen, Optionen, KEK-Tabelle. Jede
Entsperrmethode öffnet beide Karten; spätere Änderungen auf einer Karte
erreichen die andere nicht (neu kopieren: Kopie erst löschen).

Ziel nur, wenn `check_clone_target` `Ready` sagt: **keine einzige Anwendung**
(fabrikneu oder mit DESFireVault formatiert/gelöscht), lesbares
Anwendungsverzeichnis, genug Speicher. Eine Karte mit Anwendungen
(`NotEmpty`), verborgenem Verzeichnis (`Hidden`) oder zu wenig Platz wird
abgelehnt, ohne dass etwas geschrieben wird. Scheitert das Speichern, wird
die neue Anwendung wieder gelöscht (wie bei `create`).

App (Worker-Modus „clone“): Schritt 1 merkt sich PICC-Key-Typ,
-Einstellungen und zufällige UID (4 Byte, beginnt mit 0x08) des Originals;
soll der Kartenschutz mit, wird der eingegebene Original-PICC-Key sofort am
Original geprüft. Schritt 2: Solange der Modus läuft, sperrt eine andere
Karte den Tresor nicht, sondern wird als Ziel geprüft und angezeigt.
Schritt 3: Tresor kopieren; danach optional mit dem aktuellen Key der neuen
Karte (bei Werkskarten vom Nutzer eingetippt, nie automatisch probiert)
PICC-Masterkey setzen und prüfen, Einstellungen übernehmen, zufällige UID
nur nach Bestätigung. „Fertig“ beendet den Modus; liegt dann eine andere
Karte auf, sperrt der Tresor wie immer. Die Aktualisierung nach jedem
Befehl liest nur noch die Karte, deren UID die Ansicht zeigt.

Getestet: Software-Karten (Zwilling öffnet mit denselben Methoden, Name,
Option, Zwei-Faktor; volle Karte, fremde Anwendung und zu kleine Karte
abgelehnt, nichts geschrieben). Auf echter Hardware: `dev-clone-selftest`
(zwei Karten aus `dev-cards.local`, mit Kartentausch) am 2026-11-29 von
einem EV1-Keyfob auf eine EV3 bestanden (Klon in 0,5 s, Kopie mit demselben
Passwort geöffnet); eine nicht leere Karte wurde dabei zu Recht abgelehnt.

## Backup-Datei (Issue #18)

`Vault::backup` schreibt, was die Karte hält: `DFVBAK01`, Header- und
Body-Größe der Anwendung, Header (Entsperrmethoden, öffentlich wie auf der
Karte) und Body – frisch versiegelt mit dem Body-Schlüssel des Tresors, wie
`save` es auf die Karte schreibt – plus SHA-256 über alles (nur gegen
beschädigte oder abgeschnittene Dateien; Header und Body sind selbst
authentisiert). Die Datei ist damit so viel wert wie die Karte ohne ihre
Entsperrmethoden: Wer sie hat, kann wie beim Header auf der Karte offline
Passwörter raten (Argon2id bremst); die Karten-Schlüssel der Anwendung
fehlen ihr dagegen ganz, sie werden aus dem DEK abgeleitet. App und CLI
schreiben sie mit Rechten 600; die CLI überschreibt nie eine vorhandene
Datei.

Wiederherstellen: `Backup::parse` → Entsperrmethoden gegen den Header aus der
Datei (wie beim Entsperren einer Karte, auch Zwei-Faktor und FIDO2) →
`Backup::open` (gemeinsamer Weg mit dem Entsperren: `vault_from_sealed`) →
`Vault::clone_to` auf eine **leere** Karte (dieselbe Prüfung wie beim
Klonen). Danach ist der Tresor offen. Getestet gegen Software-Karten
(beschädigte, abgeschnittene, fremde Dateien abgelehnt; nicht leere Karte
abgelehnt); das Schreiben auf echte Karten ist derselbe Weg wie beim Klonen.

## Kartenlayout

Anwendung `DESFireVault` (AID wird festgelegt), 3 AES-Keys:

| Datei | Typ | Zugriff | Inhalt |
|---|---|---|---|
| `00` | **Backup Data File**, plain | lesen: frei, schreiben: `K_write` | Kopf: Magic, Version, Tresor-ID, Schlüsselplätze (verpackte DEKs) |
| `01` | **Backup Data File**, CommMode Full | lesen: `K_read`, schreiben: `K_write` | AEAD-Chiffrat der Einträge |

Beide Dateien sind Backup Data Files: `CommitTransaction` übernimmt alle
Änderungen einer Anwendung **gemeinsam und atomar**. Wird die Karte während
des Schreibens entfernt, bleibt der alte Stand von Kopf *und* Inhalt erhalten.
Das ist besonders beim Ändern von Schlüsselplätzen wichtig.

### Sicheres Löschen

„Tresor löschen“:
1. Inhalt (Datei `01`) zweimal mit Nullen überschreiben und committen. Eine
   Backup-Datei hat intern zwei Speicherbereiche; zweimal deckt beide ab.
2. Kopf (Datei `00`) genauso überschreiben, damit keine verpackten DEKs bleiben.
3. Anwendung löschen. Den Speicher gibt nur `FormatPICC` frei (Entscheidung
   des Nutzers, mit seinem PICC-Masterkey).

Die Schlüssel werden vor dem Löschen nicht mehr ersetzt: Nach dem Löschen der
Anwendung bringt das keinen Schutz, es erzeugte aber einen Zwischenzustand, aus
dem man bei einem Abbruch nicht mehr herauskommt.

### Robustheit bei Funkabbrüchen

Eine Karte in der Hand oder ein Implantat verliert immer wieder kurz den
Kontakt. Die Karte vergisst dann ihre Sitzung und antwortet auf gesicherte
Befehle mit `AE` (Authentifizierung verloren).

- Jeder Kartenablauf wird nach einem Abbruch automatisch neu verbunden und
  wiederholt (bis zu 4 Versuche). Ist die Karte ganz weg, meldet das Tool
  „Karte wieder auflegen“ und der Ablauf kann fortgesetzt werden.
- **Speichern** ist atomar (Backup-Dateien + `CommitTransaction`).
- **Einrichten** ist wiederholbar: jeder Schritt erkennt, was schon erledigt
  ist (vorhandene Dateien, Schlüsselversion 1 = schon gesetzt, Key 0 wird
  zuletzt geändert). Bricht es vor dem ersten Speichern endgültig ab, meldet
  `probe` „unfertiger Tresor“; solange Key 0 noch der Null-Key ist, kann das
  Tool die Reste entfernen.
- **Löschen** ist wiederholbar (Nullen schreiben und Löschen sind idempotent).
- Getestet mit der Software-Karte: Für Einrichten, Speichern und Löschen wird
  ein Funkabbruch an **jeder** einzelnen Befehlsposition simuliert.

### Erkenntnisse von der echten Karte (EV3 8K)

- **Neue Anwendungen haben Null-Schlüssel.** Laut NXP-Spezifikation sind alle
  Schlüssel einer frisch angelegten Anwendung 16 × `00`. Das ist kein Default
  des Tools, sondern der Ausgangszustand der Karte. `init` meldet sich genau
  einmal damit an und ersetzt alle Schlüssel im selben Ablauf, Key 0 zuletzt.
- **Speicherbedarf (gemessen):** Anwendung mit 3 AES-Keys 96–128 Byte,
  Backup-Datei 2 × Größe + 32 Byte, Standard-Datei = Größe. Schreiben, Commit
  und Schlüsselwechsel belegen keinen zusätzlichen Speicher.
- **Gelöschter Speicher wird nicht frei.** `DeleteApplication` und `DeleteFile`
  geben Speicher erst mit `FormatPICC` wieder frei (gemessen: ca. 290 Byte pro
  Test-Anwendung). Der Tresor wird deshalb an Ort und Stelle überschrieben und
  nie für eine Änderung gelöscht und neu angelegt.
- **Zugriff verweigert = `AE` oder `9D`.** Reicht die aktuelle
  Authentifizierung nicht, antwortet die Karte `AUTHENTICATION_ERROR` (`AE`),
  nicht `PERMISSION_DENIED` (`9D`).
- **Rahmengröße:** Die EV3 meldet FSC = 64 Byte, lehnt native Befehle aber
  schon ein Byte früher ab (61-Byte-APDU → `LENGTH_ERROR`, 60 Byte gehen).
  Das Tool rechnet daher mit FSC − 4. Ein `WriteData` trägt höchstens 39
  Nutzbytes (MAC-Modus), 31 (EV2 Full) bzw. 28 (EV1 Full); längere Daten
  werden aufgeteilt (bei Backup-Dateien trotzdem atomar per Commit).
- **Native Befehle:** Lesen/Schreiben nutzt `BD`/`3D`, die EV1, EV2 und EV3
  verstehen. Die ISO-Chaining-Varianten `AD`/`8D` kennt erst EV2.
- **Rollback beim Einrichten:** Scheitert das erste Speichern endgültig, löscht
  `create` die Anwendung mit den noch im Speicher liegenden Schlüsseln. Sonst
  bliebe eine Anwendung zurück, die niemand mehr öffnen oder löschen kann.

## PICC-Masterkey (Kartenebene)

Standardverhalten: DESFireVault **legt nur seine eigene Anwendung an** und
verändert die Kartenebene nicht. Das setzt voraus, dass die Karte das Anlegen von
Anwendungen ohne PICC-Authentifizierung erlaubt (Auslieferungszustand). Ist das
nicht der Fall, fragt das Tool den Nutzer nach dem aktuellen PICC-Masterkey – es
probiert nie selbst einen Default-Key.

Das Ändern des PICC-Masterkeys ist ein **Opt-in** in den Einstellungen.

### Settings-Text (Entwurf)

> **Einstellungen → Karte → Erweitert → PICC-Masterkey ändern** (standardmäßig aus)
>
> **Was ist der PICC-Masterkey?**
> Jede DESFire-Karte hat einen Hauptschlüssel für die gesamte Karte. Wer ihn
> kennt, kann die Karte formatieren und dabei *alle* Anwendungen löschen –
> auch deinen Tresor. Lesen kann er deinen Tresor damit **nicht**; dafür
> braucht es weiterhin dein Passwort.
>
> **Ohne Änderung (Standard)**
> - Die Karte bzw. das Implantat bleibt unverändert und für andere Anwendungen
>   nutzbar.
> - Bei Karten im Auslieferungszustand ist der PICC-Masterkey öffentlich bekannt.
>   Jeder, der ein Lesegerät auf wenige Zentimeter an die Karte bringt, kann sie
>   formatieren und deinen Tresor **löschen**.
>
> **Mit Änderung**
> - Vorteil: Niemand ohne deinen PICC-Masterkey kann die Karte formatieren oder
>   deinen Tresor über die Kartenebene löschen.
> - Nachteil: Verlierst du diesen Schlüssel, kann die Karte **nie wieder
>   formatiert oder zurückgesetzt** werden. Bei einer Karte ist das ärgerlich,
>   bei einem **Implantat ist es dauerhaft**.
> - Andere Programme können weiterhin eigene Anwendungen anlegen, solange
>   „Freies Anlegen von Anwendungen“ aktiviert bleibt (Standard: an).
>
> **Konsequenzen und Verantwortung**
> - Du allein bist für diesen Schlüssel verantwortlich. DESFireVault speichert
>   ihn nicht und kann ihn nicht wiederherstellen.
> - Er wird **nicht** aus deinem Tresor-Passwort abgeleitet, damit ein
>   vergessenes Passwort nicht zusätzlich die Karte unbrauchbar macht.
> - Schreibe den Schlüssel auf und verwahre ihn getrennt von der Karte.
>
> **Ablauf**
> 1. Aktuellen PICC-Masterkey eingeben (beim Hersteller-Auslieferungszustand
>    steht er im Datenblatt der Karte bzw. in der Doku des Implantats).
> 2. Neuen Schlüssel selbst eingeben **oder** zufällig erzeugen lassen
>    (wird genau einmal angezeigt).
> 3. Neuen Schlüssel zur Bestätigung erneut eingeben.
> 4. Optionen wählen: „Freies Anlegen von Anwendungen“ (an/aus),
>    „Anwendungsliste ohne Anmeldung sichtbar“ (an/aus).
> 5. Ausdrückliche Bestätigung, danach Schreiben und Prüfen.

### Umsetzung

- Der Hersteller-PICC-Key ist ein **DES-Key (16 Null-Bytes, 2TDEA mit gleichen
  Hälften)**. Anmeldung mit `AuthenticateISO` (0x1A) und EV1-Secure-Messaging
  mit Triple DES (8-Byte-CMAC, Konstante 0x1B).
- **Gemessen an einer EV3:** Für einen Key mit gleichen Hälften bildet die Karte
  einen *Single-DES*-Session-Key (RndA[0..4] ‖ RndB[0..4]); mit der
  2-Key-Formel stimmt die erste Antwort-MAC nicht. (Der pm3-Client nutzt die
  2-Key-Formel und meldet die falsche MAC nur als Warnung.)
- Der neue PICC-Key ist immer **AES-128** (`ChangeKey` mit Key-Nr. `0x80`);
  danach laufen alle PICC-Befehle über EV2 Secure Messaging.
- CLI: `desfirevault picc info | change-key | settings | random-uid | format`;
  App: Menü → „Karteninformation“ / „Karteneinstellungen“. Jede Änderung
  erklärt Vor-/Nachteile/Konsequenzen und verlangt den aktuellen Key plus ein
  Bestätigungswort (`CHANGE`, `FORMAT`, `RANDOM-UID-FOREVER`).

### PICC-Key aus einem Passwort

Statt 32 Hex-Ziffern kann der PICC-Masterkey aus einem Passwort abgeleitet
werden (CLI: `picc change-key` → `p`; App: Karteneinstellungen →
„Schlüssel aus einem Passwort ableiten“). Damit **andere Werkzeuge** auf
denselben Schlüssel kommen, ist die Ableitung fest definiert:

```
PICC-Key (AES-128) = Argon2id(
    password    = das Passwort als UTF-8-Bytes, genau wie getippt
                  (keine Unicode-Normalisierung, kein Abschneiden von Leerzeichen),
    salt        = ASCII "DESFireVault PICC master key v1"  (31 Bytes),
    version     = 0x13,
    memory      = 262144 KiB (256 MiB),
    iterations  = 3,
    parallelism = 1,
    tag length  = 16 Bytes)
```

Die 16 Bytes sind der AES-Schlüssel, für `hf mfdes` im pm3-Client als
32 Hex-Ziffern. **Testvektor** (mit `argon2-cffi`, der C-Referenz, gegengeprüft):

```
Passwort "correct horse battery staple"  →  C9BCED66A8F0561231A3238CE3827ABC
```

Nachrechnen, z. B. in Python mit `argon2-cffi`:

```python
from argon2.low_level import hash_secret_raw, Type
key = hash_secret_raw(b"correct horse battery staple",
                      b"DESFireVault PICC master key v1",
                      time_cost=3, memory_cost=262144, parallelism=1,
                      hash_len=16, type=Type.ID, version=19)
print(key.hex().upper())   # C9BCED66A8F0561231A3238CE3827ABC
```

oder mit dem `argon2`-Kommandozeilenprogramm (Paket `argon2`; `-m 18` =
2^18 KiB; Aufruf nach argon2(1), hier nicht gegengeprüft – der Python-Weg ist es):

```sh
echo -n 'correct horse battery staple' | \
  argon2 'DESFireVault PICC master key v1' -id -t 3 -m 18 -p 1 -l 16 -r
```

**Abwägung:** Das Salz ist fest und nicht die UID, weil bei zufälliger UID die
echte UID erst *nach* der Anmeldung lesbar ist. Folgen: Dasselbe Passwort
ergibt auf jeder Karte denselben Schlüssel, und für häufige Passwörter ließen
sich Tabellen vorab berechnen. Wer eine Anmeldung an der Karte mitschneidet,
kann Passwörter offline durchprobieren. Dagegen helfen das teure Argon2id
(≈ 1 s und 256 MiB pro Versuch) und die Mindestlänge von **12 Zeichen**;
empfohlen sind 4 oder mehr zufällige Wörter. Ein zufälliger Hex-Schlüssel
bleibt die stärkste Wahl. Das „v1“ im Salz erlaubt später eine andere
Ableitung, ohne bestehende Karten zu verwirren.

### Karteninformation

Liest ohne Schlüssel: Generation, HW/SW-Version, Speicher gesamt/frei,
Produktion, Zertifizierung, UID (fest/zufällig), ATS/Rahmengröße, Typ und
Einstellungen des PICC-Keys, Anwendungen (sofern nicht versteckt) und eine
**Funktionstabelle** der Generation (was der Chip kann, was DESFireVault davon
nutzt). **Originalitätsprüfung:** `Read_Sig` (antwortet mit Status `0x90`),
ECDSA secp224r1 über die rohe UID gegen die öffentlichen NXP-Schlüssel –
#1dev verifiziert als echte EV3.

### Weitere Opt-ins auf Kartenebene

- **Zufällige UID (Random ID):** Die Karte ist nicht mehr anhand ihrer UID
  wiedererkennbar. **Nicht umkehrbar.** Systeme, die die UID nutzen (z. B.
  manche Türsysteme), funktionieren danach nicht mehr. Eigene Bestätigung mit
  Eintippen eines Bestätigungsworts.

## Tests

- **Ohne Hardware** (laufen überall, auch in der CI): NXP-Testvektoren
  (AN12343) für EV2-Session-Keys, IVs und MACs; RFC-4493/NIST-Vektoren für
  CMAC/CBC; RFC-8949-Beispiele für CBOR; BIP39-Vektoren. Die **Software-Karte**
  (EV3- und EV1-Modus) und der **Software-Authenticator** (PIN-Protokoll 1/2)
  decken alle Tresor-Abläufe ab. **Fehlerinjektion:** Einrichten, Speichern und
  Löschen werden an *jeder* Befehlsposition durch einen simulierten
  Funkabbruch unterbrochen und müssen trotzdem korrekt abschließen.
- **Mit Hardware** (manuell, nur Entwicklungskarten): `dev-selftest`
  (Low-Level: Anwendung, Auth, Keys, Dateien) und `dev-vault-selftest`
  (kompletter Tresor-Ablauf in einer Test-AID). Sie schreiben nur auf Karten
  aus `dev-cards.local` und ändern nie den PICC-Masterkey.

## CI/CD (Gitea Actions)

Ein Workflow `.gitea/workflows/pipeline.yml`. Standard ist **nur aarch64**
(der Runner auf dem Asahi-Notebook); x86_64 läuft nur auf Wunsch:

```
aarch64 (Runner fedora-aarch64):  test-aarch64 → rpm-aarch64 ─┐
deny    (Runner fedora-aarch64)                              ─┼→ release (nur Tag v*)
x86_64  (Runner fedora, AUS):     test-x86_64  → rpm-x86_64  ─┘  (nur wenn x86 an)

test-<arch>  fmt --check, clippy -D warnings, alle Tests, Release-Build
rpm-<arch>   RPM-Build (Tests erneut in %check, packaging/ci-rpm.sh), als Download
             des Laufs aufgehoben (auf Branches unsigniert, zum sofortigen
             Testen); bei einem Release-Tag: Tag muss zu Cargo.toml passen,
             RPM signieren
deny         Sicherheitsmeldungen (RustSec), GPL-3-verträgliche Lizenzen,
             doppelte Crates, Herkunft nur crates.io (deny.toml)
release      erst wenn alle RPMs des Laufs und deny grün: RPMs in die
             Gitea-RPM-Registry (Gruppe desfirevault), Release <tag> mit RPMs,
             SHA256SUMS und dessen Signatur (packaging/ci-release.sh)
```

**x86_64 einschalten:** Repo-Variable `BUILD_X86=true` (Einstellungen →
Actions → Variablen; gilt auch für Releases, die dann auf das x86-RPM warten
und es mit anhängen), `[x86]` in der Commit-Nachricht (nur dieser Push) oder
„Run workflow“ mit Häkchen „x86“. Für einen Tag läuft genau einer der Jobs
`release` (nur aarch64) bzw. `release-with-x86_64`.

Veröffentlicht wird erst im Release-Job – vorher landet nichts in der
Registry, auch nicht, wenn eine Architektur schon fertig ist.
Schlägt ein Test fehl, wird nichts signiert, veröffentlicht oder released.

**Releases nur ausdrücklich:** Pushes auf Branches (auch `main`) und Pull
Requests bauen und testen nur. Ein Release entsteht ausschließlich durch
einen Tag `v<version>`, der zur Version in `Cargo.toml` passen muss (sonst
bricht `rpm` vor dem Signieren ab):

```
# Version in Cargo.toml ([workspace.package]) setzen, committen, CI grün abwarten
git tag -s v1.0.0 -m "DESFireVault 1.0.0"
git push origin v1.0.0
```

- **Runner:** `fedora` (x86_64, auf dem Gitea-Server) und `fedora-aarch64`
  (Asahi-Laptop, act_runner in Docker unter `~/gitea-runner-aarch64`,
  auf Benutzerebene registriert, damit er alle Repos bedient). Jobs laufen
  in frischen Fedora-45-Containern.
- **Secrets im Repo:** `RPM_SIGNING_KEY` (privater Signierschlüssel),
  `PACKAGE_TOKEN` (package: read/write), `RELEASE_TOKEN` (repository:
  read/write).
- **Signierschlüssel:** RSA 4096 „DESFireVault package signing“, Fingerprint
  `93DA 4BAD DF47 A67B 9E33 0CB0 0F36 2AD6 49BE E59A`; öffentlicher Teil in
  `packaging/RPM-GPG-KEY-desfirevault`. Der private Teil existiert nur im
  Gitea-Secret und im Offline-Backup des Nutzers (ein erster Schlüssel wurde
  verworfen, weil er versehentlich im Chatverlauf landete).
- **Paket:** offline gebaut aus vendorten Crates (`cargo vendor`), enthält CLI,
  KDE-App, `.desktop`-Datei und eine udev-Regel (Proxmark3 für den
  angemeldeten Benutzer per `uaccess`, ModemManager ignoriert ihn).
- Installation: `dnf config-manager addrepo --overwrite --from-repofile=<gitea>/api/packages/<owner>/generic/desfirevault-repo/1/desfirevault.repo`.
  Die Repo-Datei schreibt `ci-release.sh`: `gpgkey` nennt unseren Paketschlüssel
  (ebenfalls in der Generic-Registry, weil das Git-Repo privat sein kann) und den
  Registry-Schlüssel, mit dem Gitea `repomd.xml` signiert (`repo_gpgcheck=1`).
  Gitea signiert die Pakete selbst nicht; seine eigene `…/rpm/desfirevault.repo`
  nennt nur den Registry-Schlüssel, dnf scheitert damit an unseren Signaturen
  (Issue #6).

### Kopie auf GitHub (Issue #7)

Gitea bleibt das Arbeits-Repo; GitHub (`robrec/DESFireVault`, privat) bekommt
nur Releases. `packaging/ci-github.sh <Tag>`:

1. lädt die Dateien des **Gitea-Releases** (RPMs, `SHA256SUMS(.asc)`,
   Schlüssel) und prüft die Prüfsummen – ohne Gitea-Release keine Kopie;
2. legt **einen Snapshot-Commit** an: Dateistand des Tags, ohne
   Entwicklungshistorie, Elternteil = der vorige Snapshot auf GitHub. GitHubs
   `main` ist damit eine Kette „DESFireVault 1.1.0“ → „1.2.0“ → … Autor und
   Committer neutral (`DESFireVault release`), Datum des Tags; die Nachricht
   enthält die Spec-Changelog-Einträge seit dem vorigen Snapshot (nur
   Versionsnummern als Überschrift, ohne Namen);
3. pusht `main` und den Tag per SSH (Deploy-Key `GH_DEPLOY_KEY`, GitHubs
   Host-Key fest eingetragen), nie mit Force; endet GitHubs `main` nicht in
   einem eigenen Snapshot oder ist dort schon eine neuere Version, bricht es
   ab, ohne etwas zu ändern;
4. legt das GitHub-Release an und hängt die Dateien an (REST-API mit
   `GH_PUSH_TOKEN`, Fine-grained, „Contents: Read and write“, nur dieses
   Repo). Ohne Token wird nur dieser Schritt übersprungen (Warnung im Log);
   ein späterer Lauf mit Token legt das Release an, ohne den Snapshot zu
   wiederholen. Ein schon vorhandenes Release bleibt unverändert; ein
   erneuter Lauf ist harmlos.

Auslöser: Job `github` der Pipeline für Tags `vX.Y.0` nach dem Release, oder
das Häkchen „github“ beim manuellen Start; für ein früheres Release der
Workflow `github.yml` mit dessen Tag. Getestet gegen ein lokales Ziel-Repo
und eine GitHub-Attrappe mit dem echten Gitea-Release v1.0.0 (Kette,
Wiederholung, ältere Version, fremder `main`).

## Entwicklungskarten

- `dev-cards.local` (nicht im Git): Freigabeliste der UIDs, auf die Tests
  schreiben und die `scripts/format_dev_card` formatieren darf. Implantate und
  Karten mit echten Daten stehen dort nie.
- `cards.local.md` (nicht im Git): gemeinsame Referenz Label ↔ UID ↔ Zustand
  (#1dev–#3dev EV3, #dev4 EV1/eventuell Implantat – nur lesen).
- Tests nutzen eigene AIDs (`F0DF7E` Low-Level, `F0DF57`–`F0DF5F` Tresor), nie
  die echte Tresor-AID `F0DF56`; gescheiterte Läufe räumen ihren Test-Tresor
  selbst auf.
- `desfirevault watch [--notify]` zeigt live, ob Karte/Implantat/Key Kontakt
  haben (zum Ausrichten). Lange Abfrageläufe belasten den USB-Port (der Proxmark
  zieht bei eingeschaltetem Feld viel Strom; ein USB-C-Port des Macs schaltete
  einmal ab) – daher ein Verbindungsversuch pro Abfrage, ~2 Abfragen/s.

## Offene Punkte

Version 1.1 ist fertig (s. Meilensteine). Offen, in dieser Reihenfolge:

0. **Auf echter Hardware nachprüfen, was 1.1 neu bringt:** Netzwerk-Trennung
   (echtes `nmcli networking off`), SSH-Keys im Agent mit echter Karte
   (Karte weg/zurück), Start im Tray unter Plasma, die neuen Dialoge. Alles
   ist automatisch getestet, aber nicht von Hand mit Karte.

1. ✅ **EV1 auf echter Hardware geprüft** (2026-11-29, EV1-Keyfob #dev4, HW
   01.00 / SW 01.04, 8 KiB): `dev-selftest` (AES mit EV1 Secure Messaging,
   verschlüsselte Backup-Datei mit Transaktion, ChangeKey, Zugriffsrechte)
   und `dev-vault-selftest` (Tresor anlegen, entsperren, Passwort- und
   Recovery-Wechsel, Zwei-Faktor an/aus, Offline-Option, Löschen) bestanden.
   Die AES-Anmeldung scheitert bei diesem Keyfob gelegentlich am Funk
   („reader did not answer in time“); die Wiederholungen im Tresor-Code
   fangen das ab. Offen: die App mit einem echten Tresor auf EV1.
2. **Plasma-Applet** nach Vorbild plasma-vault (Status über D-Bus).
3. **Flipper One:** `.deb` für Flipper OS, Bedienung über das Display.
4. **FIDO2 per NFC** ist umgesetzt, mit Proxmark3 Easy + YubiKey aber wegen
   schwacher Kopplung nicht nutzbar; braucht einen besseren Leser.
5. **CI:** Hardware-in-the-loop-Job (Proxmark3 + Entwicklungskarte am
   aarch64-Runner), reproduzierbare Builds. `p224` auf 0.14 heben, sobald
   stabil (dann die Ausnahme RUSTSEC-2026-0387 in `deny.toml` streichen).
6. **Zufällige UID** ist nur gegen die Software-Karte getestet – bewusst,
   weil unumkehrbar. Zurück auf einen DES-PICC-Key kann das Tool nicht (nur
   AES); das ginge mit dem pm3-Client.
7. **Kleinigkeiten:** Kirigami-Warnungen „Created graphical object was not
   placed in the graphics scene“ (PageRow erzeugt Seiten mit einem
   Nicht-Item als Parent) und „Binding loop“ in `PrivateActionToolButton`
   stammen aus Kirigami selbst und sind harmlos; Wayland-Warnung zum
   Tray-Menü (`Failed to create grabbing popup`) prüfen.
8. **Später:** PC/SC-Leser, Klonen auf eine zweite Karte, SLIP39.

## Meilensteine

1. ✅ Repo, pm3-Transport, `GetVersion` an echter Karte, Firmware-Updater.
2. ✅ DESFire EV2 Secure Messaging (AES-128), Hardware-Selbsttest.
3. ✅ Tresor-Kern: Kopf und Schlüsselplätze, Einträge, gehärteter Speicher,
   Robustheit bei Funkabbrüchen, CLI `init` / `add` / `list` / `show` /
   `remove` / `passwd` / `add-recovery` / `wipe`.
4. ✅ FIDO2 (hmac-secret) als Schlüsselplatz – per USB auf echter Hardware
   geprüft (YubiKey 5); NFC umgesetzt, aber s. Offene Punkte.
5. ✅ KDE-App (Kirigami, Tray-Icon) mit Einrichten, Entsperren, Einträgen,
   Hinzufügen mit Kontrollfragen, Karteninformation, Karteneinstellungen
   (PICC-Opt-ins, auf echten EV3 geprüft) und Tresor-Einstellungen.
6. ✅ CI/CD: gestaffelte Pipeline, signierte RPMs, Registry, Releases nur per
   Tag, `cargo deny`.
7. ✅ **Version 1.0.0:** Zwei-Faktor (2 von n, auf echter EV3 geprüft),
   benannte Entsperrmethoden und „Welcher Key ist das?“, Passwörter ab
   8 Zeichen mit Warnung, deutsche Übersetzung, vollständige SSH-Prüfung.
8. ✅ **1.0.3:** Netzwerk aus, solange der Tresor offen ist (Issue #1);
   dnf-Repo-Datei mit beiden Schlüsseln (Issue #6).
   **1.0.4:** SSH-Keys im SSH-Agent, solange Tresor offen und Karte da
   (Issue #2).
9. ✅ **Version 1.1.0** (Meilenstein v1.1): alles aus 1.0.1–1.0.4, dazu
   Start bei der Anmeldung im Tray (Issue #10), klarere Dialoge für
   Passwort ändern und Umbenennen (Issue #9), Kopie jedes Releases `X.Y.0`
   nach GitHub (Issue #7).
10. ✅ **Version 1.2.0** (Meilenstein v1.2): Klonen auf eine zweite Karte
    (#15), SSH-Agent-Modus (#17), Backup-Datei (#18), Doku zu Speicher,
    Sicherheitsfunktionen und Kryptographie (#19–#21), Über-Seite (#22),
    UI-Anpassungen (#23); EV1 auf echter Hardware geprüft.
11. ⏳ v1.5: MIFARE Classic und Übersicht aller Kartentypen in der App (Issue
    #4), optionales FIPS-Profil (#16); Applet, Flipper One.