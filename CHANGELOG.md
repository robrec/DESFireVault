# Changelog

Alle Änderungen pro Version. Jede neue Version bekommt hier einen Abschnitt
`## <Version> – <Datum>`; die Release-Pipeline übernimmt ihn in das Gitea-
und das GitHub-Release und bricht ab, wenn er fehlt. Nummern wie (#12) sind
Gitea-Issues.

## 1.2.0 – 2026-11-29

Meilenstein v1.2. Enthält 1.1.4.

### Neu
- Menüpunkt „Über DESFireVault“: Version, Lizenz, Autor und Kontakt, Links zu
  Quellcode, Issues und Dokumentation. (#22)
- Einträge umbenennen (Stift in der Eintragsliste; CLI `desfirevault rename
  <id> <bezeichnung>`). (#23)
- Vor dem Anzeigen eines BIP39-Seeds warnt ein Dialog, dass niemand zuschauen
  darf; erst nach Bestätigung erscheinen die Wörter. (#23)
- Fußleiste auf allen Seiten mit Kartentyp, UID und freiem Speicher. (#23)
- Karteninformation erklärt jede Kartenfunktion (Info-Knopf). (#23)

### Geändert
- Passendere Symbole für SSH-Keys (Schlüssel) und den SSH-Agent (Terminal).
  (#23)
- Bei Karten ohne EV2-Sicherheit zeigt das Warnbanner nur den ersten Satz und
  verweist auf die Karteninformation. (#23)
- Speicheranzeige: freier statt belegter Speicher.

### Behoben
- Die Kopie nach GitHub brach bei Release-Tags still ab (der Checkout ersetzt
  den annotierten Tag; `git fetch --tags` verweigerte das Überschreiben).

### Dokumentation
- Demo-Video in der README; Screenshots auf das Fenster zugeschnitten und auf
  eine einheitliche Größe gebracht.

## 1.1.4 – 2026-11-29

Enthält auch 1.1.3, die nicht veröffentlicht wurde: „PIN bei jedem
Entsperren“ für Security-Keys nachträglich ein- und ausschalten (#14).

### Neu
- Tresor auf eine zweite Karte kopieren (Tresor-Einstellungen → „Auf eine
  zweite Karte kopieren …“): ein exakter Zwilling mit allen
  Entsperrmethoden, Zwei-Faktor, Einträgen, Namen und Optionen. Optional
  werden PICC-Masterkey, Karteneinstellungen und – nach ausdrücklicher
  Bestätigung – die zufällige UID mit übernommen. Angenommen werden nur leere
  Karten (fabrikneu oder mit DESFireVault gelöscht), damit nichts anderes
  überschrieben wird. Auf echter Hardware geprüft (EV1 → EV3). (#15)

- Backup-Datei: den Tresor als Datei speichern (Tresor-Einstellungen →
  „Backup in Datei speichern …“, CLI `desfirevault backup <datei>`) und
  später auf eine neue, leere Karte übertragen (Einrichtung einer leeren
  Karte → „Aus Backup wiederherstellen …“, CLI `desfirevault restore
  <datei>`). Die Datei ist genauso verschlüsselt wie die Karte und öffnet
  sich nur mit den Entsperrmethoden des Tresors. (#18)

### Geändert
- SSH-Agent: Ein Key kommt nur noch in den Agent, wenn Sie ihn im entsperrten
  Tresor beim Eintrag laden („In den SSH-Agent laden“) – nicht mehr
  automatisch beim Entsperren. Solange der Agent läuft, ist der Tresor zum
  Lesen gesperrt: eigene Seite „SSH-Agent“ (Keys hinzu-/herausnehmen),
  eigenes Tray-Symbol (blaues Schild mit Schlüssel); „SSH-Agent beenden“
  sperrt den Tresor. (#17)

### Dokumentation
- Kryptographie und Datenformate byte-genau für andere Werkzeuge und
  Auditoren (`docs/KRYPTO.md`), mit unabhängiger Python-Referenz
  (`scripts/dfv_open.py`, öffnet Backup-Dateien) und Testvektoren. (#21)
- Sicherheitsfunktionen und welche Kartentypen sie können, mit MIFARE Classic
  zum Vergleich (`docs/SICHERHEITSFUNKTIONEN.md`). (#20)
- Speicherbedarf pro Eintrag und Funktion in der README, gemessen mit
  `cargo run -p vault --example sizes`. (#19)

### Geprüft
- DESFire EV1 auf echter Hardware (EV1-Keyfob 8K): Hardware- und
  Tresor-Selbsttest bestanden – EV1 Secure Messaging, Backup-Dateien,
  Schlüsselwechsel, Zwei-Faktor, sicheres Löschen.

## 1.1.3 – 2026-11-29 (nicht veröffentlicht, enthalten in 1.1.4)

### Neu
- Security-Keys: „PIN bei jedem Entsperren“ nachträglich ein- und
  ausschalten (Tresor-Einstellungen, Button in der Zeile des Keys). Der Key
  wird dabei einmal gefragt; Einschalten braucht seine PIN. (#14)

### Behoben
- Beim Ändern des Passworts ging der vergebene Name des Eintrags verloren.

## 1.1.2 – 2026-11-29

### Behoben
- „Security-Key berühren“ und „Arbeite mit der Karte …“ erscheinen jetzt über
  offenen Dialogen. Beim Ausschalten von Zwei-Faktor (und in allen anderen
  Dialogen, die mit Karte oder Key arbeiten) lag die Aufforderung hinter dem
  Dialog, es schien nichts zu passieren. (#13)

## 1.1.1 – 2026-11-29

### Neu
- Das Tray-Symbol zeigt den Zustand: kein Leser, keine Karte, leere Karte,
  Problem, Tresor gesperrt, entsperrt, entsperrt ohne Karte, Warnung. Der
  Tooltip sagt es in Worten. (#12)
- KDE-Benachrichtigungen, solange das Fenster nicht im Vordergrund ist: Leser
  getrennt/angeschlossen, Karte aufgelegt, automatisch gesperrt, Netzwerk
  wieder da, SSH-Keys im/aus dem Agent, möglicher Zuschauer. (#12)

### Geändert
- dnf-Repo-Datei: Repo-Daten verfallen nach einer Minute, neue Versionen
  erscheinen damit sofort in `dnf upgrade`.
- Das RPM braucht `qt6-qtsvg` (SVG-Tray-Symbole).

## 1.1.0 – 2026-11-29

Meilenstein v1.1. Enthält alles aus 1.0.1 bis 1.0.4.

### Neu
- Start bei der Anmeldung, nur im Tray (Menü). Schließen des Fensters lässt
  die App dann im Tray weiterlaufen. (#10)
- Kopie jedes Releases `X.Y.0` in das private GitHub-Repo: ein Stand ohne
  Entwicklungshistorie, Tag und Release mit RPMs. (#7)

### Behoben
- Tresor-Einstellungen: eigener Dialog „Passwort ändern …“; der
  Umbenennen-Dialog sagt, dass er nur den Namen ändert; Fehler erscheinen im
  Dialog statt verdeckt dahinter. (#9)
- Der Port-Parameter der App (`desfirevault-gui /dev/ttyACM1`) wirkte nicht.

### Dokumentation
- README und DESIGN auf den Stand von 1.1 gebracht. (#11)

## 1.0.4 – 2026-11-29 (nicht veröffentlicht, enthalten in 1.1.0)

### Neu
- SSH-Keys aus dem Tresor im SSH-Agent, solange der Tresor offen ist und die
  Karte aufliegt; heraus, wenn die Karte etwa 10 s fehlt oder der Tresor
  sperrt. Absturz-sicher, gpg-agent wird abgelehnt. (#2)

## 1.0.3 – 2026-11-28

### Neu
- Opt-in pro Tresor: Netzwerk trennen, solange der Tresor offen ist (nach
  Rückfrage, über NetworkManager); beim Sperren wieder an, auch nach Absturz,
  Abmelden oder Strg-C. (#1)

### Behoben
- Enthält 1.0.2: eigene dnf-Repo-Datei mit Paket- und Registry-Schlüssel. (#6)

## 1.0.2 – 2026-11-28 (nicht veröffentlicht, enthalten in 1.0.3)

### Behoben
- dnf lehnte die signierten Pakete ab („wrong key?“): Gitea's Repo-Datei
  nennt nur den Registry-Schlüssel. Eigene Repo-Datei mit beiden
  Schlüsseln. (#6)

## 1.0.1 – 2026-11-28 (nicht veröffentlicht, enthalten in 1.0.3)

### Neu
- PICC-Masterkey aus einem Passwort ableiten (Argon2id, für andere Werkzeuge
  in DESIGN.md beschrieben). (#5)

### Geändert
- Der Tresor bleibt offen, wenn die Karte kurz weg ist; Lesen und Schreiben
  warten auf sie. Gesperrt wird bei gesperrtem Bildschirm.
- README: Screenshots, Abschnitt zur Warnung vor Mitschauen und ihren Grenzen.
- Build ohne Linker-/Qt-/GPG_TTY-Warnungen; x86_64 nur noch auf Anfrage.

## 1.0.0 – 2026-11-28

### Neu
- Tresor-Einstellungen in der App: Entsperrmethoden mit Namen, „Welcher Key
  ist das?“, Passwort, Recovery-Key, Ersatz-Security-Keys, Löschen.
- Zwei-Faktor: zwei beliebige Entsperrmethoden (2-von-n), mit zwei Methoden
  ein- und ausschalten, alle Methoden bleiben.
- Passwörter ab 8 Zeichen, mit Warnung unter 12.
- Deutsche Übersetzung (folgt LANGUAGE/LANG).
- Vollständige Prüfung von OpenSSH-Schlüsseln; Karteninformation zeigt die
  Entsperrmethoden.
- Warnung, wenn jemand mitschauen könnte (Bildschirmfreigabe, Aufnahme,
  Fernwartung, X11, Tastatur-Mitleser), Rückfrage vor dem Anzeigen. (#3)

### Sicherheit
- p256 0.14 (konstante Laufzeit, RUSTSEC-2026-0387); `cargo deny` in der CI.

## 0.1.0 – 2026-11-28

- Erstes Paket: CLI und KDE-App, DESFire EV2/EV3 (EV1-Fallback), FIDO2 per USB.
