# Sicherheitsfunktionen und Kartentypen

Welche Sicherheitsfunktionen es gibt, welche DESFireVault nutzt und welche
Kartentypen sie können. MIFARE Classic steht zum Vergleich dabei – als
Vorbereitung auf Version 1.5 (Issue #4); DESFireVault unterstützt sie noch
nicht. Für die aufgelegte Karte zeigt die App dieselbe Übersicht unter
**Karteninformation** (DESFire), mit „genutzt“-Markierung.

Zeichen: ✅ vorhanden · ⚠️ vorhanden, aber schwach oder eingeschränkt ·
❌ nicht vorhanden · **genutzt** = DESFireVault verwendet es.

## 1. Funktionen der Karte

| Funktion | MIFARE Classic (1K/4K, EV1) | DESFire EV1 | DESFire EV2 | DESFire EV3 | DESFireVault |
|---|---|---|---|---|---|
| Kartenkryptographie | ⚠️ Crypto1, 48 Bit – gebrochen | ✅ AES-128 (auch DES/3DES) | ✅ AES-128 | ✅ AES-128 | **genutzt**: AES-128 für alle Schlüssel |
| Gegenseitige Anmeldung Karte ↔ Leser | ⚠️ Crypto1 (Schlüssel in Sekunden bis Minuten aus der Karte zu gewinnen) | ✅ | ✅ | ✅ | **genutzt** |
| Verschlüsselte Funkübertragung | ⚠️ Crypto1-Strom – mitgeschnittene Daten entschlüsselbar | ✅ EV1-Verfahren (AES, laufender MAC) | ✅ EV2 Secure Messaging | ✅ EV2 Secure Messaging | **genutzt**: Body voll verschlüsselt, Header mit MAC |
| Schutz gegen Wiederholen und Umsortieren von Befehlen | ❌ | ⚠️ nur über den laufenden MAC | ✅ Befehlszähler + Transaktions-ID | ✅ wie EV2 | **genutzt** (EV2/EV3) |
| Sitzungsschlüssel | ⚠️ Crypto1 | ⚠️ aus 2 × 8 Zufallsbyte | ✅ AES-CMAC aus 2 × 16 Zufallsbyte | ✅ wie EV2 | **genutzt** |
| Abrissfeste Schreibvorgänge (Transaktionen) | ❌ (nur Value-Blöcke) | ✅ Backup-Dateien + Commit | ✅ | ✅ | **genutzt**: Header und Body als Backup-Dateien |
| Zugriffsrechte | ⚠️ je Sektor, Schlüssel A/B | ✅ je Datei, bis 14 Schlüssel je Anwendung | ✅ | ✅ | **genutzt**: Lesen Schlüssel 1, Schreiben Schlüssel 2 |
| Getrennte Anwendungen auf einer Karte | ⚠️ nur über Sektoren | ✅ bis 28 Anwendungen | ✅ | ✅ | **genutzt**: eigene Anwendung `F0DF56` |
| Echtheitsprüfung (NXP-Originalitätssignatur) | ✅ (Classic EV1) | ❌ | ✅ | ✅ | **genutzt**: in der Karteninformation geprüft |
| Zufällige UID (Datenschutz) | ❌ | ✅ | ✅ | ✅ | optional (Karteneinstellungen, unumkehrbar) |
| PICC-Masterkey (Schutz der ganzen Karte) | ❌ (nur Sektorschlüssel) | ✅ (Werkszustand DES) | ✅ | ✅ | optional: AES-Key setzen (Karteneinstellungen) |
| Mehrere Schlüsselsätze / Key Rolling | ❌ | ❌ | ✅ | ✅ | nicht nötig (der Tresor wickelt eigene Schlüssel neu ein) |
| Transaction-MAC-Dateien | ❌ | ❌ | ✅ | ✅ | nicht genutzt (für Bezahlsysteme) |
| Delegierte Anwendungen | ❌ | ❌ | ✅ | ✅ | nicht genutzt (für Kartenherausgeber) |
| Virtual Card / Proximity Check gegen Relay | ❌ | ❌ | ✅ | ✅ | nicht genutzt (für Zutrittssysteme) |
| Secure Dynamic Messaging (SUN/SDM) | ❌ | ❌ | ❌ | ✅ | nicht genutzt (Antipp-URLs) |
| Transaction Timer | ❌ | ❌ | ❌ | ✅ | nicht genutzt |
| Zertifizierung | – | Common Criteria EAL4+ | EAL5+ | EAL5+ | – |
| Nutzbarer Speicher | 1K: 752 B, 4K: 3440 B | 2/4/8 KiB | 2/4/8 KiB (u. a.) | 2/4/8 KiB | Tresor ab 4 KiB (siehe README, Speicherbedarf) |
| Unterstützt von DESFireVault | ❌ (geplant v1.5) | ✅ mit Einschränkungen, auf echter Hardware geprüft | ✅ | ✅ auf echter Hardware geprüft | |

**Bewertung für einen Tresor**

* **EV2/EV3** – empfohlen. Alle Schutzschichten der Karte greifen.
* **EV1** – brauchbar. Es fehlen Befehlszähler und die stärkere
  Sitzungsschlüssel-Ableitung; die App weist darauf hin. Die eigene
  Verschlüsselung (Kapitel 2) ist dieselbe.
* **MIFARE Classic** – die Karte selbst schützt praktisch nichts: Ihre
  Schlüssel lassen sich mit einfacher Hardware aus der Karte gewinnen, der
  Funkverkehr ist entschlüsselbar, es gibt keine Transaktionen. Ein Tresor
  darauf wäre nur durch die eigene Verschlüsselung geschützt (Kapitel 2) –
  das genügt für die Vertraulichkeit, aber jeder mit Lesegerät kann die
  verschlüsselten Daten kopieren und offline Passwörter raten, und ein
  Schreibabbruch kann Daten zerstören (deshalb dort immer ein Backup).
  Außerdem ist der Speicher knapp (1K: 752 B).

## 2. Funktionen von DESFireVault (auf dem Rechner – für jede Karte gleich)

| Funktion | Wirkung | Details |
|---|---|---|
| Eigene Verschlüsselung der Einträge | Geheimnisse bleiben vertraulich, auch wenn die Karte ausgelesen wird | XChaCha20-Poly1305 mit zufälligem 256-Bit-DEK ([KRYPTO.md](KRYPTO.md)) |
| Passwort mit Argon2id | Raten kostet ≈ 1 s und 256 MiB je Versuch | Mindestkosten werden beim Lesen erzwungen |
| Recovery-Key | 160-Bit-Zufallsschlüssel auf Papier, mit Prüfsumme | |
| FIDO2-Security-Key | Geheimnis bleibt im Key (`hmac-secret`), optional PIN | PIN später an-/ausschaltbar |
| Zwei-Faktor (2 von n) | eine gestohlene Methode allein ist wertlos | Shamir über GF(2⁸) |
| Manipulationsschutz | geänderte Header-Parameter oder Bodys werden erkannt | AAD, Poly1305 |
| Gehärteter Speicher | Schlüssel nicht auslagerbar, gelöscht nach Gebrauch, keine Core-Dumps | Grenze: Root/Kernel |
| Zurücklesen nach dem Schreiben | Schreibfehler fallen sofort auf | |
| Warnung vor Mitschauen | Bildschirmfreigabe, Aufnahme, Fernwartung, Keylogger-Hinweise | Grenzen in der README |
| Netzwerk trennen (Opt-in pro Tresor) | während der Tresor offen ist, kein Abfluss übers Netz | NetworkManager |
| SSH-Agent-Modus | Keys nutzbar ohne Anzeige; Tresor solange zum Lesen gesperrt | |
| Automatisch sperren | Inaktivität, Bildschirmsperre, andere Karte | |
| Klonen / Backup-Datei | Kopie für den Verlustfall; nur auf leere Karten | |
| Kein Standardschlüssel | die App probiert nie Werksschlüssel, setzt keine bekannten Schlüssel | |
