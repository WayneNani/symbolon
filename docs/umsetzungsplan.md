# Umsetzungsplan Symbolon

Stand 2026-11-25. **Die Arbeitspakete mit Code der Phasen 1–4 sind umgesetzt** (außer iOS und macOS, AP 3.2 und
3.3; Einzelheiten und offene Punkte je Zeile), dazu die Doku aus AP 5.3. Offen sind die Aufgaben des Owners aus
Phase 0, die externen Reviews (AP 0.12, 1.11), die Gates G0–G4 im eigenen Betrieb und Phase 5.

Detaillierung von Abschnitt 14 des Konzepts. Normativ ist `spec/`; dieser Plan folgt den Entscheidungen aus
[spec/review-draft0.md](../spec/review-draft0.md) und dem Befund F1 der formalen Modelle. Jede Phase endet mit einem
Zustand, den man wirklich benutzt, und mit einem **Gate**. Die nächste Phase beginnt erst, wenn das Gate erfüllt ist.
Arbeitspakete (AP) haben eine grobe Größe: **S** (Tage), **M** (1–2 Wochen), **L** (mehrere Wochen), **XL** (mehr als
ein Monat). Das sind Relativgrößen für einen Entwickler mit KI-Unterstützung, keine Zusagen.

## Übersicht

| Phase | Ziel | Ergebnis für dich | Gate |
|---|---|---|---|
| **0** | Spezifikation und Machbarkeit | Belastbare Spezifikation, Risiken geklärt, Repo und CI stehen | G0: M1, M2, M4 bewiesen, Testvektoren, PRF-Matrix, Spikes grün, **externes Spec-Review** |
| **1** | Kern, Server, CLI | Persönlicher Tresor im Terminal; Homelab-Dienste holen ihre Secrets aus Symbolon | G1: Homelab nutzt es, Harness grün, Wiederherstellung getestet, **externes Core-Review** |
| **2** | Desktop, Browser, Teilen, Familie | Täglicher Einsatz auf allen Rechnern; Teilen in der Familie, Freigabe-Links, SSH-Agent und Git-Signatur | G2: Ersetzt den bisherigen Manager am Desktop; Review der Teilen-Protokolle |
| **3** | Mobil und Team | iOS und Android mit Autofill; Team mit Quorum, Richtlinien, Notfallzugriff, Anfrage-Links | G3: Familie und Team sind umgestiegen |
| **4** | Broker, Transparenz, Desktop-Werkzeuge | CI ohne langlebige Secrets, Kubernetes, SSH-Zertifikate, Agenten-Freigaben | G4: CI und Kubernetes produktiv |
| **5** | Härtung und Version 1.0 | Vollständiges Audit, öffentliche Ankündigung | G5: Audit ohne offene kritische Befunde |

```
Phase 0 ──[Spec-Review]──► Phase 1 ──[Core-Review]──► Phase 2 ──► Phase 3 ──► Phase 4 ──► Phase 5 ──► nach 1.0
              │                                          ▲
              └─ Spikes gomobile und RP-ID (aus Phase 0) senken das Risiko von Phase 2 und 3 früh
```

## Was für alle Phasen gilt

- **Erst Spezifikation, dann Code.** Jede Änderung am Format oder an einem Protokoll ändert zuerst `spec/`, dann die
  Testvektoren, dann den Code, in einem PR.
- **Gates aus go-rls-template** in der CI ab dem ersten Commit: Linter, Zugriffsmatrix, Invarianten der Datenbank,
  `govulncheck`, gitleaks, zizmor, signierte Releases. Dazu die Abhängigkeits-Allowlist (Review A15, depguard).
- **Teststrategie** wie unten beschrieben (Review C). Sie gilt ab dem ersten Commit.
- **Harness „bösartiger Server“:** Jede Zeile von `spec/06` existiert ab Phase 0 als Test, übersprungen bis zur Phase,
  die sie umsetzt. Jede neue Funktion bringt ihre Manipulationstests mit.
- **Dogfooding im Homelab:** Jede Phase läuft zuerst bei dir. Wertvolle persönliche Secrets erst nach dem Core-Review
  (G1). Geteilte wertvolle Secrets erst nach dem Review der Teilen-Protokolle (G2).
- **Definition of Done für jedes AP:** Spezifikation aktuell, Tests einschließlich Negativtests, Harness-Fälle,
  Zugriffsmatrix, Doku für Nutzer, keine offenen Lint-Ausnahmen.

## Teststrategie (verbindlich, Review C)

| # | Regel | Wo |
|---|---|---|
| 1 | Anweisungsabdeckung 100 % für `core/crypto`, `core/cbor`, `core/logs`, `core/items`; ≥ 95 % für den Rest von `core/`; ≥ 85 % für `server/` | `make cover`, CI |
| 2 | **MC/DC gemessen** mit mutonce (`make mcdc`): in den strengen Paketen zeigt für jede Bedingung jeder `&&`/`\|\|`-Entscheidung ein Testpaar ihren Einfluss, 100 %; dazu gobco 100 %. Bis 2026-11-25 MC/DC durch Konstruktion (`tools/singlecond`). Sonst gobco ≥ 95 % und seit 2026-12-02 ebenfalls MC/DC 100 % (`make mcdc-rest`, Server: `make mcdc-server`) | `make condcov`, `make mcdc`, `make mcdc-rest`, `make mcdc-server`, CI |
| 3 | Mutationstests mit `mutonce` auf den strengen Paketen: nächtlich ≥ 90 % gesamt, im Pull Request ≥ 95 % auf den geänderten Zeilen | nächtlicher Lauf, CI-Job `mutation-diff` |
| 4 | Modellbasierte Tests mit `pgregory.net/rapid` (nur Test): Logs abspielen gegen eine kleine Referenz-Zustandsmaschine | `core/logs`, Harness |
| 5 | Wycheproof-Vektoren für Ed25519, X25519, ChaCha20-Poly1305/XChaCha; eigene Vektoren mit je einer verletzten Regel | `spec/test-vectors` |
| 6 | Differenzieller CBOR-Test in der CI gegen Python `cbor2` (beide dekodieren, Annahme und Werte vergleichen) | CI |
| 7 | Fuzzing für jeden Parser; kurz lokal, lang nächtlich mit wachsendem Korpus (später ClusterFuzzLite) | `make fuzz` |
| 8 | Harness: jede Zeile von `spec/06` als Test ab Phase 0; Meta-Test prüft die Vollständigkeit | `testing/harness` |
| 9 | Golden-Tests für die Schnittstellen der Clients: Wails-Bindings, `gomobile`-Exporte, Native-Messaging-Nachrichten | ab 2.2, 2.4, 3.1 |

## Entwicklungsumgebung

- Der Entwicklungsrechner arbeitet in einer **Distrobox**. Container laufen über das Podman des Hosts:
  `distrobox-host-exec podman …`.
- Postgres für Server-Tests läuft so als Container.
- ProVerif läuft im Container aus `tools/proverif/Containerfile`. ProVerif kommt dort über opam, weil Debian und Ubuntu
  kein Paket haben. Aufruf: `PROVERIF="distrobox-host-exec podman run --rm -v $PWD:/work:Z localhost/symbolon-proverif:latest" ./run.sh`
  in `spec/formal`.
- Lokale Läufe sind gedrosselt (`make`-Ziele mit `nice` und `-p 4`), siehe `docs/engineering.md`.

---

## Phase 0: Spezifikation und Machbarkeit

| AP | Inhalt | Größe | Ergebnis |
|---|---|---|---|
| 0.1 | **Repo und CI:** öffentliches GitHub-Repo, Rulesets, CODEOWNERS, Renovate, signierte Commits, CI-Skelett, `SECURITY.md` mit privatem Meldeweg (Review H6c), Abhängigkeits-Allowlist mit depguard (A15). **Erledigt:** Gerüst, CI, Coverage-Gates, `core/cbor` | S | Repo online, Merge nur über PR |
| 0.2 | **Spezifikation Entwurf 1:** alle Entscheidungen aus `review-draft0.md` eingearbeitet (Sigchain aus Autoritäten, Kopplung per Code, hybride Signaturen, flacher Hash, feste RP-ID). **Erledigt.** Danach Entwurf 2 mit den Ergebnissen aus 0.3, 0.5, 0.6, 0.10 | M | `spec/` ohne offene Punkte für Phase 1 |
| 0.3 | **Formale Modelle für G0:** M1 Kopplung, M2 Signcryption und Freigabe, M4 Autoritäten, Wiederherstellung und Rotation. **Gerechnet;** Befund F1 (frische Geräte) ist in Entwurf 1 behoben, M4 wird auf „unbestätigte Geräte“ umgestellt | L | Alle Queries bewiesen oder Spezifikation korrigiert |
| 0.4 | **Kern-Krypto und Testvektoren:** `core/crypto` nach `spec/01`, Generator `internal/testvectors`, Negativfälle mit je einer verletzten Regel; Werkzeuge der Teststrategie (gobco, gremlins, rapid, `tools/singlecond`, Wycheproof, CBOR-Differenztest) | M | Vektoren für jede Konstruktion aus Phase 0 |
| 0.5 | **Interop-Spike Krypto:** HPKE mit X-Wing zwischen Go, CryptoKit und Android (OI-1); X-Wing-Schlüssel aus Komponenten (OI-15). **Erledigt (Triage 2026-11):** OI-15 geht (`hpke.NewHybridPrivateKey`), OI-1 entfällt, weil alle Clients den Go-Kern nutzen | M | Entscheidung zu OI-1 und OI-15 |
| 0.6 | **PRF-Matrix:** Testseite und Geräte mit RP-ID `symbolon.space` auf macOS, Windows, Linux (YubiKey, Handy per Hybrid), iOS, Android; synchronisierte und gerätegebundene Passkeys; `largeBlob` (OI-20) | S | Tabelle 9.5 bestätigt oder korrigiert |
| 0.7 | **Spike Clients:** Go-Kern minimal über `gomobile` in einer iOS- und einer Android-App; Wails-Fenster auf allen drei Desktops; Entscheidung Wails v2 oder v3 | M | Risiko für Phase 2 und 3 bewertet |
| 0.8 | **Harness-Gerüst:** Mutationen, typisierte Fehler, jede Zeile von `spec/06` als übersprungener Test, Meta-Test | S | `testing/harness` mit Allowlist der Phasen |
| 0.9 | **Markenprüfung** TMview (EU, DE, US, Klassen 9 und 42) | S | Name abgesichert oder Wechsel vor Phase 1 |
| 0.10 | **Nativer RP-ID-Spike (Review H5):** Domain `symbolon.space` registrieren (**du**), DNSSEC, CAA, nur `apple-app-site-association` und `assetlinks.json`; Android-App meldet sich mit Passkey und PRF für diese RP-ID an, ein selbst gehosteter Testserver prüft die Assertion. iOS, sobald ein Mac-Runner da ist (OI-13) | M | RP-ID-Modell bestätigt |
| 0.11 | **Client-Zustand `spec/07`:** Hochwassermarken, Köpfe, Pins, Mindestversion, Bestätigungsstatus, Übergabe bei Kopplung, Cache der Maschinen. **Entwurf 1 erledigt** | S | Grundlage für 1.3 und 1.4 |
| 0.12 | **Externes Spec-Review (Review H6a):** bezahltes Review der Spezifikation durch eine Kryptografin oder einen Kryptografen. Budget entscheidest du; empfohlen | M | Befunde eingearbeitet |

**Gate G0:** M1, M2 und M4 bewiesen. Testvektoren für alle Konstruktionen aus `spec/01` vollständig. PRF-Matrix
bestätigt. Spikes (gomobile, Wails, RP-ID auf Android) ohne K.-o.-Kriterium. Markenprüfung ohne Konflikt. Externes
Spec-Review erledigt (wenn das Budget freigegeben ist).

## Phase 1: Kern, Server, CLI

Ziel: Du verwaltest persönliche Einträge im Terminal, und erste Homelab-Dienste holen ihre Secrets aus Symbolon.

| AP | Inhalt | Größe | Hängt ab von |
|---|---|---|---|
| 1.1 | **Server-Gerüst aus go-rls-template:** OIDC raus, WebAuthn mit RP-ID `symbolon.space` rein, Anmeldung von Autoritäten und Maschinen per signierter Challenge, an Geräte gebundene Tokens (OI-9), Proto-Verträge für Konto, Logs, Umschläge, Blobs, Sync, Kopplung und Gossip; Personas der Zugriffsmatrix, RLS-Schema | L | 0.1, 0.2 |
| 1.2 | **Kern-Krypto fertig:** alle Vektoren, Fuzzing, Wycheproof, Abdeckung und MC/DC nach Teststrategie | M | 0.4 |
| 1.3 | **Kern Logs und Einträge:** Konto-Log als Sigchain, persönliches Tresor-Log, Einträge (IK pro Revision), Tresor-Köpfe mit flachem Hash, Sync-Client, Rollback- und Fork-Erkennung, Client-Zustand nach `spec/07`; modellbasierte Tests mit rapid | L | 1.2, 0.11 |
| 1.4 | **Konto-Lebenszyklus:** Anlegen, Passkey mit PRF (CLI: Security-Key über CTAP2 mit `hmac-secret`, keine Browser-Übergabe), Recovery-Codes als Autoritäten mit Ausdruck als PDF, **Kopplung per getipptem Code**, unbestätigte Geräte und Kopf-Bestätigung (Befund F1), Kopf-Abgleich zwischen eigenen Geräten, Entfernen mit Rotation, Wiederherstellung, Fork-Auflösung | L | 1.1, 1.3 |
| 1.5 | **CLI für Einträge:** anlegen, suchen, anzeigen, kopieren (Zwischenablage mit Ablauf), TOTP, Generator, Verlauf; Import aus Bitwarden-JSON und CSV in eigenem Prozess; verschlüsselter Export | M | 1.3 |
| 1.6 | **Secret Store:** Projekte und Umgebungen, Referenzen `symbolon://`, `run`, `read`, `inject`; Maschinen (`machine init` mit Vertrauensanker, `machine approve` mit Fingerabdruck); verschlüsselter Cache mit TTL; Podman-Secret-Treiber; systemd-Beispiel | L | 1.3, 1.4 |
| 1.7 | **Harness:** alle Zeilen der Angriffsmatrix mit Phase 1 grün | M | 0.8, 1.3 |
| 1.8 | **Betrieb und Server-Härtung:** Container-Image, `symbolon-admin`, Bereitstellung im Homelab (VM, Caddy, PBS, Monitoring), Backup und getestete Wiederherstellung; ausgehender Verkehr verboten (egress deny), systemd-Sandbox, Root-Dateisystem nur lesbar | M | 1.1 |
| 1.9 | **Migrationsrahmen:** Zwangsmigration zwischen Formatversionen (R6), `set-min-version`, Sperre alter Formate im Client; Test mit einer künstlichen Version 2 | M | 1.3 |
| 1.10 | **Release-Vertrauen (Review H6b):** reproduzierbare Builds vor dem Signieren prüfen; Release-Artefakte zusätzlich mit einem **Offline-Hardware-Schlüssel** (YubiKey, bei dir) signieren; cosign bleibt zweite Signatur | S | 0.1 |
| 1.11 | **Externes Core-Review (Review H6a):** `core/`, Server-Protokolle, CLI-Kopplung. Budget entscheidest du; empfohlen | M | 1.2–1.4 |

**Gate G1:** Mindestens ein Homelab-Dienst (z. B. das API-Gateway) läuft mit Secrets aus Symbolon. Harness für
Phase 1 grün. Wiederherstellung mit Recovery-Code und Server-Restore aus Backup getestet. Core-Review erledigt, Befunde
behoben. Erst danach wertvolle persönliche Secrets.

## Phase 2: Desktop, Browser, Teilen, Familie

Ziel: Symbolon ersetzt deinen bisherigen Passwortmanager am Desktop. Teilen in der Familie und nach außen.

| AP | Inhalt | Größe | Hängt ab von |
|---|---|---|---|
| 2.1 | **UI-Bausteine (React):** Umsetzung der Mockups mit shadcn/ui; Hauptansicht, Befehlspalette, Eintrag, Sicherheitscenter; axe-Tests. **Umgesetzt** in `ui/` (siehe `ui/README.md`): Schnittstelle `VaultBackend` mit Fake, alle Bildschirme, strikte CSP, Abdeckung 100 %; offen: Bindings (2.2), Popup der Erweiterung (2.4) | L | 0.7 |
| 2.2 | **Desktop-App (Wails)** für macOS, Windows, Linux: Entsperren mit Touch ID, Windows Hello, Polkit; Geräte-KEK in Secure Enclave bzw. TPM; schmale Bindings mit Golden-Tests. **Linux umgesetzt** (`docs/desktop.md`): Wails v2.17.1 als eigenes Modul `desktop/`, Logik in `internal/vaultapp` (schmale Bindings mit Golden-Test, Kopplung per Code, Sperren bei Leerlauf, Bildschirmsperre und Ruhezustand, Zwischenablage mit Ablauf), Geräte-KEK im Secret Service mit gesperrter eigener Sammlung (spec/07 §2.4, `internal/keystore`; Polkit verworfen), CSP-Header, Navigationssperre und IPC-Filter vor der Wails-Runtime, UI-Einrichtung und Sync-Status, Container-Build `make desktop` mit Start unter Xvfb, CI-Jobs; offen OI-70…OI-78 (macOS/Windows, TPM2, gemeinsame Geräteschicht mit der CLI, Entsperren ohne Server, fehlende Bildschirme, Verteilung) | L | 1.3, 2.1 |
| 2.3 | **Passkey-Anmeldung** über die Plattform-APIs mit RP-ID `symbolon.space` (AuthenticationServices, webauthn.dll, libfido2). **Linux umgesetzt** (`docs/cli.md` „Security-Keys“, `docs/desktop.md`): Spezifikation 05 §2.1 (SK-1…SK-10: RP-ID fest im Client, Origin `https://symbolon.space` für native Clients, Prüfung der Login-Challenge über die neue Nonce in SV-3, UP/UV, PIN-Umgang, Bedrohungen) und 07 KS-9…KS-11; CTAP2-Client in reinem Go statt `libfido2` (`internal/ctap`: CTAPHID über hidraw, PIN/UV-Protokolle 1 und 2 und `hmac-secret` in `core/crypto/ctap.go`, Testvektoren `ctap.json`/`prf.json`, unabhängig mit OpenSSL nachgerechnet, Fuzzing); Software-Authenticator `internal/ctap/ctaptest`; CLI `passkey add|keys`, `unlock --key`; Desktop: Entsperren mit Sicherheitsschlüssel als Alternative zum Secret Service (eigener Credential, Umhüllung des Plattform-Secrets); Ende-zu-Ende gegen den echten Server mit go-webauthn (`server/internal/e2e`), Angriffsmatrix `TestRule_SK_SecurityKeySignIn`. Offen: macOS/Windows über die Plattform-APIs (OI-230), NFC/BLE/hybrid (OI-231), `hmac-secret-mc` (OI-232), mehrere Keys und Flatpak (OI-233) | M | 2.2, 0.6, 0.10 |
| 2.4 | **Browser-Erweiterung** (Chrome, Edge, Firefox; Safari folgt mit der macOS-Signierung): Native-Messaging-Host mit **Zuordnungsschlüssel** zwischen Erweiterung und App, Golden-Tests der Nachrichten, Autofill, Speichern. **Kein Passkey-Anbieter** in der Erweiterung (nach 1.0, nur Linux). **Umgesetzt (Linux; Chrome, Edge, Chromium, Brave, Firefox)** (`docs/extension.md`): Spezifikation `spec/14` (BX-1…BX-41), Modell M10 gerechnet (alle Eigenschaften bewiesen; Befund F4: zweiter Code für die Erweiterung), Kopplung mit Commitment und zwei getippten Codes, Ende-zu-Ende-Sitzungen (CAEAD-GCM, Zähler) in `core/crypto` und dem strengen Paket `core/browserext` (Golden-Datei, Fuzzing), Host `symbolon-nm` (`internal/nmhost`), Socket mit Peer-Prüfung, App-Seite in `internal/vaultapp` (Kopplungsdialog, Liste, Ratenbegrenzung, Speichern und Aktualisieren), Erweiterung `extension/` (MV3 ohne Laufzeitabhängigkeiten, nur `activeTab`, `scripting`, `nativeMessaging`, `storage`; Korpus-Tests der Erkennung), Manifeste und Installationsskript, CI-Job; offen OI-130…OI-136 (Safari, Stores, Windows/macOS, Ende-zu-Ende im Browser, iframes, Flatpak-Browser) | XL | 2.2 |
| 2.5 | **Teilen:** Sicherheitsnummern, Pins, Freigaben per Signcryption im Tresor-Log, Familie als Organisation, Gruppen als Listen im Org-Log (im Client zu direkten Freigaben expandiert), Rotation, Re-Anchoring nach Konto-Rotation, Liste „ändern“. **Braucht M3 und M5.** **Umgesetzt (Kern, Server, CLI):** Spiegel der Mitgliedschaft im Server mit Einladungen, Kontakte und Sicherheitsnummern, Org-Logs, Freigaben, Gruppen, Entzug mit Rotation, Re-Anchoring, Harness G7/AN, Ende-zu-Ende-Test; Abschluss: Org-Rollen mit Quorum-Format (Schwelle 1) und Gruppen-Verwalter, Datenschutz vor der Aufnahme (Rolle `invited`), Nacharbeiten unterbrochener Freigaben (Outbox, `Resume`), Übergabe mit geteilten Tresoren, Maschinen nur in Tresoren ihres Besitzers, Signer-Bindung SR-5 (Befund); offen OI-40 (Fork-Auflösung in der CLI) | L | 1.3, 0.3 |
| 2.6 | **Anhänge, Papierkorb, Verlauf** mit Vergleich. **Umgesetzt:** Spezifikation `spec/04` §4.1–§7 (Revisionskette `prev`, HD-5a, AT-6…AT-13, TR-1…TR-8, HI-1…HI-8, Bedrohungstabelle), Modell M8 gerechnet (alle Eigenschaften bewiesen), `core/items` (Kette, Verlauf, Diff, Papierkorb, geprüfter Download), `core/sync` (Upload/Download, `History`), `AttachmentService` und `PurgeItem` mit Migration 00008 (Postgres, RLS+FORCE, Quote je Tresor und Konto), `core/client`, Memserver, Harness HI/AT/TR/HD-5a, CLI `item attach\|detach\|attachments\|download\|history\|diff`, `trash list\|restore\|purge`, Ende-zu-Ende-Test, UI (Anhänge, Verlauf mit Vergleich, Papierkorb im Fake); offen OI-60…OI-62 | M | 1.3 |
| 2.7 | **`symbolon-share` mit Freigabe-Links:** AES-256-GCM mit UtC und PBKDF2 in WebCrypto, Empfängerseite ohne Fremdcode (reproduzierbar, Hash veröffentlicht). Keine E-Mail-Bestätigung, kein SMTP, keine Anfrage-Links (Phase 3). **Braucht M6.** **Umgesetzt:** Spezifikation `spec/08`, Modell M6 gerechnet (alle Eigenschaften bewiesen), `core/crypto` (CAEAD-GCM, PBKDF2), `core/sharelink`, Testvektoren für Go und Seite, `ShareLinkService` mit Migration 00007 (RLS, atomare Abrufzählung, Sperre nach 10 Fehlversuchen, Widerruf, Bereinigung), Empfängerseite `share/` (strikte CSP, Trusted Types, SRI, reproduzierbar, `share/SHA256SUMS`), CLI `share-link create\|list\|revoke`, Harness A13, Ende-zu-Ende-Test; offen OI-50…OI-53 | L | 1.1, 0.3 |
| 2.8 | **Gesundheit:** HIBP mit k-Anonymität, schwache und mehrfach genutzte Passwörter, Hinweise auf Passkey- und 2FA-fähige Seiten aus lokal gespeicherten Listen. Kein Icon-Proxy (Phase 3). **Umgesetzt:** Spezifikation `spec/10` (HE-1…HE-35, Bedrohungstabelle H1–H7), `pw_changed` in Login-Einträgen (04 IT-14), `core/health` (strikt: Stärkeschätzung mit Mustern und eigener Wortliste, Mehrfachnutzung über MACs mit Schlüssel pro Lauf, strikter Parser der Bereichsantwort, Cache unter K_state mit 7 Tagen, Abschaltung, alte Passwörter, Hinweise aus eingebetteter, per SHA-256 festgenagelter Liste), HIBP-Client mit Allow-List im Dialer, CLI `health [--no-network] [--json]` und `health hibp on\|off\|status` mit Exit-Codes 0/3/4, Harness HE, UI-Vertrag und Sicherheitscenter; offen OI-63 (Generator und Lizenzprüfung der vollständigen Listen, bis dahin eine kleine Beispielliste), OI-64 (Proxy) | M | 2.1 |
| 2.9 | **Konto löschen und Datenexport (DSGVO), Audit pro Abruf:** Löschung im Server mit dem, was für geteilte Logs bleiben muss (OI-5); Audit jedes Abrufs im Server, Ansicht für Tresor-Admins. **Umgesetzt:** Spezifikation 05 §15 (AD-1…AD-9, EX-1…EX-4, AU-1…AU-6), `PrivacyService` mit Migration 00009 (Löschung mit frischer Signatur einer Geräte- oder Passkey-Autorität über Label `account-delete`, ohne Wartefrist, Ablehnung als einziger Admin oder Owner geteilter Tresore und Organisationen, Grabstein mit Konto-Log nur für geteilte Objekte; Abruf-Audit `app.access_log` mit Autorität, nur anhängend, Aufbewahrung per `symbolon-admin audit-retention`, stündliche Bereinigung; Export der Server-Metadaten als JSON), `symbolon-admin delete-account`, `core/client`, CLI `account export\|delete`, `vault audit` (Export verschlüsselt mit Export-Code), memserver, Harness AD9, Ende-zu-Ende-Test; offen OI-55…OI-57 (OI-58 entfällt: Apps sind Geräte-Autoritäten) | M | 1.1, 2.5 |
| 2.10 | **Release-Technik:** Notarisierung (Apple), Authenticode (Windows), Flatpak, Stores der Erweiterungen, GitHub-Environments mit Freigabe; **Auto-Update mit TUF** (`go-tuf`, Offline-Root, Schwellwert, Schutz gegen Rollback). **Umgesetzt** (`docs/release.md`, spec/16 UP-0…UP-14): eigener TUF-Prüfer `core/tuf` (strenges Paket, statt go-tuf: Abhängigkeiten gemessen) mit SSHSIG-Signaturen von FIDO2-Schlüsseln, Root 2 von 3 offline, targets offline, snapshot/timestamp mit dem Online-Schlüssel der CI, Rolle release = `release/allowed_signers`; `internal/update` (Prüfen, Laden, atomarer Austausch mit Selbsttest und Rückfall), CLI `update check|apply` und `version`, Dialog in der Desktop-App, `symbolon-nm` wird mit CLI bzw. App ersetzt; Pakete der Browser-Erweiterung im Release (nachgebaut und verglichen); Werkzeug `cmd/symbolon-tuf` (`internal/tufrepo`, `scripts/tuf/`) für Zeremonie, Releases und Veröffentlichung; Workflow `tuf` (GitHub Pages, täglich); Environments als Code (`scripts/github-environments.sh`); Flatpak `packaging/flatpak/` (App-ID `space.symbolon.Desktop`, `make flatpak` im Container) mit AppStream und Desktop-Datei; Version im CLI-Release (`SYMBOLON_VERSION`). Offen: Root-Zeremonie und GitHub-Einstellungen (OI-169, OI-164), Desktop-Binary in der Release-Pipeline (OI-160), Flatpak-Verteilung (OI-161, OI-162), Apple (OI-166), Windows (OI-167), Browser-Stores (OI-168) | M | 2.2, 2.4, 1.10 |
| 2.11 | **SSH-Schlüssel und SSH-Agent in Kern und CLI** (`docs/plan-ssh-agent.md`), in drei Schritten: **a)** Schlüssel im Tresor (Erzeugen, Import, Export, Grenzen für feindliche Schlüsseldaten, Regeln im Eintrag); **b)** eigener, nur lesender Agent (`core/sshagent`) und `symbolon ssh-agent` mit Bestätigung über `SSH_ASKPASS`; **c)** Ziel-Beschränkung über `session-bind`, Git-Signatur (`ssh git-setup`); Interop-Tests mit OpenSSH und Git. **Umgesetzt (a–c):** Spezifikation `spec/09` (SA-1…SA-22), `core/crypto/ssh.go`, `core/items/sshkey.go`, `core/sshagent` (strenges Paket, Fuzzing, rapid-Modell), `internal/agentsock`, CLI `ssh-key generate|import|export|public|list|load|unload|log`, `ssh-agent`, `ssh git-setup`; Harness SA-3, SA-6, SA-17; Interop-Job `ssh-interop` (`scripts/interop-ssh.sh`: ssh-add, ssh-keygen -Y, Anmeldung, `ssh -A` über zwei sshd, `git commit -S`/`verify-commit`, böswillige Clients, Peer-Prüfung mit zweitem Nutzer). Offen für 2.12: Bestätigung in der App, „bei Bedarf entsperren“, Named Pipe | L | 1.3, 1.4, 1.5 |
| 2.12 | **SSH-Agent in der Desktop-App:** Agent im App-Prozess, Bestätigungsdialog (optional Touch ID, Windows Hello, Polkit), Eintragsansicht und Signatur-Protokoll, Named Pipe unter Windows, Sperren mit Bildschirmsperre. **Umgesetzt (Linux):** spec/09 §7 (SA-23…SA-25), Agent in `internal/vaultapp` mit eigenem Dialog der App, „einmal laden“, Lebensdauer, „bei Bedarf entsperren“, Signatur-Protokoll, keine zweite CLI-Instanz neben der App. Offen: Windows (OI-120), macOS (OI-121), Polkit/Touch ID/Windows Hello (OI-122) | M | 2.2, 2.11b |

**Gate G2:** Du nutzt Symbolon täglich auf allen Rechnern. Harness für Teilen, Gruppen und Links grün. Der SSH-Agent
ersetzt den von KeePassXC (Interop-Tests mit OpenSSH und Git grün). Review der
Teilen-Protokolle (Freigaben, Gruppen-Expansion, Freigabe-Links) mit erledigten Befunden. Erst danach geteilte
wertvolle Secrets.

## Phase 3: Mobil und Team

Ziel: Familie und Team steigen um.

| AP | Inhalt | Größe | Hängt ab von |
|---|---|---|---|
| 3.1 | **Mobile Schnittstelle des Kerns** über `gomobile`: stabile API mit Golden-Tests der Exporte, Speicherbudget für Autofill-Erweiterungen. **Umgesetzt** (`docs/android.md`): Paket `mobile/` als dünne Schicht über `internal/vaultapp` (Kopplung per Code, Entsperren über die `KeyStore`-Schnittstelle der Plattform, Liste und Suche, Feld aufdecken, Kopieren über die Plattform, TOTP, Sync-Status, zweistufiges Autofill nach spec/04 §1.2 mit dem strengen Paket `core/autofill`), Golden-Test der Exporte mit Prüfung der Übersetzbarkeit, Memserver-Tests (gobco 100 %), Speichermessung mit 2000 Einträgen (Index ≈ 12 MiB, Suche ≈ 0,3 MiB und < 1 ms), `.aar` per `make android-aar` im Container; offen OI-85 (Allokationen beim Entsperren, iOS-Erweiterung), OI-91 (iOS) | M | 0.7, 1.3 |
| 3.2 | **iOS-App** (SwiftUI) mit AutoFill Credential Provider (Passwörter, Passkeys, Codes), Secure Enclave, Face ID; Kopplung per Kamera (QR mit demselben Code) | XL | 3.1 |
| 3.3 | **macOS Credential Provider** mit dem Swift-Code von iOS | M | 3.2 |
| 3.4 | **Android-App** (Kotlin/Compose) mit Credential-Manager-Provider und Autofill-Dienst, StrongBox. **Erster Stand umgesetzt** (`docs/android.md`): Bildschirme für Kopplung, Entsperren (BiometricPrompt), Tresor mit Suche, Eintrag mit Aufdecken, Kopieren (sensibel, Ablauf) und TOTP; Geräte-KEK als HMAC-Schlüssel im Keystore (StrongBox, Authentisierung bei jeder Verwendung, spec/07 §2.5); Autofill-Dienst mit exaktem Abgleich und Freigabe erst nach Auswahl; Credential-Manager-Anbieter für Passwörter; Browser für Web-Autofill über Paketname und festgenageltes Signaturzertifikat (OI-88); `FLAG_SECURE`, keine Sicherung, nur `INTERNET` und `USE_BIOMETRIC`, R8; Kotlin-Unit-Tests, Lint mit Warnungen als Fehler, Container-Build und CI-Job; offen OI-86 (Passkeys), OI-87 (Emulator-Tests mit Barrierefreiheitsprüfung umgesetzt; Autofill, Keystore und Kopplung Ende zu Ende noch offen), OI-89 (fehlende Bildschirme, Speichern), OI-90 (Release) | XL | 3.1 |
| 3.5 | **Team:** Quorum-Vorschläge (M1), Richtlinien, optionale CA, Admin-Ansichten, Ein- und Austritt. **Umgesetzt:** Spezifikation `spec/13` (QR-1…QR-9, PO-1…PO-9, AV-1…AV-7, OB-1…OB-3, CA nur spezifiziert: OC-1, OC-2, OI-110), 03 §6/§8 (`time` im Vorschlag, `set-threshold`, `set-policy` mit Fail-closed für unbekannte Schlüssel), Modell M3a erweitert (A4, Sanity S3/S4, alle Eigenschaften bewiesen), `core/logs` (Schwelle, Richtlinie, Relay-Formate, `CheckProposal`, `CheckApproval`), `core/sync` (Vorschläge über das Relay, Zustimmen, Zurückziehen, Durchsetzung beim Laden von Org-Tresoren, `GrantAdmins`), `OrgRelayService` mit Migration 00014, `core/client`, memserver, CLI `org propose\|proposals\|approve\|withdraw\|policy\|invitations\|access\|reconcile\|offboard`, Richtlinie bei `share-link`, Export, Leak-Prüfung und SSH-Agent, UI-Vertrag `AdminBackend` mit Fake und Bildschirm, Harness M1, QU-SingleAdmin, PO-PolicyDowngrade, PO-UnknownPolicy, Ende-zu-Ende-Test; offen OI-110…OI-113 | L | 2.5 |
| 3.6 | **Notfallzugriff:** Shamir k-von-n (k ≥ 2) mit Wartezeit und Widerspruch; Spezifikation und Modell zuerst (OI-18). **Umgesetzt:** Spezifikation `spec/12` (EA-1…EA-29), Modell M9 gerechnet (alle Eigenschaften bewiesen, Plausibilitätsangriffe gefunden, unterdrückter Widerspruch als Grenze L1), Shamir über GF(2⁸) in `core/crypto` mit Vektoren, Autoritätsart `emergency` mit AL-13/AL-14 in `core/logs`, `core/emergency` (strikt), `core/account` (`AddEmergency`, `JoinEmergency`), Engine-Operationen und Erstsichtung im Client-Zustand (`core/sync`), `EmergencyService` mit Migration 00013 (RLS, FORCE, serverseitige Wartezeit, Anmelde-Sperre), CLI `emergency setup\|status\|revoke\|veto\|request\|approve\|combine`, Harness-Zeilen EA, Ende-zu-Ende-Test; offen OI-81, OI-82 (OI-83 behoben) | M | 2.5 |
| 3.7 | **Import und Export** über FIDO CXP/CXF, weitere Importe (1Password, KeePass KDBX). **Umgesetzt:** Spezifikation `spec/11` (IE-1…IE-23); Importe aus KeePass KDBX 4.x und 3.1 (inkl. Schlüsseldateien, Anhängen, TOTP, KeeAgent, Passkeys von KeePassXC), 1Password `.1pux`, Bitwarden JSON (auch passwortgeschützt), CSV, FIDO CXF 1.0, PuTTY PPK 2/3 und des eigenen Exports (`symbolon-export` Version 2 mit Anhängen und Historie, verschlüsselt in Blöcken zu 1 MiB; OI-57, OI-102); Export als CXF und CSV (Klartext mit Bestätigung); Parser im strengen Paket `core/importer`, ausgeführt nur im Kindprozess `symbolon import-worker` mit Namespaces, leerem Root, ohne Capabilities, mit no-new-privs, Landlock und rlimits (`internal/sandbox`); Kryptografie (Argon2d/id, AES-KDF, HMAC-Blockstrom, ChaCha20, Salsa20, PPK) in `core/crypto`; Fuzzing aller Parser. Import-Dialog der Desktop-App mit demselben Kindprozess aus der App-Binary (IE-24, OI-103). Offen: CXP (OI-100), Lizenzfrage CXF (OI-101), Import von Exporten über 128 MiB (OI-273), Isolation auf macOS und Windows (OI-104) | M | 1.5 |
| 3.8 | **Benachrichtigungen ohne Inhalt:** ntfy für Android, APNs für iOS (nur „es gibt Neues“). **Umgesetzt (Android; iOS nur spezifiziert):** Spezifikation `spec/17` (NT-1…NT-20), konstanter Ping `LABEL("push-sync")` mit WebPush-Verschlüsselung (RFC 8291) in `core/crypto` (Testvektoren `webpush.json`), `PushService` mit Migration 00016 (Abonnement je Geräte-Autorität, Trigger auf den Schreibvorgängen von NT-1 außer dem schreibenden Gerät, Zusammenfassen, 1 Ping je Gerät und Minute, kein Wiederholen), Notifier `server/internal/push` (nur Herkünfte des Betreibers, nur öffentliche Adressen außer mit `SYMBOLON_PUSH_ALLOW_PRIVATE`, keine Weiterleitungen, kein Proxy), Clients `core/client`, `internal/vaultapp`, `mobile`; Android: UnifiedPush-Protokoll direkt ohne Bibliothek, Entschlüsselung mit JCA, Sync über JobScheduler, eine Meldung ohne Inhalt bei gesperrter App, Schalter in der App; Harness `TestRule_NT_PingOnlySyncs`; offen OI-181…OI-183 (VAPID, APNs-Relais, Geräte-Tests; OI-180 Anfrage-Links mit AP 3.9 erledigt) | S | 3.2, 3.4 |
| 3.9 | **Anfrage-Links und E-Mail-Bestätigung:** Anfrage-Links nach Review M3 (**braucht M7**, ML-KEM im Browser OI-11); E-Mail-Bestätigung und SMTP für Freigabe-Links (OI-17). **Umgesetzt (Anfrage-Links):** Spezifikation `spec/18` (RL-1…RL-20), Entscheidung X25519 im Browser mit dokumentierter Post-Quanten-Lücke (OI-11; ML-KEM in WebCrypto nur hinter Schaltern), Modell M7 gerechnet (alle Eigenschaften bewiesen, Absender-Authentizität und Wiederholung als dokumentierte Grenzen, Plausibilitätsangriffe S1–S3), HPKE-Suite 1 in `core/crypto`, `core/requestlink` (strikt), Testvektoren für Go und Seite (die Seite rechnet Go bitgenau nach), `RequestLinkService` mit Migration 00017 (RLS, atomare Einreichung, Sperre, Bereinigung, Löschung mit dem Konto; Nummer beim Merge anpassen), Schalter `SYMBOLON_REQUEST_LINKS` (Standard aus), Einreichungsseite `symbolon-request` im Paket `share/` (ohne Fremdcode, strikte CSP, reproduzierbar), CLI `request-link create\|list\|revoke\|inbox\|accept\|discard`, Harness `TestRule_M3_RequestLink`, Ende-zu-Ende-Test. **E-Mail-Bestätigung umgesetzt** (Entscheidung OI-17, optional, standardmäßig aus): spec/18 §10 (MC-1…MC-16), Modell M12, Link-Modi 0x03/0x04, `core/mailconfirm` (strikt), Migration 00020 (Warteschlange, Rolle `app_mailer` nur mit claim/result), Code-Anforderung und Code-Prüfung im API-Server ohne SMTP, eigener `symbolon-mailer` (eigenes Image, SMTP nur mit TLS, feste Vorlage, Grenzen je Adresse), Seiten mit Code-Schritt, CLI `--email`, Harness `TestRule_MC_ReleaseWithoutCode`, `TestAttack_MC_CodeBruteForce`, `TestAttack_MC_MailBombing`, Ende-zu-Ende-Test mit Test-SMTP-Server. Offen OI-170…OI-173, OI-176, OI-177 | L | 2.7 |
| 3.10 | **Befristete Freigaben, Zugriffsanfragen, Break-Glass.** **Umgesetzt:** Spezifikation `spec/15` (TG-1…TG-7, AR-1…AR-9, BG-1…BG-10), 03 VL-9 (`until` und `request` in `grant`, `breakglass`, `end-breakglass`), Modell M11 gerechnet (Echtheit von Anfrage und Einrichtung, keine Freigabe vor der eigenen Wartezeit, Widerspruch je Entscheidung; zurückgehaltener Widerspruch als Grenze L1), `core/logs`, `core/access` (strikt: Anfrageformat, Prüfung, Status, Freigabeentscheidung, Ablauf), `core/sync` (Sperre der eigenen abgelaufenen Freigabe, `ExpireGrants`, Anfragen, Zustimmen, Ablehnen, Einrichtung, Widerspruch, Erstsichtung im Client-Zustand, Freigabe), `AccessService` mit Migration 00015 (RLS, FORCE, Grenzen), `core/client`, memserver, CLI `share --until`, `vault grant\|request\|requests\|approve\|deny`, `breakglass setup\|request\|status\|veto`, Folgeschritte bei jedem Lauf eines Tresor-Admins, Harness-Zeilen TG, AR, BG, Ende-zu-Ende-Test; offen OI-150…OI-154, UI | M | 3.5 |
| 3.11 | **Icon-Proxy** als eigener, optionaler Dienst ohne Kontobezug. **Umgesetzt:** Spezifikation `spec/19` (IC-1…IC-14 Client, IC-20…IC-31 Dienst), 07 CS-15 (Icon-Datei), 13 PO-2 Richtlinie `icons` (Stufe 2, als optional gelistet, damit ältere Clients weiterarbeiten), `core/icons` (strikt: Icon-Host aus dem URL-Feld mit Punycode und ohne interne Namen, gepolsterte CBOR-Anfrage von 16 KiB und Antwort in 16-KiB-Blöcken, Bildprüfung mit Neukodierung auf 64 × 64, verschlüsselter Cache mit Ablauf), Dienst `symbolon-icons` (`server/cmd/symbolon-icons`, `server/internal/icons`: SSRF-Schutz mit einmaliger Auflösung, Prüfung jeder Adresse und Kontrolle beim Verbinden, nur 443 und höchstens 3 geprüfte Weiterleitungen, nur PNG und ICO mit eigenem DIB-Leser, Grenzen vor dem Dekodieren, Cache nur im Speicher, Rate Limit, keine Hosts oder Adressen in Logs; eigenes Image und Quadlet-Units, `docs/betrieb.md`), Desktop (`internal/vaultapp`: Schalter und Adresse pro Gerät, Abruf im Hintergrund höchstens stündlich ohne Kontobezug, Richtlinie und unbekannte Richtlinien als `forbid`; UI: Icons in der Liste über selbst erzeugte `blob:`-URLs, Ansicht „Website-Icons“, CSP `img-src 'self' blob:`), Harness-Zeile `TestRule_IC_ServerOutOfPath`; CLI ohne Icons; offen OI-184 (Erweiterung, Mobil), OI-185 (WebP, HTML-Icons), OI-186 (Verknüpfbarkeit über IP), OI-187 (Proxy) | S | 2.8 |

**Gate G3:** Familie und Team arbeiten produktiv. Autofill auf beiden Handy-Plattformen. Barrierefreiheits-Tests
(XCUITest-Audit, Espresso `AccessibilityChecks`) grün.

## Phase 4: Broker, Transparenz, Desktop-Werkzeuge

| AP | Inhalt | Größe |
|---|---|---|
| 4.1 | **`symbolon-broker`:** OIDC für GitHub und Forgejo Actions, kurzlebige Secrets, dynamische Postgres-Nutzer, SSH-CA. **Umgesetzt:** Spezifikation `spec/22` (BR-1…BR-37, Vertrauensbündelung §1.1, Bedrohungen B1–B18), Modell M15 gerechnet (A1, A2, C1 bewiesen, Sanity-Angriffe S1–S7 gefunden), der Broker als Maschine mit der Policy als Tresor-Eintrag (`internal/broker`, `cmd/symbolon-broker`): strenge JWT/JWK-Prüfung nur mit RS256/ES256 (Schlüssel und Signaturen in `core/crypto/jose.go`), gepinnte oder per HTTPS geholte Schlüsselsätze, Replay-Cache über den Hash der Signatureingabe, Neustart-Zaun, Claim-Muster mit Pflicht auf `repository` und `ref`/`environment`, statische Secrets, SSH-Zertifikate (`core/crypto/sshcert.go`), dynamische Postgres-Nutzer mit SCRAM-Verifier, `VALID UNTIL` und Reaper (`internal/broker/pgroles`), Rate Limits, Audit-Kette; Job-Seite `symbolon broker run|export` (`internal/broker/job`); Image und systemd-Unit (`packaging/broker/`), `docs/broker.md`, Beispiel-Workflows `docs/examples/broker/`; offen OI-220…OI-224 | XL |
| 4.2 | **Transparenz-Log** für Identitätsschlüssel; Abgleich der Köpfe mit Kontakten oder einem Zeugen (auch für Wiederherstellung nach Totalverlust). **Umgesetzt:** Spezifikation `spec/20` (TL-1…TL-14, WI-1…WI-6), Modell M14; `core/tlog` (strenges Paket: RFC-9162-Baum, Beweise, Sicht mit Sequenzen je Konto), Abgleich und Schlüssel-Gate in `core/sync`, Baumkopf im Gossip der eigenen Geräte und in der Übergabe, Migration 00022 (Blatt je Konto-Log-Eintrag per Trigger, RLS+FORCE), `TransparencyService`, `symbolon-witness` (Poller ohne Datenbank), CLI `symbolon transparency status|verify|accept|witnesses` und Urteil vor `confirm --history` (CF-7); Harness TestRule_TL_*, E2E mit Zeuge. Offen: Kopf-Gossip mit Kontakten (OI-201), Maschinen (OI-200), Apps (OI-203) | L |
| 4.3 | **Desktop-Werkzeuge:** Auto-Type (SSH-Agent und Git-Signatur sind nach Phase 2 vorgezogen: 2.11, 2.12). **Umgesetzt (Linux, Wayland):** Spezifikation `spec/25` (TY-1…TY-23, Bedrohungen TY-T1…TY-T8, Grenzen L1–L5), Entscheidung für das XDG-RemoteDesktop-Portal (`NotifyKeyboardKeysym`, nur Tastatur, `persist_mode` 0, kein Restore-Token) statt uinput, libei oder XTest; Auslöser nur der Knopf im Eintrag mit 3 s Countdown und minimiertem Fenster, kein globales Kürzel; `core/autotype` (strenges Paket: Sequenz-Grammatik ohne Freitext mit Fuzz-Ziel, Werte ohne Steuerzeichen, Keysyms, Lauf mit Fokusprüfung vor jeder Taste und Abbruch bei Sperre, Abbrechen, Fokus, Portal-Fehler); `internal/vaultapp` (Schalter und Sequenzen pro Gerät in der Datei `autotype` unter K_state, 07 CS-17; Zustimmung, Countdown, Reveal-Limit, Portal-Sitzung endet mit der Sperre und nach 10 min); `desktop/internal/portal` (Antworten nur vom Besitzer des Portals auf dem erwarteten Pfad; Tests gegen ein falsches Portal auf privatem `dbus-daemon`); Fokus-Flag des GTK-Fensters; UI: Abschnitt im Login-Eintrag mit Sequenz-Editor, Karte in den Einstellungen mit Erklärung der Zustimmung; `docs/desktop.md`. Offen: OI-260 (X11), OI-261 (globales Kürzel), OI-262 (macOS, Windows), OI-263 (Portale, wlroots), OI-264 (Zielfenster); Prüfung auf echtem GNOME und KDE | M |
| 4.4 | **Richtlinie „IdP erforderlich“** (OIDC) und Verzeichnis-Vorschläge (LLDAP, SCIM). **Umgesetzt:** Spezifikation `spec/24` (IP-1…IP-20, DS-1…DS-4; kein Modell: die Ausgabe des IdP erreicht keinen Schlüssel), Richtlinienschlüssel `idp` (Stufe 3, nie optional), `core/oidc` (strenges Paket: JWKS, ID-Token-Prüfung über `core/crypto/jose.go`, Nonce an den Sitzungsschlüssel gebunden, Subjekt-Bindung, PKCE, Discovery), Prüfung im ehrlichen Client (`sync.ErrIdPLogin`, Zustand `idp`), Migration 00025 (Spiegel, Tresor-Verknüpfung, Anmeldungen je Gerät und Org, Subjekte; Sperre in `org_role`/`vault_role`, RLS+FORCE), `IdPService` mit Interceptor und Fehlerdetail, Issuer-Datei `SYMBOLON_IDP_ISSUERS` (kein Egress), `symbolon-admin idp-clear`; `internal/idpflow` (RFC 8252, Loopback), CLI `org idp login|status|reset`, `org directory` mit SCIM-Leseclient und Namensliste (`internal/directory`); Harness `TestRule_IP_*`, E2E mit Fake-IdP. Offen: Desktop und Android (OI-250; Desktop umgesetzt), LDAP (OI-251), Back-Channel-Logout (OI-252), Schlüssel-Reload (OI-253), Broker-Vereinheitlichung (OI-254), Anmeldung ohne lokalen Browser (OI-255) | M |
| 4.5 | **Kubernetes:** Provider für den External Secrets Operator. **Umgesetzt:** Spezifikation `spec/21` (KE-1…KE-16, Vertrauensgrenze §1.1, Bedrohungen K1–K10), `symbolon-eso` als Maschine hinter dem Webhook-Provider von ESO (`internal/eso`, `cmd/symbolon-eso`): Seed-Secret und beschreibbarer Zustand, ein Endpunkt mit TLS 1.3, Bearer-Token (nur SHA-256 in der Konfiguration) und Allow-List pro Client, strenge Referenz-Grammatik (Fuzz), 404 nur für geprüftes Fehlen, Maschinen-Cache bei Ausfall, Wiederverwendung für 15 s, Rate-Limit, Logs ohne Werte, Health nur auf Loopback (Exec-Proben); Image distroless und non-root, Manifeste (Deployment, ClusterIP, NetworkPolicy, ServiceAccount ohne API-Zugriff), Beispiele für ClusterSecretStore und ExternalSecret, `docs/kubernetes.md`; Harness-Zeile `TestRule_KE_MaliciousServer`, gobco 100 %, mutonce 97,5 % (Rest äquivalent, `docs/mutation-equivalents.md`). Offen: OI-210…OI-214, Ende-zu-Ende mit kind/k3d, Gate G4 im Homelab-Cluster | M |
| 4.6 | **KI-Agenten:** Freigabe pro Nutzung per Push; Proxy, der Zugangsdaten erst auf dem Weg ins Netz einsetzt. **Umgesetzt:** Spezifikation `spec/23` (AG-1…AG-15, PX-1…PX-11, Bedrohungen und Grenzen L1–L5), Modell M16 (alle Eigenschaften bewiesen: injektive Freigabe genau für Agent, Secret, Ziel, Fenster und Anfrage, nur erlaubte Ziele, ein Wert erreicht den Angreifer nur über eine Freigabe an einen kompromittierten Agenten; Plausibilitätsangriffe S1–S4); Agent als Maschine ohne Tresorzugriff, Agenten-Eintrag als Item-Typ `agent` (`core/items`), `core/agent` (strikt: Anfrage, Prüfungen, signierte Entscheidung, Prüfung beim Agenten, Fuzz), Gerätelogik in `core/sync`, `core/machine.Owner`, Migration 00024 (RLS+FORCE, Definer-Funktionen, Grenzen, Ping nach 17 NT-1, Löschen beim Entzug), `AgentService`, CLI `agent register\|list\|approve\|deny\|revoke\|request` mit Fehler-Sweeps, `internal/agentclient`, `symbolon-proxy` (`internal/agentproxy`, HTTP-Forward-Proxy mit Upgrade auf HTTPS ohne TLS-Aufbrechen, Platzhalter nur in erlaubten Headern, Schwärzung von Echos, Logs ohne Werte), Freigabedialog der Desktop-App (vaultapp, ui mit axe), Harness `TestRule_AG_*`, `TestRule_PX_*`, Ende-zu-Ende-Test mit Fake-API über TLS, `docs/agents.md`. **SSH-Zertifikate für Agenten (Erweiterung):** spec/23 AG-20…AG-22, PX-14…PX-18, Grenze L8, spec/22 BR-38/BR-42/BR-44 (Agentenrolle `ssh` mit CA, Principals, Optionen und 1…64 Hosts samt Host-Keys), spec/09 SA-26 (Zertifikats-Identitäten) und SA-27 (Socket für gelistete UIDs); `AgentBroker.ssh`, `ssh_key` in Anfrage und Zusage (Ed25519, streng geprüft, Fingerabdruck im Dialog von CLI und Desktop), Broker zertifiziert nur den Schlüssel aus der Zusage (`SSHToken` als kanonisches CBOR), `symbolon-proxy --ssh/--ssh-socket/--ssh-uid` mit Endpunkt `ssh.symbolon.invalid` und eigenem `core/sshagent` (ohne Bestätigung, ohne Forwarding, nur Host-Keys der Rolle), Klartext-Modus `agent request --ssh DIR`; Modell M18b (alle Eigenschaften bewiesen, Plausibilitätsangriff S6), Harness `TestRule_AG_SSHKeySubstitution`, Ende-zu-Ende-Test mit echtem Broker und Interop mit echtem `sshd`. Offen: OI-222 (kein Zurückziehen), offene Sitzungen überdauern das Fenster (L8). **Weitere Token-Adapter (Erweiterung):** spec/22 BR-38/BR-42…BR-44, Bedrohungen B27–B30, spec/23 L7: Agentenrolle `proxmox` (API-Token eines Bot-Nutzers ohne Rechtetrennung, `expire` von PVE erzwungen, Reaper nach Token-ID, Anmeldung nur beim Start und nach Ablauf eigener Tokens), `cloudflare` (Account- oder User-Tokens über ein Eltern-Token, strenge Policies nur mit einzelnen Konten und Zonen, `request_ip`, `expires_on` muss zurückkommen, Reaper mit Paginierung), `oauth2` mit `grant: refresh_token` (öffentliche Clients wie Home Assistant, rotierte Refresh-Tokens werden verworfen und mit `rotated` auditiert, OI-225); Fake-Server-Tests mit TLS, Fuzz-Ziele der Antwort-Parser, `docs/broker.md` (pveum, Eltern-Token, Home-Assistant-Flow). Offen: OI-225 (rotierende Refresh-Tokens). Offen: OI-240…OI-244 (Android-Bildschirm OI-243, TLS-Aufbrechen OI-241) | M |

Hybride Signaturen sind kein Arbeitspaket mehr: Sie gelten ab Version 1 (Review A4).

**Gate G4:** CI-Jobs ohne langlebige Secrets; ein Kubernetes-Dienst bezieht Secrets über den Provider.

## Phase 5: Härtung und 1.0

| AP | Inhalt | Größe |
|---|---|---|
| 5.1 | Vollständiges externes Audit (Krypto, Code, Clients) und Pentest des Servers und von `symbolon-share` | L |
| 5.2 | Prüfung der reproduzierbaren Builds durch Dritte; Signaturkette dokumentiert | M |
| 5.3 | Doku für Nutzer und Betreiber, Bedrohungsmodell öffentlich. **Umgesetzt:** `README.md` mit ehrlichem Stand und Übersicht aller Dokumente; Handbuch für Nutzer `docs/handbuch.md` (Erste Schritte mit Konto, Kopplung, Security-Key und Recovery-Kit, Einträge, Anhänge, Teilen, Team und Richtlinien, befristete Freigaben und Break-Glass, Freigabe- und Anfrage-Links, Gesundheit, Import und Export, Notfallzugriff, SSH-Agent, Desktop-App, Browser-Erweiterung, Android, Auto-Type, Sicherheitsmeldungen und Transparenz-Alarme, Benachrichtigungen, Updates; je Funktion Bedienung und Grenzen, Verweise auf die Fach-Dokus); öffentliches Bedrohungsmodell `docs/bedrohungsmodell.md` (Güter, Angreifer mit Garantien und Belegen aus Spezifikation, Modellen M1–M16 und Angriffsmatrix, Metadaten, Restrisiken, was nicht geprüft ist); `docs/betrieb.md` mit Erstinstallation, Komponenten, Sicht des Betreibers und Checkliste, Release-Inhalt korrigiert. Nachzuziehen mit jeder Funktion; nach dem Audit (5.1) die Abschnitte „Was noch nicht geprüft ist“ | M |
| 5.4 | Öffentliche Ankündigung, App-Stores | S |

**Nach 1.0:** Passkey-Anbieter in der Browser-Erweiterung, nur für Linux (die Betriebssysteme haben eigene
Anbieter-Schnittstellen, die zuerst kommen).

---

## Formale Modelle und Gates (Review M9)

| Modell | Muss bewiesen sein vor |
|---|---|
| M1 Kopplung, M2 Signcryption und Freigabe, M4 Autoritäten und Rotation | G0 |
| M3 Log-Prüfung mit Quorum, M5 Entfernen und Epochen | AP 2.5 |
| M6 Freigabe-Link (gerechnet, alle Eigenschaften bewiesen) | AP 2.7 |
| M8 Verlauf und Anhang-Stücke (gerechnet, alle Eigenschaften bewiesen) | AP 2.6 |
| M7 Anfrage-Link (gerechnet, alle Eigenschaften bewiesen) | AP 3.9 |
| M9 Notfallzugriff (gerechnet, alle Eigenschaften bewiesen) | AP 3.6 |
| M10 Kopplung der Browser-Erweiterung (gerechnet, alle Eigenschaften bewiesen) | AP 2.4 |
| M11 Break-Glass (gerechnet, alle Eigenschaften bewiesen) | AP 3.10 |
| M12 Mail-Bestätigung (gerechnet, alle Eigenschaften bewiesen) | optionaler Mailer (OI-17) |
| M13 Auflösung von Log-Gabelungen (gerechnet, alle Eigenschaften bewiesen) | OI-16, OI-65 |
| M14 Transparenz-Log (gerechnet, alle Eigenschaften bewiesen) | AP 4.2 |
| M15 Broker (gerechnet, alle Eigenschaften bewiesen) | AP 4.1 |
| M16 Freigaben für KI-Agenten (gerechnet, alle Eigenschaften bewiesen) | AP 4.6 |
| M18b SSH-Zertifikate für KI-Agenten (gerechnet, alle Eigenschaften bewiesen) | AP 4.6 |

## Parallel bearbeitbar

Für die Aufteilung auf mehrere Sitzungen oder Mitwirkende; innerhalb einer Phase unabhängig voneinander:

| Phase | Parallele Stränge |
|---|---|
| 0 | 0.3 · 0.4 · 0.5 · 0.6 · 0.7 · 0.8 · 0.10 (0.2 bündelt die Ergebnisse, 0.12 danach) |
| 1 | 1.1 + 1.8 (Server, Betrieb) · 1.2 → 1.3 (Kern) · 1.7 (Harness) · 1.10 (Release) — 1.4 bis 1.6 und 1.9 danach, 1.11 am Ende |
| 2 | 2.1 (UI) · 2.5 (Teilen) · 2.7 (Links) · 2.8 (Gesundheit) · 2.9 (DSGVO, Audit) · 2.11a → b → c (SSH-Agent, Kern und CLI) — 2.2 → 2.3/2.4/2.12 nacheinander |
| 3 | 3.2 + 3.3 (Apple) · 3.4 (Android) · 3.5 + 3.6 + 3.10 (Team, Notfall) · 3.7 (Import) · 3.9 (Links) |

## Risiken

| Risiko | Auswirkung | Gegenmaßnahme | Wann geklärt |
|---|---|---|---|
| PRF nicht überall verfügbar (Windows Hello, Linux) | Komfortverlust | Kopplung per Code als Standardweg | 0.6 |
| RP-ID `symbolon.space` funktioniert auf einer Plattform nicht wie geplant | Passkeys nur eingeschränkt | früher Spike 0.10; Rückfall: Kopplung und Security-Keys | 0.10 |
| Kein Mac-Runner für den iOS-Teil des Spikes | iOS-Risiko bleibt länger offen | GitHub-gehosteter macOS-Runner im öffentlichen Repo (OI-13) | 0.10 / Phase 1 |
| `gomobile` zu schwach für Autofill-Erweiterungen (Speicher, API) | Phase 3 verzögert sich | früher Spike 0.7; Notfallplan: Kern nach Rust portieren | 0.7 |
| Wails v3 nicht stabil | Desktop-Arbeit doppelt | v2 nehmen, später migrieren | 0.7 |
| ML-KEM im Browser (Anfrage-Seite) ohne geprüfte Bibliothek | Anfrage-Links ohne Post-Quanten-Schutz | Entschieden in 3.9: X25519 über WebCrypto, öffentlicher Schlüssel nur in der versiegelten Form (Angriff braucht zusätzlich den Link); X-Wing, sobald WebCrypto es in allen Browsern standardmäßig hat (OI-11) | 3.9, danach an jedem Gate |
| Budget für externe Reviews fehlt | Fehler bleiben länger unentdeckt | Review-Pakete klein schneiden; Spec zuerst | G0, G1 |
| Store-Prüfungen (Apple, Google, Chrome, Mozilla) | Verzögerungen | früh einreichen, Testflight und interne Tracks | 2.10, 3.2, 3.4 |
| Kryptografischer Designfehler | Grundsätzlich | formale Modelle, Harness, Reviews an G0 und G1, Audit in Phase 5 | laufend |
| Ein-Personen-Projekt (Bus-Faktor) | Wartung | Spezifikation und Tests so, dass andere übernehmen können; offenes Repo | laufend |

## Nächste Schritte

Phasen 0 bis 4 sind umgesetzt und getestet; AP 5.3 (Doku) ist erledigt. Offen sind:

1. Erster CI-Lauf auf GitHub (`mutonce` ist veröffentlicht und gepinnt) (Einstellungen und Secrets: [ci.md](ci.md)). **Machst du.**
2. Domain `symbolon.space` mit DNSSEC und CAA, TMview-Suche, TUF-Root-Zeremonie, Release-Signaturschlüssel in
   `release/allowed_signers`. **Machst du.**
3. Tests auf echter Hardware (Security-Keys, Android-Geräte, Desktop unter GNOME und KDE) und Einsatz im eigenen Betrieb.
4. Offene Punkte mit Bedarf „5.1 audit“ in [spec/open-issues.md](../spec/open-issues.md) schließen.
5. AP 5.1: Budget für das externe Audit entscheiden und Angebote einholen, danach AP 5.2 und 5.4.
