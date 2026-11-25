# Entscheidungen

Neueste zuerst. Jede Entscheidung mit Datum, kurzer Begründung und Verweis ins Konzept.

## 2026-11-25 (MC/DC gemessen statt durch Konstruktion)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| MC/DC | **mutonce misst MC/DC** (`make mcdc`, 100 % in den strengen Paketen, CI-Job `go`); der Analyzer `tools/singlecond` (kein `&&`/`\|\|` in Entscheidungen) entfällt. gobco 100 % bleibt für einzelne Bedingungen | mutonce v0.2.0 misst jede `&&`/`\|\|`-Entscheidung (auch in `return` und Zuweisungen, die singlecond nicht sah) nach „unique cause mit Kurzschluss“ wie GCC und LLVM, listet nicht messbare Entscheidungen mit Grund und zählt sie als nicht abgedeckt, und endet unter der Schwelle mit Exit-Code 3. Damit ist MC/DC direkt belegt, und Bedingungen dürfen wieder so geschrieben werden, wie sie sich am besten lesen | 12.3 |

## 2026-11-25 (Lizenz)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Lizenz | **Apache-2.0 für das gesamte Repository**, Server eingeschlossen (statt AGPL-3.0 für `server/`) | Ausdrückliche Patentlizenz und geregelte Beiträge (anders als MIT); App-Store-tauglich; Firmen mit AGPL-Verbot können den Server selbst betreiben; ein einheitliches Repo ohne Lizenzgrenze zwischen `core` und `server`. In Kauf genommen: geschlossene gehostete Ableger sind erlaubt. Die Sicherheit hängt nicht daran, weil der Client dem Server nicht vertraut | 1 |

## 2026-11-25 (AP 2.3 Passkey-Anmeldung mit Security-Keys)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| CTAP2-Client | **Eigene CTAP2-Implementierung in reinem Go** (`internal/ctap`: CTAPHID über `/dev/hidraw`, CBOR-Befehle, PIN/UV-Protokolle 1 und 2, `hmac-secret`) statt `libfido2` über cgo | `libfido2` brächte C-Code mit `libcbor`, OpenSSL und `libudev` in die CLI, cgo im Build, keine statische Binärdatei und eigene Container. Was Symbolon braucht (Registrieren, Assertion, PIN-Token, `hmac-secret`), sind etwa 1500 Zeilen Go ohne neue Abhängigkeit; die Antworten des Schlüssels werden speichersicher und mit Grenzen geparst und gefuzzt; die Kryptografie liegt in `core/crypto` mit Testvektoren. Nur USB unter Linux; macOS und Windows nehmen ihre Plattform-APIs (OI-230) | 9.4, 9.5, spec 05 §2.1 |
| Origin nativer Clients | `clientDataJSON` mit Origin **`https://symbolon.tools`** | Ein nativer Client behauptet seine Origin selbst, sie trägt keine Sicherheit; die Bindung leistet die RP-ID im Schlüssel. Derselbe Wert wie bei AuthenticationServices mit Associated Domain, keine Zusatz-Konfiguration am Server, und keine Webseite erzeugt ihn, weil die Domain kein HTML ausliefert | 9.5, spec 05 SK-1 |
| Login-Challenge prüfen | Der Server gibt die Nonce der WebAuthn-Anmeldung mit aus; der Client rechnet die Challenge nach | Alle Server teilen die RP-ID; ohne Prüfung könnte ein Server, auf den man hereinfällt, die Challenge eines anderen Servers für seinen eigenen Sitzungsschlüssel weiterreichen | spec 05 SK-7, SV-3 |
| Desktop entsperren | Alternative zum Secret-Service-Dialog: eigener, nicht auffindbarer Credential auf dem Security-Key, `hmac-secret` umhüllt das Plattformgeheimnis im Geräte-Datensatz; keine Autorität, der Server erfährt nichts | Trennung von Konto-Passkey und lokalem Entsperren; der Secret-Service-Weg bleibt als Rückfall | 9.3, spec 07 KS-9 |

## 2026-11-24 (AP 3.9 Anfrage-Links)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Post-Quanten im Browser (OI-11) | Die Einreichungsseite verschlüsselt mit HPKE **X25519** (DHKEM, HKDF-SHA-256, AES-256-GCM, Suite 1), nicht mit X-Wing; kein ML-KEM aus Fremdcode auf der Seite. Suite 2 (`MLKEM768-X25519`) kommt, sobald WebCrypto sie in Chromium, Firefox und Safari standardmäßig anbietet | Stand November 2026: Chromium nur hinter einem Flag (DevTrial), Firefox 157 hinter einer Einstellung und ohne Hybrid, Safari gar nicht. Mehrere tausend Zeilen fremder Gitter-Code auf der einzigen Seite, die ein bösartiger Server ausliefert, widersprechen A13 und SL-1. Die Lücke ist kleiner, weil der öffentliche Schlüssel nur in der versiegelten Form steht: Wer gespeicherte Einreichungen später mit einem Quantenrechner angreift, braucht zusätzlich den Link | 7.9, spec 18 §2 |
| Was der Link trägt | Fragment = Modus ‖ ID ‖ Link-Schlüssel ‖ **Pin** (Hash über Bedingungen und Form samt öffentlichem Schlüssel), 108 Zeichen. Der öffentliche Schlüssel liegt nicht mehr im Klartext beim Server | Der Server kann den Schlüssel auch dann nicht tauschen, wenn er den Link kennt (M7 A2, S1); ohne Link kann er nichts einreichen (M7 A1) | 7.9, spec 18 §3 |
| Passwort bei Anfrage-Links | Optional wie bei Freigabe-Links (gleiche Schlüsselableitung, Sperre nach 10 Fehlversuchen) | Schützt Zweck und Feldnamen vor Link-Beobachtern und verhindert Einreichungen ohne Passwort; Einreichungen selbst sind in jedem Modus nur für den Anfragenden lesbar | 7.9 |
| E-Mail-Bestätigung und SMTP (OI-17) | Nur spezifiziert (spec 18 §10): kein SMTP im API-Server; später ein eigener, optionaler `symbolon-mailer`; die Adresse liegt versiegelt unter einem Schlüssel aus dem Link beim Server | Der Server läuft ohne ausgehenden Verkehr (Betrieb, Härtung 1.8); SMTP brächte Zugangsdaten, Adressen und Netzverkehr für eine Regel, die ohnehin nur der Server durchsetzt | 7.8, 7.9 |
| Schalter | Anfrage-Links nur mit `SYMBOLON_REQUEST_LINKS=on` und ausgelieferter Seite (`SYMBOLON_SHARE_DIR`); Standard aus | Anonyme Einreichungen sind zusätzliche Server-Fläche (konzept 1.1) | 1.1, 7.9 |
## 2026-11-24 (AP 2.10 Release-Technik und Updates)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| TUF-Bibliothek | Eigener, kleiner Prüfer `core/tuf` (strenges Paket, ohne neue Abhängigkeit) statt `go-tuf` | Gemessen: go-tuf v2.4.2 bringt 6 neue Module mit rund 10 700 Zeilen in das Binary (sigstore/sigstore, sigstore/protobuf-specs, go-containerregistry, go-securesystemslib, go-digest, backoff) und 19 Module in `go.sum`, und es kennt keine FIDO2-SSH-Schlüssel; der Prüfer ohne Delegationen ist rund 700 Zeilen und nutzt nur `x/crypto/ssh`, das der Kern schon hat | 12.4 |
| Signaturen | SSHSIG (`ssh-keygen -Y sign`, Namensraum `symbolon-tuf`) mit `sk-ssh-ed25519` (PIN und Berührung Pflicht) für die Offline-Rollen, `ssh-ed25519` für den Online-Schlüssel; signiert wird die kanonische JSON-Form des dekodierten Inhalts | Derselbe Ablauf und dieselben YubiKeys wie die Release-Signatur seit AP 1.10; kein PIV, kein PKCS#11. Was geprüft wird, ist genau das, was benutzt wird (keine Parser-Differenzen) | 12.4 |
| Rollen | root 2 von 3 YubiKeys, targets offline (1 von 2), snapshot und timestamp mit einem Online-Schlüssel in der CI (Environment `tuf-online`), dazu die Rolle release = Schlüssel aus `release/allowed_signers` | Eine kompromittierte CI kann keine Version ausliefern (nur neu signieren, was targets freigab); ein verlorener YubiKey stoppt nichts; „CI und offline“ für targets brächte einen CI-Schlüssel ohne Schutzgewinn | 12.4 |
| Was der Client prüft | TUF-Kette (Rotation, Rollback, Freeze, Mix-and-Match), Länge und SHA-256 des Downloads, die Offline-Signatur von `SHA256SUMS`, Version neuer als die laufende; nicht cosign/Provenance (OI-165) | cosign bräuchte den Sigstore-Stack im Client; die Reproduzierbarkeit prüft der Owner vor seiner Signatur | 12.4 |
| Installation | Nur nach Zustimmung (CLI `[y/N]`, Dialog der App); neues Binary neben dem alten, Selbsttest vorher und nachher, atomarer Austausch, `.previous` bleibt, Rückfall bei Fehlschlag; kein Austausch in Flatpak, für Entwicklungs-Builds und in Pfaden ohne Schreibrecht | Keine stillen Updates des Kerns; ein kaputtes Update darf das Werkzeug nicht zerstören | 12.4 |
| Veröffentlichung | Offline-Dateien in `release/tuf/` per PR, Workflow `tuf` signiert snapshot/timestamp täglich und veröffentlicht auf GitHub Pages (`updates.symbolon.tools`); Release-Dateien bleiben Release-Assets | Review für alles Offline-Signierte, kein Server im Homelab nötig, Mirrors sind ohnehin nicht vertrauenswürdig | 12.5 |
| Flatpak | App-ID `tools.symbolon.Desktop`, GNOME-Runtime 50, keine Dateisystem-Rechte, Secret Service und logind als einzige D-Bus-Namen; Updates nur über Flatpak | Kleinste Sandbox, die die App braucht; Dateidialoge ohne Portal sind die bekannte Lücke (OI-161) | 9.3, 12.4 |

## 2026-11-23 (AP 3.6 Notfallzugriff)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Was das Geheimnis freischaltet | Eine **Notfall-Autorität** im Konto-Log (Art `emergency`), höchstens eine aktive; sie darf nur `add-authority` eines Geräts signieren (AL-14). Eingeschränkter Lesezugriff auf ausgewählte Tresore als spätere Option (OI-81) | Beide Fälle (Nachlass, Zugang für jemanden ohne Gerät und Codes) brauchen den persönlichen Tresor, der keine Freigaben kennt (VL-2); ein zweiter Schlüsselbaum müsste von jeder Rotation gepflegt werden. Jede Nutzung über das Lesen hinaus hinterlässt einen gemeldeten Eintrag | 7.7, spec 12 §1 |
| Wartezeit | Jedes Gerät einer Vertrauensperson zählt sie **selbst** ab der eigenen ersten Sicht (im Client-Zustand); 3 bis 90 Tage, Standard 14; der Server prüft sie zusätzlich | Server-Zeit und Zeit in der Anfrage wären Behauptungen; ein Server kann nur verzögern, nicht verkürzen (M9 S3) | 7.7, spec 12 §5 |
| Widerspruch | Entfernen der Notfall-Autorität plus Rotation, mit jeder Autorität möglich; ein Server-Vermerk zusätzlich | Wirkt kryptografisch für die Zukunft (M9 F1) und ist im Konto-Log signiert; einen zurückgehaltenen Widerspruch fängt die verpflichtende Rückfrage auf einem anderen Weg ab (dokumentierte Grenze L1) | 7.7, spec 12 §6 |
| Zusammensetzen | Nur im Client der anfragenden Vertrauensperson, danach wie Wiederherstellung mit Code in ein neues, leeres Verzeichnis (unbestätigtes Gerät) | Kein Anteil im Klartext beim Server; vorhandene Wiederherstellungswege statt neuer | 7.7, spec 12 §7 |

## 2026-11-23 (AP 3.1 mobile Schnittstelle, AP 3.4 Android-App)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Schnittstelle des Kerns | Paket `mobile/` als dünne gomobile-Schicht über `internal/vaultapp` (dieselbe Logik wie die Desktop-App, kein zweiter Kern); nur übersetzbare Typen, Listen mit `len`/`get`, Fehler als fester Code; Golden-Test der Exporte aus dem Quelltext mit Prüfung der Übersetzbarkeit. `golang.org/x/mobile` nur im eigenen Modul `android/gobind` | Eine Logik für alle Apps; gobind lässt nicht übersetzbare Exporte stillschweigend weg; x/mobile bleibt aus dem `go.mod` von CLI und Server | 9.1, 9.3 |
| Autofill-Abgleich | Exakt (spec/04 AF-1…AF-7, strenges Paket `core/autofill`): gleicher Host und Port, `https`-Seiten bekommen `https`- und `http`-Einträge, keine Subdomains, Apps nur über `androidapp://<paket>`; Web-Domains nur von einer festen Browser-Liste; zwei Schritte (erst Titel und Benutzername, das Passwort nur für den gewählten Eintrag nach erneuter Prüfung) | Ein falsch angebotenes Passwort ist ein Phishing-Verlust, ein fehlendes kostet einen Tipp; ohne Public-Suffix-Liste sind Subdomains nicht sicher | 9.3 |
| Geräte-KEK unter Android | HMAC-Schlüssel im Android Keystore (StrongBox, sonst TEE) mit Authentisierung bei **jeder** Verwendung (Biometrie oder Geräte-PIN) über den `BiometricPrompt` des Systems; `platform_secret` = HMAC über Label und Store-Id, nichts sonst gespeichert; `storage = "hardware"`. Keine Invalidierung bei neuem Fingerabdruck | spec/02 §7 nennt genau diese Konstruktion; die PIN ist ohnehin zugelassen, eine Invalidierung würde nur den Besitzer aussperren | 5.2, 9.5 |
| minSdk und targetSdk | minSdk 30 (Android 11), targetSdk und compileSdk 37 | Ab 30: `BiometricPrompt` mit Geräte-PIN und CryptoObject, Keystore-Authentisierung pro Verwendung; Credential Manager ab 34 zusätzlich | 9.5 |
| Abhängigkeiten der App | Nur `activity-compose`, Compose (`ui`, `foundation`, `material3`) und `androidx.credentials` 1.3.0 (spätere Versionen ziehen `androidx.biometric`, AppCompat und Fragment herein); kein AppCompat, kein `androidx.biometric`, keine WebView, keine Analyse- oder Crash-Dienste; Gradle-Verifikation aller Artefakte mit SHA-256 und Locking | Kleinste Angriffsfläche (Leitprinzip); `BiometricPrompt` des Systems reicht ab API 30 | 12.4 |
| Passkeys auf Android | Credential-Manager-Anbieter zunächst nur für Passwörter; Passkeys erst, wenn der Kern Assertions signieren kann (OI-86) | Ohne Spezifikation und Primitive im Kern kein Passkey-Code in der App | 9.3 |
| Build | Container aus `tools/android/Containerfile` (SDK, NDK, Go, gomobile, JDK festgenagelt), Quellen eingehängt, Caches in benannten Volumes; CI nutzt dasselbe Image. Emulator-Tests (2026-11-24) in einem eigenen schlanken Image, Emulator und AOSP-Systemabbild per SHA-256 in einem Volume, lokal und im CI-Job `android-emulator` (OI-87) | Gleiche Umgebung lokal und in der CI; Emulator-Tests brauchen KVM, das die Ubuntu-Runner haben | 12.4 |

## 2026-11-23 (AP 3.5 Team)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Quorum-Relay | Vorschläge und Zustimmungen liegen beim Server außerhalb des Org-Logs (`OrgRelayService`, nur Owner und Admins, höchstens 32 offen je Org); der Client prüft jede Zustimmung gegen sein validiertes Log; wer das Quorum vollmacht, hängt an. `time` ist Teil des signierten Vorschlags | Der Server kann nichts fälschen, umordnen oder wiederholen (`base`, Vorschlags-ID, Signaturen über den ganzen Vorschlag, M3a); ohne `time` könnte er Varianten eines Eintrags erzeugen | 7.6 |
| Abbruch eines Vorschlags | Zurückziehen löscht beim Server; „im Log abbrechen“ hängt einen `anchor` an, danach passen gesammelte Zustimmungen nie mehr | Der Server kann Zustimmungen behalten und einen vollständigen Vorschlag später einspielen, solange das Log steht | 7.6 |
| Richtlinien | Ein signierter `set-policy` mit festem Schlüsselsatz (Freigabe-Links, Mindestversion, Hardware-Geräteschlüssel, SSH-Bestätigung, Leak-Prüfung, Export, `admin_access`); unbekannte Schlüssel sperren die Org-Tresore, außer sie stehen in `optional`; ein Schlüssel ändert nie sein Schema | Fail-closed für alte Clients; nur ehrliche Clients setzen durch, der Server kann Signaturen nicht prüfen | 7.6, 7.8 |
| Admins und Gruppeninhalt | `admin_access` ist die „sichtbare, bewusste Einstellung“: per Quorum gesetzt, allen Mitgliedern gezeigt, die Clients der Tresor-Admins nehmen Owner und Admins als Tresor-Admins auf | Verwalten heißt Schlüssel haben; ohne die Einstellung sieht ein Org-Admin keinen fremden Tresor | 7.6 |
| Austritt | `org offboard` als ein Ablauf aus Entfernen, Entziehen, Rotieren und Rotationsliste; Fortschritt aus den Logs, die Liste verschlüsselt im persönlichen Tresor | Wiederaufnehmbar ohne Serverzustand, auch auf einem anderen Gerät | 7.6 |
| Notfallzugriff und Team | Ein per Notfallzugriff hinzugefügtes Gerät gilt als Gerät des Kontos: keine Ausnahme von der Org-Richtlinie (z. B. `device_storage=hardware`); vorschlagen und zustimmen erst nach Bestätigung (13 TE-1, TE-2, QR-5a) | Eine Ausnahme wäre ein Weg um die Richtlinie für alle, die `k` Anteile haben; eine unbestätigte Signatur zählt nie für ein Quorum | 7.6, 7.7 |
| Optionale CA | Nur spezifiziert (13 §7); `set-ca` und `ca_cert` bleiben „nicht unterstützt“ bis zum Broker (Phase 4) | Format und Vertrauensentscheidung gehören zu den SSH- und PKI-Zertifikaten | 7.6 |

## 2026-11-23 (AP 2.2 Desktop-App, Linux zuerst)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Wails v2 oder v3 | **Wails v2.17.1** (2026-11-01), exakt festgenagelt, Linux mit `-tags webkit2_41` (GTK 3, WebKitGTK 4.1). Kein `wails`-CLI im Build: `go build -tags desktop,production,webkit2_41` | v3 ist seit v3.0.0 (2026-10-26) stabil, aber erst vier Wochen alt, erscheint wöchentlich mit großen Änderungen (v3.1.0: experimentelle Backends ohne cgo, GTK 3 nur noch bis v3.1), bringt Updater, Server-Modus, MCP-Dienst und eine IPC über `fetch` an den Asset-Server mit (CSP bräuchte `connect-src 'self'`, im Server-Modus gab es eine CSRF-Lücke, GHSA-r7hq-45w4-mfcx). v2 ist ausgereift, die IPC läuft unter Linux über `window.webkit.messageHandlers` ohne HTTP, so bleibt `connect-src 'none'`. Die Sicherheitsmeldungen vom Oktober 2026 sind in 2.17.1 behoben (zuletzt GHSA-r5j2-ghh9-2jqw: Linux-Brücke aus fremden iframes; wir laden keine iframes, `frame-src 'none'`). Risiko „v3 nicht stabil“ aus dem Umsetzungsplan: v2 jetzt, Migration auf v3 als offener Punkt (OI-70), wenn v3 ein halbes Jahr ohne große Brüche läuft. Bekannte Schwäche: Die Runtime nimmt aus der Webview auch eigene Nachrichten an (Browser öffnen, Zwischenablage); die Hülle filtert sie per cgo vor Wails (OI-78) | 9.3 |
| Abhängigkeiten der App | Im Release unter Linux kompiliert Wails v2 diese Fremdmodule ein: `godbus/dbus/v5`, `gabriel-vasile/mimetype`, `leaanthony/{slicer,u,go-ansi-parser}`, `pkg/browser`, `pkg/errors`, `rivo/uniseg`, `samber/lo`, `tkrajina/go-reflector`, `golang.org/x/{net,sys,text}` (echo, websocket und go-webview2 nur in Dev- bzw. Windows-Builds). `godbus/dbus/v5` nutzen wir zusätzlich selbst für Secret Service und logind, ohne neue Abhängigkeit | Die App ist ein **eigenes Go-Modul** `desktop/` (Apache-2.0 wie Kern und Clients): Wails und cgo erscheinen nicht im `go.mod` des Hauptmoduls; CLI, Server und `govulncheck ./...` des Hauptmoduls bleiben unverändert, `go build ./...` braucht keine GTK-Header | 9.3, 12.4 |
| Aufteilung | Logik der App in `internal/vaultapp` (Hauptmodul, reines Go, ohne Wails und ohne cgo, voll testbar mit dem Memserver); Schlüsselspeicher in `internal/keystore` (Schnittstelle, Datei, Secret-Service-Logik über eine kleine Bus-Schnittstelle); D-Bus-Anbindung (Secret Service, logind) und Wails-Hülle im Modul `desktop/` | Gates (Abdeckung, gobco, Rennen) gelten für die Logik ohne GTK; die Hülle ist dünn | 9.3 |
| Bindings | **Ein** gebundenes Objekt `vaultapp.Bindings`, eine Methode pro Methode von `VaultBackend` plus Einrichtung (`getSetup`, `startPairing`, `awaitPairing`, `cancelPairing`) und Sync-Status (`getSyncStatus`, `syncNow`). Fehler verlassen Go nur als fester Code (`locked`, `not-found`, …), nie als Text des Kerns. Golden-Tests für Methodenliste und JSON-Formen; das UI liest dieselbe Methodenliste | Teststrategie Nr. 9; Wails bindet jede exportierte Methode, also hat das Objekt keine anderen | 9.3 |
| Geräte-KEK unter Linux (OI-38) | `platform_secret` als Eintrag in einer **eigenen, gesperrten Sammlung** des Secret Service („Symbolon“); vor jedem Lesen `Unlock` (der Schlüsselbund-Dienst fragt in seinem eigenen Dialog nach dem Passwort der Sammlung, der „Rechner-PIN“ aus 9.5), danach sofort `Lock`. Registriert als `storage = "software"` (DV-2). Datei-KEK nur mit ausdrücklicher Einstellung `SYMBOLON_KEY_STORE=file`; fehlt der Secret Service, verweigert die App die Einrichtung | Kleinste tragfähige Lösung: Die Anwesenheitsprüfung erzwingt ein anderer Prozess (der Schlüsselbund-Dienst), nicht die App selbst; keine neue Abhängigkeit, keine Systemdateien, geht auch aus Flatpak. **Polkit verworfen:** Ohne privilegierten Helfer entscheidet die App selbst über das Ergebnis von polkit, Schadcode desselben Nutzers liest den Schlüssel dann einfach ohne Frage; polkit bräuchte zudem eine systemweit installierte Policy-Datei. **TPM2 vertagt (OI-72):** `/dev/tpmrm0` gehört unter Fedora und Debian der Gruppe `tss`, normale Nutzer kommen ohne Einrichtung nicht heran | 9.3, 9.5, spec 07 §2.4 |
| Sperren | Sperre nach Leerlauf (Standard 5 Minuten ohne Aufruf eines Bindings), bei Bildschirmsperre (logind `Lock`, `LockedHint`) und vor dem Ruhezustand (logind `PrepareForSleep`) über D-Bus; beim Sperren verwirft die App Plattform-Secret, KEK, Geräteschlüssel, `K_state` und alle entschlüsselten Einträge. Entsperren braucht derzeit den Server (das Konto-Log liegt nicht lokal, OI-74) | Bildschirmsperre und Ruhezustand sind die Momente, in denen jemand anderes an den Rechner kommt; D-Bus ist ohnehin da | 9.3, spec 07 KS-5 |
| Zwischenablage | Go schreibt die Zwischenablage (Wails-Runtime) und leert sie nach 30 s, aber nur, wenn noch der kopierte Wert darin steht; beim Sperren sofort | Konzept 12.3; fremde Inhalte des Nutzers werden nicht gelöscht | 12.3 |
| Webview | Nur eingebettetes UI-Bündel; CSP als Header (mit `frame-ancestors 'none'`) und als `<meta>`; Navigation weg von `wails://wails/` und neue Fenster per `decide-policy` gesperrt; IPC-Nachrichten der Webview erreichen die Wails-Runtime nur, wenn sie Aufrufe von `vaultapp.Bindings` (oder Log, Events, Start) sind; Drag-and-drop in die Webview aus; DevTools und Kontextmenü im Release aus (Build-Tag `production`) | Konzept 9.3 „Regeln für die Webview“ | 9.3 |
| Eigenes Gerät | Die App ist ein **eigenes Gerät** mit eigenem Datenverzeichnis (`$XDG_DATA_HOME/symbolon-desktop`), gekoppelt per Code mit einem vorhandenen Gerät (z. B. der CLI); Konto anlegen und Wiederherstellung bleiben vorerst in der CLI | Zwei Prozesse auf demselben Client-Zustand bräuchten Sperren; Kopplung ist der Standardweg (5.2) | 5.2, 9.4 |

## 2026-11-23 (AP 2.8 Gesundheit)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Stärkeschätzung | Eigener kleiner Schätzer (Minimum über Zerlegungen: Brute Force pro Zeichenklasse, Wiederholung, Folge, Tastaturreihe, Jahr, eigene Wortliste mit l33t), schwach unter 50 Bit; kein zxcvbn-Port | Prüfbar (rund 250 Zeilen, 100 % Bedingungen, Mutationstests), keine Abhängigkeit und keine fremden Wörterbücher; Wörterbuch-Passwörter fängt die Leak-Prüfung. Passphrasen aus häufigen Wörtern werden überschätzt (spec/10 HE-12) | 11 |
| Alter von Passwörtern | Neues optionales `pw_changed` im Login-Eintrag (Uhr des Schreibers, im Chiffrat), statt Zeitstempel am Server | Revisionen tragen keine Zeit; eine Server-Zeit wäre eine Behauptung des Servers und Metadaten. Einträge von vor AP 2.8 haben kein Alter | 11, spec 04 IT-14 |
| Leak-Prüfung | Nur `api.pwnedpasswords.com` (Allow-List im Dialer, keine Weiterleitung, kein Proxy, keine Cookies), `Add-Padding: true`, Antwort strikt geparst, Ergebnisse 7 Tage verschlüsselt unter K_state, Schalter pro Gerät; eine ungültige Antwort macht die Prüfung „unvollständig“, nie „sicher“ | Kleine Angriffsfläche, der Betreiber sieht nur Präfixe und IP | 1.1 |
| Seitenlisten (2FA, Passkeys) | Eingebettet und per SHA-256 festgenagelt; vorerst eine kleine handgeschriebene Beispielliste. Daten aus 2fa.directory und passkeys.directory erst nach Lizenzprüfung über einen Generator (OI-63) | Lizenz und Größe der Verzeichnisse sind noch nicht geprüft; keine Downloads zur Laufzeit | 11 |

## 2026-11-23 (AP 2.7 Freigabe-Links)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Link-Format | ID **und** Schlüssel im Fragment: `https://<instanz>/share/#base64url(modus ‖ id ‖ K_link)` | Die ID steht in keinem Zugriffsprotokoll und keinem Referer; wer Logs liest, kann keine Fehlversuche verbrauchen | 7.8 |
| Passwort | `K ‖ A = HKDF(K_link ‖ PBKDF2(Passwort, id), …)`; der Server speichert nur `H(A)` und gibt das Chiffrat nur gegen `A` heraus, sperrt nach 10 Fehlversuchen | Der Server allein kann nicht offline raten, wer nur den Link hat, nur online und begrenzt (M6 W1, W2); offline nur mit Link **und** Chiffrat (W3) | 7.8 |
| Empfängerseite | Vom API-Server unter `/share/`, nur wenn `SYMBOLON_SHARE_DIR` gesetzt ist; sonst kein HTML und kein Dienst | Ein Prozess weniger im Homelab; abschaltbar wie geplant; ein eigener Dienst auf eigener Subdomain bleibt per Reverse Proxy möglich | 7.8, 9.2 |
| Inhalt v1 | Titel und Felder (Eintrag, ausgewählte Felder, Text), Länge auf 256 Byte gepolstert; Dateien später (OI-50) | Kleine Angriffsfläche in der Seite | 7.8 |

## 2026-11-22 (Review von Entwurf 0)

Grundlage: [spec/review-draft0.md](../spec/review-draft0.md) und Befund F1 der formalen Modelle. Normativ ist `spec/`.

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Konto-Log | **Sigchain aus Autoritäten:** jedes Gerät, jeder PRF-Passkey und jeder Recovery-Code ist eine Autorität mit eigenem Schlüsselbündel. AK kommt per Signcryption zu jeder Autorität. Entfernen einer Autorität oder Nutzen eines Codes rotiert AK, Identität und persönlichen TK | Ein entferntes Gerät bekommt den neuen AK nicht und kann nichts mehr signieren; kein einzelner langlebiger Kontoschlüssel | 5.1–5.3 |
| Kopplung | Neues Gerät zeigt einen **Kopplungscode** (130 Bit), der auf dem alten Gerät eingetippt wird; MACs in beide Richtungen, kein Zahlenvergleich. Phase 1 per Tippen, später QR | Beide Richtungen sind gegen den Server authentisiert; funktioniert auch in der CLI | 5.2 |
| Frische Geräte | Ein Gerät, das per Passkey oder Recovery-Code dazukommt, ist **unbestätigt** und nur lesend, bis ein Gerät, das du in der Hand hast, seinen Log-Stand bestätigt. Kopf-Abgleich der eigenen Geräte in Phase 1 | Befund F1: Ein entferntes Gerät könnte zusammen mit dem Server einem frischen Gerät einen gefälschten Stand zeigen | 5.2, 10 |
| Signaturen | **Hybrid ab v1:** Ed25519 und ML-DSA-65, beide müssen gelten | Keine spätere Zwangsmigration; Größe ist für Familie und Team tragbar | 4.1, 6.2 |
| Algorithmen | Kontext-bindendes CAEAD (UtC mit HKDF über XChaCha20-Poly1305), HPKE mit X-Wing, strikte Ed25519-Prüfung, 32-Byte-Kids, Text nur in NFC | Review A1–A15 | 6.2 |
| RP-ID | Feste RP-ID **`symbolon.tools`** für alle Passkeys; die Domain liefert nur die zwei Zuordnungsdateien, kein HTML | Native Apps und Desktop können Passkeys unabhängig von der Domain des eigenen Servers nutzen | 9.2, 9.5 |
| CLI | Security-Key mit `hmac-secret` oder Kopplung; keine Übergabe an den Browser | Kleinere Angriffsfläche, geht ohne Desktop | 9.4 |
| Vertrauenspersonen | **Entfernt.** Wiederherstellung in v1 nur mit Recovery-Codes. Notfallzugriff in Phase 3 mit Shamir k-von-n (k ≥ 2), Wartezeit und Widerspruch | Eine einzelne Vertrauensperson ist Key Escrow | 5.3, 7.7 |
| Gruppen | Gruppen sind Listen im Org-Log ohne eigene Schlüssel; der Client expandiert sie zu direkten Freigaben | Weniger Protokoll, Kosten bei Familie und Team trivial | 7.5 |
| Freigaben | TK geht per Signcryption an jedes Mitglied, `tk_commit` im Tresor-Log; Rollen `read`, `write`, `admin`, keine Pfad-Rollen | Review C1, H4 | 7.2 |
| Einträge | IK pro Revision; Kopf mit flachem Hash statt Merkle-Baum; Revisionen und Köpfe verweisen auf die Log-Position | Review H1, LOW | 6, 10 |
| Funktionen verschoben | Quorum, CA, Richtlinien, Anfrage-Links, E-Mail-Bestätigung mit SMTP, Icon-Proxy, Break-Glass, befristete Freigaben, Zugriffsanfragen: Phase 3. Auto-Type: Phase 4 (SSH-Agent und Git-Signatur seit 2026-11-23 in Phase 2, siehe unten). Passkey-Anbieter in der Erweiterung: nach 1.0, nur Linux | Kleinere Angriffsfläche für die ersten Phasen; nichts gestrichen | 11 |
| Freigabe-Links | AES-256-GCM mit UtC und PBKDF2 (600 000 Runden) nur über WebCrypto; kein Argon2id auf der Seite | Kein Fremdcode auf der einzigen Webseite | 7.8 |
| SSH-Agent | **Phase 2** (AP 2.11, 2.12), eigener, nur lesender Agent statt Schlüssel im System-Agenten; Laden pro Schlüssel und Gerät, Bestätigung pro Nutzung, Weiterleitung gesperrt | Ohne Agent kein Umstieg von KeePassXC (G2); Schlüssel verlassen den Prozess nie, nur Signaturen (`docs/plan-ssh-agent.md`, S1–S15) | 1, 8.3 |
| Release-Vertrauen | Ab Phase 1 zusätzliche Signatur mit einem **Offline-Hardware-Schlüssel** (YubiKey); cosign bleibt. Ab Phase 2 Auto-Update mit TUF | Ein kompromittiertes CI allein kann keine Version ausliefern | 12.4 |
| Tests | **MC/DC durch Konstruktion** in den strengen Paketen (eine Bedingung pro Entscheidung, Analyzer `tools/singlecond`), 100 % Bedingungsabdeckung, Mutationstests, rapid, Wycheproof, CBOR-Differenztest | Messbare Teststärke ohne teure MC/DC-Werkzeuge | 12.3 |
| Reviews | Externes Spec-Review gehört zu G0, externes Core-Review zu G1 (empfohlen, Budget offen) | Fehler im Design früh finden | 12.3, 14 |

## 2026-11-22

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Name | **Symbolon**, CLI `symbolon`, Kurzform `sym` | Griechische Erkennungsmarke aus zwei Hälften, passt zum Kern (Identitäten prüfen, Fälschungen erkennen). Prüfung: [design/namenspruefung-symbolon.md](design/namenspruefung-symbolon.md). Zuvor gewählt und verworfen: **Arca**, weil „Arca Secrets“ (Arca Vision Labs) ein Passwort- und Secrets-Manager ist und `arenzana/arca` eine Go-CLI mit `arca inject` | – |
| Freigabe-Links nach außen | Links ohne Konto mit Ablauf, maximalen Abrufen, optionalem Passwort und optionaler E-Mail-Bestätigung; Empfängerseite als eigener, optionaler Dienst `symbolon-share` | Teilen mit Externen gehört zum Funktionsumfang; die einzige Webseite bleibt klein und abschaltbar | 7.8 |
| Anfrage-Links | Externe reichen ein Secret über einen Link ein; im Browser verschlüsselt an einen Schlüssel pro Anfrage, dessen Hash im Link steckt; Posteingang mit Übernahme per Klick. **Durch das Review in Phase 3 verschoben** | Ersetzt Passwörter per Mail oder Chat; Einreichende sind nicht authentisiert, das UI sagt das | 7.9 |
| Zielgruppe | Person, Familie und Team auf **einer** Instanz, mit mehreren Organisationen pro Konto | Ein Betrieb, ein Konto für alles; Trennung kryptografisch | 7.6 |
| Plattformen | macOS, Windows, Linux, iOS, Android | Alle eigenen Geräte | 9.5 |
| Web-Tresor | **keiner** | Beseitigt die Auslieferung von Code durch den Server (R10), kein WASM | 9.2 |
| Passkeys | Synchronisierte Passkeys dürfen entschlüsseln | Komfort für die Familie; Ausgleich durch Meldung neuer Passkeys und zweiten Zugangsweg | 5.1 |
| Oberfläche | React für Erweiterung und Desktop (Wails); Handys nativ mit SwiftUI und Kotlin | Ein Stack nach go-rls-template; native Autofill-Erweiterungen sind Pflicht | 9.2, 9.3 |
| Admin-UI | in der App, keine Weboberfläche; Server liefert kein HTML | Admin-Aktionen brauchen Signaturen aus der App | 9.2 |
| Prozess | go-rls-template als Basis, drei Säulen umgedreht (Anmeldung, Autorität, Datenform) | Bewährte Gates übernehmen, Vertrauensmodell anpassen | 12 |
| Repo | **ein öffentliches Monorepo auf GitHub** | Format und Clients ändern sich gemeinsam; Rulesets und gehostete macOS- und Windows-Runner; öffentlich schafft Vertrauen | 12.5 |
| Broker | Phase 4 | Erst wenn Kern und Clients laufen | 8.4 |
| Wiederherstellung | 8 Recovery-Codes mit je 130 Bit, einmal verwendbar (Rotation von AK); in der Familie zusätzlich die verwaltende Person. Keine PIN mit Rate-Limit-Dienst. **Teilweise abgelöst durch das Review:** keine verwaltende Person | Vertrautes Muster, ohne zusätzliche Angriffsfläche | 5.3 |
| Eigene CA | nur als Option | Sicherheitsnummern reichen für den Start | 7.6 |
| OIDC | nicht für Identität; Richtlinie „IdP erforderlich“ für Teams (AP 4.4, spec/24): nur Zugang, nie Schlüsselquelle; Server prüft Tokens gegen vom Betreiber eingetragene JWKS (kein Egress) | SSO bringt bei Passkeys wenig, ist aber ein weiterer Vertrauensanker | 5.4 |
| Admins und Gruppen | Admins verwalten Personen und Struktur; den Inhalt aller Gruppen nur mit sichtbarer, bewusster Einstellung | Verwalten heißt Schlüssel haben | 7.6 |
| Leitprinzip | kleine Angriffsfläche bei vollem Funktionsumfang | Funktionen im Client, optional, isoliert | 1.1 |
| Sprache der Spezifikation | Englisch (Konzept und Entscheidungen bleiben Deutsch) | Externe Krypto-Reviews | – |
| Konto löschen (AP 2.9) | sofort und endgültig, ohne Wartefrist; nur mit frischer Signatur einer Geräte- oder Passkey-Autorität und eingetipptem Handle; abgelehnt, solange das Konto einziger Admin eines geteilten Tresors oder einziger Owner einer Organisation mit Mitgliedern ist (vorher übergeben) | Eine Wartefrist bräuchte einen Schwebezustand, den der Server ohnehin nach Belieben hält, und schützt nur vor einem Versehen, das die Bestätigung schon abfängt; ohne Admin wären Tresor- und Org-Log für alle eingefroren | 11, spec 05 §15.1 |
| Datenexport (AP 2.9) | verschlüsselt mit einem zufälligen Export-Code (130 Bit, wie die Recovery-Codes), Klartext nur nach ausdrücklicher Bestätigung; kein selbst gewähltes Passwort | Ein Passwort bräuchte eine speicherharte Schlüsselableitung außerhalb der zugelassenen Primitive; der Code macht Offline-Raten aussichtslos | 11, spec 05 §15.2 |
| Audit pro Abruf (AP 2.9) | eigene, nur anhängende Tabelle mit Aufbewahrungsfrist des Betreibers (Standard 90 Tage), sichtbar für die Admins des Tresors; **nicht** verkettet (Abweichung von 8.5) | Der Server ist einziger Schreiber ohne externen Anker und könnte jede Kette neu berechnen; die Bereinigung nach Frist würde sie brechen. Admin eines Tresors zu sein steht im Tresor-Log und ist für alle sichtbar | 8.5, 7.6, spec 05 §15.3 |
| Auto-Type (AP 4.3) | nur Wayland über das XDG-RemoteDesktop-Portal (`NotifyKeyboardKeysym`, nur Tastatur, `persist_mode` 0); Auslöser nur der Knopf im Eintrag mit 3 s Countdown und minimiertem Fenster; Sequenzen nur auf dem Gerät, ohne Freitext; kein globales Tastenkürzel, kein X11, kein uinput, kein libei | Systemdialog als Zustimmung, keine dauerhafte Fähigkeit; X11 lässt jedes Programm mitlesen, uinput bräuchte Root oder eine udev-Regel für alle Programme, libei brächte ein weiteres Binärprotokoll; ein Kürzel bräuchte eine Eintragsauswahl und eine stehende Portal-Sitzung (OI-261) | spec/25 |

## Offen

- Domain `symbolon.tools` registrieren, DNSSEC und CAA einschalten (deine Aufgabe, vor AP 0.10)
- Budget für externe Reviews: Spec-Review an G0, Core-Review an G1 (deine Entscheidung; empfohlen)
- Mac-Runner bzw. Mac für den iOS-Teil des RP-ID-Spikes
- TMview-Suche für „Symbolon“ (EU, DE, US, Klassen 9 und 42) vor der öffentlichen Ankündigung
- Rückmeldung zu den UI-Mockups ([design/mockups.html](design/mockups.html))
