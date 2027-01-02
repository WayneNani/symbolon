# Android-App (`space.symbolon.android`)

Stand: AP 3.1 (mobile Schnittstelle des Kerns) und AP 3.4 (Android-App), erster Stand. Bei Widersprüchen gilt `spec/`
(vor allem spec/04 §1.2 und spec/07 §2.5). iOS und macOS folgen später (AP 3.2, 3.3) und nutzen dieselbe
gomobile-Schnittstelle.

Die App ist der Go-Kern als Android-Bibliothek (gomobile) mit nativen Bildschirmen in Kotlin/Jetpack Compose, einem
Autofill-Dienst und einem Credential-Manager-Anbieter für Passwörter und Passkeys. Wie die Desktop-App ist sie ein **eigenes
Gerät** des Kontos: per Kopplungscode mit einem vorhandenen verbunden, mit einem Wiederherstellungscode oder
Sicherheitsschlüssel angemeldet, oder das erste Gerät eines neuen Kontos.

## Aufbau

| Pfad | Inhalt |
|---|---|
| `core/autofill` | Strenges Paket: Abgleich von Eintrags-URLs mit dem Ziel einer Autofill-Anfrage (spec/04 AF-1…AF-7) |
| `internal/vaultapp` | Die Logik von Desktop- und Mobil-App (Gerätedatensatz, Kopplung, Entsperren, Sync, schmale Aufrufe); dazu `Autofill` (zweistufige Autofill-Schnittstelle) und `Config.Storage` |
| `mobile/` | gomobile-Schnittstelle (AP 3.1): dünne Schicht über `internal/vaultapp`, Ergebnisse als JSON, Golden-Tests in `mobile/testdata` |
| `android/gobind` | Eigenes Go-Modul, das `golang.org/x/mobile` festnagelt; hier läuft `gomobile bind` (so bleibt x/mobile aus dem `go.mod` des Hauptmoduls) |
| `android/app` | Die App: `core/` (Kotlin-Sicht auf den Kern, `GoBackend`), `platform/` (Keystore, BiometricPrompt, Zwischenablage, Browser), `autofill/`, `credentials/`, `push/` (Benachrichtigungen, spec/17), `ui/` (Compose, ViewModel) |
| `tools/android` | `Containerfile` der Build-Umgebung und `build.sh` mit den Schritten |

## Schnittstelle des Kerns (AP 3.1)

Ein Objekt `mobile.App` (Java/Kotlin: `space.symbolon.mobile.App`, erzeugt mit `Mobile.open(dir, keys, clipboard,
urls, listener, securityKeys)`), das die schmalen Methoden der Desktop-Bindings spiegelt und dieselbe Logik nutzt
(`internal/vaultapp`, kein zweiter Kern):

| Gruppe | Methoden |
|---|---|
| Einrichten | `setup()`, `startPairing(server, handle, deviceName)` → Code (130 Bit), `awaitPairing()`, `cancelPairing()`; neues Konto `startAccount(…)` → Wiederherstellungsblatt, `confirmAccount(code)`; `startRecovery(…)`, `finishRecovery(code)`; mit Sicherheitsschlüssel `startKeySignIn(…)`, `finishKeySignIn(pin)`; `cancelSetup()` |
| Konto und Geräte | `account()`, `renameDevice(id, name)`, `previewDeviceRemoval(id)`, `removeDevice(id)`, `newRecoveryCodes()`, `confirmRecoveryCodes(code)`, `discardRecoveryCodes()`, `addSecurityKey(pin, name, anyway)`, `cancelSecurityKey()`, `deleteAccount(handle)` |
| Bestätigen ohne anderes Gerät (spec/05 CF-5) | `accountHistory()` → alles, was das Konto je hatte, mit dem Stand, den `confirmByHistory(…)` bestätigt |
| Anfrage-Links (spec/18) | `requestLinks()`, `createRequestLink(draft, password)`, `revokeRequestLink(id)`, `requestInbox()`, `revealSubmissionValue(…)` (**ein** Wert), `acceptSubmission(…)`, `discardSubmission(…)` |
| Sperre | `lockState()`, `unlock()`, `lock()` |
| Fehlender Zustand, Bestätigung (spec/07 CS-23) | `startNewState()` nach dem Code `state-missing` und der Zustimmung des Nutzers; `startConfirmation()` → Code, `awaitConfirmation()`, `cancelConfirmation()` |
| Wartende Tresore (spec/05 SH-11) | `waitingVaults(after)` seitenweise mit Besitzer, Sicherheitsnummer und Rolle, `acceptVaultOwner(vaultId, name)`; `overview().waiting`/`moreWaiting` |
| Sync | `syncStatus()`, `syncNow()` |
| Einträge | `overview()`, `listItems(scope, vaultId, text, filter)`, `item(id)`, `revealField(itemId, fieldId)`, `copyField(…)`, `totpCode(itemId)`, `copyTotpCode(itemId)`, `openURL(itemId, i)`, `setFavorites(itemIds, favorite)` |
| Schreiben | `generatePassword()`; der Entwurf ist JSON (ein Feld mit `id` und `value: null` behält seinen verdeckten Wert, `totpSecret: null` den Schlüssel): `createItem(vaultId, draft)`, `updateItem(itemId, draft)`, `saveToPersonal(itemId, draft)` nach `write-lost`; nach `saved-unread` ist die Änderung gespeichert, der Editor schließt |
| Verschieben und kopieren (spec/04 §5.1) | `planTransfer(ids, move)` → je Ziel Leser, Folgen und Schritte; `transferItems(ids, vaultId, move, shown)` führt einen Schritt aus, `changed`: Etwas ist nicht mehr wie gezeigt, etwa ein neuer Leser; neu planen und fragen. IDs stehen durch Leerzeichen getrennt |
| Papierkorb, Verlauf | `planTrash(ids)`, `trashItems(ids)`, `restoreItem`, `purgeItem`, `listTrash()`, `history(itemId)`, `diff(itemId, from, to)` (ohne geheime Werte), `revealDiffValue(itemId, from, to, entryId, newer)` (**ein** Wert je Aufruf), `restoreVersion(itemId, rev)` |
| Einstellungen, Bericht | `settings()`, `setSettings(idleMinutes, clipboardSeconds)`, `securityReport()` (Zahlen, Befunde, Geräte, Recovery-Codes; ohne Leak-Prüfung) |
| Meldungen, Transparenz | `alerts()`, `resolveAlert(id, decision)`, `transparency()` (prüft den Baum), `setWitnesses(keys, threshold)`, `confirmGeneration(n)`, `overview().alerts`/`alarm` |
| Zugriffsanfragen, Freigabe (spec/15, spec/03 AN-4) | `alerts()` nennt die Anfrage mit Hash; `grantRequest(…, hash, role, until)`, `denyRequest(…)`, `endBreakGlass(vaultId, accountId)` → was schon lesbar war; `requestAccess(…)`, `ownAccessRequests()`; `vaultRelease(alertId)`, `releaseVault(alertId)`; `shareVault(…, until)` für Zugriff auf Zeit |
| Störungen (spec/03 FR-4 bis FR-8, spec/28 W-B) | `accountFork()`, `acceptAccountFork()`, `resolveAccountFork(code, signerIds)`; `logFork(alertId)`, `acceptLogFork(alertId)`, `resolveLogFork(alertId)`; `reupload()`. Eine Entscheidung gilt nur für das zuletzt Verglichene, sonst `changed`; `no-copy`: Dieses Gerät kann nicht vergleichen |
| Beschädigter Tresor (spec/04 HD-12) | `setQuestionListener(l)` → `questionChanged(open)`, `brokenChain()` → die offene Frage oder `null` (wartet nicht auf den Vorgang, der fragt), `answerBrokenChain(id, confirmed)`; Sperren schließt die Frage mit Nein |
| Autofill | `autofillCandidates(webOrigin, appId)` → nur Id, Titel, Benutzername; `autofillLogin(itemId, webOrigin, appId)` → Benutzername und Passwort des **einen** gewählten Eintrags, nach erneuter Prüfung des Ziels; `autofillSave(vaultId, webOrigin, appId, title, user, password)` (die URL des Logins bildet der Kern aus dem geprüften Ziel), `autofillUpdate(itemId, webOrigin, appId, password)` (nur für einen Login, der zum Ziel passt) |
| Benachrichtigungen | `pushConfig()`, `registerPush(endpoint, p256dh, auth)`, `unregisterPush()`, `pushReceived()` (ohne Argument: der normale Sync, zählt nicht als Aktivität für die Sperre) |
| Anhänge (OI-89) | `item().attachments`, `addAttachment(itemId, fd, name)`, `saveAttachment(itemId, attachmentId, fd)`, `removeAttachment(…)`: Go übernimmt den Dateideskriptor des Dokuments, das der Nutzer im System-Dialog gewählt oder angelegt hat, und schließt ihn; der Inhalt geht nie durch Kotlin |
| Passkey einer Webseite (spec/29) | `item().passkey` → Webseite und Konto, nie der Schlüssel; `removePasskey(itemId)` |
| Teilen per Link (OI-89) | `createShareLink(itemId, draft, password)` (das Passwort steht nicht im JSON; der Link geht in Go in die Zwischenablage), `shareLinks()`, `revokeShareLink(id)` |
| Gerät hinzufügen (OI-89) | `pairingQR(code)` (Paketfunktion), `receivePairing(code)`, `receivePairingQR(payload)` → Name, Schlüsselspeicher, Autoritäts-Id; `approvePairing(authorityId)`, `declinePairing()` (spec/05 PR-9, PR-10) |
| IdP-Anmeldung (OI-250) | `idPOrgs()`, `startIdPLogin(orgId, redirectUri)` → URL des IdP, `finishIdPLogin(callback)`, `cancelIdPLogin()` (spec/24 IP-8b) |
| KI-Agenten (OI-243) | `agentHints()` und die Paketfunktion `openAgentHint(table, slot)` für die Meldung der gesperrten App (spec/23 AG-30); `agentRequests()` → die offenen Anfragen, die dieses Gerät geprüft hat (spec/23 AG-9), mit den Feldern des Desktop-Dialogs (Id, Hash, Bestätigungscode, Agent mit Fingerabdruck, Secret, Feld, Ziel, Modus, Fenster, Regeln, Broker, SSH-Schlüssel, TOTP, Begründung, Zeitpunkt; zählt nicht als Aktivität), dazu in `refused` die, die der Eintrag des Agenten nicht erlaubt (AG-31, nur zum Anzeigen); `agentChoices(vaultID)`, `setAgentSecret`, `removeAgentSecret` und `setAgentExpiry` ändern die Rechte eines Agenten, nur auf dem gezeigten Stand (`changed` sonst); `decideAgent(id, hash, approve)` entscheidet nur die Anfrage mit genau diesem Hash (`changed`: eine andere Anfrage unter der Id, nichts entschieden). Wert, Zusage für den Broker oder TOTP-Code erzeugt der Kern; die App sieht keinen |

Regeln: Fehler verlassen Go nur als fester Code (`locked`, `not-found`, `unlock-failed`, `update`, …; die Meldung der
Java-Exception ist der Code). Strukturen und Listen kommen als ein JSON-Text, genau die Werte, die auch die Desktop-Oberfläche
bekommt (`internal/vaultapp`); `GoBackend` liest sie mit kotlinx.serialization in die Klassen von `core/Backend.kt`. Entwürfe
gehen als JSON hinein; ein unbekanntes Feld ist `invalid`. Die Liste der Methoden bleibt fest, einen Aufruf über den Namen gibt es
nicht. Geheime Werte stehen in keinem Ergebnis-JSON: Sie sind eigene Rückgaben (`revealField`, `autofillLogin`, `totpCode`,
Wiederherstellungsblatt, Code der Sicherung). Nur der Entwurf eines Eintrags trägt die Werte, die der Nutzer speichert. Keine
Methode gibt mehr als einen geheimen Wert heraus (Ausnahme: das Wiederherstellungsblatt, das der Nutzer aufschreibt); Listen und
Details enthalten keine verborgenen Werte, TOTP-Seeds und Passkey-Schlüssel nie. Die App implementiert fünf Schnittstellen für Go: `KeyStore`
(Plattform-Secret), `Clipboard`, `URLOpener`, `LockListener`, `SecurityKeys` (HID-Berichte eines Sicherheitsschlüssels am
USB-Anschluss; CTAP2 und PIN macht derselbe Go-Code wie auf dem Desktop, spec/05 §2.1).

Entsperren: `unlock()` kehrt zurück, sobald die Einträge aus der eigenen, geprüften Kopie zu sehen sind (spec/07 CS-24);
Anmeldung und Sync laufen danach, `syncStatus()` meldet so lange `syncing`. `LockListener.synced` sagt, wann sie fertig sind, oder
mit welchem Fehler sich die App wieder gesperrt hat. Bis dahin antworten nur Liste, Übersicht, Eintrag, Kopieren, Einmalcode
und Autofill; alles andere wartet.

Offline und Wartung: Die App nutzt dieselbe Logik wie die Desktop-App. Ist der Server beim Entsperren nicht
erreichbar (oder liefert er eine Gabelung des Konto-Logs), öffnet sie nur lesend die eigene, bereits geprüfte Kopie
(spec/07 CS-18, CS-19); `syncStatus()` meldet dann `localCopy`, jeder Sync (auch ein Ping) versucht den Server
wieder. Die Konto-Wartung (offene Rotation, Sperren beim Server, Teilen-Schritte, Org-Pins, späteres Verankern)
erledigt die App bei jedem Entsperren und Sync selbst; `maintenancePending` heißt nur noch, dass dieses Gerät eine
offene Rotation nicht abschließen kann (unbestätigt, gegabelt oder offline).

Golden-Test: `mobile/api_test.go` liest die exportierten Deklarationen aus dem Quelltext, vergleicht sie mit
`mobile/testdata/api.golden` und prüft, dass jede Signatur und jedes Feld nur Typen nutzt, die gobind übersetzt
(sonst ließe gobind sie stillschweigend weg). `mobile/json_test.go` schreibt zu jeder Methode ein Beispiel-JSON, einmal mit
allen Feldern und einmal leer, nach `mobile/testdata/samples.json`. Der Kotlin-Test `SamplesTest` liest jedes und prüft, dass es
jede Eigenschaft der Kotlin-Klassen enthält: Ein umbenanntes Feld fällt auf beiden Seiten auf. Änderung der Oberfläche:
`go test -run 'API|Samples' -update ./mobile` und die Dateien im selben Commit prüfen.

### Speicherbudget

Gemessen mit `go test -run TestAutofillMemory -v ./mobile` (Tresor mit 2000 Logins, Memserver im selben Prozess,
amd64; Budgets als Test-Grenzen):

| Größe | Gemessen | Budget |
|---|---|---|
| Go-Heap, den die entsperrte App hält (entschlüsselter Index, Engine, Client-Zustand, Aufzeichnung für die Offline-Kopie) | ≈ 17 MiB | 32 MiB |
| Nach dem Sperren | zurück auf den Stand vor dem Entsperren | – |
| Allokationen eines Entsperrens (Ansicht aus der Offline-Kopie, danach Sync ohne neue Einträge), Müll eingeschlossen | ≈ 185 MiB (ohne die Ansicht vorab ≈ 110 MiB, vor OI-85 ≈ 300 MiB) | 224 MiB |
| Heap-Fußabdruck nach dem Entsperren (`HeapSys − HeapReleased`, mit Memserver und zweitem Gerät) | ≈ 105 MiB (ohne die Ansicht vorab ≈ 90 MiB) | – |
| Eine Autofill-Suche (Abgleich aller URLs) | ≈ 313 KiB, ≈ 4000 Allokationen, < 1 ms | 1 MiB |

Zeit, bis die Einträge zu sehen sind (spec/07 CS-24, nur Rechenzeit auf einem PC mit 16 Threads, kurze Einträge, ohne den Dialog des
Keystores): 100 Einträge 20 ms, 500 Einträge 50 ms, 2000 Einträge 160 ms. Der Server kommt darin nicht vor, der Abgleich läuft danach. Auf
einem Handy ist es noch nicht gemessen.

Bewertung: Für Android ist das unkritisch. Der Autofill-Dienst läuft im Prozess der App (es gibt keine eigene
Speichergrenze wie bei der iOS-Erweiterung), und eine Suche kostet weniger als eine Millisekunde. Seit OI-85
(2026-12-21) läuft die Gesundheitsprüfung erst, wenn eine Ansicht sie braucht (Abzeichen, Übersicht,
Sicherheitsbericht), die Stärkeschätzung allokiert je Passwort statt je Teilstück, und ein Sync dekodiert jeden Eintrag
nur einmal. Der größte Posten ist
jetzt das Dekodieren aller Einträge (strenges CBOR mit Prüfung der kanonischen Form). Das Risiko „gomobile zu schwach für Autofill-Erweiterungen“ ist
damit für Android ausgeräumt, für iOS bleibt die Messung in der Erweiterung offen.

## Bauen

Alles läuft im Container aus `tools/android/Containerfile` (debian 13, OpenJDK 21 aus Debian, Go 1.27.5 mit SHA-256,
gomobile über `go install …@<version>` gegen die Prüfsummen-Datenbank, Android-Kommandozeilenwerkzeuge 23.0 mit
SHA-256, `sdkmanager` mit festen Paketversionen: `platforms;android-37.0`, `build-tools;37.0.0`,
`ndk;29.0.14206865`). Das Image enthält nur Werkzeuge; die Quellen werden eingehängt, die Caches von Gradle und Go
liegen in den benannten Volumes `symbolon-android-gradle` und `symbolon-android-go`, damit Downloads nur einmal
passieren.

```sh
make android-image                                   # einmal (oder nach Änderung des Containerfile)
make android-aar                                     # Kern → android/app/libs/symbolon-core.aar
make android-app                                     # Unit-Tests, Lint, Debug-, Release- und Test-APK
                                                     # (in der CI geteilt: android-check und android-apk)
make android-emulator-test                           # Instrumentation- und Smoke-Test (siehe „Emulator-Tests“)
# aus einer Distrobox: PODMAN="distrobox-host-exec podman" an jedes make anhängen
```

- `android-aar`: prüft, dass `android/gobind` dieselbe x/mobile-Version wie das Image nutzt und jedes einkompilierte
  Modul dieselbe Version wie im Hauptmodul hat, dann `gomobile bind -target=android/arm,android/arm64,android/amd64
  -androidapi 34 -javapkg space.symbolon -trimpath -ldflags "-s -w -buildid="`, danach `strip-nondeterminism`
  (Zeitstempel im Archiv). Ausgabe mit SHA-256.
- `android-app`: prüft `gradle-wrapper.jar` (SHA-256 des von Gradle veröffentlichten Jars) und die festgenagelte
  Prüfsumme der Gradle-Distribution, dann `./gradlew --daemon --max-workers=2 testDebugUnitTest lintDebug
  assembleDebug assembleRelease assembleDebugAndroidTest`.
- `android-verify`: schreibt `android/gradle/verification-metadata.xml` neu (SHA-256 jedes Artefakts), nach einer
  Änderung der Abhängigkeiten; den Diff prüfen. Läuft mit leerem Gradle-Cache (eigenes Volume, danach gelöscht),
  wie die CI: Ein gefüllter Cache lässt Metadaten aus (BOMs, `.module`-Dateien), die eine frische Auflösung lädt,
  und die CI scheitert dann an deren fehlenden Prüfsummen.

Nie eingecheckt werden `.aar`, `.apk`, `build/`, `.gradle/`, `local.properties` (`android/.gitignore`).

Größen (Stand AP 3.4): `.aar` 14 MiB (je ABI etwa 13 MiB `libgojni.so`), Release-APK unsigniert 40 MiB, Debug-APK
66 MiB. Ein kalter Lauf von `make android-app` (alle Downloads) dauert einige Minuten, ein warmer etwa eine Minute.

Reproduzierbarkeit: Der Go-Teil ist ohne Pfade, Build-Id und VCS-Stempel gebaut und das Archiv ohne Zeitstempel;
die APKs sind unsigniert. `make android-reproducible` baut `.aar` und Release-APK zweimal und vergleicht sie Byte für
Byte (nachts in der CI). Der Quellpfad `/src` gehört zur Bauumgebung: Go schreibt den Pfad des ersetzten Kernmoduls
in die Bibliothek; wer nachbaut (auch F-Droid), muss die Quellen dort einhängen.

### Eigene RP-ID

Die Android-App meldet sich selbst nicht mit einem Passkey an (sie entsperrt mit dem Keystore), und
das Paket enthält keine RP-ID. Gekoppelt in ein Konto mit eigener RP-ID übernimmt der Kern sie aus dem
Übergabepaket (spec/07 HO-5) wie jedes andere Gerät. Sobald die App selbst einen Passkey über den Credential Manager anfragt,
gilt (spec/02 §13):

- Der Credential Manager gibt eine Passkey-Anfrage für eine RP-ID nur frei, wenn
  `https://<RP-ID>/.well-known/assetlinks.json` das Paket **und** das SHA-256 seines Signaturzertifikats nennt. Die
  offiziellen Builds stehen nur in der Datei von `symbolon.space`.
- Für eine eigene RP-ID braucht es darum einen **eigenen Build**: eigener `applicationId` (z. B.
  `org.example.symbolon` in `android/app/build.gradle.kts`), signiert mit einem eigenen Schlüssel (die APKs aus
  `make android-app` sind unsigniert; `apksigner sign --ks …` mit einem eigenen Keystore). Den Fingerabdruck zeigt
  `apksigner verify --print-certs app-release.apk` (`SHA-256 digest`).
- `assetlinks.json` auf dem RP-ID-Host nennt Paket und Fingerabdruck ([betrieb.md](betrieb.md#eigene-rp-id)).
- Der Server braucht die Android-Origin des eigenen Builds:
  `SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS=android:apk-key-hash:<base64url ohne Auffüllung des SHA-256 des Zertifikats>`.
- Ein Build mit eigenem Paketnamen ist für Android eine andere App: Daten der offiziellen App gehen nicht über; das
  Gerät wird neu gekoppelt.
- Die Rückleitung der IdP-Anmeldung (spec/24 IP-8b) ist ein App-Link auf denselben Host: im eigenen Build
  `IdpRedirect.HOST` (`ui/IdpRedirect.kt`) und den Host im `intent-filter` von `MainActivity` auf den RP-ID-Host
  setzen (ein Unit-Test prüft, dass beide übereinstimmen); `assetlinks.json` braucht dafür die Relation
  `delegate_permission/common.handle_all_urls` (Beispiel in [betrieb.md](betrieb.md#eigene-rp-id)).

### Abhängigkeiten

Nur aus Googles Maven-Repository und Maven Central, jede mit SHA-256 in `gradle/verification-metadata.xml` (418
Komponenten mit Plugins, Lint und R8), Versionen mindestens zwei Wochen alt, Locking aller Konfigurationen
(`app/gradle.lockfile`, `settings-gradle.lockfile`).

| Abhängigkeit | Grund |
|---|---|
| Android Gradle Plugin 9.5.1, Kotlin (Compiler-Plugins für Compose und Serialisierung) 2.4.21 | Build; Kotlin ist in AGP 9 eingebaut |
| `androidx.activity:activity-compose` 1.13.0 | `ComponentActivity`, `setContent`, ViewModel-Anbindung |
| Compose BOM 2026.09.00: `ui`, `foundation`, `material3` | Bildschirme; Material 3 für zugängliche Standard-Bedienelemente |
| `androidx.credentials:credentials` 1.3.0 | Credential-Manager-Anbieter (`CredentialProviderService`, `PasswordCredentialEntry`, `PublicKeyCredentialEntry`, `PendingIntentHandler`); die Framework-Klassen allein bräuchten selbst gebaute Slices und Bundle-Schlüssel. Bewusst 1.3.0: ab 1.5 zieht die Bibliothek `androidx.biometric` und damit AppCompat, Fragment, DrawerLayout und eine zusätzliche Berechtigung `USE_FINGERPRINT` herein |
| `androidx.autofill:autofill` 1.3.0 | Inline-Vorschläge (spec/04 AF-9): `InlineSuggestionUi` baut den Slice im Format, das der Renderer des Systems liest (er nutzt dieselbe Bibliothek); `UiVersions` prüft die Vorgaben der Tastatur. Hängt nur an `androidx.core`; Compose zog die Bibliothek schon in 1.0.0 herein. Selbst gebaute Slices wären ein nachgebautes, ungeprüftes Format |
| `com.google.zxing:core` 3.5.3 | QR-Code der Kopplung (spec/05 PR-9): Zeichnen auf dem neuen Gerät, Lesen aus Kamerabildern auf dem vorhandenen. Reines Java ohne Abhängigkeiten, ohne Netz und ohne Android-Teile; die Kamera steuert die App selbst über Camera2 des Systems (CameraX brächte Lifecycle-, Concurrent- und Guava-Artefakte). Der Scanner des Systems ist keine Alternative: AOSP hat keinen, der Scanner der Google-Dienste braucht Play Services, und eine fremde Scanner-App sähe den Kopplungscode |
| `org.jetbrains.kotlinx:kotlinx-serialization-json` 1.13.0 | Liest und schreibt das JSON der Kern-Schnittstelle. Das Compiler-Plugin erzeugt den Code dafür beim Bauen, ohne Reflexion. Hängt nur an der Kotlin-Standardbibliothek. Es ersetzt das Kopieren jedes Felds von Hand in Go und Kotlin; `org.json` des Systems bräuchte dieses Kopieren weiter |
| Test: `junit` 4.13.2, `kotlinx-coroutines-test` | JVM-Unit-Tests der ViewModels und des Autofill-Abgleichs |
| Instrumentation-Test: Compose `ui-test-junit4` und `ui-test-junit4-accessibility` (aus dem BOM, bringt das Accessibility Test Framework 4.1.1 mit), `androidx.test:runner` 1.7.0, `androidx.test.ext:junit` 1.3.0, `espresso-core` 3.7.0 (Compose bringt 3.5.0 mit, das auf Android 17 an `InputManager.getInstance` scheitert); `ui-test-manifest` nur im Debug-APK | Compose-Tests auf dem Emulator mit den Barrierefreiheitsprüfungen (Gate G3). Nur im Test-APK; das ATF zieht dort AppCompat 1.1, Material 1.2 und Guava herein, die App bleibt ohne |

Nicht verwendet: AppCompat, Fragment, `androidx.biometric` (die App nutzt `android.hardware.biometrics.BiometricPrompt`
des Systems, mit Gerätesperre und CryptoObject), WebView, Firebase, Play Services, Analytics, Crash-Reporter,
Netzwerkbibliotheken (das Netz macht der Go-Kern), Bild-Lader.

## Sicherheitsmodell

- **Geräte-KEK** (spec/07 §2.5, KA-1…KA-5): ein HMAC-SHA-256-Schlüssel im Android Keystore (StrongBox, wenn das
  Gerät eines hat, sonst TEE), der für **jede** Verwendung eine Authentisierung braucht
  (`setUserAuthenticationParameters(0, BIOMETRIC_STRONG | DEVICE_CREDENTIAL)`) und nur bei entsperrtem Gerät geht.
  `platform_secret = HMAC(Schlüssel, "symbolon/android/platform-secret/v1" ‖ Store-Id)`, berechnet nach einem
  `BiometricPrompt` mit dem `Mac` als CryptoObject. Daraus leitet der Kern `KEK_dev` ab wie überall. Das Gerät
  registriert `storage = "hardware"`, wenn der Schlüssel in sicherer Hardware liegt (`KeyInfo`).
- **Sperren**: nach 5 Minuten ohne Aufruf (im Kern), beim Ausschalten des Bildschirms, auf Wunsch. Der Kern verwirft
  Schlüssel und entschlüsselte Einträge, die App alle angezeigten Werte (ViewModel), die Zwischenablage wird geleert.
- **Bildschirm**: `FLAG_SECURE` auf allen Fenstern (Hauptfenster, Autofill- und Credential-Aktivitäten): keine
  Screenshots, keine Aufnahme, leeres Vorschaubild in den letzten Apps (zusätzlich
  `setRecentsScreenshotEnabled(false)`).
- **Zwischenablage**: als sensibel markiert (`android.content.extra.IS_SENSITIVE`, keine Vorschau), nach
  30 s und beim Sperren geleert, solange noch der kopierte Wert darin steht. Seit Android 10 darf eine App im
  Hintergrund die Zwischenablage nicht lesen; dann leert die App ihren eigenen Wert ohne Prüfung (etwas inzwischen
  anders Kopiertes kann dabei verloren gehen, wenn der Zeitstempel nicht lesbar ist).
- **Keine Sicherung**: `allowBackup="false"` und `dataExtractionRules` schließen alles von
  Cloud-Sicherung und Geräteübertragung aus; das Datenverzeichnis liegt in `noBackupFilesDir`. Der Gerätedatensatz
  ist ohnehin an den Keystore-Schlüssel dieses Geräts gebunden.
- **Netz**: Der Kern verbindet sich mit Go's eigenem TLS (nur TLS, `core/client`), das nur das System-CA-Verzeichnis
  liest (keine vom Nutzer installierten CAs). Für den Java-Stack, den die App nicht nutzt, verbietet die
  `network_security_config` Klartext und Nutzer-CAs.
- **Berechtigungen**: `INTERNET`, `USE_BIOMETRIC` (ohne sie kann die App `BiometricPrompt` nicht zeigen),
  `POST_NOTIFICATIONS` (erst wenn der Nutzer Benachrichtigungen einschaltet, siehe unten), `ACCESS_NETWORK_STATE`
  (ohne Rückfrage erteilt; der Job eines Pings wartet auf ein Netz, spec/17 NT-14, und Android lehnt
  einen solchen Job sonst mit einer Ausnahme ab) und `CAMERA` (erst wenn der Nutzer den QR-Code eines neuen Geräts
  scannt; ohne sie tippt er den Code), sonst keine. Anhänge laufen über den Dokumenten-Dialog des Systems, ohne
  Speicher-Berechtigung. Keine WebView, keine exportierten Komponenten außer der
  Start-Aktivität (sie nimmt auch die Rückleitung der IdP-Anmeldung an, siehe unten), den beiden Diensten, die nur
  das System binden kann (`BIND_AUTOFILL_SERVICE`, `BIND_CREDENTIAL_PROVIDER_SERVICE`), und dem UnifiedPush-Empfänger.
- **Sicherheitsschlüssel** (spec/05 SK-2, SK-4, SK-7): am USB-Anschluss, nach der Nachfrage des Systems für dieses Gerät;
  das braucht keine Berechtigung im Manifest. Der Schlüssel meldet ein neues Handy an und wird ein Passkey des Kontos.
  Entsperren tut das Handy weiter mit dem Keystore: Ein zweiter Weg hinein würde es nur schwächen (spec/07 KS-14d). NFC
  fehlt noch (OI-231).
- **Komponenten**: Das zusammengeführte Manifest enthält außer der Start-Aktivität und den beiden Diensten nichts
  Exportiertes; der Empfänger von `androidx.profileinstaller` (für adb) und die Berechtigung
  `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` von `androidx.core` werden entfernt (`tools:node="remove"`).
- **R8** im Release (Minify und Ressourcen-Schrumpfen); die gomobile-Klassen sind ausgenommen, weil Go sie über JNI
  aufruft. Nur die ABIs, für die der Kern gebaut ist (`arm64-v8a`, `armeabi-v7a`, `x86_64`); kein VCS-Stempel im APK.
- **Lint**: jede Warnung ist ein Fehler; die Sicherheitsprüfungen (Backup, Klartext, Nutzer-CAs, PendingIntent,
  exportierte Komponenten, unsichere TLS-Prüfung, JavaScript, …) sind in `android/app/lint.xml` als `fatal`
  gesetzt. Kotlin-Warnungen sind ebenfalls Fehler.

## Autofill

Zwei Wege, beide mit derselben zweistufigen Schnittstelle des Kerns (spec/04 §1.2):

**Autofill-Dienst** (`SymbolonAutofillService`):

1. Das System schickt die Struktur des Bildschirms. `FieldClassifier` sucht das Passwortfeld (Autofill-Hinweise,
   HTML-`autocomplete`/`type`, Eingabetyp, dann Id/Hinweistext) und das Benutzerfeld davor. Gehören die Felder zu
   verschiedenen Web-Domains (fremder Login-Frame), wird nichts gefüllt.
2. `TargetResolver` bestimmt das Ziel (AF-2): Nur bei einem Browser aus `BrowserAllowlist` gilt die gemeldete
   Web-Domain samt Schema (`https://host[:port]`), und nur, wenn sein Signaturzertifikat dort festgenagelt ist
   (SHA-256, gelesen über `PackageManager` mit `GET_SIGNING_CERTIFICATES`; bei einem Signierer genügt ein festgenageltes
   Zertifikat in der Rotationshistorie, bei mehreren müssen alle festgenagelt sein). Eine App mit dem Paketnamen eines
   gelisteten Browsers, aber anderer Signatur (nachinstallierte Attrappe), bekommt gar nichts (OI-88). Fehlt das
   Schema, wird nichts gefüllt. Jede andere App bekommt ihr Paket als Ziel (`androidapp://<paket>`), auch wenn sie eine
   Web-Domain meldet: Eine App kann für ihre eigenen Views jede Domain behaupten. Die App füllt nie in sich selbst.

   Die Liste ist eine Teilmenge der Liste privilegierter Apps, die Google für den Credential Manager veröffentlicht
   (`https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json`, verlinkt in der Android-Dokumentation zu
   Credential-Anbietern): nur die bisher gelisteten Browser und nur ihre `release`-Signaturen; Quelle und Abrufdatum
   stehen in `BrowserAllowlist.kt`. `org.mozilla.fennec_fdroid` steht nicht in Googles Liste und fiel heraus. Damit die
   App die Signaturen lesen darf, nennt das Manifest jeden Browser unter `<queries>` (ein Unit-Test prüft, dass beide
   Listen gleich sind). Aktualisieren: Datei abrufen, die `release`-Digests dieser Pakete vergleichen, Abrufdatum
   anpassen; einen Browser nur aufnehmen, wenn er in Googles Liste steht.
3. Der Kern vergleicht exakt (AF-3, AF-4): gleicher Host, gleicher Port, `https`-Seiten bekommen `https`- und
   `http`-Einträge, `http`-Seiten nur `http`-Einträge; keine Subdomains, keine Zuordnung zwischen Paketnamen und
   Domains. Für Apps trägt man im Eintrag eine URL `androidapp://<paketname>` ein.
4. Die Antwort enthält je passendem Login nur Titel und Benutzernamen; jeder Datensatz liegt hinter
   `AutofillAuthActivity`. Erst wenn der Nutzer einen wählt, holt sie Benutzername und Passwort dieses einen Eintrags
   (`autofillLogin`, der Kern prüft das Ziel erneut). Ist die App gesperrt, gibt es nur den Eintrag „Symbolon
   entsperren“ (Keystore-Abfrage, danach die Liste).
   **Inline-Vorschläge** (AF-9): Fragt die Tastatur nach Inline-Vorschlägen, bekommt jeder Datensatz
   zusätzlich eine Inline-Darstellung mit genau dem Text der Liste (gesperrt nur „Symbolon entsperren“, entsperrt Titel
   und Benutzername) hinter derselben Auswahl. `FillPlan` entscheidet: Eintrag i nimmt die i-te Darstellungsvorgabe der
   Tastatur, jeder weitere die letzte; gibt es mehr Treffer, als die Tastatur zeigt, oder unterstützt eine nötige
   Vorgabe die Inline-Oberfläche (`androidx.autofill`, Version 1) nicht, bleibt alles in der Liste. Teilweise inline
   geht nicht: Sobald ein Eintrag inline steht, zeigt Android keine Liste mehr, die übrigen Treffer wären
   unerreichbar. Die Darstellung trägt keine Slice-Hinweise (das Einzige, was die Tastatur davon lesen kann); den Text
   zeichnet der Renderer des Systems. Langes Drücken öffnet die App (Pflichtangabe der Inline-Oberfläche). Die
   Vorgaben der Tastatur reisen im Intent von `AutofillAuthActivity` mit, damit auch die Liste nach dem Entsperren
   inline erscheint.
5. **Speichern** (OI-89): Jede Antwort trägt ein `SaveInfo` für das Passwortfeld (das Benutzerfeld optional,
   `FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE`), auch ohne passenden Eintrag und bei gesperrter App. Meldet sich der Nutzer
   mit Werten an, die kein Datensatz gefüllt hat, fragt Android „In Symbolon speichern?“. `onSaveRequest` bestimmt
   das Ziel aus der Struktur der Anfrage neu (wie beim Füllen, AF-2), liest Benutzername und Passwort und legt sie
   mit einem zufälligen Token in `PendingSaves` ab (nur im Speicher der App, höchstens 10 Minuten, nur einmal
   abholbar); der `PendingIntent` von `SaveActivity` trägt nur das Token. `SaveActivity` (nicht exportiert,
   `FLAG_SECURE`) entsperrt bei Bedarf und bietet an: das Passwort eines Logins mit demselben Ziel und demselben
   Benutzernamen ersetzen (`autofillUpdate`, der Kern prüft das Ziel erneut) oder einen neuen Login anlegen
   (`autofillSave`, Titel und Tresor wählbar). Erst diese Bestätigung schreibt; Abbrechen verwirft die Werte.

**Credential Manager** (`SymbolonCredentialService`), Passwörter und Passkeys von Webseiten: Ziel ist das Paket der
aufrufenden App (`CallingAppInfo.packageName`); für einen Browser aus `BrowserAllowlist` mit festgenageltem Zertifikat
die Herkunft aus `CallingAppInfo.getOrigin` mit derselben Liste (im JSON-Format von Google). Eine Attrappe mit dem
Paketnamen eines Browsers bekommt nichts; `CredentialActivity` leitet das Ziel aus der Anfrage neu ab und bricht ab,
wenn es nicht das des Eintrags ist.

**Passkeys** (spec/29; Logik in `internal/vaultapp/passkey.go`, `mobile/passkey.go`) gibt es nur für diese Browser.
`passkeyRequest` (`credentials/PasskeyFlow.kt`) macht aus einer Anfrage nur dann eine für den Kern, wenn das Ziel eine
Webseite ist und der Browser den Hash seiner Client-Daten mitschickt (PA-8): Über diesen Hash geht die Signatur, niemand
nach uns prüft ihn noch. Alle anderen bekommen nichts, auch nicht „Symbolon entsperren“. Ob die Webseite die RP-ID
benutzen darf, prüft der Browser; gehört sie zu einer anderen Domain, sagt die App das. Passkeys in Apps: OI-347.

- **Anmelden:** je Passkey ein Eintrag mit Konto, Titel und Tresor in der Auswahl des Systems, keiner vorausgewählt. Nach der
  Auswahl fragt `CredentialActivity` mit dem Systemdialog „Bei … anmelden“. Kann der Passkey von anderen stammen (PA-11)
  oder gehört er zu einer anderen Domain, kommt davor eine Seite der App (`SignInScreen`) mit Konto, Tresor und Hinweis;
  „Anmelden“ geht dort erst nach einer Sekunde. Im Systemdialog allein darf nichts Wichtiges stehen: Mit der Geräte-PIN
  zeigt Android 17 nur den Titel. Das Entsperren davor zählt nicht als Antwort (PA-5): Eine gesperrte App fragt zweimal.
- **Speichern:** `PasskeyActivity` (nicht exportiert, `FLAG_SECURE`) zeigt RP-ID, Konto und die Ziele: Logins der Seite ohne
  Passkey oder ein neuer Eintrag in einem Tresor. Der Browser bekommt die Antwort erst, wenn der Server den Eintrag hat (PA-9);
  „Erneut versuchen“ sucht zuerst den ersten Versuch. Kennt die Seite den Passkey schon, erfährt sie es erst nach
  „Verstanden“ (PA-10). Dass der Browser inzwischen aufgegeben hat, erfährt die App nicht (ein Signal dafür ist nicht
  dokumentiert); dann bleibt ein Passkey im Eintrag, den man dort entfernt.

## Bildschirme

Über der Tresorliste steht der Stand des Abgleichs wie in der Desktop-App: Zeitpunkt oder Fehler als Text, lokale
Kopie, unbestätigtes Gerät, wie viele Tresore sich nicht synchronisieren ließen (`failedVaults`) und ob eine offene
Rotation ein Gerät braucht, das schreiben darf (`maintenancePending`). Zeiten zeigt die App überall in der Zeitzone des
Geräts („23.11.2026 10:00“). Fehlercodes des Kerns haben einen Text; einen Code, den die App nicht kennt, nennt sie in
einer allgemeinen Meldung.

Unten stehen vier Reiter mit der Zahl dessen, was wartet: „Tresor“ (die Liste, „Neu“, Favoriten, Tresore und Tags als Leiste, „Neuer
Tresor“), „Teilen“ (Kontakte, Familie & Organisation, Links und Anfragen, Wartende Tresore), „Sicherheit“ (Meldungen,
Sicherheitsbericht, KI-Agenten, Anfragen von Agenten, Notfallzugang, Transparenzprotokoll) und „Konto“ (Geräte und Konto,
Papierkorb, Anmeldung bei Organisationen, Einstellungen). „Sperren“ steht auf jeder Ansicht, unterhalb der Reiter auch
„Zurück“; die Zurück-Geste geht eine Ebene hoch. Der Eintrag hat den Stern für die Favoriten, die auf allen Geräten gleich sind
(spec/04 IT-17; ohne Server oder auf einem unbestätigten Gerät grau), „Bearbeiten“ (nur in schreibbaren Tresoren und für die
Typen der Desktop-App außer Dateien) und unter „Weitere Aktionen“ den Verlauf, „Per Link teilen“, „Verschieben oder kopieren“ und
„In den Papierkorb“.

Aussehen: die Farben der Desktop-App (`ui/Theme.kt`, hell und dunkel nach der Einstellung des Handys), eigene Symbole
(`ui/Icons.kt`, keine Symbolbibliothek) und gemeinsame Bausteine (`ui/Parts.kt`). Knöpfe, die nur ein Symbol sind oder sich
auf einer Ansicht wiederholen, nennen in der Beschreibung, was sie tun und worauf sie wirken („„Mail“ endgültig löschen“).
Was dauert, ist zu sehen: ein Ring um das Logo beim Entsperren und beim Anlegen des Kontos, Platzhalter, bis die Liste
geladen ist, sonst eine Linie oben. Meldungen stehen unten mit Symbol und Farbe (`Notice`): Erfolg und Hinweis gehen nach
einigen Sekunden von selbst, länger, wenn das Handy es so vorgibt; ein Fehler bleibt, bis er geschlossen wird, und auf dem
Sperrbildschirm bleibt jede Meldung stehen.

- **Editor**: Typ und Tresor (bei neuen Einträgen), Titel, Webseiten (eine pro Zeile), die Felder des Typs (wie
  `ui/src/backend/schema.ts`), Feld hinzufügen und entfernen, „Generieren“ für Passwörter (20 Zeichen aus dem Kern),
  TOTP-Schlüssel, Anmeldewege eines Logins (spec/04 IT-16), Notizen, Tags; vorhandene Orte und Tags stehen zur Auswahl. Verdeckte Werte lädt der Editor nie: ein leeres Feld eines vorhandenen Eintrags
  geht als `keepField` an den Kern, der den gespeicherten Wert behält. Hat ein anderes Gerät den Eintrag inzwischen
  geändert, lehnt der Kern ab („inzwischen geändert“). Was der Nutzer nicht geändert hat (Titel, Webseiten, Tags),
  geht genau so zurück, wie es gespeichert ist. Tags trennt ein Komma; ein gespeicherter Tag, der selbst eines enthält,
  bleibt ein Tag, solange sein Text im Feld noch als Ganzes steht.
- **Verlauf**: Versionen mit Art der Änderung und Autor; „Vergleichen“ zeigt die Änderungen zur aktuellen Version,
  geheime nur als „geändert (geheim)“ mit „Anzeigen“ (zwei Aufrufe, je ein Wert; TOTP und Passkey nie);
  „Wiederherstellen“ nach Rückfrage.
- **Mehrere Einträge**: Langes Drücken oder „Auswählen“ unter „Weitere Aktionen“ der Liste beginnt die Auswahl, das Kreuz oder
  „Zurück“ beendet sie. Verschieben, Kopieren, Löschen und Favoriten gehen wie in der [Desktop-App](desktop.md), mit denselben Texten.
  Wer danach mitliest, steht direkt über dem Knopf und scrollt nicht weg. Solange es läuft, bleibt der Bildschirm an, weil mit ihm
  die App sperrt; „Zurück“ hält nach dem laufenden Schritt an. Eine Anfrage eines Agenten unterbricht die Auswahl nicht.
- **Papierkorb**: Wiederherstellen, endgültig löschen nach Rückfrage; Einträge in nur lesbaren Tresoren ohne Knöpfe. Was 30 Tage dort
  liegt, löscht der Abgleich endgültig (spec/04 TR-3), in Tresoren, in die man schreiben darf; Agenten löscht man nur von Hand, wiederherstellen lassen sie sich nicht.
- **Sicherheit**: der Bericht von spec/10 ohne Leak-Prüfung (die Android-App hat keinen Client dafür); ein Befund
  öffnet den Eintrag. Darunter steht, wo die Anmeldewege liegen und welche Logins an einem Ort hängen. Einen Security Key liest nur die
  Desktop-App aus.
- **Einstellungen**: Sperre nach Leerlauf (1–60 min) und Zwischenablage (10–120 s), unter K_state versiegelt wie in
  der Desktop-App; wirken sofort. Die Sperre beim Ausschalten des Bildschirms bleibt.
- **Meldungen** (OI-203, wie die Desktop-App): Zustände (Transparenz-Alarm, Konflikte, Zeugen ohne Gegenzeichnung,
  unbezeugter eigener Eintrag, nicht gesehene Geräte, fehlgeschlagene Nacharbeiten) haben keinen
  Knopf und verschwinden erst mit ihrer Ursache; Ereignisse (Änderungen am Konto, Freigaben und abgelaufene Zugriffe
  dieses Geräts) haben „Zur Kenntnis genommen“. Das ViewModel schickt `acknowledge` nur für Meldungen mit dieser
  Entscheidung. Unbekannte Anmeldungen beim Server (05 RV-8) haben „Anmeldung beenden …“, Notfallanfragen gegen das
  eigene Konto (12 EA-22, ein Alarm) „Widersprechen …“, beide mit Rückfrage ([desktop.md](desktop.md) „Meldungen“).
  Ein beschädigter Tresor hat „Schlüssel erneuern …“, wenn er noch einen neuen Schlüssel braucht. Die Rückfrage dazu stellt
  der Kern, während der Vorgang läuft; der Dialog liegt über jedem Bildschirm ([desktop.md](desktop.md) „Beschädigte und
  angehaltene Tresore“). Beim Entsperren fragt er hier nie: Ein Konto wiederherstellen kann die Android-App nicht.
  Aus einem angehaltenen Tresor kommen weder Autofill noch Passkeys, Agenten-Anfragen oder Teilen-Links (`vault-stopped`).
  Zugriffsanfragen (spec/15) haben „Ablehnen …“ und „Zulassen …“ (Recht und Ende änderbar), Notfallanfragen im Team
  „Widersprechen …“ und „Sofort zulassen …“; passt zu einer keine Einrichtung, geht nur „Ablehnen …“. Zugelassen wird nur
  die Anfrage mit dem gezeigten Hash. Ein Tresor, der auf eine Freigabe wartet (spec/03 AN-4), hat „Freigeben …“: Die
  Ansicht zeigt zuerst, was angenommen wird, und die App vergleicht es vor der Freigabe noch einmal. Nach jeder Antwort,
  auch einer gescheiterten, lädt die App die Meldungen neu.
  Zeigt der Server etwas anderes, als das Handy kennt, hat die Meldung „Vergleichen …“ oder „Fehlendes hochladen …“, wie in
  der Desktop-App ([desktop.md](desktop.md) „Störungen“). Entschieden wird nur auf der Seite mit dem Vergleich. Bis
  dahin bleibt ein betroffener Tresor lesbar, aber nicht beschreibbar. Die App vergleicht immer nur einmal zugleich, damit
  der Kern zuletzt das verglichen hat, was auf dem Bildschirm steht. Der Wiederherstellungscode bleibt im Eingabefeld
  und geht nur an den Kern; verlässt man die App, ist das Feld leer.
- **Wartende Tresore** (spec/05 SH-11): Tresore von Konten, die kein Kontakt sind, fehlen überall, auch im Autofill, und
  stehen nur hier, mit Konto und Sicherheitsnummer. „Annehmen …“ zeigt die Nummer groß und fragt nach einem Namen.
- **Fehlender Zustand** (spec/07 CS-23): Der Sperrbildschirm bietet „Neu beginnen …“ mit Rückfrage an. Danach ist das
  Gerät unbestätigt; „Gerät bestätigen“ zeigt den Code, den man auf einem bestätigten Gerät eintippt.
- **Alarm-Band**: Solange `overview().alarm` gilt, steht über jeder entsperrten Ansicht „Sicherheitsalarm …“ mit
  „Meldungen öffnen“ (Live-Region, TalkBack liest es sofort). Die Übersicht wird beim Entsperren, bei jedem Sync und
  nach jeder Änderung neu geladen.
- **Alarm bestätigen** (spec/20 TL-7): „Prüfen und bestätigen …“ lädt zuerst den Befund (`transparency()`, ein
  Scan) und zeigt Art, Baumgrößen, betroffenes Konto, Konflikte und das Urteil über das eigene Log. „Alarm
  bestätigen“ bleibt aus, bis der Befund da ist und „Ich kenne die Ursache und habe sie geprüft.“ angehakt ist; das
  ViewModel prüft beides noch einmal. Findet die neue Prüfung wieder einen Widerspruch (`integrity`), bleibt der
  Alarm, die Ansicht sagt es und das Häkchen ist wieder leer.
- **Transparenzprotokoll**: Baumgröße, bezeugte Größe, Zeugen mit letzter Gegenzeichnung, Alarm, Konflikte, Urteil,
  letzter Fehler; „Zeugen festlegen“ (Prüfschlüssel, einer pro Zeile, und die Zahl nötiger Gegenzeichnungen; leer und
  0 schaltet ab); eine andere Generation des Baums bestätigen (spec/20 CL-1). Mit der lokalen Kopie zeigt es die gespeicherte Sicht und lässt nichts ändern.

- **Anhänge** (OI-89): Der Eintrag listet seine Anhänge mit Name, Typ und Größe. „Speichern“ öffnet den „Speichern
  unter“-Dialog des Systems; Go lädt und prüft alle Chunks erst in eine temporäre Datei im Datenverzeichnis der App
  (spec/04 AT-10) und kopiert dann in das Dokument; scheitert das, löscht die App das angelegte Dokument.
  „Anhang hinzufügen“ (in schreibbaren Tresoren, nicht bei Einmalcodes) öffnet den Dokumenten-Dialog; Grenzen wie in
  der Desktop-App (höchstens 256 MiB, eine reguläre Datei, Medientyp aus der Endung). Ein Dokument, das ein Anbieter
  nur als Strom liefert (manche Cloud-Anbieter), wird abgelehnt. „Entfernen“ nach Rückfrage; ältere Versionen
  behalten den Anhang.
- **Per Link teilen** (spec/08, wie in der Desktop-App): Felder, Webseiten und Notizen wählen (anfangs alle Felder
  und die Webseiten), Gültigkeit (1 Stunde bis 30 Tage, anfangs 7 Tage), Aufrufe (1–10), optional ein Passwort und die
  E-Mail-Adresse des Empfängers (er braucht dann einen Code aus seinem Postfach, spec/18 §10; die App sagt vorher und
  nachher, dass der Link nicht an diese Adresse darf); ein privater SSH-Schlüssel nur nach eigenem Häkchen. Der Link mit seinem Schlüssel geht in Go in die Zwischenablage
  (als sensibel markiert, nach der eingestellten Zeit geleert) und nie in die App. „Teilen“ → „Links und Anfragen“ zeigt
  Zustand, Aufrufe, Ablauf und verschickte Codes und widerruft nach Rückfrage.
- **Gerät hinzufügen** (spec/05 PR-9, PR-10): Code eintippen oder „QR-Code scannen“ (fragt erst dann nach der
  Kamera). Der Scanner nutzt Camera2 und ZXing in der App, nie eine fremde Scanner-App; weitergereicht wird nur ein
  gelesener Text mit dem Präfix `SYMBOLON:PAIR:` und der richtigen Länge, den der Kern genau prüft. Danach zeigt die
  App „Gerät „Name“ hinzufügen?“ mit dem Schlüsselspeicher; „Hinzufügen“ schreibt genau dieses Gerät ins Konto-Log,
  „Ablehnen“, Zurück und Sperren verwerfen die Anfrage. Ein Code gilt auf diesem Gerät nur einmal. Umgekehrt zeigt
  die App beim eigenen Koppeln den Code zusätzlich als QR-Code (`FLAG_SECURE`).
- **Anmeldung bei Organisationen** (spec/24 IP-8b, OI-250): Organisationen, deren Richtlinie eine IdP-Anmeldung
  verlangt, mit IdP und Gültigkeit. „Anmelden“ öffnet den IdP in einem Custom Tab des Browsers (ohne
  `androidx.browser`, nur die Extras des Protokolls), nie in der App. Der IdP leitet auf
  `https://symbolon.space/idp-callback` zurück; Android gibt diesen verifizierten App-Link an `MainActivity`, die ihn
  unverändert an den Kern reicht. Der Kern prüft Ziel, `state`, Fehler und Code (eine fremde App kann denselben
  Intent schicken), tauscht den Code mit dem PKCE-Verifier, prüft das ID-Token, legt es vor und merkt sich die
  Anmeldung; danach öffnen sich die Tresore. Jede Abweichung lässt sie gesperrt. Voraussetzungen: Der IdP-Client der
  Organisation erlaubt diese Rückleitung zusätzlich zur Loopback-Adresse der Desktop-App und CLI, und
  `symbolon.space` liefert die `assetlinks.json` mit `handle_all_urls` (OI-12). Ohne verifizierten App-Link öffnet
  der Browser die Adresse selbst; die Anmeldung scheitert dann (ohne Folgen: der Code nützt ohne den Verifier
  niemandem).

- **Anfragen von Agenten** (spec/23 §5, AG-10, OI-243): „Zugangsdaten für einen KI-Agenten freigeben?“ mit einer
  Anfrage nach der anderen: Agent und darunter der Fingerabdruck seiner Identität, der Bestätigungscode groß mit
  „Vergleiche ihn mit der Ausgabe des Agenten …“, Secret (Titel und Feld; „Einmalcode (TOTP) aus …“ mit dem Hinweis,
  dass der TOTP-Schlüssel auf dem Gerät bleibt; „SSH-Zertifikat über Broker-Rolle … für Host …“ mit dem
  Fingerabdruck des Schlüssels), Ziel, Verwendung (Klartext in Warnfarbe), Erlaubtes (im Klartext-Modus als Hinweis
  markiert), Fenster, Zeitpunkt und die Begründung in Anführungszeichen, „Vom Agenten angegeben, nicht geprüft.“
  „Ablehnen“ und „Freigeben“ sind eigene Knöpfe ohne Vorauswahl; „Freigeben“ geht erst 1 s nach dem Erscheinen einer
  Anfrage. Die Ansicht hängt am Hash der Anfrage: Sie fragt alle 5 s erneut (keine Aktivität); eine andere Anfrage
  ersetzt die gezeigte nie von selbst (spec/23 §5).
  Zurück, Sperren und „Später entscheiden“ entscheiden nichts. Die App öffnet die Ansicht von selbst nach dem
  Entsperren, nach einem Abgleich und beim Zurückkehren in die App, wenn die Tresorliste offen ist und eine geprüfte
  Anfrage wartet, nie aus einer anderen Ansicht heraus (die Meldung verweist dann auf „Sicherheit“). Wartet keine, steht
  dort, was ein Agent wollte und nicht darf („Nicht erlaubt“, AG-31), mit „Rechte ansehen“; übernommen wird daraus nichts.

- **KI-Agenten** (spec/23 AG-2, AG-5): alle Agenten des Kontos mit Zustand (aktiv, abgelaufen, widerrufen). Die Seite eines
  Agenten zeigt Tresor, Fingerabdruck, Ablauf und jeden Zugriff mit Adressen und längster Freigabe. Zugriffe lassen sich
  hinzufügen, ändern und entfernen, wie im Formular der Desktop-App, aber einzeln: „Weiter“ fragt mit allem, was der Agent
  dazubekommt oder verliert, erst die Antwort speichert. Zugriffe über einen Broker und solche, deren Eintrag fehlt oder
  jemand anderes zuletzt geändert hat, lassen sich nur entfernen. „Agent widerrufen …“ sperrt nach einer Rückfrage die Maschine
  am Server und legt den Eintrag in den Papierkorb (`revokeAgent`); die Rückfrage nennt die Werte, die der Agent im
  Klartext bekommen haben kann.

- **Tresore, Kontakte, Teilen** (spec/05 §8, §9): „Neuer Tresor“, „Kontakte“ (hinzufügen, Sicherheitsnummer vergleichen,
  beim Server prüfen) und „Zugriff“ in der Liste eines Tresors, wie in der Desktop-App
  ([desktop.md](desktop.md) „Kontakte“, „Tresore anlegen und teilen“); ein Tresor einer Organisation lässt sich nur dort
  anlegen. Der Zugriff einer einzelnen Person, die liest oder schreibt, kann enden (1, 7 oder 30 Tage oder an einem Tag in
  den nächsten 365 Tagen, spec/15 TG-1). Bei einem Tresor einer Organisation steht seine Kennung zum Kopieren.

- **Familie & Organisation** (spec/05 §8, 13 §4): gründen, einladen, beitreten, aufnehmen, Rollen, Gruppen, Mitglieder
  entfernen und Vorschlägen zustimmen, wie in der Desktop-App ([desktop.md](desktop.md) „Familie & Organisation“). Das
  Handy entfernt nur aus der Organisation; ganz ausscheiden lassen, Regeln ändern und der Abgleich mit einem Verzeichnis
  gehen am Computer. „Zugriff anfragen …“ fragt mit der Kennung eines Tresors die Verwalter oder im Notfall als jemand,
  den sie dafür benannt haben (spec/15), und zeigt die eigenen offenen Anfragen. Den Notfallzugriff richtet man am
  Computer ein.
- **Security Keys** (spec/05 §2.1), nur per USB: „Ich habe einen Security Key“ beim Einrichten meldet das Handy an,
  „Geräte und Konto“ → „Security Key hinzufügen …“ trägt einen neuen ein (zwei Berührungen). `platform/AndroidUsb`
  reicht nur 64-Byte-Berichte weiter und öffnet nur HID-Interfaces mit Unterklasse und Protokoll 0, nie Tastaturen oder
  Mäuse. Android fragt je Gerät um Erlaubnis, erst nach „Weiter“; Einstecken startet nichts. Die PIN erscheint, wenn der
  Schlüssel sie verlangt, und wird nach jedem Versuch geleert. Viele Schlüssel sind auch eine Tastatur: Android blendet dann
  womöglich die Bildschirmtastatur aus (geprüft mit Android 17; den YubiKey mit allen Funktionen, `1050:0407`, nimmt es aus).
  Die PIN tippt man deshalb auch bei abgezogenem Schlüssel; `configChanges` im Manifest erhält dabei die
  Eingaben. Ist die Herkunft nicht bestätigt (SK-4a, `security-key-unconfirmed`), wird nichts eingetragen; erst „Trotzdem hinzufügen“ in der Rückfrage versucht es noch
  einmal, mit neuer PIN-Eingabe und zwei Berührungen. NFC gibt es noch nicht.
- **Notfallzugang** (spec/12): einrichten, abschließen, aufheben, für jemand anderen anfragen, ablehnen und freigeben, wie
  in der Desktop-App ([desktop.md](desktop.md) „Notfallzugang“). Freigegeben wird genau die gezeigte Anfrage, nach eigenem
  Häkchen; das Konto des anderen öffnet sich nur am Computer.
- **Sicherung** („Einstellungen“ → „Sicherung speichern …“, spec/05 §15.2): das ganze Konto verschlüsselt in ein Dokument.
  Der Keystore fragt vorher noch einmal. Der Code dazu steht nur auf dieser Ansicht; sperrt die App, bevor er
  erscheint, löscht sie das Dokument. Dateien im Klartext (CXF, CSV) schreibt nur die Desktop-App.
- **SSH-Schlüssel erzeugen**: „Neuer Eintrag“ mit dem Typ SSH-Schlüssel (Ed25519 oder RSA). Der private Teil entsteht im Kern
  und bleibt dort.

Beim Sperren verwirft das ViewModel den ganzen Zustand aller Ansichten (Editor mit getippten Werten, aufgedeckte
Verlaufswerte, Bericht, Meldungen, Teilen-Auswahl, angezeigte Kopplungsanfrage, Anfragen von Agenten) bis auf den
Push-Status; der Kern
verwirft dabei die gezeigte Kopplungsanfrage und eine wartende IdP-Anmeldung.

Die Sperre kann auch kommen, während ein Vorgang läuft. Deshalb ändert nur `UiStore` den Zustand, auf zwei Wegen:
`show` für Tresordaten und die Ansichten der entsperrten App verlangt die Sitzung, in der der Vorgang begann, und tut
nach deren Sperre nichts mehr, auch wenn inzwischen wieder entsperrt ist; `update` für alles, was auch gesperrt stehen
darf (Einrichtung, Sperrbildschirm, Benachrichtigungen, neutrale Meldungen). Eine Sitzung benennt die Zahl der Sperren
davor (`VaultBackend.locks`; `lockState` allein kann eine kurze Sperre überspringen). Meldungen mit Namen aus dem Tresor
verschwinden mit der Sperre, das Ergebnis eines Schreibvorgangs bleibt als neutraler Text stehen; schneidet die Sperre
ein Speichern im Editor ab, sagt der Sperrbildschirm das. „In Symbolon speichern“ bietet nach einer Sperre wieder das
Entsperren an; das übergebene Login bleibt.

## Benachrichtigungen (AP 3.8, spec/17)

Wer will, schaltet im Tresor „Benachrichtigungen“ ein. Das Handy bekommt dann einen Ping, wenn auf dem Server etwas
Neues liegt, das dieses Konto lesen darf (neue Log-Einträge, Köpfe, Umschläge, Notfall- und Zugriffsanfragen,
Bestätigungsanfragen neuer Geräte), aber nie vom eigenen Schreiben. Der Ping besteht aus `symbolon/v1/push-sync` und
1113 Nullbytes, mit WebPush (RFC 8291) an die Schlüssel dieses Geräts verschlüsselt. Nur solange ein KI-Agent auf eine
Freigabe wartet, steht statt der Nullen dessen Anfrage darin, verschlüsselt für die Geräte des Kontos (spec/23 AG-29).
Damit nennt auch die gesperrte App Agent, Secret, Ziel und Begründung. Dafür legt sie nach jedem Entsperren und Sync
Namen und Hinweis-Schlüssel der Agenten ab, unter einem Keystore-Schlüssel ohne Nutzerfreigabe (`PrefsPushStore`).

- **Zustellung ohne Google-Dienste:** UnifiedPush mit einer Verteiler-App (z. B. **ntfy** aus F-Droid), die mit
  einem Push-Server verbunden ist, den der Symbolon-Betreiber erlaubt (`SYMBOLON_PUSH_ORIGINS`, `docs/betrieb.md`).
  Kein FCM, keine Play-Dienste. Das Protokoll AND_3.1 ist direkt mit Broadcasts umgesetzt (`push/UnifiedPush.kt`),
  ohne die Connector-Bibliothek `org.unifiedpush.android:connector` (geprüft 3.3.6, docs/entscheidungen.md
  2026-12-21): Sie zieht das JVM-Tink 1.24.0, `protobuf-java` 4.33.6, `gson` 2.13.2, `jsr305` und
  `error_prone_annotations` herein (zusammen ≈ 5,3 MB vor R8, keine Variante ohne Tink), dazu `WAKE_LOCK`, einen
  exportierten Dienst, eine Activity, einen zweiten exportierten Empfänger und eine eigene SQLite-Datenbank. Sie
  wechselt auf Zuruf des Verteilers (`newDistributor`) ohne Wahl des Nutzers zu einem anderen Verteiler und reicht
  eine Nachricht, die sich nicht entschlüsseln lässt, als Klartext weiter. Der Verteiler erfährt,
  wann das Gerät Pings bekommt, und kann sie zurückhalten; als Verteiler kann sich jede App ausgeben. Sind mehrere
  installiert, wählt man beim Einschalten selbst (jeder mit Namen und Paketname, denn den Namen sucht sich eine App
  selbst aus); vorher meldet die App nirgends an. Ist genau einer installiert, nimmt sie ihn. Solange
  Benachrichtigungen an sind, steht der Verteiler mit Namen und Paket neben dem Status (spec/17 NT-6a).
- **Ablauf:** Einschalten erzeugt ein zufälliges Token (128 Bit), ein P-256-Schlüsselpaar und ein `auth`-Geheimnis
  und meldet die App beim Verteiler an (`REGISTER`, mit geteilter Identität;
  ohne `message`, ohne VAPID). Der Verteiler schickt den Endpunkt
  (`NEW_ENDPOINT`); die App meldet ihn beim nächsten Entsperren und nach jedem Entsperren erneut beim Server an
  (`registerPush`). Alle 30 Tage erneuert sie Token, Endpunkt und Schlüssel. Ausschalten meldet bei Verteiler und
  Server ab und vergisst alles.
- **Fehler des Verteilers** (spec/17 NT-22): Meldet er `REGISTRATION_FAILED`, obwohl für das Token schon ein
  Endpunkt kam, ignoriert die App das (AND_3.1). Sonst nimmt sie für den nächsten Versuch ein neues Token; bei
  `NETWORK`, `INTERNAL_ERROR` oder ohne Grund versucht sie es selbst wieder (Job mit Netzbedingung nach 30 s, dann
  doppelt so lange, höchstens eine Stunde; nach acht Versuchen nur noch beim Entsperren), bei `ACTION_REQUIRED`
  zeigt sie „braucht eine Einstellung“ und versucht es bei jedem Entsperren, bei `VAPID_REQUIRED` zeigt sie
  „verlangt VAPID“ (OI-181). Meldet der Verteiler `UNREGISTERED`, zeigt die App „hat abgemeldet“ mit „UnifiedPush-App
  neu wählen“ (Aus und Ein in einem Schritt) und meldet das Abo nach dem nächsten Entsperren beim Server ab. Einen
  vom Verteiler genannten Nachfolger (`useDistributor`) und Ausweich-Verteiler bei `TEMP_UNAVAILABLE` übernimmt sie
  nie selbst (NT-6a).
- **Bewusste Abweichungen von AND_3.1** (spec/17 NT-23): kein Dienst für `RAISE_TO_FOREGROUND` (ein Ping plant nur
  einen JobScheduler-Job, kein Vordergrund-Dienst; der Dienst wäre eine weitere exportierte Komponente, die jede App
  binden kann), keine Link-Activity (`unifiedpush://link`; die Wahl trifft der Nutzer in der Liste) und keine
  AND_2-Extras (`application`, `features`: AND_3.1 kennt sie nicht, und ein Verteiler, der nur AND_2 spricht, ist
  veraltet; mit ihm kommt kein Endpunkt zustande, die Einstellungen zeigen „warte“ oder den gemeldeten Fehler). Tests mit echten Verteilern: OI-305.
- **Empfang:** Der Empfänger `PushReceiver` muss exportiert sein (der Verteiler ist eine andere App), also kann
  jede App ihm etwas schicken. `PushHandler` verwirft alles ohne das eigene Token, alles, was nicht unter den
  Schlüsseln dieses Abonnements entschlüsselt, und jeden anderen Klartext als den konstanten Ping. Ein gültiger
  Ping plant nur den Sync-Job (`PushSyncService`, JobScheduler mit fester Id und Netzbedingung, kein WorkManager):
  viele Pings vor dem Lauf sind ein Sync. Der Job ruft `pushReceived()`, also den normalen Sync mit allen
  Prüfungen. Ist die App gesperrt, zeigt er eine einzige Meldung „Es gibt Neues. Zum Abgleichen entsperren.“
  (feste Id, kein Inhalt, keine Anzahl), die beim Entsperren verschwindet.
- **Anfragen von Agenten** (spec/23 §5): Findet der Abgleich eines Pings bei entsperrter App eine geprüfte offene
  Anfrage (`agentRequests()`), zeigt der Job im eigenen Kanal „Anfragen von Agenten“ eine Meldung mit Bestätigungscode
  (vorn, also auch zugeklappt sichtbar), Agent, Secret, Ziel und Begründung. Bei gesperrter App kommt dieselbe Meldung
  aus dem Hinweis im Ping (`openAgentHint`, spec/17 NT-24), noch ungeprüft; öffnet er sich nicht, bleibt es bei der
  allgemeinen. Verbirgt der Sperrbildschirm Inhalte, steht dort nur „Ein Agent fragt nach einem Geheimnis. Entsperren,
  um zu entscheiden.“ Der Code ist eine Vergleichshilfe und kein Geheimnis; maßgeblich ist die Ansicht der Anfrage.
  Einen Knopf zum Freigeben hat die Meldung nicht.
- **Von der Meldung zur Anfrage:** Antippen öffnet `MainActivity` mit der Aktion
  `space.symbolon.android.action.AGENT_REQUESTS`. Jede App kann sie schicken, deshalb trägt sie keinen Wert. Welche
  Anfrage zuerst erscheint, liest die App aus ihrer eigenen Meldung (`AgentNotification.confirm`), auch beim Entsperren
  ohne Tipp. Die Meldung bleibt deshalb stehen, bis die Ansicht genau ihre Anfrage übernommen hat. Steht schon eine
  Anfrage auf dem Schirm, wechselt nur ein Tipp auf die Meldung zu einer anderen. Ist gar nichts mehr offen und hat der
  Nutzer nicht getippt, verschwindet nur die Meldung.
- **Was andere lernen:** Der Push-Server sieht, wann auf dem Konto etwas passiert, nicht was; die Schlüssel des
  Abonnements schützen keine Tresordaten, sie liegen in den privaten Einstellungen (ohne Sicherung). Ein Server,
  der Pings unterdrückt oder fälscht, verzögert höchstens; der Sync bei Benutzung bleibt maßgeblich.
- **Grenzen:** Akku-Sparmodi einiger Hersteller halten Verteiler und App an; dann den Verteiler ausnehmen.
  Gerätetests mit einem echten Verteiler fehlen (OI-183, OI-305).

## Tests

| Was | Wie | Wo |
|---|---|---|
| Go: `core/autofill` | Tabellen, Fuzz-Ziel, 100 % Anweisungen und Bedingungen, mutonce 100 % | `make cover`, `make mcdc`, `make mutonce` |
| Go: `internal/vaultapp` (Autofill, Speicherart) | Memserver-Welten, Bedingungen ≥ 90 % (mutonce) | `make mcdc-rest` |
| Go: `mobile` | Memserver-Welt ohne Netz: Kopplung, Lesen, Sperre, Fehlercodes des Keystore, Autofill, Speicher; Golden-Test der Exporte; Bedingungen ≥ 90 % (mutonce) | `make test`, `make mcdc-rest` |
| Kotlin: ViewModel, Autofill-Felder und -Ziel, Fehlercodes | JUnit-Tests auf der JVM mit einem Fake-Backend (ohne native Bibliothek) | `make android-app` |
| Kotlin: Sperre während eines Vorgangs | `LockDuringActionTest` (jeder Vorgang des ViewModels, Sperre in und nach jedem seiner Aufrufe, auch mit sofortigem Entsperren: Sperrbildschirm mit Knopf, nichts aus dem Tresor; ein neuer Vorgang ohne Zeile in der Tabelle lässt den Test scheitern), `SaveFlowTest` | `make android-app` |
| Kotlin: Einträge der Autofill-Antwort, Inline-Vorschläge | `FillPlanTest` (ein Eintrag je Treffer mit eigener Auswahl, gesperrt ohne Eintragsdaten, kein Geheimnis, Grenze und Vorgaben der Tastatur, ohne Inline-Anfrage nur die Liste, Inline-Unterstützung im Dienst) | `make android-app` |
| Kotlin: Meldungen, Alarm, Editor, Papierkorb, Verlauf, Bericht, Einstellungen, Speichern über Autofill | `FeaturesViewModelTest` (Zustände ohne Knopf, Bestätigen nur nach Befund und Häkchen, erneuter Widerspruch, Sperren verwirft alles), `TextsAndEditorTest` (Texte aller Meldungsarten, Stand des Abgleichs, Zeiten, unbekannte Codes, Entwurf mit `keepField`, Unverändertes bleibt wie gespeichert), `SaveFlowTest` (Token einmal und befristet, Entsperren vor dem Schreiben, Aktualisieren nur passender Logins) | `make android-app` |
| Kotlin: Auswahl, Verschieben, Kopieren, Löschen mehrerer | `TransferViewModelTest` (nur gezeigte Einträge ausgewählt, kein Ziel vorab, Zustimmung nur für die gezeigten Leser, jeder Rest benannt, keine zweite Kopie beim Wiederholen, feste Meldung nach einer Sperre, kein Ort wird vergessen) | `make android-app` |
| Kotlin: wartende Tresore, fehlender Zustand, Beenden und Widerspruch | `ConsentViewModelTest` (Annahme nur nach der Sicherheitsnummer und mit Name, geänderter Schlüssel wird neu gezeigt, Seiten, Abgeben und Neubeginn erst nach Rückfrage, Bestätigung des Geräts, Texte aller neuen Meldungsarten) | `make android-app` |
| Kotlin: Anhänge, Teilen, Gerät hinzufügen, IdP-Anmeldung | `DeviceFeaturesTest` (Deskriptor erst beim Aufruf geöffnet, gescheitertes Speichern löscht das Dokument, Teilen-Auswahl wie am Desktop, Kopplungsanfrage genau die gezeigte, Sperren verwirft sie, Rückleitung an den Kern), `QrCodesTest` (Zeichnen und Lesen mit ZXing, Rauschen und fremde QR-Codes), `IdpRedirectTest` (App-Link im Manifest = Rückleitung) | `make android-app` |
| Kotlin: Zugriff auf Zeit, Zugriffsanfragen, Freigabe | `AccessViewModelTest` (nur die gezeigte Anfrage mit ihrem Hash, Ende in der Vergangenheit, Meldungen nach jeder Antwort neu, Notfall ohne Einrichtung nur ablehnen, Freigabe nur des Gezeigten, nach einer Sperre nichts mehr da), `SharingViewModelTest` (Ende nur für eine Person, die liest oder schreibt) | `make android-app` |
| Kotlin: Störungen | `ForkViewModelTest` (Entscheidung nur über das Gezeigte, falscher Code lässt das Formular stehen, inzwischen etwas anderes, zwei Tipper vergleichen einmal, Hochladen erst nach Rückfrage, Texte für Übernommenes, Vorgeschlagenes und Verlorenes, nach einer Sperre nichts mehr da) | `make android-app` |
| Kotlin: Security Keys | `UsbKeysTest` (nur passende Interfaces, Erlaubnis, Timeout, Kurzlesen, Ausstecken), `KeyViewModelTest` (PIN erst auf Nachfrage und nie im Zustand, Abbrechen in jeder Phase, unbestätigte Herkunft nur nach Rückfrage, Sperre) | `make android-app` |
| Kotlin: Anfragen von Agenten | `AgentsViewModelTest` (nach dem Entsperren die Anfrage der Meldung, sonst die älteste; nicht mehr offene Anfrage der Meldung ohne Ersatz; „Freigeben“ erst nach 1 s, danach die nächste neu gewartet, Ablehnen sofort, Zurück und Sperren entscheiden nichts und beenden das Nachfragen, abgelaufene, getauschte oder gescheiterte Anfrage nie durch eine andere ersetzt, nur ein Tipp auf die Meldung wechselt, Reiter, Meldung und Abgleich; Rechte: sichere Vorauswahl, gespeichert erst nach der Antwort, anderswo geändert, nicht erlaubte Anfrage gibt nichts weiter), `AgentTextsTest` (Token über den Proxy, Klartext mit Hinweis, Broker, TOTP, SSH, Bestätigungscode, Texte der Meldung mit und ohne Inhalt), `PushSyncTest` (gesperrt nur die Anfrage aus dem Ping oder die allgemeine Meldung, sonst Abgleich und dann die Frage nach Anfragen) | `make android-app` |
| Kotlin: Benachrichtigungen | WebPush gegen RFC 8291 und `spec/test-vectors/webpush.json` (gemeinsam mit Go), `PushHandlerTest` (gefälschte, verfälschte, fremde und wiederholte Pings lösen nur den Sync aus oder nichts), `PushControllerTest` (Ein, Anmelden nach dem Entsperren, Ablehnung, Rotation nach 30 Tagen, Aus, Wahl des Verteilers unter mehreren), `PushFailureTest` (Fehler des Verteilers nach NT-22: Fehlschlag nach Endpunkt behält ihn, neues Token, Backoff, Gründe, Abmeldung ohne Wechsel, fremde Tokens), Schalter, Auswahl und Neuwahl im ViewModel | `make android-app` |
| Android Lint | Warnungen als Fehler, Sicherheitsprüfungen `fatal` | `make android-app` |

| Kotlin: Bildschirme, Fenster, Manifest | Instrumentation-Tests auf dem Emulator (`src/androidTest`, siehe unten) | `make android-emulator-test` |

Unit-Tests und Compose-Tests teilen sich das Fake-Backend (`src/sharedTest`). Die Barrierefreiheitsprüfung (ATF)
läuft mit Warnungen als Fehlern (`src/androidTest/…/ui/Accessibility.kt`).

### Emulator-Tests (OI-87)

```sh
make android-apk                                     # Debug-APK und Test-APK (assembleDebugAndroidTest)
make android-emulator-image                          # einmal: debian 13 mit den Bibliotheken des Emulators
make android-emulator-test                           # Emulator booten, Tests, Smoke-Test, Emulator beenden
# aus einer Distrobox: PODMAN="distrobox-host-exec podman"; der Rechner braucht /dev/kvm
```

`tools/android/emulator.sh` läuft im Container aus `tools/android/Containerfile.emulator` (debian 13 per Digest,
`curl`, `unzip` und die gemeinsamen Bibliotheken, die der Emulator auch ohne Fenster lädt: X11, XCB, PulseAudio,
NSS; kein JDK, kein Go). Emulator 37.3.10, platform-tools 37.0.3 und das AOSP-Systemabbild
`system-images;android-37.0;default;x86_64` Revision 6 (ohne Google-Dienste) lädt das Skript beim ersten Lauf
direkt von `dl.google.com` und prüft jedes Archiv gegen eine festgenagelte SHA-256 (die SHA-1 aus Googles
Repository-Manifest steht daneben und wurde beim Festnageln verglichen). Alles liegt im benannten Volume
`symbolon-android-emu` (etwa 3,5 GiB), nicht im Image; entfernen mit `podman volume rm symbolon-android-emu`.

Gedrosselt wie die Builds: zwei Kerne und 4 GiB für den Gast (`-cores 2 -memory 4096`; weniger hebt das
android-37-Abbild selbst auf 4096 MB an), Container mit `--memory 6g --pids-limit 4096` (rootless Podman mit cgroups
v2; ohne Controller `ANDROID_EMU_LIMITS=` setzen), `nice -n 10`, ohne Fenster, Ton, Boot-Animation und Snapshot; das
AVD wird bei jedem Lauf neu angelegt (`-wipe-data`). Gerendert wird im Gast (`-gpu guest`): Mit
`swiftshader_indirect` stürzt Emulator 37.3.10 ohne Fenster im Container nach dem Einrichten der Anzeige ab
(Segfault); `SYMBOLON_EMU_GPU` wählt einen anderen Modus. Ergebnisse liegen in
`android/app/build/emulator/` (Instrumentation-Ausgabe, Logcat, Bildschirmfotos, Emulator-Log). In der CI läuft
dasselbe im Job `android-emulator` (Ubuntu-Runner mit KVM, die APKs aus dem Job `android`, Ergebnisse als Artefakt).

Was läuft:

| Test | Prüft |
|---|---|
| `ui/ScreensTest` (Compose, Fake-Backend) | Einrichten startet die Kopplung mit den eingegebenen Werten; der Kopplungscode wird gezeigt, Abbrechen führt zurück; Entsperren → Tresorliste → Eintrag (Passwort verdeckt, „Anzeigen“ deckt auf) → Sperren verwirft alle angezeigten Werte; ein fehlgeschlagenes Entsperren erscheint als Live-Region; Überschriften-Semantik; Alarm-Band auf Liste und Eintrag, Meldungen, Bestätigen erst nach dem Häkchen; neuer Login mit generiertem Passwort; Papierkorb und Einstellungen; unvollständiger Abgleich über der Liste; die Anzeigen beim Entsperren, Laden und Anlegen des Kontos, Hinweise gehen, Fehler bleiben. Auf jedem Bildschirm und bei jeder Aktion die Prüfungen des Accessibility Test Framework (`enableAccessibilityChecks`: Zielgröße, Beschriftung, Kontrast, …) |
| `SecureWindowTest` (echter Kern) | `MainActivity` mit dem Go-Kern (gomobile, x86_64): der Kern öffnet seinen Speicher, der erste Bildschirm erscheint und besteht die Barrierefreiheitsprüfung; `FLAG_SECURE` auf dem Hauptfenster, auf `AutofillAuthActivity`, `SaveActivity`, `CredentialActivity` und `PasskeyActivity` (direkt nach `onCreate` gelesen); die erste Überschrift liegt unter der Statusleiste (Edge-to-Edge) |
| `ManifestTest` | Autofill-Dienst und Credential-Manager-Anbieter sind deklariert und nur vom System bindbar (`BIND_AUTOFILL_SERVICE`, `BIND_CREDENTIAL_PROVIDER_SERVICE`, Metadaten), exportiert sind genau Start-Aktivität, die beiden Dienste und der UnifiedPush-Empfänger, keine Sicherung, genau fünf Berechtigungen |
| `KeystoreTest` (Geräte-PIN) | `AndroidKeyStore` und `BiometricAuthenticator` mit dem echten Android Keystore und dem Systemdialog: Die PIN gibt das Geheimnis, bei jedem Laden dasselbe; Abbrechen gibt `keystore-cancelled`; ohne Dialog verweigert der Keystore selbst die Benutzung, auch gleich nach einer PIN-Eingabe; nach dem Entfernen der Bildschirmsperre ist der Schlüssel endgültig weg (`keystore-not-found`, auch mit neuer PIN), und ohne Sperre entsteht keiner |
| `AutofillTest` (Fake-Backend, echter Keystore) | Symbolon als Autofill-Dienst des Systems, das Formular in einer fremden App (`LoginActivity` im Test-APK, eigene UID): gesperrt nur „Symbolon entsperren“ ohne Titel, PIN im Systemdialog, dann der Eintrag, das Geheimnis erst nach der Auswahl, beide Felder gefüllt. Eine App, die für ihr Formular eine Web-Domain behauptet, wird nur nach ihrem Paket gefragt und bekommt nichts |
| `PasskeyTest` (Fake-Backend, echter Keystore) | Symbolon als Anbieter im Credential Manager des Systems, die Anfrage aus einer fremden App (`PageActivity` im Test-APK), die wie ein Browser eine Herkunft und einen Hash mitgibt. Steht sie mit ihrem Zertifikat in der Browserliste (nur der Test trägt sie ein): entsperren, auswählen, PIN im Systemdialog „Bei … anmelden“, Antwort; die Warnung vor einem fremden Passkey auf der eigenen Seite, vor der PIN; und einen Passkey speichern. Steht sie nicht darin oder mit anderem Zertifikat: kein Passkey, und der Kern wird nicht gefragt |
| `PushTest` (Fake-Backend) | UnifiedPush mit einem falschen Verteiler (`FakeDistributor` im Test-APK, eigene UID und eigener Prozess) über echte Broadcasts: Anmelden mit der Identität der App, Endpunkt mit ACK, Abmelden; ein Fehlschlag nach dem Endpunkt, `TEMP_UNAVAILABLE`, fremde Tokens und übergroße Werte ändern nichts; jeder Fehlergrund mit neuem Token, Wiederholung als Job mit Backoff; `UNREGISTERED` mit `useDistributor` führt zu keiner Anmeldung dort; ein verschlüsselter Ping wird zum Abgleich-Job und zur Meldung (gesperrt „Es gibt Neues“, entsperrt die Anfrage eines Agenten, auf dem Sperrbildschirm mit neutralem Text); bei zwei offenen Anfragen zeigt der Tipp auf die echte Meldung deren Anfrage, Lesen allein ändert nichts; die Hinweis-Tabelle liegt verschlüsselt in den Einstellungen |
| Smoke-Test (adb) | App über die Start-Aktivität starten, Bildschirmfoto (`screencap`) muss ohne Status- und Navigationsleiste (die gehören dem System) vollständig schwarz sein (`FLAG_SECURE`), der Startbildschirm muss trotzdem im Barrierefreiheitsbaum stehen (`uiautomator dump`), ein Bildschirmfoto des Startbildschirms des Launchers als Gegenprobe darf nicht schwarz sein; Logcat beider Läufe ohne `FATAL EXCEPTION`, ANR, `Fatal signal` und ohne StrictMode-Verstoß (Debug-Builds protokollieren alle StrictMode-Verstöße, `SymbolonApp`) |

Die Compose-Tests laufen in einer leeren `ComponentActivity` aus `ui-test-manifest`, die nur das Debug-APK enthält
(dort per `src/debug/AndroidManifest.xml` nicht exportiert; das Release-APK ist unverändert). Mit dem
Instrumentation-Argument `screenshots true` (setzt `emulator.sh`) legen sie jeden Bildschirm als PNG ab; die Bilder
zeigen das Fake-Backend, nie echte Daten, und werden nicht eingecheckt.

**Ergebnis** (2026-11-25, Emulator 37.3.10, Android 17 `CE2A.260420.051.A3`, x86_64, KVM): Boot in etwa 20 s,
13 Instrumentation-Tests grün, Kaltstart der App etwa 0,5 s (`am start -W`), Bildschirmfoto der App bis auf
Status- und Navigationsleiste vollständig schwarz, der Startbildschirm steht trotzdem im Barrierefreiheitsbaum, kein
Absturz, keine ANR, kein StrictMode-Verstoß im Smoke-Lauf. Der ganze Lauf dauert mit Boot etwa zwei Minuten.
Gefunden und behoben:

- **Inhalt unter der Statusleiste**: Ab targetSdk 35 zeichnet Android jede App bis an den Rand; die Bildschirme
  hatten nur 16 dp Abstand, die erste Überschrift lag unter der Statusleiste (y 32 px bei 48 px Leiste), Tastatur und
  Navigationsleiste hätten Felder und Knöpfe verdeckt. Jetzt `safeDrawingPadding()` (Leisten, Kamera-Aussparung,
  Tastatur); `SecureWindowTest.contentStaysClearOfTheSystemBars` prüft es.
- **Gleich lautende Knöpfe**: Auf dem Eintrag hießen beide Kopier-Knöpfe für TalkBack nur „Kopieren“ (ATF
  `DuplicateSpeakableTextCheck`); ebenso „Anzeigen“, „Öffnen“ und „Passwort kopieren“ in der Liste, sobald es mehrere
  gibt. Jetzt mit Beschreibung („Passwort kopieren“, „Benutzername kopieren“, „Passwort von Mail kopieren“,
  „https://… öffnen“). Die Tests werten ATF-Warnungen jetzt als Fehler (`strictAccessibility`), außer den
  geschätzten Kontrastwarnungen: ATF hält dort den Rahmen der Material-3-Textfelder (#79747E, 4,33 : 1; für ein
  Bedienelement reichen 3 : 1) für deren Text.
- **Plattenzugriffe beim Start**: StrictMode meldete das Laden der nativen Bibliothek, das Anlegen des
  No-Backup-Verzeichnisses und die Einstellungen in `SymbolonApp.onCreate` auf dem Hauptthread (zusammen etwa
  50 ms). Sie sind dort nötig (jede Komponente braucht den Kern) und jetzt ausdrücklich erlaubt, damit jeder andere
  Verstoß den Smoke-Test scheitern lässt.
- **Espresso 3.5.0 auf Android 17**: Die von Compose mitgebrachte Version scheitert an `InputManager.getInstance`;
  `espresso-core` 3.7.0 festgenagelt.

**Stand 2026-12-24**: 29 Tests in etwa 30 s, davon Keystore, Autofill und UnifiedPush zusammen etwa 7 s. Die PIN
setzt und entfernt der Test selbst (`locksettings`), andere Fenster liest und bedient `Device.kt` über
`UiAutomation`, ohne weitere Bibliothek. Der falsche Verteiler und das Formular sind Java, weil der eigene Prozess
des Test-APKs keine Kotlin-Laufzeit hat. Gefunden und behoben:

- **Pings brachten die App zum Absturz**: Ab Android 14 verlangt ein Job mit Netzbedingung
  `ACCESS_NETWORK_STATE`; ohne sie warf `JobScheduler.schedule` bei jedem neuen Endpunkt, jedem Ping und jeder
  Wiederholung eine `SecurityException` im Empfänger.
- **Entsperren aus Autofill brach ab**: `AutofillAuthActivity` (und ebenso `CredentialActivity`) entsperrt schon in
  `onCreate`; war die Aktivität dann noch nicht im Vordergrund, meldete `BiometricAuthenticator` „abgebrochen“, ohne
  zu fragen. Er wartet jetzt bis zu fünf Sekunden auf sie.

**Weiterhin nicht automatisiert**: Autofill mit dem echten Kern und im Browser (nur Browser mit bekanntem Zertifikat
dürfen eine Domain nennen), Inline-Vorschläge und das Speichern nach der Anmeldung; Passkeys mit einem echten Browser
und Kopplung gegen einen Testserver (OI-87): Der Kern spricht nur TLS und vertraut nur den System-CAs, ein Memserver
unter 10.0.2.2 bräuchte also ein Zertifikat, dem das Systemabbild vertraut; UnifiedPush mit einem echten Verteiler
(OI-183, OI-305).

## Manuelle Prüfung

Auf einem Gerät mit Android 14 oder neuer (Debug-APK: `adb install android/app/build/outputs/apk/debug/app-debug.apk`):

1. App starten: Einrichtungsbildschirm. Server (`https://…`), Konto und Gerätename eingeben, „Kopplung starten“: Die
   Systemabfrage (Fingerabdruck oder Geräte-PIN) erscheint, danach der Kopplungscode.
2. Auf einem Gerät des Kontos `symbolon pair --accept` ausführen und den Code eintippen: Die App zeigt den Tresor.
3. Eintrag öffnen, Passwort anzeigen und verbergen, kopieren: Die Zwischenablage zeigt keine Vorschau
   und ist nach 30 s leer. TOTP-Code wechselt mit der Periode.
4. Screenshot versuchen: wird verweigert; die App in den letzten Apps zeigt kein Bild. Das Handy auf das dunkle Design
   umstellen: Die App folgt, auch die Symbole der Statusleiste bleiben lesbar.
5. Bildschirm aus und wieder an: Die App ist gesperrt; „Entsperren“ fragt erneut.
6. Einstellungen → Passwörter und Konten → Autofill-Dienst „Symbolon“ wählen. In Chrome auf einer Seite, für die ein
   Login mit `https://<host>` existiert, das Passwortfeld antippen: „Titel · Benutzer“ erscheint; Auswahl fragt bei
   gesperrter App nach der Entsperrung und füllt beide Felder. Auf einer anderen Domain erscheint nichts.
7. In einer App mit einem Login, dessen Eintrag `androidapp://<paket>` nennt, das Passwortfeld antippen: Der Eintrag
   erscheint und füllt; in einer anderen App nicht (`AutofillTest` prüft das nur mit einem Fake statt des Kerns).
8. Symbolon als Anbieter im Credential Manager einschalten; eine App, die Passwörter über Credential
   Manager anfragt, bekommt den Eintrag ihres Pakets. Passkeys in Chrome und Firefox, am besten auf einer Testseite für
   WebAuthn: einen speichern (App gesperrt und offen), in einen Login der Seite und in einen neuen Eintrag; damit anmelden;
   noch einmal registrieren („Hier ist schon ein Passkey“); bei mehreren Konten die Reihenfolge in der Auswahl ansehen; im
   Flugmodus speichern („Nicht gespeichert“), dann „Erneut versuchen“. Auf dem Desktop mit demselben Passkey anmelden.
9. In Chrome auf einer Seite ohne Eintrag anmelden: Android fragt „In Symbolon speichern?“; danach Entsperren, Titel
   prüfen, „Speichern“. Beim nächsten Besuch bietet Autofill den Login an, auf einer anderen Domain nicht. Mit
   demselben Benutzernamen und neuem Passwort erneut anmelden: „Passwort von … aktualisieren“ ersetzt nur das
   Passwort.
10. „Neu“ auf der Tresorliste: Login mit generiertem Passwort anlegen, bearbeiten (Passwortfeld leer lassen, Titel
    ändern), im Verlauf beide Versionen vergleichen und die geheime Änderung anzeigen; in den Papierkorb,
    wiederherstellen, endgültig löschen.
11. Einstellungen: Leerlauf auf 1 min; nach einer Minute ohne Bedienung ist die App gesperrt.
12. Transparenz-Alarm (Testserver mit zurückgesetztem Baum): Das Band erscheint auf jeder Ansicht; „Prüfen und
    bestätigen …“ zeigt den Befund, „Alarm bestätigen“ geht erst nach dem Häkchen.
13. Anhänge: an einen Login eine PDF aus „Downloads“ hängen, speichern („Speichern unter“), Inhalt vergleichen;
    entfernen. Ein Dokument eines Cloud-Anbieters, das nur als Strom kommt, wird abgelehnt.
14. „Per Link teilen“: nur das Passwort wählen, Link erstellen; die Zwischenablage hat den Link ohne Vorschau, im
    Browser öffnet er die Kopie; „Geteilte Links“ → „Widerrufen“.
15. Ein zweites Handy oder die Desktop-App koppeln: Auf dem neuen Gerät den QR-Code zeigen (zweites Handy) oder den
    Code ablesen; auf diesem Handy „Gerät hinzufügen“ → „QR-Code scannen“ (Kamera-Abfrage) oder Code eintippen,
    Name prüfen, „Hinzufügen“. Ein fremder QR-Code (z. B. WLAN) wird ignoriert.
16. Organisation mit IdP-Richtlinie (Testserver mit `SYMBOLON_IDP_ISSUERS`, IdP-Client mit der Rückleitung
    `https://symbolon.space/idp-callback`, verifizierter App-Link): Die Org-Tresore fehlen; „Anmeldung bei
    Organisationen“ → „Anmelden“, im Custom Tab anmelden; die App kommt zurück und zeigt „Angemeldet bis …“, die
    Tresore erscheinen. Mit `adb shell am start -a android.intent.action.VIEW -d
    'https://symbolon.space/idp-callback?code=x&state=y'` bleibt alles gesperrt („gehört nicht zu dieser Anmeldung“).
17. Inline-Vorschläge (Tastatur mit Inline-Vorschlägen, z. B. Gboard; Autofill-Dienst wie in Schritt 6): App
    gesperrt, in Chrome das Passwortfeld einer Seite mit Eintrag antippen: Über der Tastatur steht nur „Symbolon
    entsperren“, kein Titel und kein Benutzername; Antippen fragt nach der Entsperrung, danach stehen die Treffer mit
    Titel und Benutzername über der Tastatur, Auswahl füllt beide Felder. Langes Drücken auf einen Vorschlag öffnet
    die App. Mit mehr passenden Einträgen, als die Tastatur Vorschläge zeigt (die Zahl legt die Tastatur fest),
    erscheint keiner inline, sondern alle in der Liste. Eine Tastatur ohne Inline-Vorschläge zeigt wie bisher die
    Liste.
18. KI-Agenten (docs/agents.md; Benachrichtigungen an, ein Secret `forgejo` mit `+plain`): Mit der App entsperrt
    `symbolon agent request forgejo --host api.example.org --purpose Test` auf dem Agenten-Rechner starten: Die Meldung
    nennt Bestätigungscode (auch zugeklappt), Agent, Secret, Ziel und Begründung. Antippen öffnet die Ansicht; der
    Code gleicht in beiden dem auf stderr des Agenten. Zwei Anfragen kurz nacheinander: Zuerst erscheint die der Meldung.
    „Freigeben“ ist eine Sekunde lang aus; danach gibt die CLI den Wert aus. Bei gesperrter App
    nennt die nächste Anfrage dasselbe (die allererste eines Agenten nur „Es gibt Neues“), mit in den
    Systemeinstellungen verborgenen Inhalten nur „Ein Agent fragt nach einem Geheimnis“; nach dem Entsperren erscheint
    die Anfrage von selbst. Bildschirmfoto der Ansicht wird
    verweigert.

19. Security Key per USB (USB-C, und USB-A mit Adapter): in „Geräte und Konto“ hinzufügen, dann ein zweites Handy damit
    anmelden. Dabei prüfen: Die Frage von Android erscheint erst nach „Weiter“, Ablehnen wird gesagt; falsche PIN;
    „Abbrechen“ während des Blinkens (es hört auf); Ausstecken während des Blinkens; die App sperren; ein Schlüssel, der auch
    Tastatur ist (YubiKey), tippt danach wieder. Die PIN bei abgezogenem Schlüssel tippen: Name und PIN bleiben stehen.
20. Zugriff auf Zeit (Testserver, Tresor einer Organisation, zwei Konten): mit der Kennung anfragen, auf dem anderen Handy
    mit weniger Recht und Ende zulassen; nach dem Ende fehlt der Tresor. Einen Notfallzugriff am Computer einrichten,
    anfragen und widersprechen, vor und nach der Wartezeit.
21. Störungen (Testserver): die Datenbank sichern, am Handy ein Gerät entfernen, die Sicherung zurückspielen. „Fehlendes
    hochladen …“ bringt beide wieder auf denselben Stand. Noch einmal, aber vor dem Hochladen auf einem anderen Gerät etwas am
    Konto ändern: „Vergleichen …“ zeigt beide Fassungen; erst ein falscher, dann ein richtiger Wiederherstellungscode.

## Offene Punkte

OI-91 (Speicher der iOS-Erweiterung; OI-85 ist seit 2026-12-21 erledigt), OI-347 (Passkeys in Apps),
OI-87 (Emulator-Tests: echter Browser, Kopplung), OI-89 (Gerätetest der Prüfungen 13–15
und 17: Anhänge, Teilen, QR-Kopplung, Inline-Vorschläge), OI-250 (Gerätetest der IdP-Anmeldung mit verifiziertem
App-Link; die Domain, OI-12), OI-90 (Release: Signierschlüssel, Play-Store, reproduzierbarer Vergleich, F-Droid);
Benachrichtigungen: OI-181 (VAPID), OI-183 (Gerätetests, Akku-Sparmodi).

Der Go-Kern der App führt bei jedem Abgleich die Zugriffs-Nacharbeiten eines Tresor-Admins aus (abgelaufene befristete
Zugriffe widerrufen, Break-Glass nach der Wartezeit freigeben; spec/15 TG-6, BG-5, OI-151) und prüft das
Transparenzprotokoll, wenn es fällig ist; ein Alarm erscheint als Band und in den Meldungen (siehe „Bildschirme“) und
sperrt wie überall das Weitergeben von Schlüsseln (TL-8).
