# Android-App (`tools.symbolon.android`)

Stand: AP 3.1 (mobile Schnittstelle des Kerns) und AP 3.4 (Android-App), erster Stand. Bei Widersprüchen gilt `spec/`
(vor allem spec/04 §1.2 und spec/07 §2.5). iOS und macOS folgen später (AP 3.2, 3.3) und nutzen dieselbe
gomobile-Schnittstelle.

Die App ist der Go-Kern als Android-Bibliothek (gomobile) mit nativen Bildschirmen in Kotlin/Jetpack Compose, einem
Autofill-Dienst und einem Credential-Manager-Anbieter für Passwörter. Wie die Desktop-App ist sie ein **eigenes
Gerät** des Kontos und wird per Kopplungscode mit einem vorhandenen Gerät verbunden.

## Aufbau

| Pfad | Inhalt |
|---|---|
| `core/autofill` | Strenges Paket: Abgleich von Eintrags-URLs mit dem Ziel einer Autofill-Anfrage (spec/04 AF-1…AF-7) |
| `internal/vaultapp` | Die Logik von Desktop- und Mobil-App (Gerätedatensatz, Kopplung, Entsperren, Sync, schmale Aufrufe); dazu `Autofill` (zweistufige Autofill-Schnittstelle) und `Config.Storage` |
| `mobile/` | gomobile-Schnittstelle (AP 3.1): dünne Schicht über `internal/vaultapp` mit übersetzbaren Typen, Golden-Test `mobile/testdata/api.golden` |
| `android/gobind` | Eigenes Go-Modul, das `golang.org/x/mobile` festnagelt; hier läuft `gomobile bind` (so bleibt x/mobile aus dem `go.mod` des Hauptmoduls) |
| `android/app` | Die App: `core/` (Kotlin-Sicht auf den Kern, `GoBackend`), `platform/` (Keystore, BiometricPrompt, Zwischenablage, Browser), `autofill/`, `credentials/`, `push/` (Benachrichtigungen, spec/17), `ui/` (Compose, ViewModel) |
| `tools/android` | `Containerfile` der Build-Umgebung und `build.sh` mit den Schritten |

## Schnittstelle des Kerns (AP 3.1)

Ein Objekt `mobile.App` (Java/Kotlin: `tools.symbolon.mobile.App`, erzeugt mit `Mobile.open(dir, keys, clipboard,
urls, listener)`), das die schmalen Methoden der Desktop-Bindings spiegelt und dieselbe Logik nutzt
(`internal/vaultapp`, kein zweiter Kern):

| Gruppe | Methoden |
|---|---|
| Einrichten | `setup()`, `startPairing(server, handle, deviceName)` → Code (130 Bit), `awaitPairing()`, `cancelPairing()` |
| Sperre | `lockState()`, `unlock()`, `lock()` |
| Sync | `syncStatus()`, `syncNow()` |
| Einträge | `overview()`, `listItems(scope, vaultId, text, filter)`, `item(id)`, `revealField(itemId, fieldId)`, `copyField(…)`, `totpCode(itemId)`, `copyTotpCode(itemId)`, `openURL(itemId, i)`, `setFavorite(…)` |
| Autofill | `autofillCandidates(webOrigin, appId)` → nur Id, Titel, Benutzername; `autofillLogin(itemId, webOrigin, appId)` → Benutzername und Passwort des **einen** gewählten Eintrags, nach erneuter Prüfung des Ziels |
| Benachrichtigungen | `pushConfig()`, `registerPush(endpoint, p256dh, auth)`, `unregisterPush()`, `pushReceived()` (ohne Argument: keine Nachricht erreicht Go; der normale Sync, zählt nicht als Aktivität für die Sperre) |

Regeln: Fehler verlassen Go nur als fester Code (`locked`, `not-found`, `unlock-failed`, …; die Meldung der
Java-Exception ist der Code). Listen sind Typen mit `len()`/`get(i)`, weil gobind keine Slices außer `[]byte`
übersetzt. Keine Methode gibt mehr als einen geheimen Wert heraus; Listen und Details enthalten keine verborgenen
Werte, TOTP-Seeds und Passkey-Schlüssel nie. Die App implementiert vier Schnittstellen für Go: `KeyStore`
(Plattform-Secret), `Clipboard`, `URLOpener`, `LockListener`.

Golden-Test: `mobile/api_test.go` liest die exportierten Deklarationen aus dem Quelltext, vergleicht sie mit
`mobile/testdata/api.golden` und prüft, dass jede Signatur und jedes Feld nur Typen nutzt, die gobind übersetzt
(sonst ließe gobind sie stillschweigend weg). Änderung der Oberfläche: `go test -run API -update ./mobile` und die
Datei im selben Commit prüfen.

### Speicherbudget

Gemessen mit `go test -run TestAutofillMemory -v ./mobile` (Tresor mit 2000 Logins, Memserver im selben Prozess,
amd64; Budgets als Test-Grenzen):

| Größe | Gemessen | Budget |
|---|---|---|
| Go-Heap, den die entsperrte App hält (entschlüsselter Index, Engine, Client-Zustand) | ≈ 11,7 MiB | 32 MiB |
| Nach dem Sperren | zurück auf den Stand vor dem Entsperren | – |
| Allokationen eines Entsperrens (Sync ohne neue Einträge, Index, Gesundheitsprüfung), Müll eingeschlossen | ≈ 292 MiB | 400 MiB |
| Heap-Fußabdruck nach dem Entsperren (`HeapSys − HeapReleased`, mit Memserver und zweitem Gerät) | ≈ 65 MiB | – |
| Eine Autofill-Suche (Abgleich aller URLs) | ≈ 313 KiB, ≈ 4000 Allokationen, < 1 ms | 1 MiB |

Bewertung: Für Android ist das unkritisch. Der Autofill-Dienst läuft im Prozess der App (es gibt keine eigene
Speichergrenze wie bei der iOS-Erweiterung), und eine Suche kostet weniger als eine Millisekunde. Der größte Posten
beim Entsperren ist die Stärkeschätzung der Gesundheitsprüfung (`core/health`, etwa 60 % der Allokationen) und das
Dekodieren aller Einträge; für die iOS-Erweiterung (AP 3.2) mit ihrer engen Speichergrenze muss die Prüfung dort
entfallen oder zwischengespeichert werden (OI-85). Das Risiko „gomobile zu schwach für Autofill-Erweiterungen“ ist
damit für Android ausgeräumt, für iOS bleibt die Messung in der Erweiterung offen.

## Bauen

Alles läuft im Container aus `tools/android/Containerfile` (debian 13, OpenJDK 21 aus Debian, Go 1.27.4 mit SHA-256,
gomobile über `go install …@<version>` gegen die Prüfsummen-Datenbank, Android-Kommandozeilenwerkzeuge 23.0 mit
SHA-256, `sdkmanager` mit festen Paketversionen: `platforms;android-37.0`, `build-tools;37.0.0`,
`ndk;29.0.14206865`). Das Image enthält nur Werkzeuge; die Quellen werden eingehängt, die Caches von Gradle und Go
liegen in den benannten Volumes `symbolon-android-gradle` und `symbolon-android-go`, damit Downloads nur einmal
passieren.

```sh
make android-image                                   # einmal (oder nach Änderung des Containerfile)
make android-aar                                     # Kern → android/app/libs/symbolon-core.aar
make android-app                                     # Unit-Tests, Lint, Debug- und Release-APK
# aus einer Distrobox: PODMAN="distrobox-host-exec podman" an jedes make anhängen
```

- `android-aar`: prüft, dass `android/gobind` dieselbe x/mobile-Version wie das Image nutzt und jedes einkompilierte
  Modul dieselbe Version wie im Hauptmodul hat, dann `gomobile bind -target=android/arm,android/arm64,android/amd64
  -androidapi 30 -javapkg tools.symbolon -trimpath -ldflags "-s -w -buildid="`, danach `strip-nondeterminism`
  (Zeitstempel im Archiv). Ausgabe mit SHA-256.
- `android-app`: prüft `gradle-wrapper.jar` (SHA-256 des von Gradle veröffentlichten Jars) und die festgenagelte
  Prüfsumme der Gradle-Distribution, dann `./gradlew --no-daemon --max-workers=2 testDebugUnitTest lintDebug
  assembleDebug assembleRelease`.
- `android-verify`: schreibt `android/gradle/verification-metadata.xml` neu (SHA-256 jedes Artefakts), nach einer
  Änderung der Abhängigkeiten; den Diff prüfen.

Nie eingecheckt werden `.aar`, `.apk`, `build/`, `.gradle/`, `local.properties` (`android/.gitignore`).

Größen (Stand AP 3.4): `.aar` 14 MiB (je ABI etwa 13 MiB `libgojni.so`), Release-APK unsigniert 40 MiB, Debug-APK
66 MiB. Ein kalter Lauf von `make android-app` (alle Downloads) dauert einige Minuten, ein warmer etwa eine Minute.

Reproduzierbarkeit: Der Go-Teil ist ohne Pfade, Build-Id und VCS-Stempel gebaut und das Archiv ohne Zeitstempel;
die APKs sind unsigniert. Ein bitgenauer Vergleich zweier Builds ist noch nicht automatisiert (OI-90).

### Abhängigkeiten

Nur aus Googles Maven-Repository und Maven Central, jede mit SHA-256 in `gradle/verification-metadata.xml` (332
Komponenten mit Plugins, Lint und R8), Versionen mindestens zwei Wochen alt, Locking aller Konfigurationen
(`app/gradle.lockfile`, `settings-gradle.lockfile`).

| Abhängigkeit | Grund |
|---|---|
| Android Gradle Plugin 9.5.1, Kotlin (Compose-Compiler-Plugin) 2.4.21 | Build; Kotlin ist in AGP 9 eingebaut |
| `androidx.activity:activity-compose` 1.13.0 | `ComponentActivity`, `setContent`, ViewModel-Anbindung |
| Compose BOM 2026.09.00: `ui`, `foundation`, `material3` | Bildschirme; Material 3 für zugängliche Standard-Bedienelemente |
| `androidx.credentials:credentials` 1.3.0 | Credential-Manager-Anbieter (`CredentialProviderService`, `PasswordCredentialEntry`, `PendingIntentHandler`); die Framework-Klassen allein bräuchten selbst gebaute Slices und Bundle-Schlüssel. Bewusst 1.3.0: ab 1.5 zieht die Bibliothek `androidx.biometric` und damit AppCompat, Fragment, DrawerLayout und eine zusätzliche Berechtigung `USE_FINGERPRINT` herein |
| Test: `junit` 4.13.2, `kotlinx-coroutines-test` | JVM-Unit-Tests der ViewModels und des Autofill-Abgleichs |

Nicht verwendet: AppCompat, Fragment, `androidx.biometric` (die App nutzt `android.hardware.biometrics.BiometricPrompt`
des Systems, ab API 30 mit Gerätesperre und CryptoObject), WebView, Firebase, Play Services, Analytics, Crash-Reporter,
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
  Screenshots, keine Aufnahme, leeres Vorschaubild in den letzten Apps (ab Android 13 zusätzlich
  `setRecentsScreenshotEnabled(false)`).
- **Zwischenablage**: als sensibel markiert (`android.content.extra.IS_SENSITIVE`, keine Vorschau ab Android 13), nach
  30 s und beim Sperren geleert, solange noch der kopierte Wert darin steht. Seit Android 10 darf eine App im
  Hintergrund die Zwischenablage nicht lesen; dann leert die App ihren eigenen Wert ohne Prüfung (etwas inzwischen
  anders Kopiertes kann dabei verloren gehen, wenn der Zeitstempel nicht lesbar ist).
- **Keine Sicherung**: `allowBackup="false"`, `fullBackupContent="false"`, `dataExtractionRules` schließen alles von
  Cloud-Sicherung und Geräteübertragung aus; das Datenverzeichnis liegt in `noBackupFilesDir`. Der Gerätedatensatz
  ist ohnehin an den Keystore-Schlüssel dieses Geräts gebunden.
- **Netz**: Der Kern verbindet sich mit Go's eigenem TLS (nur TLS, `core/client`), das nur das System-CA-Verzeichnis
  liest (keine vom Nutzer installierten CAs). Für den Java-Stack, den die App nicht nutzt, verbietet die
  `network_security_config` Klartext und Nutzer-CAs.
- **Berechtigungen**: `INTERNET`, `USE_BIOMETRIC` (ohne sie kann die App `BiometricPrompt` nicht zeigen) und
  `POST_NOTIFICATIONS` (erst wenn der Nutzer Benachrichtigungen einschaltet, siehe unten), sonst keine. Keine
  WebView, keine exportierten Komponenten außer der Start-Aktivität, den beiden Diensten, die nur das System binden
  kann (`BIND_AUTOFILL_SERVICE`, `BIND_CREDENTIAL_PROVIDER_SERVICE`), und dem UnifiedPush-Empfänger.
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

**Autofill-Dienst** (`SymbolonAutofillService`, ab Android 11):

1. Das System schickt die Struktur des Bildschirms. `FieldClassifier` sucht das Passwortfeld (Autofill-Hinweise,
   HTML-`autocomplete`/`type`, Eingabetyp, dann Id/Hinweistext) und das Benutzerfeld davor. Gehören die Felder zu
   verschiedenen Web-Domains (fremder Login-Frame), wird nichts gefüllt.
2. `TargetResolver` bestimmt das Ziel (AF-2): Nur bei einem Browser aus einer festen Liste
   (`TargetResolver.TRUSTED_BROWSERS`) gilt die gemeldete Web-Domain samt Schema (`https://host[:port]`); fehlt das
   Schema, wird nichts gefüllt. Jede andere App bekommt ihr Paket als Ziel (`androidapp://<paket>`), auch wenn sie eine
   Web-Domain meldet: Eine App kann für ihre eigenen Views jede Domain behaupten. Die App füllt nie in sich selbst.
3. Der Kern vergleicht exakt (AF-3, AF-4): gleicher Host, gleicher Port, `https`-Seiten bekommen `https`- und
   `http`-Einträge, `http`-Seiten nur `http`-Einträge; keine Subdomains, keine Zuordnung zwischen Paketnamen und
   Domains. Für Apps trägt man im Eintrag eine URL `androidapp://<paketname>` ein.
4. Die Antwort enthält je passendem Login nur Titel und Benutzernamen; jeder Datensatz liegt hinter
   `AutofillAuthActivity`. Erst wenn der Nutzer einen wählt, holt sie Benutzername und Passwort dieses einen Eintrags
   (`autofillLogin`, der Kern prüft das Ziel erneut). Ist die App gesperrt, gibt es nur den Eintrag „Symbolon
   entsperren“ (Keystore-Abfrage, danach die Liste).
5. Speichern neuer Logins über Autofill gibt es noch nicht (OI-89). Inline-Vorschläge in der Tastatur sind aus.

**Credential Manager** (`SymbolonCredentialService`, ab Android 14), nur Passwörter: Ziel ist immer das Paket der
aufrufenden App (`CallingAppInfo.packageName`). Ein Browser, der für eine Webseite fragt, bekommt nichts, weil die
App die Herkunft nur mit einer Liste privilegierter Browser samt Zertifikaten prüfen könnte (OI-88). Passkeys bietet
der Anbieter nicht an: Der Kern kann noch keine WebAuthn-Assertions signieren (OI-86).

## Benachrichtigungen ohne Inhalt (AP 3.8, spec/17)

Wer will, schaltet im Tresor „Benachrichtigungen“ ein. Das Handy bekommt dann einen Ping, wenn auf dem Server etwas
Neues liegt, das dieses Konto lesen darf (neue Log-Einträge, Köpfe, Umschläge, Notfall- und Zugriffsanfragen,
Bestätigungsanfragen neuer Geräte), aber nie vom eigenen Schreiben. Der Ping enthält nichts: immer dieselben 21
Bytes `symbolon/v1/push-sync`, mit WebPush (RFC 8291) an die Schlüssel dieses Geräts verschlüsselt.

- **Zustellung ohne Google-Dienste:** UnifiedPush mit einer Verteiler-App (z. B. **ntfy** aus F-Droid), die mit
  einem Push-Server verbunden ist, den der Symbolon-Betreiber erlaubt (`SYMBOLON_PUSH_ORIGINS`, `docs/betrieb.md`).
  Kein FCM, keine Play-Dienste. Das AND_3-Protokoll ist direkt mit Broadcasts umgesetzt (`push/UnifiedPush.kt`);
  die Connector-Bibliothek brächte mehr Abhängigkeiten (Tink, AndroidX) als Code spart. Gibt es mehrere
  Verteiler, nimmt die App den ersten (nach Paketname); eine Auswahl folgt mit den Einstellungen (OI-75).
- **Ablauf:** Einschalten erzeugt ein zufälliges Token (128 Bit), ein P-256-Schlüsselpaar und ein `auth`-Geheimnis
  und meldet die App beim Verteiler an (`REGISTER`, auf Android 14+ mit geteilter Identität, sonst mit einem
  unveränderlichen `PendingIntent`; ohne `message`, ohne VAPID). Der Verteiler schickt den Endpunkt
  (`NEW_ENDPOINT`); die App meldet ihn beim nächsten Entsperren und nach jedem Entsperren erneut beim Server an
  (`registerPush`). Alle 30 Tage erneuert sie Token, Endpunkt und Schlüssel. Ausschalten meldet bei Verteiler und
  Server ab und vergisst alles.
- **Empfang:** Der Empfänger `PushReceiver` muss exportiert sein (der Verteiler ist eine andere App), also kann
  jede App ihm etwas schicken. `PushHandler` verwirft alles ohne das eigene Token, alles, was nicht unter den
  Schlüsseln dieses Abonnements entschlüsselt, und jeden anderen Klartext als den konstanten Ping. Ein gültiger
  Ping plant nur den Sync-Job (`PushSyncService`, JobScheduler mit fester Id und Netzbedingung, kein WorkManager):
  viele Pings vor dem Lauf sind ein Sync. Der Job ruft `pushReceived()`, also den normalen Sync mit allen
  Prüfungen. Ist die App gesperrt, zeigt er eine einzige Meldung „Es gibt Neues. Zum Abgleichen entsperren.“
  (feste Id, kein Inhalt, keine Anzahl), die beim Entsperren verschwindet.
- **Was andere lernen:** Der Push-Server sieht, wann auf dem Konto etwas passiert, nicht was; die Schlüssel des
  Abonnements schützen keine Tresordaten, sie liegen in den privaten Einstellungen (ohne Sicherung). Ein Server,
  der Pings unterdrückt oder fälscht, verzögert höchstens; der Sync bei Benutzung bleibt maßgeblich.
- **Grenzen:** Akku-Sparmodi einiger Hersteller halten Verteiler und App an; dann den Verteiler ausnehmen.
  Gerätetests mit einem echten Verteiler fehlen (OI-183).

## Tests

| Was | Wie | Wo |
|---|---|---|
| Go: `core/autofill` | Tabellen, Fuzz-Ziel, 100 % Anweisungen und Bedingungen, gomutant 100 % | `make cover`, `make condcov`, `make gomutant` |
| Go: `internal/vaultapp` (Autofill, Speicherart) | Memserver-Welten, gobco ≥ 95 % | `make condcov` |
| Go: `mobile` | Memserver-Welt ohne Netz: Kopplung, Lesen, Sperre, Fehlercodes des Keystore, Autofill, Speicher; Golden-Test der Exporte; gobco ≥ 95 % (100 %) | `make test`, `make condcov` |
| Kotlin: ViewModel, Autofill-Felder und -Ziel, Fehlercodes | 20 JUnit-Tests auf der JVM mit einem Fake-Backend (ohne native Bibliothek) | `make android-app` |
| Kotlin: Benachrichtigungen | WebPush gegen RFC 8291 und `spec/test-vectors/webpush.json` (gemeinsam mit Go), `PushHandlerTest` (gefälschte, verfälschte, fremde und wiederholte Pings lösen nur den Sync aus oder nichts), `PushControllerTest` (Ein, Anmelden nach dem Entsperren, Ablehnung, Rotation nach 30 Tagen, Aus), Schalter im ViewModel | `make android-app` |
| Android Lint | Warnungen als Fehler, Sicherheitsprüfungen `fatal` | `make android-app` |

**Nicht automatisiert** (kein Emulator im Container; KVM und die Last auf dem Entwicklungsrechner lassen
Instrumentation-Tests derzeit nicht zu): Compose-UI-Tests, Espresso mit `AccessibilityChecks` (Gate G3), Tests auf
einem echten Keystore. Barrierefreiheit ist im Code angelegt (Überschriften-Semantik, Live-Region für Meldungen,
Textknöpfe mit sprechender Beschriftung, Standardgrößen von Material 3); die automatische Prüfung folgt mit den
Emulator-Tests (OI-87).

## Manuelle Prüfung

Auf einem Gerät mit Android 11 oder neuer (Debug-APK: `adb install android/app/build/outputs/apk/debug/app-debug.apk`):

1. App starten: Einrichtungsbildschirm. Server (`https://…`), Konto und Gerätename eingeben, „Kopplung starten“: Die
   Systemabfrage (Fingerabdruck oder Geräte-PIN) erscheint, danach der Kopplungscode.
2. Auf einem Gerät des Kontos `symbolon pair --accept` ausführen und den Code eintippen: Die App zeigt den Tresor.
3. Eintrag öffnen, Passwort anzeigen und verbergen, kopieren: Die Zwischenablage zeigt keine Vorschau (Android 13+)
   und ist nach 30 s leer. TOTP-Code wechselt mit der Periode.
4. Screenshot versuchen: wird verweigert; die App in den letzten Apps zeigt kein Bild.
5. Bildschirm aus und wieder an: Die App ist gesperrt; „Entsperren“ fragt erneut.
6. Einstellungen → Passwörter und Konten → Autofill-Dienst „Symbolon“ wählen. In Chrome auf einer Seite, für die ein
   Login mit `https://<host>` existiert, das Passwortfeld antippen: „Titel · Benutzer“ erscheint; Auswahl fragt bei
   gesperrter App nach der Entsperrung und füllt beide Felder. Auf einer anderen Domain erscheint nichts.
7. Eine App mit Login, für die ein Eintrag `androidapp://<paket>` existiert: Autofill bietet ihn an; eine andere App
   nicht.
8. Android 14+: Symbolon als Anbieter im Credential Manager einschalten; eine App, die Passwörter über Credential
   Manager anfragt, bekommt den Eintrag ihres Pakets.

## Offene Punkte

OI-85 (Speicher und Laufzeit des Entsperrens: Gesundheitsprüfung, iOS-Erweiterung), OI-86 (Passkey-Anbieter),
OI-87 (Emulator-Tests: Compose-UI, Espresso `AccessibilityChecks`, Keystore), OI-88 (Browser-Liste mit
Signaturzertifikaten, Herkunft im Credential Manager), OI-89 (Speichern über Autofill, Bearbeiten in der App), OI-90
(Release: Signierschlüssel, Play-Store, reproduzierbarer Vergleich, F-Droid), dazu OI-74 (Entsperren braucht den
Server, gilt auch hier) und OI-73 (keine Konto-Wartung in der App); Benachrichtigungen: OI-181 (VAPID), OI-183 (Gerätetests, Akku-Sparmodi).
