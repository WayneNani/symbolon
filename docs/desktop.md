# Desktop-App (`symbolon-desktop`)

Stand: AP 2.2, 2.12 (SSH-Agent) und 4.3 (Auto-Type), Linux zuerst; macOS siehe [unten](#unter-macos). Bei Widersprüchen gilt `spec/` (vor allem spec/07 §2.4). Entscheidungen und Begründungen:
[entscheidungen.md](entscheidungen.md) (2026-11-23, AP 2.2).

Die Desktop-App ist der Go-Kern mit der gemeinsamen React-Oberfläche aus `ui/` in der Webview des Systems
(WebKitGTK unter Linux, WKWebView unter macOS), verbunden über **Wails v2.17.1**. Sie ist ein **eigenes Gerät** des
Kontos mit eigenem Datenverzeichnis und eigenem Geräteschlüssel; sie wird per Kopplungscode mit einem vorhandenen Gerät (zum Beispiel der
CLI) verbunden.

## Aufbau

| Pfad | Inhalt |
|---|---|
| `internal/vaultapp` | Logik der App ohne Wails und ohne cgo: Gerätedatensatz, Kopplung, Entsperren und Sperren (Leerlauf mit injizierbarer Uhr), Sync, die schmalen Bindings (`Bindings`, eine Methode pro Methode von `VaultBackend`), Zwischenablage mit Ablauf, Fehlercodes, SSH-Agent im App-Prozess (`sshagent.go`). Getestet mit dem Memserver, ohne Netz |
| `internal/sshlocal`, `internal/agentsock`, `core/sshagent` | Mit der CLI geteilt: Einstellungen und Protokoll des Agenten (verschlüsselt unter K_state), Socket, Peer-Prüfung, Annahme-Schleife, Protokoll und Regeln (spec/09) |
| `internal/keystore` | Schlüsselspeicher für das Plattform-Secret (spec/07 KS-1…KS-7): Schnittstelle `Store`, Secret Service (gesperrte eigene Sammlung) über die kleine Schnittstelle `SecretAPI`, Datei nur auf ausdrücklichen Wunsch; der TPM2-Speicher (KS-17…KS-24, `internal/keystore/tpmstore` über `internal/tpm2` und go-tpm) gehört zur CLI und unter Linux zur App (KS-25) |
| `desktop/` | Eigenes Go-Modul `github.com/WayneNani/symbolon/desktop` (Apache-2.0): Wails-Hülle (`main.go`), Wails-Runtime als Zwischenablage, Dateidialoge und Browser (`runtime.go`), Navigationssperre und IPC-Filter (`guard.go`, `guard_linux.c`, `guard_darwin.m`, cgo), alles Übrige je System in `platform_<os>.go` und `clipboard_<os>.go` |
| `desktop/internal/dbusapi` | D-Bus: logind (Bildschirmsperre, Ruhezustand mit kurzem Aufschub bis zur Sperre); den Secret Service (`keystore.SecretAPI`) spricht `internal/keystore/secretbus` an, das auch die CLI nutzt |
| `desktop/internal/portal`, `desktop/autotype_linux.go`, `core/autotype`, `internal/vaultapp/autotype.go` | Auto-Type (spec/25): Client des XDG-RemoteDesktop-Portals, Fenster und Fokus der App, Sequenzen und Lauf |
| `desktop/internal/enclave` | Nur macOS: Secure Enclave über CryptoKit für den Schlüsselspeicher `keystore.Enclave` (spec/07 KS-26…KS-30). Der Swift-Teil wird vorher mit `go generate ./internal/enclave` gebaut (Command Line Tools genügen). `SYMBOLON_TEST_ENCLAVE=1 go test ./internal/enclave` prüft auch die echte Abfrage; ohne die Variable erscheint keine. Die CI baut das Paket nicht |
| `desktop/internal/shell` | Header des Asset-Servers (CSP mit `frame-ancestors 'none'`), Prüfung des eingebetteten UI-Bündels, Regel des IPC-Filters (`AllowMessage`) |
| `ui/desktop.html`, `ui/src/entries/desktop.tsx`, `ui/src/backend/wails.ts` | Einstieg der App und `WailsBackend` (ruft `window.go.vaultapp.Bindings.<Methode>`) |

Warum ein eigenes Modul: Wails braucht cgo und die GTK/WebKitGTK-Header. Im Hauptmodul bleiben `go build ./...`,
`go vet ./...`, `govulncheck` und alle Gates ohne diese Header grün, und Wails mit seinen Abhängigkeiten steht nicht
im `go.mod` von CLI und Server. Das Modul `desktop/` bindet das Hauptmodul per `replace ../` ein.

## Bauen

Reproduzierbar im Container (debian 13 mit `libgtk-3-dev` und `libwebkit2gtk-4.1-dev`, Go 1.27.5 und Node 24.22.2
mit SHA-256 festgenagelt):

```sh
make desktop                                    # auf einem Rechner mit Podman
make desktop PODMAN="distrobox-host-exec podman" # aus einer Distrobox
# Ergebnis: out/desktop/symbolon-desktop (Linux amd64)
```

Der Container-Build installiert die UI mit `npm ci --ignore-scripts`, baut den Einstieg der App
(`npm run build:desktop`, nach `ui/dist-desktop`), kopiert ihn nach `desktop/frontend/dist` (`index.html`, `assets/`),
führt die Tests des Moduls `desktop/` aus (die D-Bus-Tests gegen einen privaten `dbus-daemon`), baut mit
`-trimpath -buildvcs=false -ldflags "-s -w -buildid="` und den Tags `desktop,production,webkit2_41` und startet die
App zum Schluss unter Xvfb (`tools/desktop/smoke.sh`: das Programm läuft und hat sein Fenster „Symbolon“).
GTK und WebKitGTK sind dynamisch gelinkt und kommen von der Distribution (bekannte Schwäche, konzept 9.3).

Ohne Container (GTK-Header, `dbus-daemon`, Xvfb installiert):

```sh
(cd ui && npm ci --ignore-scripts && npm run build:desktop)
rm -rf desktop/frontend/dist/assets && cp -r ui/dist-desktop/assets desktop/frontend/dist/ \
  && cp ui/dist-desktop/desktop.html desktop/frontend/dist/index.html
make desktop-check                               # go vet und go test im Modul desktop/
(cd desktop && go build -tags desktop,production,webkit2_41 -o symbolon-desktop .)
tools/desktop/smoke.sh desktop/symbolon-desktop
```

Ein Binary ohne UI-Bündel (nur der Platzhalter `desktop/frontend/dist/.gitkeep`) startet nicht, sondern meldet
„built without the UI“. Das `wails`-CLI wird nicht gebraucht: Die Bindings legt die Wails-Runtime zur Laufzeit an.

Tests der Logik laufen mit den normalen Gates des Hauptmoduls (`make test`, `make race`, `make mcdc-rest` mit
`internal/keystore` und `internal/vaultapp` bei ≥ 90 %). Die Pakete des Moduls `desktop/` ohne GTK prüft
`make desktop-mcdc` (mutonce ≥ 90 % für `internal/dbusapi`, `internal/portal` und `internal/shell`); `make desktop-check` führt
`go vet` und die Tests des Moduls aus (mit GTK-Headern und `dbus-daemon`). Die Golden-Datei der Binding-Oberfläche liegt in
`internal/vaultapp/testdata/bindings.golden`; die Methodenliste, die das UI liest, in
`ui/src/backend/desktop-methods.json`. Eine Änderung der Oberfläche: `go test ./internal/vaultapp -run Golden -update`
und beide Dateien im selben Commit prüfen. Fehlercodes, Meldungs- und Feldarten stehen in
`ui/src/backend/values.json` (`-run Values -update`); Tests vergleichen damit die Listen des UI und der Android-App.

### macOS

Auf einem Mac mit Apple-Chip, mit den Command Line Tools (kein Xcode): zuerst das UI wie oben ohne Container bauen
und nach `desktop/frontend/dist` kopieren, dann

```sh
tools/desktop/macos.sh                           # Ergebnis: out/desktop/Symbolon.app
```

Im Bundle liegt auch die CLI (`Symbolon.app/Contents/MacOS/symbolon`), mit Security-Keys und abgeschottetem Import. Sie
ist wie unter Linux ein eigenes Gerät. Für den Aufruf im Terminal genügt ein Link in einem Verzeichnis aus `$PATH`.

Die App ist nur für diesen Mac signiert (ad hoc, mit gehärteter Laufzeit); fertige Pakete brauchen eine Developer ID
und kommen später. Die Tests: `(cd desktop && go generate ./internal/enclave && go test -tags desktop,production ./...)`.
Die CI baut und testet die Mac-Fassung im Job `macos` ([ci.md](ci.md)), ohne Touch ID und Secure Enclave.

## Starten

```sh
out/desktop/symbolon-desktop
```

| Variable | Wirkung |
|---|---|
| `SYMBOLON_DESKTOP_HOME` | Datenverzeichnis; sonst `$XDG_DATA_HOME/symbolon-desktop`, sonst `~/.local/share/symbolon-desktop`; unter macOS `~/Library/Application Support/symbolon-desktop`. Nie das Verzeichnis der CLI |
| `SYMBOLON_KEY_STORE=file` | Geräteschlüssel in einer Datei statt im Secret Service (KS-6): keine Bestätigung beim Entsperren. Nur für Systeme ohne Secret Service, bewusst gewählt |

### Einrichten (Kopplung)

1. Der Einrichtungsbildschirm bietet „Koppeln“ (unten), „Neues Konto“ und „Wiederherstellen“ (nächster Abschnitt).
2. In der App Server, Konto und Gerätename eingeben, „Kopplung starten“. Beim ersten Mal legt der Schlüsselbund-Dienst
   die Sammlung „Symbolon“ an und fragt nach ihrem **Passwort** (das ist die Rechner-PIN aus konzept 9.5).
   Vorher muss ein Gerät des Kontos „Gerät hinzufügen“ gestartet haben (nächster Absatz, Android-App oder
   `symbolon pair --accept`): Nur dann nimmt der Server die Kopplung an (spec/05 PR-11).
3. Die App zeigt den Kopplungscode (130 Bit). Ihn auf jenem Gerät eintippen. Nur Codes eintippen, die das eigene
   Gerät anzeigt.
4. Die App übernimmt die Übergabe (Hochwassermarken, Köpfe, Pins; spec/07 §5) und ist entsperrt.

Ein weiteres Gerät nimmt die App unter „Einstellungen“ → „Geräte“ → „Gerät hinzufügen“ auf (`adddevice.go`, spec/05
PR-10): Kopplungsfenster öffnen (10 Minuten), Code eintippen, Name und Schlüsselspeicher prüfen, hinzufügen. Dieselben
Aufrufe nutzt die Android-App.

### Neues Konto, Wiederherstellen, Gerätebestätigung (OI-75)

Dieselben Abläufe wie `symbolon init`, `symbolon recover` und `symbolon confirm` / `confirm --accept`, über
`internal/vaultapp` (`onboard.go`, `confirm.go`):

- **Neues Konto:** Server, Konto, Gerätename, optional die Passkey-RP-ID (leer: `symbolon.space`; geprüft wie in
  der CLI und mit der RP-ID des Servers verglichen, die App übernimmt nie den Wert des Servers) und das
  Einladungstoken. Die App legt das Geheimnis im Schlüsselbund an und zeigt das Wiederherstellungsblatt einmal
  (druckbar, mit RP-ID). Erst wenn ein Code wieder eingetippt ist, entsteht das Konto beim Server; dann ist die App
  entsperrt. Abbrechen oder dreimal ein falscher Code verwerfen alles samt Schlüsselbund-Eintrag. Schlägt ein Upload
  fehl, nachdem der Server das Konto angelegt hat, bleibt das Gerät nicht stehen; das Handle ist dann vergeben (wie
  bei einem abgebrochenen `symbolon init`).
- **Neues Konto mit Sicherheitsschlüssel** (spec/05 §1.1, `keysetup.go`; vorausgewählt, wenn die App Keys
  erreicht): dieselben Eingaben, dann wird der angesteckte Key eingerichtet (die App fragt nach der PIN, wenn der Key sie
  verlangt, und zeigt jede der vier Berührungen mit ihrem Zweck), bekommt auf Wunsch einen Namen, und die App bittet
  gleich um einen zweiten. Die App prüft jeden Key (KS-14c) und zeigt „Herkunft bestätigt“ oder eine
  Warnung; nur wenn alle Keys bestehen, registriert sich das Gerät als hardwaregeschützt. Das Geheimnis existiert
  nur in den Umhüllungen der Keys, ohne Schlüsselbund-Eintrag. Nach dem Blatt und dem eingetippten Code schreibt
  die App zuerst lokal (Gerätedatensatz und ein versiegeltes Einrichtungsjournal) und legt erst dann das Konto beim
  Server an. Ist der Server nicht erreichbar, schließt das nächste Entsperren mit dem Key die Einrichtung ab; lehnt
  er ab (z. B. ein ungültiges Einladungstoken), kann man die Einrichtung auf dem Sperrbildschirm verwerfen, auch nach
  einem Neustart der App. Danach trägt die App als letzten Schritt jeden Key als **Kontoschlüssel** (Passkey des
  Kontos) ein (`keyauthority.go`, zweimal berühren; der Dialog kommt nach jedem Entsperren wieder, bis der Key
  eingetragen ist oder „Nur für dieses Gerät“ gewählt wurde): Mit Key und PIN lässt sich dann ein neues Gerät anmelden, das
  unbestätigt bleibt und allen Geräten gemeldet wird. Wer „Nur dieses Gerät schützen“ wählt, behält die Keys als
  Schlösser dieses Geräts; registrieren lässt sich ein Key später jederzeit in den Einstellungen. Auch ein Key, der
  später in den Einstellungen dazukommt, wird gleich Kontoschlüssel, außer „Nur für dieses Gerät“ ist angehakt.
- **Koppeln und Wiederherstellen mit Security-Key** (`joinkeys.go`): Dieselbe Wegwahl wie beim neuen Konto. Die Keys
  werden verankert, bevor das Gerät beitritt: beim Koppeln vor dem Kopplungscode (dafür fragt die App die RP-ID des
  Kontos, Standard `symbolon.space`), beim Wiederherstellen nach dem Fingerabdruck-Vergleich und vor dem Code. Ein
  gekoppeltes Gerät übernimmt einen Key, der schon Kontoschlüssel ist, ohne zweiten Passkey (KS-13b, „Als
  Kontoschlüssel registrieren“); ein wiederhergestelltes Gerät bietet das erst nach der Gerätebestätigung an.
- **Mit Security-Key anmelden** (`signinkeys.go`, SK-7): Auf einem neuen Gerät genügt ein Key, der schon
  Kontoschlüssel ist: Server, Konto, Gerätename und RP-ID eingeben, die Keys dieses Geräts verankern, dann einmal
  berühren. Die App prüft, dass der Server genau die benutzte Anmeldung bestätigt und das Kontoprotokoll diesen Key
  für seinen Kontoschlüssel führt; sonst verwirft sie die Anker. Danach ist die App entsperrt, das Gerät aber
  **unbestätigt** wie nach einer Wiederherstellung. Ohne Schlüsselbund bietet die App alle vier Wege nur mit Keys an.
- **TPM mit PIN** (Linux, spec/07 KS-25, `newkey.go`): Neues Konto, Koppeln und Wiederherstellen gehen auch „Mit dem
  TPM-Chip dieses Computers und einer PIN“. Das TPM versiegelt den Geräteschlüssel, der Sperrbildschirm und der Export
  fragen nach der PIN. Der Benutzer muss in der Gruppe `tss` sein
  ([cli.md „TPM einrichten“](cli.md#tpm-einrichten---key-store-tpm2-07-ks-17ks-24), dort auch zu PIN-Länge und Sperre); sonst
  nennt die App den Befehl. Ein bestehendes Gerät wechselt nicht, es wird neu gekoppelt. Im Flatpak reicht der
  Geräte-Vermittler nur die Befehle durch, die der Schlüsselspeicher braucht (spec/27 HB-11).
- **Wiederherstellen:** Server, Konto, Gerätename und die RP-ID vom Blatt. Die App zeigt den Konto-Fingerabdruck zum
  Vergleich mit dem Blatt; erst nach „Ja, er stimmt“ fragt sie den Code. Ein Code, der nicht passt, darf erneut
  eingegeben werden. Danach ist die App entsperrt, das Gerät aber **unbestätigt** und kann nur lesen.
- **Gerätebestätigung** (Einstellungen): Ein unbestätigtes Gerät zeigt einen Code und wartet auf ein bestätigtes
  Gerät (bis 10 Minuten, oder bis die App sich sperrt). Auf dem bestätigten Gerät den Code eintippen: die App zeigt,
  welches Gerät fragt und wer es hinzugefügt hat, und bestätigt nach Rückfrage genau dieses. Danach schließt das
  wiederhergestellte Gerät die Wiederherstellung ab: der benutzte Code wird entfernt und beim Server gesperrt, das
  Konto bekommt neue Schlüssel. Bricht dieser Upload ab, sperrt sich die App; das nächste Entsperren macht weiter.
  Gibt es kein anderes Gerät mehr, zeigt „Kein anderes Gerät mehr …“ stattdessen alle Geräte und Codes, die das Konto je
  hatte, die entfernten hervorgehoben; erst wer sie als die eigenen erkennt, bestätigt damit (CF-5, wie `symbolon confirm
  --history`). Ein Alarm der Transparenz sperrt diesen Weg (CF-7).

### Entsperren und Sperren

- **Fehlt der lokale Zustand** (`sync/state`, spec/07 CS-23), entsperrt die App nicht mit einem leeren, sondern sagt es
  und ändert nichts: Eine zurückgespielte Kopie der Datei zählt wie bisher. „Neu beginnen …“ übernimmt nach einer
  Rückfrage, was der Server jetzt zeigt (wie `symbolon status --new-state`); das Gerät liest danach nur, bis du es mit
  einem anderen Gerät bestätigst. Hat ein anderes Programm den Zustand geändert (CS-4a), schreibt die App nichts und
  öffnet ihn neu; der Vorgang gelingt beim nächsten Versuch.
- **Entsperren**: Die App bittet den Secret Service, die Sammlung zu entsperren; der Schlüsselbund-Dienst zeigt dazu
  seinen **eigenen** Dialog (nicht die App). Danach liest die App das Plattform-Secret und sperrt die Sammlung sofort
  wieder.
- **Sofort da** (spec/07 CS-24): Direkt danach zeigt die App die Einträge aus der eigenen, geprüften Kopie. Anmeldung und
  Sync laufen im Hintergrund, unten in der Seitenleiste steht so lange „Synchronisiere …“. Ansehen, Kopieren, Einmalcodes und
  Autofill gehen sofort, Speichern wartet auf den Abgleich. Vom Server lädt die App nur, was sie noch nicht hat. Lehnt
  der Server das Gerät ab, sperrt sich die App wieder und sagt es auf dem Sperrbildschirm.
- **Offline** (spec/07 CS-18, CS-19): Ist der Server beim Entsperren nicht erreichbar, öffnet die App **nur lesend**
  die eigene, bereits geprüfte Kopie: das Konto aus der Kopie des eigenen Zweigs im Client-Zustand, die Tresore aus
  der Offline-Kopie (`sync/offline`, unter `K_state`), die eine Engine gegen dieselben Hochwassermarken noch einmal
  prüft. Die Statusleiste zeigt „offline – lokale Kopie“ (`localCopy`); nichts lässt sich schreiben (auch die Favoriten
  nicht, die im persönlichen Tresor stehen und auf allen Geräten gleich sind, spec/04 IT-17), Anhänge, ältere
  Versionen und Links brauchen den Server. Jeder Sync versucht es wieder; erst wenn der Server antwortet, das
  Konto-Log die gespeicherte Marke enthält und der ganze Sync gelingt, ersetzt die Online-Sitzung die lokale. Ein
  Server, der mit älterem Stand zurückkommt, fällt wie beim normalen Entsperren auf (Rollback), die lokale Ansicht
  bleibt. Liefert der Server beim Entsperren eine Gabelung des Konto-Logs, öffnet die App ebenso nur lesend auf dem
  eigenen Zweig (FR-4). Dasselbe gilt, wenn der Server einen älteren Stand zeigt oder ihm Änderungen des persönlichen
  Tresors fehlen. Was dann zu tun ist, steht unter „Meldungen“ („Störungen“ unten). Eine entsperrte App, die den Server verliert,
  wechselt nie auf die Kopie. Die Kopie hält nur, wofür der gespeicherte Zustand bürgt, und wird nach jedem Sync und
  beim Sperren geschrieben. Grenze: Wer das Gerät stiehlt und die Anwesenheitsprüfung des Schlüsselbunds besteht,
  liest die Kopie ohne Server; das Entfernen des Geräts sperrt sie nicht (deshalb nennt der Entfernen-Dialog die
  Einträge, deren Geheimnisse man ändern sollte).
- **Sperren**: nach 5 Minuten ohne Bedienung, bei Bildschirmsperre und vor dem Ruhezustand (logind über den
  System-Bus), mit Strg+L oder beim Beenden. Die App verwirft dann Schlüssel und alle entschlüsselten Einträge und leert
  die Zwischenablage, falls sie noch einen kopierten Wert enthält. Die Sperre wartet nicht (spec/07 KS-5a): Ein offener
  Dateidialog, ein langsamer Server oder ein laufender Up- oder Download hält sie nicht auf. Solche Vorgänge bricht sie
  ab; eine danach gewählte Datei wird verworfen, und was der Server schon ausgeführt hat, übernimmt das nächste
  Entsperren. Das gilt auch für die Sperre nach Leerlauf: Ein großer Import, der länger als die eingestellte Zeit läuft,
  ohne dass jemand die App bedient, endet mit ihr (schon geschriebene Einträge bleiben). Nur Einrichtung und Kopplung
  laufen zu Ende, danach ist die App gesperrt. Vor dem Ruhezustand bittet die App logind um einen kurzen Aufschub, bis
  sie gesperrt ist (KS-5b, höchstens 5 Sekunden); ohne logind schläft der Rechner wie bisher sofort ein.
- **Zwischenablage**: Kopierte Werte tragen den Hinweis für Passwortmanager (`x-kde-passwordManagerHint`), damit
  Zwischenablage-Verläufe wie Klipper, CopyQ, GPaste oder cliphist sie nicht aufzeichnen. Sie landen nur in der
  normalen Zwischenablage, nicht in der Auswahl für die mittlere Maustaste. Ein Verlauf, der den Hinweis nicht kennt,
  speichert sie trotzdem; dort hilft nur, die App in seinen Einstellungen auszunehmen.
- **Wichtig:** Im Dialog des Schlüsselbunds **nicht** „automatisch entsperren, wenn ich angemeldet bin“ wählen und der
  Sammlung kein leeres Passwort geben. Sonst gibt es keine Anwesenheitsprüfung mehr (KS-7).
- **Mit Sicherheitsschlüssel entsperren** (spec/07 KS-9…KS-11, KS-14, AP 2.3): unter Einstellungen →
  Sicherheitsschlüssel einen Key hinzufügen (genau einen FIDO2-Key mit `hmac-secret` und PIN oder Fingerabdruck
  angeschlossen; bis zu vier Keys pro Gerät, jeder entsperrt allein). Das Einrichten braucht vier Berührungen und die
  PIN einmal: Die App prüft dabei, ob der Key Berührung und Prüfung trennt und stabil antwortet (KS-14c), und lehnt
  einen ungeeigneten Key ab („Schlüssel ungeeignet“). Die App legt auf dem Key einen eigenen, nicht auffindbaren Credential an (für die RP-ID des
  Kontos, Standard `symbolon.space`, die beim Koppeln vom anderen Gerät kommt; keine Autorität, der Server erfährt
  nichts) und legt das Plattform-Secret, umhüllt mit einem aus `hmac-secret`
  abgeleiteten Schlüssel, im Geräte-Datensatz ab. Der Sperrbildschirm zeigt dann zusätzlich „Mit
  Sicherheitsschlüssel entsperren“: berühren, PIN im Dialog der App eingeben (sie geht nur an den Key und wird nicht
  gespeichert). Die Systemanmeldung bleibt daneben möglich, bis man „Nur noch mit Sicherheitsschlüssel entsperren“
  wählt: Dann löscht die App die Kopie im Schlüsselbund, und nur die eingetragenen Keys öffnen das Gerät (KS-11); der
  letzte Key lässt sich dann nicht mehr entfernen, deshalb besser zwei Keys eintragen. Vorher muss ein eingetragener
  Key das Gerät einmal öffnen (Berührung, PIN). Der
  Geräte-Datensatz nennt das Modell jedes Keys (AAGUID); eine Sicherung des Datenverzeichnisses verrät es also. Beim
  Einrichten prüft die App die Attestierung des Keys gegen die eingebaute Liste der Hersteller-Roots (zuerst Yubico):
  Bestanden zeigt sie das Modell mit „Herkunft bestätigt“, sonst „Herkunft nicht bestätigt“ (der Key funktioniert
  trotzdem, das Gerät gilt dann aber nicht als hardwaregeschützt). „Entfernen“ löscht die
  Umhüllung eines Keys, der Credential bleibt auf dem Key (er belegt keinen Platz). Ein anderer oder zurückgesetzter
  Key entsperrt nicht. Außerhalb von Flatpak greift die App wie die CLI direkt auf `/dev/hidraw*` zu (`docs/cli.md`,
  Security-Keys). **Im Flatpak** bekommt sie keinen Gerätezugriff (`--device=dri` reicht nicht); den Key reicht ihr
  der Geräte-Vermittler `space.symbolon.Desktop.Hid` (spec/27), ein eigenes kleines Flatpak (`symbolon-hid.flatpak`
  im Release), das der Session-Bus bei Bedarf startet: Er öffnet nur USB-hidraw-Knoten mit FIDO-Kennung und gibt der
  App deren Dateideskriptoren; alles CTAP, PIN und `hmac-secret` bleiben in der App, die jeden Deskriptor selbst
  prüft (kein uhid, nur USB, FIDO-Kennung). Ohne Vermittler meldet die App „Vermittler nicht erreichbar“ mit dem
  Installationshinweis (27 HB-6). Notweg:
  `flatpak override --user --device=all space.symbolon.Desktop` gibt der App selbst alle Geräte frei; dann versucht
  sie `/dev/hidraw*` zuerst (27 HB-5). Ein FIDO2-Portal (credentialsd) ersetzt den Vermittler, sobald es
  `hmac-secret`/PRF durchreicht und in den Distributionen ist (OI-275).

## Unter macOS

Was anders ist als unter Linux:

- **Schlüsselspeicher:** Secure Enclave statt Secret Service. Touch ID oder das Anmeldepasswort entsperrt; das Gerät
  gilt als hardwaregeschützt. Security-Keys gehen wie unter Linux, ohne Vermittler.
- **Sperren** auch beim Wechsel zu einem anderen Benutzer.
- **Zwischenablage:** Der Hinweis heißt `org.nspasteboard.ConcealedType`; kopierte Werte gehen nicht über die
  allgemeine Zwischenablage an andere Geräte. Fremde Inhalte liest die App nie.
- **Browser-Erweiterung:** Der Host `symbolon-nm` liegt in der App (`docs/extension.md`, Installation). Safari: OI-130.
- **Noch nicht dabei:** Auto-Type (OI-262) und Updates (brauchen signierte Releases).

## SSH-Agent (AP 2.12)

Die App bringt einen eigenen SSH-Agenten mit (spec/09 §7, SA-23). Er läuft im Prozess der App; Schlüssel verlassen ihn
nie, nur Signaturen.

- **Neuer Schlüssel:** „Neuer Eintrag“ → „SSH-Schlüssel“ erzeugt einen Schlüssel (Ed25519, ECDSA P-256 oder RSA 4096) oder
  nimmt einen vorhandenen. Im Eintrag speichert „Als Datei speichern …“ den privaten Schlüssel nach einer Rückfrage und
  einer neuen Entsperrung (nicht, wenn die Org des Tresors Exporte verbietet).
- **Git-Commits signieren:** „Git-Commits signieren …“ im Eintrag erlaubt dem Schlüssel auf diesem Gerät den Namensraum
  `git` und kopiert die drei `git config`-Befehle. Wird der Schlüssel im Eintrag ein anderer, endet die Erlaubnis.
- **Einschalten:** In einem SSH-Schlüssel-Eintrag unter „SSH-Agent“ wählen: „Bei jedem Entsperren laden“ oder „Einmal
  laden (bis zum Sperren)“, dazu optional eine Lebensdauer und „Bei Bedarf entsperren“. Diese Einstellungen gelten nur
  für dieses Gerät (die App ist ein eigenes Gerät, sie liest nie die Einstellungen der CLI). In der Seitenleiste unter
  „SSH-Agent“: Agent an/aus, Socket, Hinweis für `~/.ssh/config` und das Signatur-Protokoll (90 Tage, nur lokal).
- **Socket:** `$XDG_RUNTIME_DIR/symbolon/ssh-agent.sock` (macOS: `~/.symbolon/s/agent.sock`), derselbe Pfad wie bei `symbolon ssh-agent`. Er wird beim
  ersten Entsperren geöffnet, bei dem ein Schlüssel geladen wird, und bleibt offen, solange die App läuft (auch
  gesperrt). Läuft schon ein Agent der CLI, meldet die App „belegt“ und übernimmt beim nächsten Synchronisieren.
  Läuft die App, startet `symbolon ssh-agent` keinen zweiten Agenten, sondern gibt nur den Socket aus (SA-24).
- **Nutzung:** pro Host in `~/.ssh/config`

  ```
  Host example.org
    IdentityAgent /run/user/1000/symbolon/ssh-agent.sock
  ```

  oder `export SSH_AUTH_SOCK=…` für eine Shell.
- **Bestätigung:** Jede Signatur fragt in einem Dialog der App: Eintrag, Kommentar und Fingerabdruck des Schlüssels,
  Anmeldung (Benutzer, Host-Schlüssel des Ziels) oder Signatur (Namensraum), Warnungen bei ungebundener oder
  weitergeleiteter Anfrage, anfragendes Programm. „Ablehnen“ hat den Fokus; „Einmal erlauben“ und „10 Minuten
  erlauben“ werden erst nach einer Sekunde aktiv; nach 30 s ohne Antwort ist abgelehnt. Das Fenster kommt dazu nach
  vorn. „10 Minuten“ gilt für denselben Schlüssel, Benutzer und Ziel-Host-Schlüssel (bei Signaturen: Namensraum)
  und fehlt bei weitergeleiteten und bei ungebundenen Anmeldungen: Ohne Bindung ist das Ziel unbekannt, ein Ja
  gälte sonst für jeden Server und jeden Benutzer.
- **Sperren:** Jede Sperre der App (Strg+L, Leerlauf, Bildschirmsperre, Ruhezustand) verwirft die
  Schlüssel des Agenten. Schlüssel mit „Bei Bedarf entsperren“ bleiben gelistet; eine Signaturanfrage löst dann die
  Entsperrung über den Schlüsselbund aus (dessen eigener Dialog), danach folgt die Bestätigung.
- **Grenzen:** Gegen andere Nutzer schützen Socket-Rechte und Peer-Prüfung, gegen Inhalte der Webview die CSP und der
  IPC-Filter. Unter **X11** kann ein Programm desselben Nutzers den Dialog lesen und fernsteuern; dort schützt die
  Bestätigung nicht gegen Schadcode des Nutzers (Wayland trennt die Fenster). Bestätigung mit Polkit, Touch ID oder
  Windows Hello: OI-122. Windows (Named Pipe): OI-120. Ziel-Regeln lassen sich in
  der App noch nicht einstellen (OI-123); dafür `symbolon ssh-agent`.

## Browser-Erweiterung (AP 2.4)

Die App öffnet beim Start den Socket `$XDG_RUNTIME_DIR/symbolon-browser/browser.sock` (macOS: `~/.symbolon/s/browser.sock`)
für die Browser-Erweiterung (spec/14, `docs/extension.md`). Kopplungen bestätigst du im Dialog der App mit dem Code
aus der Erweiterung; die Seitenleiste „Browser-Erweiterung“ nennt den Befehl, der die Browser verbindet, listet gekoppelte Erweiterungen und entfernt sie.
„Freigaben“ zeigt je Kopplung, welche Passwörter und Einmalcodes sie bekommen hat (Zeit, Seite, Eintrag, Art; die
neuesten 100, spec/14 BX-42): Steht dort etwas, das du nicht ausgewählt hast, entferne die Kopplung. Die App schreibt
den Eintrag vor der Herausgabe, mit `K_state` verschlüsselt in `browser-releases`; lässt er sich nicht schreiben, gibt
sie nichts heraus. War die Datei beschädigt, beginnt das Protokoll neu und sagt seit wann. Jede Sperre der App beendet
alle Verbindungen der Erweiterungen.

## Auto-Type (AP 4.3, spec/25)

Auto-Type tippt Benutzername, Passwort oder TOTP-Code eines Eintrags in ein **anderes Programm** (einen
Anmeldedialog, ein Terminal, einen Remote-Desktop-Client), wo die Browser-Erweiterung nicht hinkommt. Es ist aus,
bis du es unter Einstellungen → „Auto-Type in andere Programme" einschaltest; die Einstellung gilt nur für dieses
Gerät.

- **So geht es:** In einem Login-Eintrag „In das vorige Fenster tippen" klicken. Symbolon minimiert sich, das
  vorher benutzte Fenster bekommt den Fokus, nach 3 s tippt die App die Sequenz. In der Zeit kannst du ein anderes
  Fenster anklicken; zurück zu Symbolon bricht ab, ebenso „Abbrechen" und jede Sperre. Hat Symbolon selbst den
  Fokus, tippt die App nichts. Die Zwischenablage wird nicht benutzt.
- **Sequenz:** Standard `{USERNAME}{TAB}{PASSWORD}{ENTER}`, pro Eintrag änderbar, nur auf diesem Gerät gespeichert
  (verschlüsselt unter K_state, Datei `autotype`). Erlaubt sind nur `{USERNAME}`, `{PASSWORD}`, `{TOTP}`, `{TAB}`,
  `{ENTER}` und `{DELAY:ms}` (1–5000 ms, zusammen höchstens 10 s), höchstens 32 Teile, kein freier Text, keine
  Befehle oder Tastenkombinationen. Werte mit Zeilenumbrüchen oder anderen Steuerzeichen tippt die App nicht (sie
  würden Enter oder Tab drücken).
- **Zustimmung (Wayland-Portal):** Die App tippt über das XDG-Portal `org.freedesktop.portal.RemoteDesktop`
  (`NotifyKeyboardKeysym`). Beim ersten Tippen nach dem Entsperren zeigt das System einen **eigenen Dialog**, ob
  Symbolon die Tastatur steuern darf (Wortlaut je nach Desktop). Die App verlangt nur die Tastatur, kein Bild, und
  speichert keine Erlaubnis (kein Restore-Token). Die Erlaubnis endet mit dem Sperren, beim Ausschalten und 10
  Minuten nach dem letzten Tippen; danach fragt das System wieder. Erscheint der Dialog, ohne dass du gerade auf
  Auto-Type geklickt hast, kommt er nicht von Symbolon: ablehnen.
- **Grenzen:**
  - Nur in einer **Wayland-Sitzung** mit dem Portal (GNOME, KDE). Unter X11 kann jedes Programm die getippten
    Zeichen mitlesen; dort gibt es kein Auto-Type (OI-260). Sway, Hyprland und andere wlroots-Desktops haben kein
    RemoteDesktop-Portal (OI-263).
  - Symbolon sieht nicht, **welches** Fenster den Fokus hat (Wayland verrät das keinem Programm, OI-264). Es prüft
    nur, dass es selbst ihn nicht hat; dass ein anderes Programm sich den Fokus nimmt, verhindert der Compositor.
  - Programme unter **XWayland** (X11-Programme in einer Wayland-Sitzung) bekommen die Tasten über den X-Server; dort
    können andere X11-Programme mitlesen.
  - Zeichen, die das aktive Tastaturlayout nicht erzeugen kann, lässt der Compositor eventuell weg; das sieht die
    App nicht. Gedrückt gehaltene Modifier wirken mit.
  - Ein eingeschleustes Skript in der Webview kann, solange eine Portal-Sitzung offen ist, Läufe starten (mit dem
    Limit von 60 Werten pro Minute und sichtbar minimiertem Fenster); deshalb ist Auto-Type aus, bis du es
    einschaltest, und die Erlaubnis kurzlebig.
  - Kein globales Tastenkürzel (OI-261), kein macOS und Windows (OI-262). Kein `uinput` (bräuchte Root oder eine
    udev-Regel, die **jedem** Programm erlaubt, Tastaturen anzulegen), kein libei (ein weiteres Binärprotokoll ohne
    Gewinn), kein XTest.
- **Flatpak:** Das Portal ist aus der Sandbox erreichbar; das Manifest braucht keine weitere Freigabe.

## Einstellungen (OI-75)

„Einstellungen“ in der Seitenleiste: Sperren nach Leerlauf (1–60 min, Vorgabe 5), Zwischenablage leeren nach
(10–120 s, Vorgabe 30) und die Leak-Prüfung (Have I Been Pwned, k-Anonymität: nur fünf Hex-Zeichen eines Hashes
verlassen das Gerät; derselbe Client wie in der CLI, `internal/pwned`). Die Einstellungen gelten nur für dieses Gerät,
liegen verschlüsselt unter K_state (`settings`) und wirken sofort. Ist die Leak-Prüfung an, prüft der
Sicherheitsbericht beim Öffnen die Passwörter (nicht die Tresore, deren Org-Richtlinie sie abschaltet) und behält das
Ergebnis bis zur nächsten Synchronisation. Abgefragte Präfixe landen wie bei der CLI verschlüsselt in der Datei
`health` (spec/10 HE-22), sodass eine spätere Prüfung und das nächste Entsperren nur noch neue Präfixe abfragen. Die
Anfrage an den Dienst läuft ohne die Sperre der App: Andere Aufrufe warten nicht, Sperren bricht die Prüfung ab, und ein
Ergebnis für einen inzwischen geänderten Stand wird verworfen. Mit der lokalen Kopie schreibt die App die Datei nicht.
Unter „Geräte“ bekommen Geräte und Kontoschlüssel einen anderen Namen (wie `symbolon devices rename`); hat sich der Name
geändert, steht der aus dem Kontolog daneben. Dort entfernt die App auch ein anderes Gerät des Kontos (wie `symbolon devices rm`): Sie zeigt vorher, welche
Tresore einen neuen Schlüssel bekommen oder neu verankert werden und wie viele Einträge das Gerät lesen konnte, und
dreht nach der Bestätigung die Kontoschlüssel, sperrt das Gerät beim Server und verankert alle Tresore und
Org-Logs neu. Bricht der Upload ab, sperrt sich die App; das nächste Entsperren schließt die Rotation aus dem Journal
ab.

Unter „Wiederherstellungscodes“ legt die App einen neuen Satz an (wie `symbolon recovery-codes new`). Nach der
Rückfrage zeigt sie das Blatt einmal: acht Codes, Server, Konto, Konto-Fingerabdruck und die RP-ID der Passkeys;
„Drucken“ druckt nur das Blatt (im Druckdialog auch als PDF). Gespeichert wird erst, wenn du einen der Codes wieder
eintippst; dann entfernt die App die alten Codes, sperrt sie beim Server und dreht die Kontoschlüssel (ohne alte
Codes kommen die neuen nur dazu). Bis dahin existiert der Satz nur im Speicher: Abbrechen, Sperren und dreimal ein
falscher Code verwerfen ihn, auf der Platte liegt nichts. Die Codes verlassen den Go-Teil genau einmal und zählen zum
Limit für Geheimnisse (60 pro Minute, OI-78); ein eingeschleustes Skript in der Webview könnte einen Satz erzeugen und
bestätigen, aber die Codes nicht hinausschicken (CSP, Nachrichtenfilter). Bricht der Upload ab, sperrt sich die App
wie beim Entfernen eines Geräts.

„Konto löschen“ löscht das Konto wie `symbolon account delete` (spec/05 §15.1): Der Dialog sagt, was verloren geht,
und der Knopf wird erst aktiv, wenn der Kontoname eingetippt ist. Das Gerät signiert die Anfrage mit seiner eigenen
Autorität (AD-1); der Server verlangt, dass sie seit mindestens 7 Tagen registriert ist oder die erste des Kontos
war; sonst nennt die App den Zeitpunkt, ab dem es geht. Ist das Konto einziger Admin eines geteilten Tresors oder einziger Owner einer Organisation mit
weiteren Mitgliedern, lehnt der Server ab und die App nennt sie (AD-4); gelöscht wird dann nichts. Nach der Löschung
sperrt sich die App, entfernt ihre Dateien und das Geheimnis im Schlüsselbund (AD-8) und zeigt die Einrichtung. Klappt
das Aufräumen nicht ganz, sagt sie es dort. Ein unbestätigtes Gerät kann nicht löschen. Sichere deine
Daten vorher mit „Daten exportieren“.

### Daten exportieren (spec/05 §15.2, spec/11 IE-20)

„Exportieren …“ schreibt eine Datei an einen Ort, den du wählst. Vorher fragt der Schlüsselbund noch einmal nach dir, auf
einem Gerät, das nur mit Sicherheitsschlüsseln entsperrt, einer davon (PIN und Berührung).

- **Verschlüsselte Sicherung:** alles, was das Gerät lesen kann, samt Anhängen und Verlauf (wie `symbolon account export`).
  Der Code, der sie öffnet, steht einmal da und wird nirgends gespeichert.
- **Für einen anderen Passwortmanager:** CXF oder CSV, unverschlüsselt, alle Tresore oder einer (wie `symbolon export`).

Die App nennt Tresore, die nicht in der Datei sind (gerade nicht lesbar, oder ihre Org verbietet Exporte), und was das Format
nicht aufnimmt. Die Datei erscheint erst, wenn sie vollständig ist; Sperren bricht den Export ab.

### Notfallzugang (spec/12)

Die Karte „Notfallzugang“ macht alles, was `symbolon emergency` kann: Vertrauenspersonen, Schwelle und Wartezeit festlegen
(nur Kontakte mit geprüfter Sicherheitsnummer), aufheben, als Vertrauensperson anfragen und freigeben. Freigeben geht erst
nach der Wartezeit auf diesem Gerät und nur für die Anfrage, die gerade angezeigt war. Sind genug Anteile da, öffnet „Konto
öffnen …“ das andere Konto neben dem eigenen: als unbestätigtes Gerät, in einem eigenen Verzeichnis. Der Zugang
dazu liegt im Schlüsselbund. Auf dem Sperrbildschirm wechselst du zwischen den Konten und entfernst das andere wieder von
diesem Gerät; im anderen Konto bleibt das Gerät gelistet, bis dessen Besitzer es entfernt.

## Meldungen und Transparenzprotokoll (OI-75, OI-203, OI-151)

„Meldungen“ in der Seitenleiste zeigt, was die CLI bei jedem Lauf als Hinweis ausgibt (`internal/vaultapp/alerts.go`).
Die Zahl am Eintrag ist rot, solange ein Alarm steht; dann zeigt jede Ansicht zusätzlich ein Band „Sicherheitsalarm“.

- **Zustände** bleiben stehen, bis ihre Ursache weg ist, und lassen sich nicht wegklicken: Transparenz-Alarm und
  nicht bestätigte Konflikte (spec/20 TL-7), Zeugen ohne Gegenzeichnung seit 24 Stunden und ein unbezeugter eigener
  Eintrag (TL-9), ein Gerät des Kontos, dessen Meldungen seit 7 Tagen fehlen (07 XC-4), offene Zugriffs- und
  Break-Glass-Anfragen in Tresoren, die das Konto verwaltet (15 BG-6; Break-Glass als Alarm),
  Zugriffs-Nacharbeiten, die nicht klappten, und eine Organisation, in die das Konto wieder eingeladen ist und noch
  aufgenommen werden muss (05 SH-3).
- **Unbekannte Anmeldungen** (05 RV-8): Bei jedem Abgleich vergleicht die App, was beim Server für dein Konto
  angemeldet ist, mit dem Konto-Log. Eine Anmeldung, die das Log nicht kennt oder schon entfernt hat, beendet
  „Anmeldung beenden …“ nach einer Rückfrage (wie `symbolon devices revoke`). In den ersten 10 Minuten steht sie nur
  als Hinweis da, weil gerade ein Gerät dazukommen kann.
- **Notfallanfragen** (12 EA-22): Eine Anfrage gegen das eigene Konto ist ein Alarm, auch wenn sie sich nicht prüfen
  lässt; „Widersprechen …“ entfernt nach einer Rückfrage den Notfallzugang und erneuert die Schlüssel (wie `symbolon
  emergency veto`). Eine unvollständige Liste und eine fehlgeschlagene Prüfung stehen als Warnung da. Anfragen, bei
  denen du Vertrauensperson bist, sind ein Hinweis; freigeben kannst du sie in den Einstellungen unter „Notfallzugang“. Die App prüft nur entsperrt.
- **Ereignisse** verschwinden erst nach „Zur Kenntnis genommen“: Änderungen am Konto-Log durch ein anderes Gerät
  (AL-11: Gerät, Passkey oder Wiederherstellungscode hinzugefügt oder entfernt, Kontoschlüssel erneuert, Abspaltung
  aufgelöst; aufeinanderfolgende Änderungen desselben Geräts als eine Meldung), eine Break-Glass-Freigabe und ein
  abgelaufener Zugriff, die dieses Gerät erteilt oder widerrufen hat. Was zur Kenntnis genommen ist, liegt
  verschlüsselt unter K_state in `alerts` (07 CS-21); eine Datei, die sich nicht öffnen lässt, zeigt wieder alles seit
  der Kopplung. Eigene Änderungen dieses Geräts erscheinen nicht.
- **Transparenz-Alarm bestätigen:** „Prüfen und bestätigen …“ zeigt zuerst den Befund (Art, Baumgrößen, betroffenes
  Konto, Konflikte, Urteil über das eigene Log) und verlangt ein Häkchen „Ich kenne die Ursache“. Dann verwirft das
  Gerät seine Sicht und prüft den Baum von vorn (`symbolon transparency accept`). Findet es wieder einen Widerspruch,
  bleibt der Alarm und der Dialog sagt das. Ohne Server (lokale Kopie) lässt sich nichts bestätigen. „Beweis speichern …“
  schreibt vorher die Aussagen des Servers, die sich widersprechen, in eine Datei (`symbolon transparency evidence`).
- **Störungen:** Zeigt der Server etwas anderes, als dieses Gerät kennt, steht ein Alarm da. Die App wechselt nie von selbst.
  - „Der Server zeigt eine andere Fassung deines Kontos“ (03 FR-4, FR-5, wie `symbolon fork`): „Vergleichen …“ zeigt alle
    Änderungen beider Fassungen mit Unterzeichnern; hinter jedem Namen steht der Anfang der Kennung, denn zwei Geräte können
    gleich heißen. „Klären …“ bereinigt die Fassung des Servers mit einem
    Wiederherstellungscode; hat das ein anderes Gerät getan, fragt „Ja, mitgehen“. Den Zweig eines anderen Geräts aus einer
    Datei nimmt nur die CLI (`symbolon fork resolve --abandoned`).
  - „Der Server zeigt eine andere Fassung von …“ (FR-6 bis FR-8, wie `symbolon vault fork` und `symbolon org fork`): Der
    Vergleich nennt, was du auf den Server übernimmst, was dort nicht gilt und welche Änderungen an Einträgen wieder gelten.
    Verlangt eine Organisation mehrere Zustimmungen, wird die Klärung nur vorgeschlagen; was dieses Gerät eingeschränkt
    hatte, müssen andere Verwalter dann auf dem Server wiederholen, bevor du mitgehen kannst.
  - „Dem Server fehlt etwas, das dieses Gerät kennt“ (28 RU-5, wie `symbolon reupload`): „Fehlendes hochladen …“, nur wenn der Betreiber
    eine Sicherung zurückgespielt hat. Einträge, die danach dazukamen, kann kein Gerät wieder hochladen (RU-6).
  - Ein Tresor, von dem der Server etwas anderes oder zu wenig zeigt, bleibt in der Liste und lässt sich nur lesen.

Das Sicherheitscenter hat die Karte „Transparenzprotokoll“: Baumgröße, bezeugte Größe, die Zeugen mit ihrer letzten
Gegenzeichnung, Alarm und Konflikte, das Urteil über das eigene Konto-Log (spec/20 TL-10) und „Zeugen festlegen“
(Prüfschlüssel, einer pro Zeile, gleicher Name gehört zusammen, höchstens 8 Zeugen, und wie viele gegenzeichnen müssen;
leer und 0 schaltet Zeugen ab, wie `symbolon transparency witness`). Führt der Server eine andere Generation, bestätigt
man sie dort mit der Nummer, die der Betreiber angekündigt hat (CL-1). Jedes Öffnen prüft den Baum; sonst prüft der Abgleich höchstens stündlich
(TL-3b). Mit der lokalen Kopie zeigt die Karte die gespeicherte Sicht und prüft nichts.

Die Karte „Wo deine Anmeldewege liegen“ zeigt je Ort (ein Security Key, das Handy, das Postfach) die Logins, die ihn als
Anmeldeweg nennen (spec/04 IT-16), und bei welchen es der einzige ist. Wege und Tags pflegt man im Eintrag, vorhandene Orte stehen dort
zur Auswahl, und die Suche findet Logins auch über den Ort; ein Klick auf einen Ort
führt hierher, einer auf einen Tag zur Liste seiner Einträge (auch in der Seitenleiste). „Security Key auslesen …“ (spec/05
SK-6a) liest mit der PIN, welche Passkeys auf dem gerade einzigen angeschlossenen Schlüssel liegen, und ordnet sie über Webseite und
Benutzername zu. Den Namen des Schlüssels gibt man selbst an, er steht nicht auf ihm. Gespeichert wird nur, was ausgewählt ist, und auf dem
Schlüssel ändert sich nichts. Nicht lesbar sind Konten, bei denen der Schlüssel nur zweiter Faktor ist, und Einmalcodes auf dem
Schlüssel (OI-346).

Bei jedem Abgleich eines bestätigten Geräts laufen außerdem die Zugriffs-Nacharbeiten der CLI
(`devicelayer.AccessFollowups`, spec/15 TG-6, BG-5): In Tresoren, die das Konto verwaltet, widerruft die App
abgelaufene befristete Zugriffe und erneuert den Schlüssel, gibt Break-Glass-Anfragen nach der Wartezeit (gezählt ab
der ersten Sichtung auf diesem Gerät, mit dessen Uhr) frei und listet offene Anfragen. Die Desktop-App gleicht beim
Entsperren und mit „Jetzt synchronisieren“ ab, die Android-App zusätzlich nach einem Push. Wer Freigaben ohne
geöffnete App braucht, lässt die CLI auf einem Admin-Gerät regelmäßig laufen (BG-10).

## Verlauf (OI-61)

Der Verlauf eines Eintrags vergleicht eine ältere Version mit der aktuellen, speichert Anhänge der älteren Version
(geprüft wie aktuelle Anhänge, AT-10) und stellt sie nach Rückfrage als neue Version wieder her (HI-8; ihre Anhänge
kommen mit, der Verlauf bleibt). Hat ein anderes Gerät inzwischen geschrieben, lehnt die App ab, und die Ansicht lädt
neu.

## Anfragen und Links (OI-170)

Die Seitenleiste „Anfragen und Links“ zeigt den **Eingang** der Anfrage-Links (spec/18): Einsendungen sind nicht
bestätigt (jeder mit dem Link kann etwas schicken), Steuer- und Richtungszeichen erscheinen als `\uXXXX`, verborgene
Werte nur nach einem Klick auf das Auge (30 s, wie im Eintrag). „Übernehmen“ legt nach Rückfrage einen neuen Eintrag im Zieltresor an
und löscht die Einsendung beim Server, „Verwerfen“ löscht sie ohne Übernahme; doppelte (vom Server wiederholte) und
beschädigte Einsendungen sind markiert. Darunter: Anfrage-Links anlegen (Zweck, Felder, Zieltresor, Gültigkeit,
Anzahl, optional Passwort) und widerrufen, Freigabe-Links widerrufen. Einen **Freigabe-Link** legt „Per Link teilen“
in der Ansicht eines Eintrags an (gewählte Felder, Adressen, Notizen; nie TOTP-Geheimnis oder Passkey; ein privater
SSH-Schlüssel erst nach eigener Bestätigung; die Richtlinie einer Organisation gilt, PO-6). Beide Dialoge haben das Feld
für eine **E-Mail-Adresse** (spec/18 §10): Der Link öffnet sich dann erst mit einem Code aus diesem Postfach, und die App
sagt vorher und nachher, dass der Link nicht an dieselbe Adresse darf (MC-15). Die Liste zeigt verschickte und falsche
Codes, nie die Adresse. Verschickt der Server keine Codes, steht das am Feld. Ein neuer Link enthält
seinen Schlüssel: Die App kopiert ihn in die Zwischenablage (nach 30 s geleert) und zeigt ihn nie in der Oberfläche.
Aufdecken, Kopieren und neue Links sind zusammen auf 60 pro Minute und 600 pro Stunde begrenzt (`quota`, OI-78).

## Importieren (OI-103, spec/11 IE-24)

Die Seitenleiste „Importieren“ liest dieselben Formate wie `symbolon import` (KeePass, 1Password, Bitwarden, CSV,
CXF, PuTTY-Schlüssel, eigener Export). Die Datei wählst du im Dateidialog des Systems; die App erkennt das Format an
den ersten 4 KiB, du kannst es ändern und wählst den Zieltresor. „Vorschau“ startet die App-Binary selbst als
abgeschotteten Lese-Prozess (`symbolon-desktop import-worker`, dieselbe Sandbox wie die CLI: Namespaces, leeres
Root, Landlock, seccomp, Limits); er bekommt nur die Datei und ihr Passwort, nie einen Schlüssel der App. Verschlüsselte
Dateien fragen nach dem Passwort, der eigene Export nach dem Export-Code; eine teure Schlüsselableitung fragt vorher
nach (IE-7). Die Zusammenfassung zeigt Anzahl je Typ, Anhänge, übersprungene Einträge, Duplikate (Titel,
Benutzername, erste URL), Hinweise und die Abschottung des Lese-Prozesses; nie einen Wert. „Importieren“ schreibt
genau diese Einträge; was ein anderes Gerät inzwischen angelegt hat, wird nicht doppelt geschrieben. Sperren beendet
den Dialog und verwirft die gelesenen Einträge. Weil die App mit cgo gebaut ist, gilt ein Teil der Abschottung nur
für den lesenden Thread; die Zusammenfassung sagt das („parsing thread only“). KeePass-Schlüsseldateien und die
CSV-Spaltenzuordnung (`--map`) gibt es nur in der CLI.

## Kontakte (OI-8, OI-189, spec/13 AV-7a, AV-7b)

Die Seitenleiste „Kontakte“ listet die Konten, die dieses Konto angepinnt hat (geprüft, nicht geprüft, nur gesehen),
mit dem Namen aus den Kontakt-Einträgen im persönlichen Tresor. „Prüfen“ zeigt eure Sicherheitsnummer (12 Gruppen à 5 Ziffern, für
beide Seiten gleich) und nimmt die Nummer entgegen, die der Kontakt dir persönlich oder am Telefon vorliest. Stimmt
sie, ist der Kontakt geprüft (wie `symbolon contact verify`); stimmt sie nicht, ändert sich nichts und die App rät,
nichts mit ihm zu teilen. Dieselbe Prüfung bietet die Mitgliederliste in „Familie & Organisation“ für Mitglieder, die
noch nicht geprüft sind.

„Beim Server prüfen“ im selben Dialog vergleicht, was der Server für den Kontakt zeigt, mit dem Pin:
- **unverändert:** der Server zeigt das Konto so, wie dieses Gerät es kennt;
- **anderer Schlüssel** (PN-3): die App zeigt die neue Sicherheitsnummer; „Neu anpinnen“ gelingt nur mit der Nummer,
  die der Kontakt dir vorliest (wie `symbolon contact verify --accept-change`);
- **Fork im Konto-Log des Kontakts** (03 FR-12): bis du entscheidest, erkennt das Gerät nichts von dem Konto an und
  teilt nichts mit ihm. Zeigt der Server eine Auflösung, die gegen deinen Pin standhält, nennt die App ihren Eintrag
  und Hash; frag den Kontakt persönlich oder am Telefon, ob er einen Fork aufgelöst hat, dann „Pin umsetzen“ (wie
  `symbolon contact fork <name> accept`). Umgesetzt wird nur genau die gezeigte Auflösung; der Fork wird im
  Transparenz-Log quittiert. Kann das Gerät den Fork nicht vergleichen (seine Kopie reicht nicht so weit), bleibt nur
  das Neu-Anpinnen mit der Sicherheitsnummer.

„Neuer Kontakt“ pinnt ein Konto über seinen Namen beim Server (wie `symbolon contact add`) und bietet gleich den
Vergleich der Sicherheitsnummer an. Der Server zeigt ein Konto nur, wenn ihr eine Organisation oder einen Tresor teilt
(spec/05 SH-2).

## Tresore anlegen und teilen (spec/05 §8, §9)

Das Plus neben „Tresore“ legt einen Tresor an (wie `symbolon vault create`): für Einträge oder für Programme, dir oder
einer Organisation gehörend. „Zugriff“ in der Liste eines Tresors zeigt, wem er gehört, wer ihn mit welcher Rolle und
welchem Pin-Zustand lesen kann und welche Gruppen. Ein Admin des Tresors
- **gibt Zugriff** an Kontakte und Gruppen gemeinsamer Organisationen (`symbolon share`). Bei einer Gruppe zeigt der
  Dialog alle Mitglieder; kommt bis zum Teilen eines dazu, wird nichts geteilt (`changed`). Fehlt der Vergleich einer
  Sicherheitsnummer, warnt der Dialog und bietet ihn an;
- **entzieht ihn** einer Person oder einer Gruppe (`symbolon unshare`): Die Rückfrage nennt Änderungen der Person, die
  noch warten und mit dem Entziehen als angenommen gelten (spec/05 RV-9); frag vorher nach, ob sie von ihr stammen.
  Danach zeigt die App die Einträge, die die Person lesen konnte, bei SSH-Schlüsseln mit Fingerabdruck und
  `authorized_keys`-Zeile (spec/09 SA-17). Eine andere Rolle bekommt, wer entfernt und neu hinzugefügt wird;
- sieht unter **„Wer hat was abgerufen?“** die Abrufe, die der Server aufgezeichnet hat (`symbolon vault audit`). Der
  Server kann sie weglassen oder erfinden.

Einen Tresor, den Maschinen lesen, teilt die App wie die CLI mit niemandem (`invalid`).

**Auf Zeit und auf Anfrage (spec/15):** Einer einzelnen Person gibst du den Zugriff auch befristet („Zugriff gilt“); danach
entzieht ihn der nächste Abgleich eines Verwalters. Bei einem Tresor einer Organisation zeigt „Zugriff“ außerdem
- den **Notfallzugriff im Team**: wer nach einer Wartezeit von selbst für eine feste Dauer hineinkommt, wenn niemand widerspricht;
- die **Kennung des Tresors**. Damit fragt ein Mitglied unter „Familie & Organisation“ mit „Zugriff anfragen“ an, bei einem
  Verwalter oder als Notfall.

Verwalter beantworten Anfragen in den „Meldungen“: zulassen (auch weniger, als gefragt war), ablehnen oder dem Notfall
widersprechen. Zugelassen wird nur genau die Anfrage, die die Meldung gezeigt hat (`changed`).

### Mehrere Einträge: verschieben, kopieren, löschen (spec/04 §5.1)

„Auswählen“ über der Liste (oder Strg+A) schaltet Kästchen ein; „Fertig“ oder Esc beendet die Auswahl. Sie enthält nur, was
die Liste zeigt: Was eine Suche oder ein anderer Filter ausblendet, ist abgewählt, und die App sagt es. Für die Auswahl gibt es
„Verschieben oder kopieren“, „Zu Favoriten“ und „In den Papierkorb“; einen einzelnen Eintrag verschiebst du auch aus seiner Ansicht.

- **Vorher:** Kein Ziel ist vorausgewählt. Nach der Wahl nennt der Dialog, wer danach mitliest, wer die Einträge verliert, was
  liegen bleibt und was neu einzurichten ist; der Knopf nennt Anzahl und Ziel. Hat der Tresor einer Organisation einen
  Notfallzugriff, steht da auch, wer im Notfall hineinkann; deine eigenen Notfallpersonen bekommen ohnehin dein ganzes Konto.
  Liest beim Ausführen noch jemand mit, schreibt die App nichts und fragt neu.
- **Nicht verschieben lassen sich** KI-Agenten (sie stehen nicht in der Liste), Einträge in einem unbekannten Format und alles aus
  einem Tresor, dessen Organisation keine Kopien erlaubt. Aus einem nur lesbaren Tresor geht nur Kopieren.
- **Nach dem Verschieben** sieht die App noch einmal nach, ob die Kopie im neuen Tresor liegt, und holt sonst das Original aus dem
  Papierkorb zurück: Verschiebt ein anderes Gerät denselben Eintrag gerade in die Gegenrichtung, ginge er sonst verloren. Endet
  oder sperrt die App genau dazwischen, unterbleibt das; dann liegt der Eintrag noch 30 Tage in beiden Papierkörben.
- **Während es läuft**, hört „Anhalten“ nach dem laufenden Schritt auf (höchstens 100 Einträge). Danach steht da, was wo liegt;
  „Erneut versuchen“ gibt es nur, wo keine zweite Kopie entstehen kann. Sperrt die App dazwischen, steht auf dem Sperrbildschirm
  ein fester Hinweis ohne Namen.
- **In den Papierkorb:** Ab zwei Einträgen fragt die App nach und nennt die Tresore und wer die Einträge verliert. Was nicht
  ging, bleibt ausgewählt, mit dem Grund.

### Wartende Tresore (spec/05 SH-11)

Teilt ein Konto, das kein Kontakt ist, einen Tresor mit dir, benutzt die App ihn nicht: Er fehlt in Listen, Suche,
Browser-Erweiterung, Auto-Type, SSH-Agent, Agenten-Freigaben, Sicherheitscenter und lokaler Kopie. Die Seitenleiste
zeigt dann „Wartende Tresore“ mit Konto, Sicherheitsnummer und deiner Rolle. „Annehmen …“ fragt nach einem Namen und
nimmt das Konto als Kontakt an; zeigt der Server inzwischen einen anderen Schlüssel, wird nichts angenommen. Wer nicht
zustimmt, muss nichts tun. Die Zustimmung gilt für alle deine Geräte: Sie steht mit dem Kontakt im persönlichen
Tresor.

## Anmeldung bei Organisationen (OI-250, spec/24 IP-8a)

Verlangt die Richtlinie einer Organisation eine Anmeldung bei ihrem OpenID-Connect-IdP, bleiben ihre Tresore ohne
gültige Anmeldung gesperrt. Die Karte „Anmeldung bei Organisationen“ in den Einstellungen zeigt diese Organisationen
mit dem IdP und bis wann die Anmeldung dieses Geräts gilt. „Im Browser anmelden“ öffnet den IdP im Browser des
Systems (nie in der App); die Rückleitung geht an `127.0.0.1` wie bei `symbolon org idp login`. Die App prüft das
ID-Token selbst, legt es in ihrer Server-Sitzung vor, setzt als Owner oder Admin den Spiegel der Richtlinie beim
Server, merkt sich die Anmeldung und synchronisiert; danach öffnen sich die Tresore. Warten lässt sich abbrechen,
Sperren bricht ab. Ein neues Gerät eines Mitglieds lässt sich auch unter der Richtlinie koppeln: Die Übergabe
überspringt die Org-Tresore, bis sich das neue Gerät selbst angemeldet hat (spec/24 IP-18).

## KI-Agenten (spec/23 AG-5)

Die Ansicht „KI-Agenten“ zeigt jeden Agenten des Kontos mit Zustand, Fingerabdruck und dem, wonach er fragen darf, und
widerruft ihn: zuerst die Maschine am Server, dann den Eintrag. „Neuer Agent …“ richtet einen ein (AG-1): Die App öffnet das
Maschinenfenster, zeigt den Befehl `symbolon machine init` und nimmt nur den Rechner, dessen Fingerabdruck du abtippst. Dann
wählst du die Einträge eines Tresors, ihre Adressen, die Dauer einer Freigabe und ob der Agent den Wert selbst bekommt.
„Bearbeiten …“ ändert das später. In der Eintragsliste stehen Agenten nicht. Ein Agent, dessen Eintrag im Papierkorb liegt,
bleibt in der Ansicht, solange der Server ihn annimmt.

Darunter steht der **Broker** ([broker.md](broker.md)). „Broker einrichten …“ zeigt einen Befehl für den Rechner, auf dem
symbolon-broker installiert ist, vergleicht den Fingerabdruck wie bei einem Agenten und gibt ihm dann einen Tresor „Für
Programme“, der nur dir gehört. Der Dialog zeigt, was darin liegt: Der Broker liest alles davon, ohne dich zu fragen, auch was
später dazukommt. Was er Agenten ausstellen darf, liest die App aus dem Eintrag `policy` des Tresors; ändern kannst du diese
Regeln nur dort, als Text. Im Dialog eines Agenten stehen die Zugänge unter „Zugang hinzufügen“ → „Über den Broker“; bei SSH
gelten nur Server der Rolle. „Entfernen“ sperrt den Broker am Server und gibt dem Tresor einen neuen Schlüssel. Was er schon
gelesen hat, kennt er weiter, und offene Forgejo-Tokens löschst du danach selbst, denn das macht sonst er.

## Familie & Organisation (OI-111, OI-344)

Die Ansicht „Familie & Organisation“ (spec/05 §8, 13 §4) macht, was `symbolon org …` und `symbolon group` machen. Oben steht,
was auf dich wartet, darunter Mitglieder, Gruppen, Regeln und Tresore. Einfache Mitglieder sehen dieselbe Seite ohne die
Knöpfe; nur Gruppen, die sie pflegen dürfen, können sie bearbeiten.

- **Gründen und beitreten:** „Neu gründen“ legt eine Organisation an. „Einladung annehmen“ nimmt den Code
  (`symbolon-org:…`) und einen Namen, den nur du siehst, und zeigt danach die Sicherheitsnummer des Besitzers. Bis zur
  Aufnahme steht dort „noch nicht aufgenommen“.
- **Einladen und aufnehmen:** Der Code gilt einmal und 7 Tage. „Kopieren“ legt ihn in die Zwischenablage, die sich wieder
  leert. „Prüfen und aufnehmen“ verlangt die Sicherheitsnummer, die die Person vorliest; die App zeigt sie dort nicht an,
  damit niemand sie abschreibt. Nur ein schon geprüfter Kontakt braucht keine.
- **Rollen, Gruppen, Unterschriften:** Braucht eine Änderung mehr Unterschriften, wird sie zum Vorschlag, und die App nennt den
  Stand. Eine Änderung, nach der zu wenige Besitzer und Admins übrig wären, lehnt sie ab (`too-few-admins`). Hat jemand die
  Organisation geändert, seit die Seite sie zeigte, wird nichts unterschrieben (`changed`).
- **Entfernen:** „Ganz ausscheiden“ (wie `org offboard`) entfernt aus der Organisation und aus jedem ihrer Tresore, den du
  verwaltest. Vorher nennt die App diese Tresore und die, die nur andere Admins öffnen können, danach die Einträge, die zu
  ändern sind. Was fehlschlug, lässt sich gleich wiederholen, später unter „Ausgeschieden“. „Nur aus der Organisation“ lässt den Zugriff auf Tresore stehen.
- **Regeln:** „Regeln ändern“ zeigt vor der Unterschrift jeden Wert vorher und nachher; unterschrieben wird genau das. Hat
  inzwischen jemand anderes etwas geändert, wird nichts unterschrieben (`changed`). Verlangen die Regeln, dass Admins alle
  Tresore sehen, gibt „Admins Zugriff geben“ ihnen den Zugriff (wie `org reconcile`).
- **Verzeichnis:** „Mit Verzeichnis abgleichen“ vergleicht die Mitglieder mit einer Liste oder einem SCIM-Dienst (spec/24
  §7) und schlägt nur vor. Das Zugangstoken wird nicht gespeichert.

Die Namen der Organisationen, Gruppen und Kontakte sind Einträge im persönlichen Tresor, die CLI und Apps gemeinsam benutzen.
Ein Vorschlag zeigt in der Liste und im Bestätigungsdialog alles, was er ändert (spec/03 QU-4a): bei der Richtlinie
jede geänderte Einstellung mit altem und neuem Wert (auch Schlüssel, die diese Version nicht kennt) und die
unveränderten darunter, bei Rollen und Schwellwert den bisherigen Wert, bei Mitgliedern die ganze Konto-ID und beim
Aufnehmen den Vergleich des Schlüssels mit dem Pin. Eine Änderung, die die App nicht vollständig anzeigen kann, hat
keinen Knopf „Zustimmen“, und auch das Backend stimmt ihr nicht zu. Die Liste der Einstellungen kommt aus `core/logs`;
`ui/src/backend/policy-keys.json` wird daraus erzeugt (`go test ./internal/vaultapp -run TestPolicyKeysFile -update`),
und ein UI-Test verlangt für jede eine Beschriftung.

Zugestimmt wird nur einem Vorschlag, den die letzte Ansicht gezeigt hat, und nur solange das Relay genau diesen
Vorschlag ausliefert: Tauscht der Server die Änderung unter derselben Id aus, unterschreibt die App nichts
(`integrity`).

Wartet das Org-Log auf die Verankerung eines Kontos, das nicht mehr Owner oder Admin ist (spec/03 AN-4, OI-272), ist
die Organisation für alle blockiert. Die Ansicht zeigt sie trotzdem, mit dem Abschnitt „Wartet auf Verankerung“: die
wartenden Einträge (Position, Typ, Konto) und „Freigeben“ mit derselben Rückfrage wie `symbolon org release`. Die App
signiert die Freigabe nur auf der Position, die die Ansicht gezeigt hat; hat sich das Log inzwischen geändert, lehnt
sie ab (`invalid`) und lädt die Ansicht neu. Vorschläge und Einladungen bleiben bis zur Freigabe leer. Wartet ein
Tresor auf ein solches Konto (OI-297), steht das in den „Meldungen“; „Freigeben …“ zeigt die wartenden Änderungen am Zugriff
und an den Einträgen und gibt nur diese frei.

## Beschädigte und angehaltene Tresore (spec/04 HD-11, HD-12)

- **Beschädigte Änderungen:** Bestehen die Änderungen eines Tresors die Prüfung nicht, benutzt die App ihn nicht, und unter
  „Meldungen“ steht ein Alarm. Entfernst du ein Gerät, erneuerst die Wiederherstellungscodes oder lehnst einen Notfallzugriff
  ab, braucht auch dieser Tresor einen neuen Schlüssel. Dafür fragt die App mitten im Vorgang, ob sie genau das Ende nennen
  darf, das der Server zeigt. Der Dialog sagt, dass das endgültig ist und dass der Schaden vielleicht nur dir gezeigt wird;
  „Endgültig bestätigen“ ist erst nach einem Moment aktiv. Der Vorgang wartet so lange, Sperren zählt als Nein. Nach einem Nein
  behält der Tresor seinen alten Schlüssel, und die Meldung bietet „Schlüssel erneuern …“ an; die anderen Tresore bekommen
  ihren neuen Schlüssel trotzdem. Schließt das Entsperren eine Wiederherstellung ab, kommt die Frage schon neben dem
  Sperrbildschirm.
- **Widerspruch:** Widersprechen die Änderungen eines Tresors seinem Protokoll, hält die App ihn an: Er bleibt lesbar, Schreiben
  geht nicht. Die Meldung nennt, wer das Protokoll unterschrieben hat, beide Stände und die betroffenen Einträge, soweit
  bekannt. Verworfen wird nichts; der Ausweg ist ein neuer Tresor. Heraus gibt die App aus dem ganzen Tresor nichts mehr:
  Ausfüllen im Browser, Passkeys, Auto-Type, SSH-Agent, Agenten-Anfragen und Freigabelinks lassen ihn aus, ebenso Leak-Prüfung
  und Icons. Ansehen und bewusstes Kopieren gehen weiter. Verbietet die Richtlinie der Organisation den Tresor auf diesem Gerät oder ist
  dein Zugriff abgelaufen, ist er wie jeder andere weg.
- **Gespeichert, aber nicht zurückgelesen:** Nimmt der Server eine Änderung an und liefert sie dann nicht aus, schließt der
  Editor und die App sagt das. Die Änderung nicht noch einmal eingeben, der nächste Abgleich zeigt sie.
- **Namen in Sicherheitsfragen und Meldungen:** Hast du die Sicherheitsnummer eines Kontakts nicht verglichen, steht dort
  „(nicht verglichen, 1a2b3c4d)“ hinter dem Namen.
- **Schreibrecht verloren, während du bearbeitest:** Nichts wird gespeichert, die Eingabe bleibt stehen. Du kannst sie als neuen
  Eintrag im persönlichen Tresor speichern (Anhänge werden nicht kopiert).

## Sicherheitsmodell

- **Ein gebundenes Objekt**, `vaultapp.Bindings`, mit genau den Methoden des UI-Vertrags (Golden-Test). Keine Methode
  gibt alle Secrets heraus: Werte verborgener Felder verlassen Go nur über `RevealField` (ein Feld) oder die
  Zwischenablage; Listen und Details enthalten keine verborgenen Werte; TOTP-Seeds und Passkey-Schlüssel nie. Feld-Ids
  enthalten die Revision, die das UI gesehen hat: Ein Wert einer neueren Revision kommt nie unter einer alten Id
  heraus, und eine Änderung auf Basis einer veralteten Ansicht wird abgelehnt.
- **Fehler** verlassen Go nur als fester Code (`locked`, `not-found`, …), nie als Text des Kerns.
- **Webview**: nur das eingebettete Bündel; CSP als Header (mit `frame-ancestors 'none'`) und als `<meta>`
  (`connect-src 'none'`, Trusted Types ohne Policy); Navigation weg von `wails://wails/` und neue Fenster werden per
  `decide-policy` verworfen; Drag-and-drop in die Webview aus; Kontextmenü und DevTools im Release aus (Tag
  `production`); nur GET und HEAD am Asset-Server. URLs öffnet Go nach Prüfung des Schemas (http, https) im
  System-Browser.
- **Schlüssel**: KEK_dev = HKDF(Plattform-Secret, Autoritäts-Id) wie in der CLI; Gerätedatensatz mit versiegeltem
  gespeichertem Gerät (CS-12), Client-Zustand und Einstellungen unter K_state (CS-2). Als Speicherart steht
  `"software"` im Konto-Log (DV-2).
- **Was die App nicht schützt** (KS-7): Schadcode desselben Nutzers kann den Entsperr-Dialog auslösen (der Nutzer sieht
  ihn), das Secret in den Millisekunden lesen, in denen die Sammlung offen ist, oder den Speicher der entsperrten App
  lesen. Das ist ein kompromittiertes Endgerät (spec/00).
- **IPC-Filter** (OI-78): Die Wails-Runtime nimmt aus der Webview neben Aufrufen des gebundenen Objekts auch eigene
  Nachrichten an (beliebige URL im System-Browser öffnen, Beenden, Fenster, Zwischenablage). Eingeschleustes Skript
  könnte darüber aufgedeckte Werte am CSP vorbei nach außen geben. Die Hülle blockiert deshalb den Handler von Wails
  und reicht nur `runtime:ready`, Log- und Event-Nachrichten und Aufrufe der exportierten Methoden von
  `vaultapp.Bindings` weiter (Liste per Reflexion aus dem Typ, dieselbe Oberfläche wie der Golden-Test)
  (`desktop/guard_linux.c`, `shell.AllowMessage`); Blockiertes steht ohne Inhalt in stderr. Findet die Hülle den
  Handler von Wails nicht (etwa nach einer Änderung in Wails), beendet sich die App mit einem Fehler, statt die Webview
  ungefiltert laufen zu lassen (`TestGuardFailsClosed`). Weil die Hülle den Filter erst in der GTK-Hauptschleife
  einsetzt, wartet jede Bindung, bis er sitzt (`vaultapp.Config.Ready`, spec/26 WV-3): Vorher beantwortet die App
  keinen Aufruf, es erreichen also keine Daten die Seite, über die Skript eingeschleust werden könnte
  (`TestBindingsWaitForFilter` ruft jede Methode auf). URLs öffnet nur Go; die Hülle prüft sie vor `xdg-open` noch
  einmal (nur `http`/`https` mit Host, ohne Leer- und Steuerzeichen, `shell.CheckURL`, WV-4). Werte, die Go auf einen Aufruf hin verlassen (Aufdecken,
  Kopieren, Werte aus Verlauf und Anfragen, neue Links), sind auf 60 pro Minute und 600 pro Stunde begrenzt; ein
  eingeschleustes Skript wird dadurch gebremst, aber nicht aufgehalten.
- **Prozess:** nicht dumpbar und ohne Core-Dateien (`PR_SET_DUMPABLE` 0, `RLIMIT_CORE` 0, spec/09 SA-21) ab dem
  Start; das schützt den entsperrten Tresor und die Schlüssel des Agenten vor `ptrace` durch denselben Nutzer.
  Importdateien liest ein eigener Prozess derselben Binary (`import-worker`, spec/11 IE-24), der vor dem ersten Byte
  der Datei abgeschottet ist und nur die Datei und ihr Passwort bekommt.
- **Wartung**: Geräte entfernen, das Journal einer Rotation, eine offene Rotation (AL-5), ausstehende Sperren beim
  Server (RV-5), das Re-Anchoring, offene Teilen-Schritte (SH-9), die Org-Pins eines ohne Übergabe beigetretenen
  Geräts (PN-4) und das spätere Verankern von Org-Logs und Tresoren (AN-2) teilt die App mit der CLI
  (`internal/devicelayer`, OI-73) und erledigt sie bei jedem Entsperren und Sync. Der Sync-Status meldet
  `maintenancePending` nur noch, wenn dieses Gerät eine offene Rotation nicht selbst abschließen kann (unbestätigt,
  gegabelt oder offline).

## Updates und Flatpak (AP 2.10)

- **Updates:** Die App prüft einmal je Start, 30 s danach, und höchstens einmal am Tag, ob es eine neuere, verifizierte Version
  gibt (TUF, spec/16), und fragt in einem Dialog; nur nach „Ja“ wird das Binary geprüft, ausgetauscht (Selbsttest
  mit `symbolon-desktop --version`, Rückfall auf das alte) und nach einem Neustart benutzt. Kein Check in Flatpak,
  bei einem Entwicklungs-Build (Version `dev`: `make desktop` ohne `SYMBOLON_VERSION`) oder mit
  `SYMBOLON_UPDATE_CHECK=off`. Gelingt eine Woche lang keine Prüfung, warnt die App (höchstens einmal am Tag; ohne
  Netz ist das harmlos). Zustand unter `<Datenverzeichnis>/update`. Ablauf und Schlüssel: `docs/release.md`.
- **Release und Pakete:** Jeder Release enthält das Binary `symbolon-desktop_linux_amd64` (mit Version und Commit,
  zweimal gebaut und verglichen), das Flatpak-Bundle und die Pakete `symbolon-desktop_<version>_amd64.deb` und
  `symbolon-desktop-<version>.x86_64.rpm` (`docs/release.md` „Pakete“). `SYMBOLON_VERSION=… make desktop` baut lokal
  dasselbe Binary.
- **Flatpak:** `packaging/flatpak/` (App-ID `space.symbolon.Desktop`, dazu der Geräte-Vermittler
  `space.symbolon.Desktop.Hid`), `make flatpak` baut im Container beide Bundles nach `out/flatpak/`. Sandbox ohne
  Home-Zugriff; die Dateidialoge kommen vom Desktop-Portal, das nur die gewählte Datei freigibt. Grenzen (Schlüsselbund-API,
  Name des anfragenden Programms beim SSH-Agenten) in `docs/release.md` „Flatpak“ und OI-161. `make flatpak-smoke` prüft beide Bundles
  in der Sandbox: Start der App, Konto anlegen gegen einen Testserver, Secret Service durch den D-Bus-Filter (nicht
  freigegebene Namen bleiben verborgen), den SSH-Agenten von außen und den Weg zum Geräte-Vermittler: Start über
  den Session-Bus beim ersten Aufruf aus der App (ohne `--talk-name`), leere Liste ohne Key, Abgabe des Namens nach
  60 s Leerlauf und ein Deskriptor durch beide D-Bus-Proxys, den die App in der Sandbox prüft und abweist (ein
  Ersatz-Vermittler mit einer Pipe, nur im Test; `docs/release.md` „Rauchtest in der Sandbox“, OI-280).

## Benachrichtigungen (spec/17)

Die App zeigt eine Meldung des Systems, wenn etwas auf den Benutzer wartet und er gerade in einem anderen Fenster ist: die
Anfrage eines KI-Agenten, ein Programm, das einen SSH-Schlüssel benutzen will, oder ein Browser, der sich verbinden
möchte (`desktop/notify.go`). Die Texte nennen weder Agent noch Secret. Ein Klick holt das Fenster nach vorn, und die
Meldung verschwindet, sobald nichts mehr wartet. Unter Linux läuft das über das Desktop-Portal (ohne weitere Berechtigung im
Flatpak), unter macOS über die Mitteilungszentrale. Ausschalten: „Einstellungen“ → „Meldungen auf diesem Computer
zeigen“.

Anfragen von KI-Agenten fragt die App alle 5 Sekunden ab, aber nur entsperrt; gesperrt oder geschlossen meldet sie nur das
Handy. Pings vom Server bekommt die App nicht (spec/17 §10): Eine dauerhafte Push-Verbindung wäre eine zusätzliche
lauschende Komponente mit eigener Abhängigkeit. Die Methoden
`PushConfig`, `RegisterPush`, `UnregisterPush` und `PushReceived` von `internal/vaultapp.App` sind deshalb nicht
Teil der `Bindings`; nur `mobile` nutzt sie.

## Website-Icons (spec/19, AP 3.11)

Aus, bis der Nutzer sie in der Ansicht „Website-Icons“ einschaltet und die Adresse des Icon-Diensts seines
Betreibers einträgt (`https://host[:port]`, docs/betrieb.md). Die App schickt dann im Hintergrund – nach dem
Entsperren, nach einem Sync und beim Einschalten, höchstens stündlich – die Hostnamen aus den URL-Feldern
(`core/icons`: ohne Pfad, Port und Zugangsdaten, keine internen Namen, keine IP-Adressen) in gepolsterten Anfragen
an den Dienst, mit eigenem HTTP-Client ohne Sitzung, Cookies oder Proxy. Tresore einer Organisation mit der
Richtlinie `icons = forbid` (oder einer unbekannten Richtlinie) bleiben außen vor. Die Antwort wird streng geprüft,
jedes Bild neu als 64 × 64-PNG kodiert und in der Datei `icons` unter K_state gespeichert (30 Tage, „kein Icon“
7 Tage). Die UI bekommt die PNGs als Base64 über `GetItemIcons` und zeigt sie über selbst erzeugte `blob:`-URLs
(CSP `img-src 'self' blob:`); ohne Icon bleibt der Buchstabe. Ausschalten löscht den Cache.

## Ende-zu-Ende-Test

```sh
make ui-e2e                                            # in einer Toolbox: PODMAN="distrobox-host-exec podman"
```

Die gebaute Oberfläche (`ui/dist-desktop`, mit ihrer CSP) läuft in Chromium auf der echten App-Logik, dem echten
API-Server (TLS) und einem Wegwerf-Postgres. `extension/e2e/ui.test.mjs` steht an der Stelle von Wails und reicht
jeden Aufruf an `vaultapp.Bindings` weiter; die Go-Seite ist `TestUI` in `server/internal/e2e`. Image und
`playwright-core` sind die der Erweiterung ([extension.md](extension.md)). Rund 10 Sekunden ohne den Bau.

| Konto | Ablauf |
|---|---|
| In der App angelegt | falsche Einladung; Konto anlegen mit zurückgetipptem Code; Verbindungsabbruch beim Speichern; sperren und neu starten; ohne Server lesen; auf einem neuen Gerät wiederherstellen und am alten bestätigen; in beide Richtungen lesen; weiteres Gerät hinzufügen; Gerät entfernen |
| Aus der CLI (`core/sync` wie dort) | App koppeln; in beide Richtungen lesen; geteilter Tresor wartet, bis die Sicherheitsnummer bestätigt ist |

Nicht dabei: das native Fenster (WebKitGTK, WebView2; der Rauchtest startet es), Schlüsselbund, Sicherheitsschlüssel,
Anhänge und die Webseite der Freigabelinks. Schlägt ein Schritt fehl, steht der Inhalt aller Fenster im Protokoll.

## Manuelle Prüfung vor einem Release

Automatisch geprüft sind Logik (Memserver), D-Bus-Adapter (privater Bus) und der Start unter Xvfb. Von Hand auf einem
Linux-Desktop mit GNOME-Schlüsselbund:

1. Neues Datenverzeichnis, App starten: Einrichtungsbildschirm; Sammlung „Symbolon“ wird beim Koppeln angelegt
   (Passwort-Dialog des Schlüsselbunds).
2. Kopplung mit `symbolon pair --accept` und mit „Gerät hinzufügen“ einer zweiten Desktop-App; Einträge erscheinen; Sync-Status „Synchronisiert …“.
3. Passwort kopieren, nach 30 s ist die Zwischenablage leer; zwischendurch etwas anderes kopieren: bleibt erhalten.
   Ein Zwischenablage-Verlauf (Klipper, CopyQ) zeigt das kopierte Passwort nicht; mittlere Maustaste fügt es nicht ein.
4. Bildschirm sperren (`loginctl lock-session`): App ist gesperrt. Entsperren fragt den Schlüsselbund; Abbrechen
   lässt die App gesperrt. `systemd-inhibit --list` zeigt „Symbolon“ mit `sleep` und `delay` (auch im Flatpak); nach
   einem Ruhezustand ist die App gesperrt und der Eintrag wieder da.
5. `seahorse`: Sammlung „Symbolon“ ist nach dem Entsperren der App wieder gesperrt.
6. Ein Eintrag mit einem Link: Das Symbol neben der Webseite startet den System-Browser; ein Link im Inhalt (Notiz) navigiert die Webview
   nicht.
7. Zweiter Start: es entsteht kein zweiter Prozess auf demselben Datenverzeichnis (Single-Instance-Sperre von Wails).
8. SSH-Agent: In einem SSH-Schlüssel „Bei jedem Entsperren laden“ wählen; `SSH_AUTH_SOCK=… ssh-add -L` zeigt den
   Schlüssel; `ssh -T git@…` öffnet den Bestätigungsdialog (Fenster kommt nach vorn, „Ablehnen“ hat den Fokus,
   „Einmal erlauben“ erst nach einer Sekunde aktiv; nach 30 s abgelehnt). `loginctl lock-session`: `ssh-add -L` ist
   leer; mit „Bei Bedarf entsperren“ bleibt der Schlüssel gelistet und `ssh` löst den Schlüsselbund-Dialog aus.
   `symbolon ssh-agent` meldet bei laufender App, dass schon ein Agent den Socket bedient.
9. Sicherheitsschlüssel (YubiKey 5 mit PIN): Einstellungen → Sicherheitsschlüssel → einrichten: PIN-Feld erscheint,
   nach „Weiter“ blinkt der Key zweimal (Registrierung und erste Auswertung); Meldung „Sicherheitsschlüssel
   eingerichtet“. Sperren (Strg+L): zwei Knöpfe; „Mit Sicherheitsschlüssel entsperren“, PIN, Berührung: entsperrt,
   ohne dass der Schlüsselbund-Dialog erscheint. Falsche PIN: Hinweis, PIN-Feld bleibt. Key abziehen: „Kein
   passender Sicherheitsschlüssel“. Einen zweiten, nicht eingerichteten Key nehmen: „Entsperren fehlgeschlagen“.
   Mit einem YubiKey Bio entfällt die PIN (Fingerabdruck). „Entfernen“: nach dem Sperren nur noch die
   Systemanmeldung. Im Flatpak (beide Bundles installiert, ohne `--device=all`) dasselbe über den Geräte-Vermittler:
   `busctl --user status space.symbolon.Desktop.Hid` zeigt ihn während des Einrichtens, rund 60 s danach ist er
   weg. Das ist der Teil, den `make flatpak-smoke` mangels Key nicht abdeckt (`hidraw.FromFD` nimmt einen echten
   Key an).
10. Auto-Type (GNOME und KDE, Wayland): Einstellungen → Auto-Type einschalten. Einen Login-Eintrag öffnen, vorher
    ein Textfeld in einem anderen Programm (z. B. gedit, ein Terminal mit `cat`) fokussieren, dann „In das vorige
    Fenster tippen": Das System fragt in seinem Dialog nach der Tastatur (nur Tastatur, kein Bildschirm); nach
    „Erlauben" minimiert sich Symbolon, nach 3 s erscheinen Benutzername, Tab, Passwort, Enter im anderen Programm.
    Zweiter Lauf ohne Dialog. Ablehnen im Dialog: Meldung „nicht erlaubt", nichts getippt. Während des Countdowns
    Symbolon wieder anklicken: „Symbolon hatte den Fokus", nichts getippt. Sperren (Strg+L) während des Tippens einer
    langen Sequenz mit `{DELAY:5000}`: Abbruch; danach fragt das System wieder. Umlaute und `€` in einem Passwort
    mit deutschem Layout prüfen. Unter X11 und unter Sway zeigt die Einstellung den Grund, warum es nicht geht.

## Offene Punkte

OI-70 (Wails v3), OI-71 (Windows: Schlüsselspeicher, Build; macOS: Signatur), OI-72 (TPM2 unter Linux:
Prüfung des EK-Zertifikats, PIN ändern), OI-161 (Flatpak-Verteilung), OI-78 (Filter für die
Nachrichten der Wails-Runtime). Passkey-Anmeldung (AP 2.3): Entsperren mit Sicherheitsschlüssel unter Linux und
macOS; Windows OI-230, OI-233. Brücke zur Browser-Erweiterung (AP 2.4) baut auf dieser App auf. SSH-Agent (AP 2.12): OI-120 (Windows),
OI-122 (Bestätigung mit Plattform-Anwesenheit), OI-123 (Namensräume, Ziele in der App), OI-124
(End-to-End-Test im Container). Auto-Type (AP 4.3): OI-260 (X11), OI-261 (globales Tastenkürzel), OI-262 (macOS und
Windows), OI-263 (Unterschiede der Portale, wlroots), OI-264 (Zielfenster unter Wayland).
