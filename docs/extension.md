# Browser-Erweiterung (`extension/`, `symbolon-nm`)

Stand: AP 2.4, Linux und macOS. Normativ ist [spec/14](../spec/14-browser-extension.md) (Regeln `BX-`); dieses Dokument
erklärt Aufbau, Entscheidungen, Installation und die Prüfung von Hand.

Die Erweiterung (Manifest V3; Chrome, Edge, Chromium, Brave, Firefox) ist eine **dünne Oberfläche** über der
Desktop-App (konzept 9.2): Sie hält keinen Tresorschlüssel, keinen Index und keine Kontodaten. Sie fragt die laufende
App nach den Anmeldungen der aktuellen Seite und bekommt ein Passwort erst, nachdem du eine Anmeldung gewählt hast.

```
Popup ─┐                       stdio (Länge + JSON)          Unix-Socket (Länge + JSON)
       ├─ Hintergrund ── Native Messaging ── symbolon-nm ─────────────────────────── Desktop-App
Seite ─┘   (Kopplung,          (Host: prüft nur das Schema,     $XDG_RUNTIME_DIR/symbolon-browser/browser.sock
            Sitzung)            kein Schlüssel)                 (macOS: ~/.symbolon/s/browser.sock;
                                                                Peer-UID, Kopplungen unter K_state)
           └────────────── Ende-zu-Ende: CAEAD-GCM mit Sitzungsschlüsseln aus K_pair ──────────────┘
```

## Aufbau

| Pfad | Inhalt |
|---|---|
| `core/crypto/browser.go` | Kopplung (Commitment, Transkript, zwei Codes, X25519, `K_pair`, Bestätigungs-MAC) und Sitzungsboxen (BX-10, BX-14); Vektoren `spec/test-vectors/browser-ext.json` |
| `core/browserext` | Strenges Paket ohne I/O: äußere und innere Nachrichten mit strengem JSON, Aufrufer (BX-3), Sitzung mit Zählern, Kopplung beider Seiten, Ratenbegrenzung; Golden-Datei `testdata/messages.golden` (auch von der Erweiterung gelesen) |
| `internal/nmhost`, `cmd/symbolon-nm` | Der Host: Längenprüfung vor dem Lesen, Schema-Prüfung beider Richtungen, `attach` mit dem Aufrufer, `no-app`, nicht dumpbar |
| `internal/agentsock` | `BrowserPath`, `Dial` mit Prüfung von Verzeichnis und Peer |
| `internal/vaultapp/browser.go` | App-Seite: Socket, Kopplungsdialog, Datei `browser-pairings` (07 CS-14), Sitzungen, Anfragen nach den AF-Regeln, Schreiben, Ratenbegrenzung; Bindings `GetBrowserPairing`, `AnswerBrowserPairing`, `DenyBrowserPairing`, `ListBrowserExtensions`, `RemoveBrowserExtension` |
| `internal/vaultapp/browserpasskey.go`, `ui/src/screens/PasskeyDialog.tsx` | Dialog der App für Passkeys: Anmelden, Anlegen, Entsperren (BX-46, BX-47) |
| `ui/src/screens/BrowserPairDialog.tsx`, `BrowserExtensionsView.tsx` | Kopplungsdialog der App und Liste der gekoppelten Erweiterungen (Seitenleiste „Browser-Erweiterung“) |
| `extension/src/protocol` | Dasselbe Protokoll mit WebCrypto (X25519, HKDF, HMAC, AES-GCM) |
| `extension/src/background` | Hintergrund: Kopplung (IndexedDB, Schlüssel nicht extrahierbar), Sitzung, Popup- und Inhaltsnachrichten |
| `extension/src/content` | Inhaltsskript: Erkennung, Ausfüllen, Absenden beobachten; Korpus `corpus/*.html` |
| `extension/src/passkey` | Passkeys (spec/14 §10): `page.ts` in der Welt der Seite, `relay.ts` daneben in der geschützten, `service.ts` im Hintergrund, `hosts.ts` für die eingeschalteten Seiten |
| `extension/src/popup` | Popup nach Mockup 7, reines DOM ohne Framework |
| `internal/nminstall` | `symbolon-nm install`: Manifeste des Hosts für die Browser des Benutzers, auch die aus Flatpak |

## Entscheidungen

- **Zwei Codes bei der Kopplung.** Die Erweiterung zeigt einen achtstelligen Code, du tippst ihn in den Dialog der
  App; danach zeigt die App einen sechsstelligen Code, den du in die Erweiterung tippst. Der erste Code beweist der
  App, dass sie mit deiner Erweiterung spricht (ein fremdes Programm kann den Dialog zwar auslösen, aber nicht mit
  einem Klick bestätigen lassen: die App zeigt den Code nie selbst). Der zweite Code beweist der Erweiterung, dass die
  echte App zugestimmt hat. Ohne ihn könnte ein Programm, das den Socket oder das Host-Manifest besetzt, die
  Erweiterung an sich koppeln und gespeicherte Passwörter mitlesen (Befund F4 aus Modell M10). Ein Commitment vor dem
  Schlüsselaustausch macht die Codes für einen Mann in der Mitte unratbar (ein Versuch pro Kopplung, 10⁻⁸).
- **Ende-zu-Ende statt nur MAC.** Jede Anfrage und Antwort ist mit CAEAD-GCM unter Sitzungsschlüsseln verschlüsselt,
  die aus `K_pair` und frischen Nonces beider Seiten stammen; der Zähler steht in den zugehörigen Daten. So sieht der
  Host (oder ein Programm, das ihn ersetzt) nur Geheimtext, und Wiederholen oder Umsortieren fällt auf. CAEAD-GCM gibt
  es schon (Freigabe-Links) und läuft mit WebCrypto.
- **Kein Menü in der Seite.** Ausgefüllt wird nur aus dem Popup (Symbolleiste oder `Alt+Umschalt+S`, dann Enter auf
  dem ersten Eintrag). Es gibt nichts in der Seite, das überdeckt oder per Clickjacking ausgelöst werden könnte, und
  nichts passiert beim Laden einer Seite.
- **`activeTab` statt Host-Berechtigungen.** Berechtigungen: `activeTab`, `scripting`, `nativeMessaging`, `storage`.
  `activeTab` gibt Zugriff auf den aktiven Tab genau dann, wenn du das Popup öffnest; mehr braucht eine Erweiterung
  nicht, die nur auf deine Aktion hin arbeitet. Folge: Das Absenden eines Formulars sieht die Erweiterung nur auf
  Seiten, auf denen du das Popup geöffnet hast; dazu gibt es „Anmeldung von dieser Seite speichern“. `<all_urls>`
  hätte jede Seite für das Inhaltsskript geöffnet.
- **Passkeys nur, wo du sie einschaltest.** Eine Seite fragt selbst nach einem Passkey, dafür muss dort ein Skript laufen.
  Die Erweiterung bekommt das Recht je Adresse: Knopf im Popup, dann fragt der Browser (BX-43). Was die Seite
  schickt, gilt als fremd; den Ursprung nennt der Browser, bestätigt wird nur im Fenster der App. Was die App nicht
  übernimmt, macht der Browser wie ohne Erweiterung (BX-44). Bricht die Verbindung beim Anlegen ab, bekommt die Seite
  einen Fehler: Der Passkey könnte schon gespeichert sein, ein zweiter soll nicht still dazukommen.
- **Kein React im Popup.** Das Popup sind ein Dutzend Elemente. Reines DOM ohne Laufzeitabhängigkeit hält das Paket
  klein (Popup 11 KB, Hintergrund 21 KB, Inhaltsskript 4 KB) und die Lieferkette leer; Farben und Formen folgen den
  Tokens von `ui/`.
- **Kopplung in IndexedDB.** `K_pair` liegt als nicht extrahierbarer WebCrypto-Schlüssel vor: Skript der Erweiterung
  kann ihn benutzen, aber nicht auslesen. Auf der Platte liegt er trotzdem im Profil (BX-41). `storage` dient nur der
  Sitzungsablage (`storage.session`, nur Speicher) für ein abgefangenes Login, höchstens fünf Minuten.
- **Nur der oberste Frame.** Felder in iframes werden nie gefüllt (OI-134), auch nicht im selben Ursprung.
- **Kein isoliertes Dokument.** Liefert eine Seite ihr Dokument mit `Content-Security-Policy: sandbox` aus, hat es
  einen undurchsichtigen Ursprung (`self.origin` ist `"null"`), obwohl Adresse und Tab die Website nennen. Dort
  erkennt, füllt, liest und beobachtet das Inhaltsskript nichts (BX-21); das Popup meldet „Hier wird nicht
  ausgefüllt“.
- **Seiten ohne Skript.** Auf eigenen Seiten des Browsers, im Erweiterungs-Store und auf Fehlerseiten lässt der Browser
  kein Inhaltsskript zu. Das Popup fragt die App dann nur nach ihrem Stand (`status`, ohne Ursprung), zeigt ihn
  („entsperrt“, „gesperrt“, „App fehlt“) und bietet „Kopplung aufheben“ wie überall an.
- **Erkennung** (BX-21, BX-22): Felder müssen verbunden, aktiv und beschreibbar sein, sichtbar gerendert (kein
  `display: none`, `visibility: hidden/collapse`, `opacity` unter 0,1, `hidden`, `inert`), mindestens 4×4 Pixel groß,
  innerhalb der Seite und in ihrer Mitte nicht überdeckt. Ein Formular mit Ziel `javascript:` oder `http:` von einer
  https-Seite wird nie gefüllt; ein Ziel eines anderen Ursprungs nennt das Popup, gefüllt wird erst nach „Trotzdem
  ausfüllen“. Als Ziel zählt auch jeder Absendeknopf mit `formaction`, der per `form`-Attribut von außerhalb zum
  Formular gehört, und jeder Bildknopf; nennen die Ziele mehr als einen fremden Ursprung, wird nie gefüllt. Geprüft
  werden die Formulare aller Felder, die ausgefüllt würden, auch das des Einmalcodes (gefundenes Codefeld oder
  fokussiertes Textfeld); dessen Ziel nennt das Popup eigens und füllt erst nach „Code trotzdem ausfüllen“. Wird ein
  Code nicht ausgefüllt, zeigt ihn das Popup mit dem Grund zum Abtippen. Ohne Passwortfeld wird nur ein
  ausdrückliches Benutzernamenfeld (`autocomplete=username|email`) gefüllt (zweistufige Anmeldungen).
- **Ursprung doppelt geprüft.** Die App gibt ein Passwort nur heraus, wenn der Eintrag zum Ursprung passt (AF-3,
  exakt; Doppelgänger- und Punycode-Domains passen nie). Das Inhaltsskript vergleicht vor dem Schreiben den Ursprung
  der Seite mit dem der Anfrage; hat die Seite inzwischen gewechselt, schreibt es nichts.
- **Ratenbegrenzung** (BX-17, Folge von OI-78): pro Kopplung 10 Geheimnisse pro Minute und 60 pro Stunde, 120
  Kandidatenlisten pro Minute, 20 Schreibvorgänge pro Stunde. Nur Auswahl und Schreiben zählen als Benutzeraktivität
  für die automatische Sperre.

## Bauen und installieren

```sh
make extension                      # lint, typecheck, Tests mit Abdeckung, dist/symbolon-{chromium,firefox}.zip
go build -o ~/.local/bin/symbolon-nm ./cmd/symbolon-nm
~/.local/bin/symbolon-nm install    # verbindet Chrome, Chromium, Edge, Brave und Firefox (nur dieser Benutzer)
```

Der Host liegt neben der App (macOS: `Symbolon.app/Contents/MacOS/symbolon-nm`, Pakete: `/usr/bin`, Flatpak: in den
Dateien der App). Die App zeigt den passenden Befehl unter „Browser-Erweiterung“ → „Browser verbinden“. Nach einem Umzug der
App neu ausführen; `symbolon-nm uninstall` nimmt alles zurück.

Entwicklungs-ID der Chromium-Erweiterung: `mpanpliepjglkolancbemoohelmlmlgp` (öffentlicher Schlüssel `key` in
`extension/manifest.browsers.json`; der private Schlüssel wurde nicht aufbewahrt, er wird nur zum Signieren eines
`.crx` gebraucht). Firefox-ID: `symbolon@symbolon.space`. Die IDs der Stores kommen mit AP 2.10 dazu (OI-131).

- Chromium/Chrome/Edge: `chrome://extensions` → Entwicklermodus → „Entpackte Erweiterung laden“ → `extension/dist/chromium`.
- Firefox: `about:debugging#/runtime/this-firefox` → „Temporäres Add-on laden“ → `extension/dist/firefox/manifest.json`
  (dauerhaft erst signiert über AMO, OI-131). Ab Firefox 140: Er zeigt bei der Installation, welche Daten die Erweiterung
  verlassen (`data_collection_permissions`, für AMO Pflicht). Für Mozilla zählt dazu auch die App auf demselben Gerät:
  Anmeldedaten und die Adresse der Seite.
- **Flatpak:** App und Browser dürfen beide aus Flatpak kommen (spec/14 BX-32). Ein Browser aus Flatpak startet nichts
  außerhalb seiner Sandbox; er bekommt deshalb eine Kopie des Hosts in sein eigenes Verzeichnis und Zugriff auf den Ordner mit
  dem Socket der Erweiterung, sonst auf nichts. Die Kopie erneuert sich nicht von selbst: nach einem Update der App den Befehl
  noch einmal ausführen, wenn die Notizen des Releases es sagen. Für Passkeys ist das einmal nötig: Ein Host von vorher kennt
  sie nicht, dann macht der Browser die Anfrage selbst. Browser aus Snap gehen nicht.

## Benutzung

1. Desktop-App starten und entsperren. Popup öffnen → „Mit der Desktop-App koppeln“. Das Popup zeigt einen Code.
2. In der App öffnet sich „Browser-Erweiterung koppeln?“ mit Browser, Erweiterung und Programm. Den Code aus dem
   Popup eintippen, „Koppeln“. Die App zeigt einen zweiten Code; ihn im Popup eintippen, „Kopplung abschließen“. Ist das
   Popup inzwischen zu (Firefox schließt es beim Wechsel zur App), öffne es wieder: Es macht an derselben Stelle weiter.
3. Auf einer Anmeldeseite das Popup öffnen (`Alt+Umschalt+S`): passende Einträge mit Titel und Benutzername. „Ausfüllen“
   (oder Enter) füllt Benutzer und Passwort, „Code“ füllt den TOTP-Code.
4. Nach dem Absenden eines neuen oder geänderten Passworts zeigt das Symbol eine „1“; im Popup „Speichern“ oder
   „Passwort aktualisieren“.
5. Passkeys: auf der Seite das Popup öffnen, „Passkeys auf dieser Seite benutzen“, die Frage des Browsers zulassen. Legt
   die Seite danach einen Passkey an oder fragt nach einem, kommt das Fenster der App nach vorn. „Anderen Schlüssel oder Gerät
   benutzen“ gibt die Anfrage an den Browser. Jede Adresse (`www`, `accounts`) wird einzeln eingeschaltet.
6. Gekoppelte Erweiterungen stehen in der App unter „Browser-Erweiterung“ und lassen sich dort entfernen; „Kopplung
   aufheben“ im Popup entfernt sie ebenfalls.

## Was getestet ist und wie

| Teil | Test |
|---|---|
| Krypto | `core/crypto` (100 % Anweisungen und Bedingungen, mutonce), Vektoren in Go und in der Erweiterung |
| Nachrichten | `core/browserext` (strenges Paket, Fuzzing aller Parser, mutonce 100 %), Golden-Datei in Go und TypeScript |
| Kopplung, Sitzung | Go (`core/browserext`, Harness `TestRule_BX_LocalPeer`), TypeScript gegen eine App-Attrappe, Modell M10 (ProVerif) |
| Host | `internal/nmhost` (Rahmen, Grenzen, Schema beider Richtungen, Fuzzing), Probelauf des Binaries |
| App | `internal/vaultapp/browser_test.go`: echter Socket, Memserver, gefälschte Uhr (Kopplung, falsche Codes, Ablehnung, Zeitablauf, Sperre, Ratenbegrenzung, fremde Aufrufer, Wiederholung, Entfernen, beschädigte Datei) |
| UI der App | Vitest mit axe (`BrowserPairDialog.test.tsx`, `BrowserExtensionsView.test.tsx`) |
| Erweiterung | Vitest + jsdom, 100 % Anweisungen: Korpus von 28 Seiten (versteckte, verschobene, winzige, durchsichtige, überdeckte und deaktivierte Felder, fremde und `javascript:`-Ziele, `formaction` auch außerhalb des Formulars, mehrere fremde Ziele, iframe, zweistufig, Registrierung, Passwortwechsel, Einmalcodes auch mit fremden Zielen), Doppelgänger- und Punycode-Ursprünge, Hintergrund gegen eine App-Attrappe, Popup mit axe |
| Passkeys | `extension/src/passkey/passkey.test.ts`: Skript der Seite, Vermittler und Hintergrund zusammen gegen eine App-Attrappe; `internal/vaultapp/browserpasskey_test.go` und `PasskeyDialog.test.tsx` für die App |
| Echter Browser | `make extension-e2e` (unten): Chromium mit der entpackten Erweiterung, dem installierten Host und der App-Logik auf dem Memserver: Kopplung, Ausfüllen, fremder Ursprung, isoliertes Dokument, Passkeys, Sperre, fremde App |

## Ende-zu-Ende-Test

```sh
make extension-e2e                                     # in einer Toolbox: PODMAN="distrobox-host-exec podman"
```

Der Test (OI-133) prüft in Chromium die echten Teile; nur der Server ist der Memserver und die Oberfläche der App
fehlt (ihre Dialog-Bindings ruft der Test direkt):

- **Erweiterung:** `extension/dist/chromium`, entpackt geladen, mit der festen Entwicklungs-ID. Eine Kopie hat das Recht für
  die Passkey-Seite von Anfang an, denn die Frage des Browsers kann dort niemand anklicken.
- **Host:** `symbolon-nm`, installiert mit `symbolon-nm install` in ein Wegwerf-Home; das Profil des
  Browsers ist `~/.config/chromium`, Chromium findet das Manifest dort unter `NativeMessagingHosts`.
- **App:** die Logik von `internal/vaultapp` (gekoppeltes, entsperrtes Gerät auf dem Memserver) im Testbinary des
  Pakets. `TestBrowserE2E` bedient den Socket der Erweiterung und nimmt über stdin Befehle an (Code im
  Kopplungsdialog eintippen, sperren, entsperren, Socket an einen Fremden übergeben). Ohne die Umgebungsvariable
  `SYMBOLON_BROWSER_E2E_SOCKET` wird der Test übersprungen; als Testdatei landet nichts davon in einem Release-Binary.
- **Seite:** `extension/src/content/corpus/simple.html`, ausgeliefert von `127.0.0.1` an einem freien Port.
- **Passkey-Seite:** `https://login.localhost:<port>` aus dem Testbinary (`browser_e2e_site_test.go`), `go-webauthn` prüft die
  Antworten als unabhängige Gegenstelle. Den Sicherheitsschlüssel des Browsers stellt CDP (`WebAuthn.addVirtualAuthenticator`).

Das Popup öffnet der Test wie ein Klick auf das Symbol (CDP `Extensions.triggerAction`; das gibt auch `activeTab`).
Playwright hängt sich nicht von selbst an Popups von Erweiterungen, deshalb holt eine zweite CDP-Verbindung das
Popup ab, sobald es eine Seite ist. Gewartet wird nur auf Ereignisse und auf das DOM, nie auf eine Zeit.

| Fall | Erwartung |
|---|---|
| Kopplung | Popup zeigt den achtstelligen Code, die App bekommt den Dialog, der Test schließt das Popup und tippt ihn ein; das neue Popup zeigt den Code wieder; den sechsstelligen Code der App tippt er ins Popup; die App führt danach genau eine Kopplung |
| Passender Ursprung (`http://127.0.0.1:<port>`) | genau der Eintrag dieses Ursprungs, nicht der einer anderen Domain; „Ausfüllen“ füllt Benutzer und Passwort, das Popup schließt sich |
| Anderer Ursprung (`http://localhost:<port>`, dieselbe Seite) | „Keine passende Anmeldung“, Felder leer |
| Isoliertes Dokument (`/sandboxed` mit `Content-Security-Policy: sandbox allow-scripts`) | `self.origin` ist `"null"`; das Popup bietet den Eintrag der Adresse an, sagt „Hier wird nicht ausgefüllt“ und sperrt „Ausfüllen“, Felder leer |
| Passkey-Anfrage, die die App nicht übernimmt | „Anderen Schlüssel oder Gerät benutzen“ und ein leerer Tresor: Der Schlüssel des Browsers antwortet |
| Passkey anlegen und anmelden | nach der Bestätigung in der App nimmt die Gegenstelle beides an |
| Seite ohne Recht (`https://other.localhost`) | kein Skript in der Seite |
| Nur im langen Lauf: Passkeys | Abbrechen, Signal der Seite, Tab zu, Entsperren auf Anfrage, Rahmen; fremde App, alter Host und fehlender Host: der Browser macht weiter |
| App gesperrt | Popup „gesperrt“, nichts angeboten; nach dem Entsperren wieder der Eintrag |
| Fremde App am Socket | Ein Programm ohne `K_pair` besetzt den Socket und antwortet mit einer unter eigenem Schlüssel versiegelten Liste („Gefälscht“). Die Erweiterung verwirft die Antwort: Popup „Fehler“, nichts angezeigt, nichts ausgefüllt |

Ein Pull Request und ein Push lassen den langen Teil weg (`GITHUB_EVENT_NAME`), nachts und lokal läuft alles.

Umgebung: das Image `mcr.microsoft.com/playwright` (Ubuntu 24.04, Node, Chromium), im Makefile mit Digest gepinnt
(`PLAYWRIGHT_IMAGE`, etwa 2,6 GB); `playwright-core` (ohne Abhängigkeiten) aus `extension/e2e/package-lock.json` mit
Integritäts-Hash, in derselben Version wie das Image, sonst passt die Browser-Revision nicht. Beide werden zusammen
angehoben. Der Container läuft ohne Netz, als Benutzer `pwuser`, mit der Quelle schreibgeschützt eingehängt und
begrenzt auf 3 GB Speicher (`EXTENSION_E2E_LIMITS`). Chromium läuft im neuen Headless-Modus (`channel: 'chromium'`),
der Erweiterungen lädt; Xvfb ist nicht nötig. Die Sandbox von Chromium ist im Container aus (Playwrights Vorgabe),
der Container ist die Grenze. Firefox ist nicht dabei: Playwright lädt dort keine Erweiterungen; Firefox bleibt bei
der Prüfung von Hand.

## Prüfung von Hand vor einem Release

Kopplung, Ausfüllen, fremden Ursprung und Sperre prüft in Chromium auch `make extension-e2e`; von Hand bleiben
Firefox, die Oberfläche der Desktop-App mit ihrem Dialog, falsche Codes, https-Seiten und der Fall „App beendet“.

1. Host installieren, App starten und entsperren, Erweiterung in Chromium und in Firefox laden.
2. Kopplung wie oben; ein falscher erster Code: „Der Code stimmt nicht“, nach drei falschen ist abgelehnt; der Dialog
   läuft nach zwei Minuten ab. Ein falscher zweiter Code im Popup: Fehlermeldung, nach drei Versuchen neu beginnen.
3. App beenden: Popup meldet „App fehlt“. App sperren: „gesperrt“.
4. Anmeldeseite mit passendem Eintrag (`https://`), Ausfüllen; dieselbe Seite über `http://`: der https-Eintrag
   erscheint nicht.
5. Seite mit verstecktem Passwortfeld und mit Formularziel auf einer anderen Domain (`extension/src/content/corpus`
   lokal ausliefern): nichts in versteckte Felder, Warnung zum Ziel.
6. Neues Passwort absenden: Symbol zeigt „1“, Speichern legt einen Eintrag in der App an.
7. Kopplung in der App entfernen: das Popup verlangt eine neue Kopplung.

Passkeys, auf einer Testseite mit eigenem Konto, in **Chromium und Firefox**, unter **Linux und macOS**:

1. Popup: „Passkeys auf dieser Seite benutzen“. Der Browser fragt nach genau dieser Adresse. Ablehnen ändert nichts; nach
   Zulassen geht ein Passkey in der offenen Seite ohne Neuladen. Nach „Passkeys hier ausschalten“ fragt wieder der Browser.
2. Anlegen und anmelden. Das Fenster der App kommt nach vorn und tritt nach deiner Antwort zurück; der Browser hat den Fokus.
   macOS: Die App versteckt sich dafür ganz (`windowFocused` ist dort immer falsch); sie muss über das Dock wiederkommen.
3. „Anderen Schlüssel oder Gerät benutzen“: Der Dialog des Browsers erscheint, mit einem echten YubiKey anlegen und anmelden.
4. Anmeldung mit dem YubiKey auf einer eingeschalteten Seite bei offener, gesperrter und beendeter App. Kennt die Seite nur den
   YubiKey, darf die gesperrte App nicht nach vorn kommen.
5. App gesperrt, Passkey im Tresor: Sperrbildschirm mit Hinweis, nach dem Entsperren der Dialog. „Nicht jetzt“: Der Browser
   macht weiter, und die App meldet sich auf diesem Tab zehn Minuten nicht mehr. Ist für die Seite kein Passkey da, bleibt das
   Fenster nach dem Entsperren vorn und bittet dich zurück zum Browser; dort geht es dann ohne weiteren Klick weiter.
6. App mit Sicherheitsschlüssel als Schloss: PIN im Dialog, falsche PIN mit verbleibenden Versuchen, Berührung.
7. Tab schließen, während du die PIN tippst: Das Fenster bleibt vorn, der Dialog sagt „Die Webseite hat abgebrochen“, und
   im Browser landet keine Ziffer.
8. Firefox: Die Seite schläft im Hintergrund ein. Den Dialog zwei Minuten offen lassen: Die Seite bekommt ihren Fehler.

## Grenzen

- Schadcode deines Benutzers kann das Profil lesen und mit dem Kopplungsschlüssel Anfragen stellen, solange die App
  entsperrt ist (Ratenbegrenzung, Entfernen in der App). Jede Herausgabe eines Passworts oder Einmalcodes steht
  vorher im Protokoll der Kopplung („Freigaben“ in der App, BX-42); so fällt eine fremde Nutzung auf. Das ist ein
  kompromittiertes Endgerät (spec/00).
- Mit dem Kopplungsschlüssel kann solcher Schadcode auch eine Passkey-Anmeldung mit falscher Adresse auslösen. Ohne deinen Klick
  in der App passiert nichts; bestätige dort nur, was du gerade selbst im Browser begonnen hast.
- Eine Seite, auf der Passkeys eingeschaltet sind, kann das merken, und sie sieht, dass sie den Fokus verliert, wenn die App fragt.
- Eine andere Erweiterung mit Zugriff auf die Seite sieht, was ausgefüllt wurde, wie die Seite selbst.
- Ein Mitglied eines geteilten Tresors kann eine Anmeldung für jede Domain anlegen; das Popup zeigt sie für diese
  Domain an (wie überall bei Autofill, 04 AF).

## Offene Punkte

OI-130 (Safari), OI-131 (Store-IDs, Einreichung, AMO-Signatur; AP 2.10), OI-132 (Windows), OI-134 (iframes).
Passkeys: keine Vorschläge im Feld (`mediation: conditional`) und nicht in Rahmen, das bleibt beim Browser. Hast du der Erweiterung in
den Einstellungen des Browsers alle Seiten erlaubt, zählt das nicht als Einschalten. Lässt sich eine Adresse dann nicht einschalten,
sagt das Popup, was zu tun ist.
