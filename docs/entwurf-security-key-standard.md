# Entwurf: Security-Key als Standard in der Desktop-App

Stand: Entwurf 2 vom 2026-12-18 mit den Ergebnissen der Prüfung am System (Abschnitt 8),
**nicht normativ**. **Spezifiziert** in `spec/27-hid-broker.md`, 07 KS-9…KS-16, 05 §1.1, SK-2, SK-4a, SK-8,
02 DV-2, DV-4 (Entscheidungen des Eigentümers vom 2026-12-18: Variante A, L9 (b), unbestätigte Herkunft nur nach
Bestätigung und `"software"`). Wo dieses Dokument und `spec/` abweichen, gilt `spec/`. Es gilt weiterhin `spec/`. Entwurf 1 wurde unabhängig
geprüft; Abschnitt 8 nennt alle Befunde mit Entscheidung, die Abschnitte 2–6 sind schon angepasst. Abschnitt 9
sammelt die Änderungen an der Spezifikation. Betrifft OI-233 und OI-72; berührt OI-231 und OI-86.

## 1. Ausgangslage und Ziel

Heute (07 KS-1…KS-12, 05 §1):

- Die Desktop-App legt ihr `platform_secret` immer im Schlüsselbund ab, in der Sammlung „Symbolon“. Die
  Anwesenheitsprüfung ist der Passwort-Dialog des Schlüsselbund-Dienstes (KS-2).
- Ein Security-Key ist in der App nur ein **zusätzliches** Schloss: eigener Credential, keine Autorität (KS-9).
  Im Flatpak geht das nur mit `--device=all` (OI-233).
- Als **Autorität des Kontos** lässt sich ein Key nur über die CLI eintragen (`symbolon passkey add`, 05 SK-4).
  05 §1 Schritt 3 sieht die Registrierung eines Passkeys schon bei der Kontoerstellung vor; die App lässt sie aus.

Probleme aus der Praxis:

- **P1:** Wer sich ohne Passwort anmeldet (YubiKey über pam_u2f, LUKS mit FIDO2), hat oft einen Schlüsselbund ohne
  Passwort oder mit automatischem Entsperren. Dann fehlt die Anwesenheitsprüfung (KS-7). Bei leerem Passwort
  enthält eine Sicherung des Home-Verzeichnisses außerdem den Schlüsselbund im Klartext **und** den
  Gerätedatensatz; wer sie hat, öffnet den Tresor.
- **P2:** Der stärkste Schutz, den viele Nutzer haben (FIDO2-Key mit PIN), ist in der App nicht Standard. Im
  Flatpak ist er nur zu erreichen, wenn man die Sandbox öffnet.
- **P3:** Nutzer ohne Key brauchen eine ehrliche Alternative.

Ziele:

- **Z1** (Entscheidung des Eigentümers): „Mit Security-Key einrichten“ ist in der App der Standard, bei „Neues
  Konto“, „Wiederherstellen“ und „Koppeln“, sobald ein Key erreichbar ist. Der Key wird Autorität des Kontos
  **und** Schloss des Geräts.
- **Z2:** Die Sandbox der App bleibt eng: kein `--device=all`, keine Host-Dateien, kein `flatpak-spawn --host`.
- **Z3:** Gegen einen bösartigen Server entsteht keine neue Angriffsfläche (G1–G10 unverändert).
- **Z4:** Die Formate von Konto-Log, Server-API und Android-Kern bleiben gleich.
- **Z5:** Ohne Key gibt es einen klaren, ehrlich bewerteten Weg.
- **Z6:** Nichts an diesem Entwurf darf ein Gerät oder Konto aussperren, das heute nicht ausgesperrt würde.

Nicht Ziel dieses Entwurfs: NFC, BLE und das Handy als Authenticator (OI-231), macOS und Windows (OI-230, OI-71),
Passkeys auf Android (OI-86).

## 2. Der Key im Flatpak: ein Geräte-Vermittler

### 2.1 Varianten

| Variante | Bewertung |
|---|---|
| `--device=all` für die App | Öffnet alle Geräte für die App mit Netz und Webview: Kamera, Mikrofon, alle USB-Geräte. **Verworfen** (Z2). |
| USB-Portal (`org.freedesktop.portal.Usb`) | Rohes USB über libusb. Die App müsste den Treiber `usbhid` vom Key lösen; solange fehlt der Key für pam_u2f, ssh und Browser. **Verworfen.** |
| FIDO2-Portal (Credentials for Linux, `credentialsd`) | Auf Dauer der richtige Weg. Stand Dezember 2026 experimentell, nicht in xdg-desktop-portal. Ob es `hmac-secret`/PRF durchreicht, ist offen. **Später** (2.5). |
| Host-Dienst, der CTAP selbst spricht | PIN und `prf_out` gingen über den Session-Bus, und den liest jeder Prozess des Benutzers mit (`busctl --user monitor`). Wer den Namen zuerst belegt, bekäme die PIN und könnte bei der Registrierung `prf_out` selbst wählen. **Verworfen.** |
| Vermittler, der nur Gerätedeskriptoren übergibt | Ein Mini-Programm öffnet `/dev/hidraw*` von FIDO-Geräten und reicht den Deskriptor per D-Bus an die App. CTAP, PIN und `hmac-secret` bleiben in der App (`internal/ctap`); über den Bus gehen keine Geheimnisse. **Vorschlag**, in zwei Verpackungen (2.3). |

### 2.2 Regeln für den Vermittler (HB-1…HB-9, neu)

- **HB-1 (Name und Aufgabe):** Busname `space.symbolon.Desktop.Hid`. Ein Unter-Name der App-ID kann kein fremdes
  Flatpak ohne ausdrückliches `--own-name` besitzen. Zwei Methoden:
  - `ListFIDODevices() → a(ss)`: undurchsichtige ID und Produktname, höchstens 8 Einträge;
  - `OpenFIDODevice(s id) → h`: **ein** Deskriptor pro Aufruf.
  
  Sonst tut der Vermittler nichts: kein CTAP, keine PIN, keine Schlüssel, kein Netz, keine Dateien. Nach 60 s ohne
  Aufruf beendet er sich.
- **HB-2 (Auswahl der Geräte):** Infrage kommen nur Geräte unter `/sys/class/hidraw/*`, auf die alle drei
  Bedingungen zutreffen:
  - Der Report-Deskriptor deklariert Usage Page `0xF1D0`, Usage `0x01` (`ctap.reportdesc`, wie SK-2).
  - Der Bus ist USB (`HIDIOCGRAWINFO`).
  - Der Gerätepfad liegt **nicht** unter `/devices/virtual/`. Das schließt uhid aus, also virtuelle Geräte, auch
    wenn `/dev/uhid` per udev für den Benutzer freigegeben ist (z. B. durch `steam-devices`).
  
  Nach dem Öffnen (`O_RDWR|O_CLOEXEC|O_NONBLOCK`) prüft er den Report-Deskriptor über den Deskriptor erneut mit
  `HIDIOCGRDESC`; sonst könnte `hidrawN` dazwischen ein anderes Gerät geworden sein.
- **HB-3 (Prüfung in der App):** Die App vertraut dem Vermittler nicht und prüft jeden Deskriptor selbst; alles
  andere schließt sie:
  - `fstat`: ein Zeichengerät, dessen Major-Nummer in `/proc/devices` als `hidraw` geführt ist;
  - `HIDIOCGRDESC`: die FIDO-Usage aus HB-2;
  - `HIDIOCGRAWINFO`: Bus USB;
  - `/sys/dev/char/<major>:<minor>` liegt nicht unter `/devices/virtual/` (im Flatpak sichtbar,
    geprüft);
  - `O_NONBLOCK` setzt die App selbst (`fcntl`): Ein über D-Bus empfangener Deskriptor kommt blockierend an
    (geprüft), auch wenn der Vermittler ihn nicht blockierend geöffnet hat; sonst greifen Zeitlimit und
    `CTAPHID_CANCEL` nicht (SK-2).
  
  Wer den Busnamen unrechtmäßig belegt, kann damit nur echte USB-FIDO-Geräte übergeben, die der Benutzer ohnehin
  öffnen darf. Gegen ein programmierbares USB-Gerät, das sich als Key ausgibt, hilft das nicht; dafür ist HB-9 da.
- **HB-4 (erlaubte Befehle):** Die App sendet über einen solchen Deskriptor nur diese Befehle:
  - `authenticatorGetInfo`;
  - aus `authenticatorClientPIN` nur `getPINRetries`, `getKeyAgreement`, `getPinToken` und
    `getPinUvAuthTokenUsing…`;
  - `authenticatorMakeCredential`, `authenticatorGetAssertion`;
  - `CTAPHID_INIT`, `CTAPHID_CBOR`, `CTAPHID_CANCEL`.
  
  Nie: `authenticatorReset`, PIN setzen oder ändern, Credential-Verwaltung, Fingerabdruck-Verwaltung, Konfiguration,
  Herstellerbefehle. Eine Positivliste in `internal/ctap` setzt das durch; ein Test prüft jeden verbotenen Befehl
  (SK-6 sagt das schon, jetzt wird es erzwungen).
- **HB-5 (wann):** Die App fragt den Vermittler nur nach einer Handlung des Nutzers (Einrichten, Entsperren, Key
  hinzufügen). Nach der Zeremonie schließt sie alle Deskriptoren.
- **HB-6 (Weg zum Gerät):** Der Opener versucht zuerst `/dev/hidraw*` direkt. Das klappt, wenn der Nutzer selbst
  `flatpak override --device=all` gesetzt hat, und ist der dokumentierte Notweg. Danach kommt der Vermittler. Die
  Meldungen unterscheiden „Vermittler fehlt“, „kein Key gesteckt“ und „Key abgelehnt (Grund)“.
- **HB-7 (fehlender Vermittler):** Beim **Einrichten** zeigt die App den Installationshinweis und bietet die Wege
  aus Abschnitt 5 an; nie wählt sie still einen schwächeren Weg. Beim **Entsperren** eines Geräts, das nur Keys
  hat, nennt sie den Notweg aus HB-6. Sie bietet nie an, auf den Schlüsselbund umzustellen (KS-14d).
- **HB-8 (Grenzen):**
  - Mit dem Deskriptor bekommt die App die ganze CTAP-Fläche des Keys, nicht nur `hmac-secret`. Eine kompromittierte
    App (etwa über die Webview, spec/26) könnte den Nutzer zu einer Berührung für `authenticatorReset` verleiten
    oder die 8 PIN-Versuche aufbrauchen. Wer denselben Key für pam_u2f oder LUKS nutzt, verliert damit auch
    diesen Zugang. HB-4 hält nur eine **ehrliche** App auf. Das steht als bekannte Grenze in 06.
  - Jeder Prozess des Benutzers ohne Sandbox kann `/dev/hidraw*` selbst öffnen, Antworten mitlesen, Befehle an
    einen mitgelesenen Kanal senden (DoS) und Berichte abfangen. Einschleusen kann er über hidraw nichts, nur über
    uhid. Die Geheimnisse schützt der CTAP-Schlüsselaustausch. Das ist der kompromittierte Endpunkt aus 00 (SK-9);
    der Vermittler ändert daran nichts.
- **HB-9 (Herkunft des Keys):** Siehe KS-14c: eine lokale Attestierungsprüfung **vor** der Umwandlung in `none`
  (SK-4 Schritt 3). Der Server erfährt weiter nichts.

### 2.3 Verpackung: eigenes Flatpak oder Programm auf dem Host

**Variante A (empfohlen): eigenes Flatpak `space.symbolon.Desktop.Hid`.** Es kommt aus demselben Remote, mit
derselben Signatur, und wird mit `flatpak update` aktualisiert.

- Rechte:
  - `--device=all`;
  - `--unshare=network`;
  - kein Dateisystem;
  - kein Bus außer dem eigenen Namen.
- Der Dienst wird über die von Flatpak exportierte D-Bus-Service-Datei auf Abruf gestartet.
- Damit läuft **kein** Code ohne Sandbox. Die App mit Netz und Webview hat weiterhin kein Gerät.
- Der Vermittler kann den Aufrufer nicht prüfen, weil er dessen PID-Namensraum nicht sieht. Es gilt die
  Bus-Richtlinie von Flatpak:
  - Die App darf Namen unter ihrer eigenen ID ohne `--talk-name` ansprechen (geprüft). Sie darf solche Namen auch
    selbst belegen; das betrifft nur sie selbst.
  - Ein fremdes Flatpak braucht ein sichtbares `--talk-name=space.symbolon.Desktop.Hid`. Das ist nicht mehr, als
    es mit `--device=all` ohnehin verlangen könnte.
  - Prozesse ohne Sandbox kommen an hidraw ohnehin selbst heran.

**Variante B: Programm auf dem Host** (für rpm/deb oder wer kein zweites Flatpak will):

- `/usr/libexec/symbolon/symbolon-hid` oder `~/.local/libexec/…` mit Service-Datei.
- Prüft den Aufrufer wie xdg-desktop-portal:
  1. `GetConnectionCredentials` liefert `ProcessFD` und `UnixUserID`;
  2. `/proc/<pid>` öffnen, danach prüfen, dass der pidfd noch lebt;
  3. `.flatpak-info` mit `openat(…, O_NOFOLLOW)` lesen;
  4. nur App-ID `space.symbolon.Desktop` und dieselbe UID zulassen.
- Ohne `ProcessFD` lehnt **der Vermittler** ab. dbus-broker und der klassische `dbus-daemon` 1.16.6
  liefern ihn (geprüft).
- Die geprüfte PID gehört dem `xdg-dbus-proxy` der App. Die Prüfung stützt sich darauf, dass Flatpak den Proxy mit
  der `.flatpak-info` der App startet; vom Host aus geprüft (`name=space.symbolon.Desktop`), ein Test
  sichert das ab. Aus einem Container mit eigenem User-Namensraum (etwa distrobox) ist die Datei nicht lesbar
  (`EACCES`): Der Vermittler muss direkt auf dem Host laufen.
- Ein Prozess ohne Sandbox kann mit User-Namespaces eine falsche `.flatpak-info` vorzeigen. Das bringt ihm nichts,
  weil er hidraw ohnehin öffnet; in 06 steht es als „nicht verhindert, ohne Gewinn“.
- **Updates:** UP-13 braucht einen eigenen Pfad und einen Versions-Handshake, sonst läuft bei reinen
  Flatpak-Nutzern veralteter Host-Code. Das ist der Hauptgrund, A zu bevorzugen.

### 2.4 Warum die Sandbox nicht ausgehöhlt wird

- Die App mit Netz und Webview bekommt nur einzelne USB-FIDO-Geräte, auf ausdrückliche Anfrage. Sie bekommt keine
  anderen HID-Geräte, keine Kamera, keine Host-Dateien und keine Host-Prozesse.
- Über den Bus gehen nur Deskriptoren.
- Die verbleibende Fläche (HB-8: die ganze CTAP-Fläche dieser Keys) ist benannt und durch HB-4 eingegrenzt.

### 2.5 Ablösung durch ein Portal

`ctap.Opener` bleibt die einzige Naht. Liefert ein FIDO2-Portal `hmac-secret`/PRF mit Benutzerprüfung und hält es
SK-1 ein, wird es ein weiterer Opener, und der Vermittler entfällt. Dafür kommt ein neues OI.

## 3. Ein Credential pro Key: Autorität und Schloss (KS-13, neu)

- **KS-13a (Registrierung):** SK-4. In der Zusicherung direkt danach (SK-4 Schritt 4, PK-3) wertet die App
  `hmac-secret` mit **zwei** Salts aus (64 Bytes Eingabe, 64 Bytes Ausgabe; SK-8 wird erweitert):
  - `salt1` = PK-2 über `prf_input` (Autorität, unverändert);
  - `salt2` = PK-2 über `unlock_input = LABEL("unlock") ‖ device_authority_id` (wie KS-9).
  
  Die Labels trennen beide Zwecke; der Server kann keine Eingabe für das Schloss erzwingen.
- **KS-13b (Key ist schon Autorität):** Ist ein gesteckter Key schon Autorität des Kontos (etwa von einem anderen
  Gerät eingetragen), registriert das Gerät ihn nicht neu. Es macht nur eine Zusicherung über den vorhandenen
  Credential mit `salt1` **und** `salt2`.
  - Den Credential nimmt es nur aus dem eigenen, geprüften Konto-Log (LC-2).
  - Mit `salt1` prüft es PK-4 und AB-2, bevor es `salt2` verwendet. So fällt ein vom Server untergeschobener
    Credential auf.
- **KS-13c (Entsperren):** Nur `salt2`. Eine stille Probe (wie SK-7 Schritt 3) findet den gesteckten Key, dann
  folgt die Zusicherung mit UP und UV. Der Server ist nicht beteiligt.
- **KS-13d (Unabhängigkeit):** `hmac-secret` ist ein HMAC mit einem Geheimnis des Credentials, zwei Salts geben
  unabhängige Ausgaben. `K_unlock` verrät nichts über das Autoritätsgeheimnis und umgekehrt. Dem Server bringt das
  keine Korrelation: Der Credential steht als Autorität ohnehin in seiner Liste.
- **KS-13e (Entfernen der Autorität, nach H1):**
  - Entfernt ein Gerät die Passkey-Autorität, ändert das lokal **nichts**. Die Umhüllung bleibt gültig, weil
    `hmac-secret` weiter funktioniert. Das Gerät zeigt nur den Hinweis „Dieser Key ist keine Autorität des Kontos
    mehr; als Schloss dieses Geräts funktioniert er weiter“.
  - Umhüllungen löscht nur eine Handlung auf dem Gerät selbst, nie die letzte (KS-14b).
  - Wer einen Key wegen Diebstahls entfernt, entfernt ihn auf jedem eigenen Gerät auch als Schloss. Der Hinweis
    sagt das.
- **KS-9 bleibt** für „nur dieses Gerät schützen“: eigener Credential, keine Autorität, der Server erfährt nichts.
  Die Einrichtung bietet das gleichwertig an (M6, Abschnitt 6). Bestehende Installationen bleiben unverändert.

## 4. Gerät ohne Schlüsselbund (KS-14, neu)

- **KS-14a (Speicher `security-key`):** Das `platform_secret` besteht aus 32 Zufallsbytes und liegt nur als
  Umhüllung unter `K_unlock` je eingetragenem Key im Gerätedatensatz:
  - `security_keys: [{credential, wrap, ?rp_id}]` mit 1…4 Einträgen (OI-233);
  - im Schlüsselbund liegt nichts.
  - `security_keys` wird nur geschrieben, wenn der zweite Key dazukommt oder der Speicher `security-key` ist;
    `recordVersion` steigt bewusst. Alte Datensätze mit einem `security_key` bleiben gültig.
  - Ein Downgrade der App scheitert sicher an unbekannten Feldern (`core/cbor`). Die Release-Notes müssen das sagen.
- **KS-14b (mindestens ein Weg zurück):**
  - Nach dem ersten Key schlägt die Einrichtung sofort einen zweiten vor.
  - Mit nur einem Key zeigt sie: „Verlierst du diesen Key, richtest du dieses Gerät mit dem Wiederherstellungsblatt
    neu ein.“
  - Den letzten Key entfernen geht nur zusammen mit dem Gerät.
- **KS-14c (`storage = "hardware"`, nach H2 und M2):** Ein Gerät mit Speicher `security-key` registriert
  `"hardware"` nur, wenn **jeder** eingetragene Key bei der Einrichtung alle drei Prüfungen bestand:
  1. `authenticatorGetInfo` nennt `FIDO_2_0` oder neuer, `clientPin` ist gesetzt (oder `uv` eingebaut) und
     `hmac-secret` ist vorhanden. Eine Mindestversion `FIDO_2_1` wird **nicht** verlangt: Ein älterer YubiKey 5, der
     nur `FIDO_2_0` und `FIDO_2_1_PRE` meldet, besteht Punkt 2 (Messung vom 2026-12-18, Abschnitt 8). Die Version
     sagt also weniger als die Messung.
  2. **Empirisch, entscheidend:** eine Zusicherung mit `salt2` **ohne** UV (nur Berührung) liefert eine **andere**
     Ausgabe als mit UV, und zwei Zusicherungen mit UV liefern dieselbe. Damit ist geklärt, dass der Key die PIN auch
     für `hmac-secret` erzwingt, unabhängig davon, was er als Version meldet. Die Ausgabe ohne UV wird sofort
     verworfen (außer für L9 (b), dort nur im Speicher).
  3. **Attestierung lokal geprüft** (HB-9), vor dem Wechsel auf `none`:
     - Die Kette führt zu einer Wurzel aus einer mitgelieferten, über TUF aktualisierten Liste, etwa aus dem
       FIDO-MDS-Blob.
     - Der AAGUID passt zu dieser Wurzel.
     - Sonst sagt die App: „Herkunft des Keys nicht bestätigt (Software-Authenticator oder unbekanntes Modell)“.
       Der Key bleibt nutzbar, das Gerät ist dann aber `"software"`. Als Autorität wird er nur nach ausdrücklicher
       Bestätigung eingetragen: Ein vorgetäuschter Authenticator kennt das `prf_out`, das er bei der Registrierung
       liefert.
  
  Ohne alle drei Prüfungen ist das Gerät `"software"`, auch ohne Schlüsselbund.
- **KS-14d (nie überzeichnen, neue Regel DV-4):** `storage` steht im Konto-Log und ändert sich nicht.
  - Ein `"hardware"`-Gerät nimmt nie einen schwächeren Speicher dazu: keinen Schlüsselbund, keine Datei, keinen Key,
    der KS-14c nicht besteht.
  - Ein `"software"`-Gerät darf auf Keys umsteigen und den Schlüsselbund-Eintrag löschen. Es bleibt dann
    unterzeichnet `"software"`.
- **KS-14e (Sperren):** KS-5 gilt unverändert. Entsperren nach 5 Minuten ohne Bedienung heißt Berührung und PIN.
  Die UX ist offen (L9, Abschnitt 8).

## 5. Ohne Security-Key

Die App wählt beim Einrichten in dieser Reihenfolge und nennt den gewählten Weg:

1. **Security-Key** (Abschnitte 2–4).
2. **Schlüsselbund mit Hinweis (KS-15, neu, nach L8 nur ein Hinweis):**
   - Wie heute. Geht `Unlock` ohne Dialog durch (Prompt-Pfad `/`), zeigt die App: „Der Schlüsselbund hat nicht
     nach einem Passwort gefragt. Ist er ohne Passwort eingerichtet oder entsperrt er sich automatisch, schützt er
     den Tresor nicht vor jemandem, der an deine Dateien kommt.“ Sie empfiehlt einen Key oder ein Passwort für die
     Sammlung.
   - Das ist eine Heuristik: `/` heißt auch „gerade von einem anderen Programm geöffnet“. Die App prüft also nichts.
   - Weiter `"software"`.
3. **Zweites Gerät koppeln:**
   - Die Android-App (Keystore mit StrongBox oder TEE und Biometrie, `"hardware"`) ist für viele der einzige
     Hardware-Schutz. Die Einrichtung schlägt sie vor, solange das Konto nur ein Gerät hat.
   - Den Kontozugang ersetzt sie nicht. Dafür bleiben das Wiederherstellungsblatt (Pflicht) und später das Handy
     als Passkey (OI-231).

Geprüft und **nicht** vorgeschlagen:

- **TPM mit PIN (OI-72):** Auf Fedora und Debian gehört `/dev/tpmrm0` `root:tss` (0660), normale Benutzer kommen
  nicht heran. Nachtrag 2026-12-21: Die CLI bietet es als `--key-store tpm2` für Benutzer in der Gruppe `tss`
  (spec/07 §2.4a); seit 2027-01-01 auch in der Desktop-App, im Flatpak über ein Relay im Geräte-Vermittler (KS-25).
  - `systemd-creds --user` (auf systemd 262 geprüft) verschlüsselt über einen root-Dienst mit TPM und
    Host-Schlüssel, nimmt aber **keine PIN** an. Jeder Prozess des Benutzers kann wieder entschlüsseln.
  - Das gibt eine Bindung an den Rechner (eine Sicherung allein reicht nicht mehr), aber keine
    Anwesenheitsprüfung und keine Begrenzung der PIN-Versuche durch Hardware.
  - Als **zusätzliche** Bindung für Weg 2 ist das interessant (neue Notiz an OI-72), als Ersatz für einen Key
    nicht. Es zählt nie als `"hardware"`.
- **Eigene App-PIN oder Passphrase ohne Hardware:** Wer die Datei hat, rät offline. Zu schwach.

## 6. Ablauf in der App (nach H3 und M6)

**Neues Konto:**

1. Server, Konto, Gerätename, RP-ID (leer: `symbolon.space`, RI-8) und Einladungstoken eingeben.
2. **Weg wählen:** Ist ein Key erreichbar, ist „Mit Security-Key“ vorausgewählt. Die Seite sagt dazu ehrlich:
   - Der Key wird Schlüssel zum Konto: Mit Key **und** PIN kommt man von jedem Rechner aus hinein. Das neue Gerät
     ist dann unbestätigt, und alle Geräte werden benachrichtigt (AL-11, AL-12).
   - „Nur dieses Gerät schützen“ (KS-9) ist gleichwertig als zweite Wahl daneben angeboten.
   - Ohne Key: „Key einstecken“, „Schlüsselbund“ (5.2) oder der Hinweis auf den fehlenden Vermittler (HB-7).
3. **Vorprüfung ohne Server** (keine Berührung): `getInfo` (KS-14c Punkt 1). Danach die PIN eingeben; die App
   prüft sie über `getPINRetries` und ein Token, damit eine gesperrte oder falsche PIN **vor** dem Anlegen des
   Kontos auffällt.
4. **Lokaler Anker vor dem Server:**
   - Ein lokaler Credential wie KS-9 (`ctap.CreateLocal`, 2 Berührungen) samt der Prüfungen 2 und 3 aus KS-14c.
   - Das `platform_secret` wird darunter umhüllt, und der Gerätedatensatz wird **dauerhaft geschrieben**, bevor
     irgendetwas zum Server geht.
   - Dasselbe macht der Schlüsselbund-Weg heute in `StartAccount` (`onboard.go`).
5. Das Wiederherstellungsblatt zeigen; ein Code muss eingetippt werden (CD-1…CD-4).
6. `CreateAccount` (§17), Genesis, Recovery-Codes. Erst danach registriert KS-13a den Key als Autorität
   (2 Berührungen) und legt die zweite Umhüllung an. Die Übergangs-Umhüllung aus Schritt 4 wird danach entfernt.
   Wählt der Nutzer „Nur dieses Gerät“, bleibt sie die eigentliche Umhüllung (KS-9).
7. „Zweiten Key einstecken“ (KS-14b): Schritte 3, 4 (ohne neuen Datensatz) und 6 für diesen Key.

**Fehlerfälle:**

- Bricht Schritt 6 ab (Netz, Key abgezogen), bleibt das Gerät über den Anker aus Schritt 4 nutzbar.
- Ausstehende Einträge werden wie bei jedem Gerät nachgeholt (§18), die Registrierung als Autorität wird angeboten,
  bis sie gelingt.
- `storage` im Genesis-Eintrag ergibt sich aus Schritt 4: Dort sind die Prüfungen schon gelaufen, bevor der Eintrag
  entsteht.
- Kosten: 4 Berührungen für den ersten Key statt 2. Das ist der Preis dafür, dass kein Konto verwaist.

**Koppeln und Wiederherstellen:** Schritte 3 und 4 vor dem Beitritt, danach KS-13b oder KS-13a, je nachdem, ob der
Key schon Autorität ist.

**Bestehende Geräte:** Einstellungen → Sicherheitsschlüssel → „Als Autorität eintragen“ (KS-13a). Danach optional
„Schlüsselbund nicht mehr verwenden“; das Gerät bleibt nach KS-14d `"software"`.

## 7. Auswirkungen auf Android

| Bereich | Auswirkung |
|---|---|
| Konto-Log, Prüfung im Kern | **Keine.** Passkey-Autoritäten gibt es seit AP 2.3, der Android-Kern (gleicher Go-Kern) prüft sie schon. Kein neues Feld, kein neuer Eintragstyp. |
| Entfernen eines Keys auf Android | Durch KS-13e **ohne Folgen für die Desktop-Schlösser**. Nach Entwurf 1 hätte das Entfernen in der Android-Geräteliste alle Desktops ausgesperrt (H1). Android zeigt beim Entfernen: „Auf Geräten, die diesen Key als Schloss nutzen, bleibt er Schloss, bis du ihn dort entfernst.“ |
| `storage = "hardware"` bei Desktop-Geräten | Kein neuer Wert. Android zeigt dann Desktops als Hardware an; KS-14c sorgt dafür, dass das stimmt. Das Label `"tpm"` (`report.go:89`, `mobile/settings.go`, Android-Strings, `FakeBackend`) ist schon heute für Android-Geräte falsch und wird zu „Hardware“. |
| Gerätedatensatz (`internal/vaultapp`, gemeinsam) | `security_keys` und der Speicher `security-key` kommen dazu. Android lehnt fremde Speicher schon ab (`app.go`, Vergleich mit `Store.Kind()`); ein Test sichert das für `security-key` ab, ein weiterer, dass die Migration Android-Datensätze nicht berührt. |
| Kopplung Desktop ↔ Android | **Keine.** HO-5 überträgt die RP-ID wie bisher. |
| Entsperren auf Android | **Keine.** KA-1…KA-5 bleiben. |
| Wiederherstellen auf Android mit Key | Geht heute nicht und auch danach nicht (kein CTAP-Weg; Credential Manager mit PRF: OI-86, OI-231). Wer nur Keys und Desktop hat, stellt am Desktop oder mit der CLI wieder her. In der Hilfe nennen. |
| Vermittler | Nur Linux-Desktop. |
| Server | **Keine Änderung.** |
| Später | Das Handy als Passkey für den Desktop (OI-231) braucht auf Android einen Passkey-Anbieter (OI-86). Dieser Entwurf verbaut das nicht. |

## 8. Kritisches Review von Entwurf 1 und Entscheidungen

Unabhängiges Review vom 2026-12-18 (nur gelesen, Spec und Code). Jeder Befund hat eine Entscheidung.

| ID | Befund | Entscheidung |
|---|---|---|
| H1 | KS-13e (Umhüllung beim Entfernen der Autorität automatisch löschen) sperrt Geräte mit nur einem Key aus; ausgelöst auch von Android oder einem gestohlenen Gerät. | **Übernommen:** Umhüllungen nie automatisch löschen (KS-13e neu). |
| H2 | `"hardware"` ist nicht belegt: (a) CTAP-2.0-Keys trennen `hmac-secret` vielleicht nicht nach UV (ungeklärt); (b) Software-Authenticatoren und USB-Gadgets zählen sonst mit. | **Übernommen:** drei Prüfungen in KS-14c (Version, empirischer UV-Vergleich, lokale Attestierung). Ohne sie `"software"`. |
| H3 | Entwurf 1 schrieb die einzige dauerhafte Kopie des `platform_secret` erst nach `CreateAccount`; Recovery-Codes hängen bis zum Upload am lokalen Zustand. Ein Abbruch hätte ein verwaistes Konto ohne Wiederherstellung hinterlassen. Bestätigt: `onboard.go` legt das Geheimnis heute vor `CreateAccount` ab, die Codes werden nach Genesis veröffentlicht. | **Übernommen:** Vorprüfung und lokaler Anker vor dem Server (Abschnitt 6, Schritte 3–4). |
| M1 | Ein Flatpak mit der App-ID `space.symbolon.Hid` besitzt diesen Busnamen; es kann „kein Key“ melden und so zum Schlüsselbund drängen. | **Übernommen:** Name `space.symbolon.Desktop.Hid` (HB-1). HB-7 bietet beim Entsperren nie den Schlüsselbund an. |
| M2 | `/dev/uhid` ist manchmal für den Benutzer freigegeben (`steam-devices`); ein falscher Authenticator kennt bei der Registrierung `prf_out`. | **Übernommen:** virtuelle und Nicht-USB-Geräte ablehnen (HB-2, HB-3), Attestierung (HB-9, KS-14c). |
| M3 | Der Deskriptor öffnet die ganze CTAP-Fläche (Reset, PIN verbrauchen); 2.3 überzeichnete. | **Übernommen:** Positivliste HB-4, ein Deskriptor pro Aufruf, ehrliche Grenze HB-8 und in 06. |
| M4 | Ein Host-Programm wird bei reinen Flatpak-Nutzern nie aktualisiert (UP-13 kennt den Pfad nicht). | **Übernommen:** Variante A (eigenes Flatpak, keine Netz- und Dateirechte) wird empfohlen; B nur mit UP-13-Erweiterung. |
| M5 | Fällt der Vermittler aus, sind Geräte, die nur Keys haben, ausgesperrt. | **Übernommen:** Direktzugriff zuerst, Notweg dokumentiert, getrennte Meldungen (HB-6, HB-7). |
| M6 | Als Autorität macht der Key aus Key + PIN einen Fernschlüssel zum Konto; wer denselben Key für Login oder Festplatte nutzt, schützt alles mit derselben PIN. | **Bewusst akzeptiert** (Z1, Entscheidung des Eigentümers). Die Einrichtung sagt es deutlich, „Nur dieses Gerät“ steht gleichwertig daneben. Unbestätigt-Status und Benachrichtigung (AL-11, AL-12) bleiben die Gegenwehr. |
| L1 | HB-2 (Variante B) lässt sich von Host-Prozessen ohne Gewinn umgehen; die geprüfte PID gehört dem Proxy; Ablehnung ohne `ProcessFD` muss vom Vermittler kommen. | **Übernommen** in 2.3 B. |
| L2 | Reihenfolge `/proc/<pid>` öffnen, dann pidfd prüfen, dann `openat` mit `O_NOFOLLOW`. | **Übernommen** in 2.3 B. |
| L3 | HB-8 überzeichnete: Über hidraw lässt sich nichts einschleusen, nur mitlesen und stören. | **Übernommen** (HB-8). |
| L4 | Zwei Salts sind weder in SK-8 noch im Code (`session.go`, 32-Byte-Salt) vorgesehen. | **Übernommen** in Abschnitt 9 (SK-8) und als Arbeit. |
| L5 | Empfangene Deskriptoren sind blockierend; Abbruch und Zeitlimit hängen dann. | **Übernommen:** `O_NONBLOCK` (HB-2, HB-3). |
| L6 | `hidrawN` kann zwischen Prüfung und Öffnen ein anderes Gerät werden. | **Übernommen:** Prüfung nach dem Öffnen erneut (HB-2). |
| L7 | Migration: `core/cbor` lehnt unbekannte Felder ab; ein Downgrade sperrt aus. | **Übernommen:** nur bei Bedarf schreiben, Versionsnummer, Release-Notes (KS-14a). |
| L8 | KS-15 ist eine Heuristik, keine Prüfung. | **Übernommen:** nur als Hinweis formuliert. |
| L9 | Berührung und PIN alle 5 Minuten treiben zu langen Sperrzeiten oder zurück zum Schlüsselbund. | **Entschieden: (b)**, spezifiziert als 07 KS-16. Ursprüngliche Abwägung: Optionen: (a) Sperrzeit für Geräte mit Key standardmäßig 15 min; (b) beim Entsperren genügt innerhalb der Sitzung (bis zur Bildschirmsperre) die Berührung ohne PIN: eigene Umhüllung unter der Ausgabe ohne UV, die nur im Speicher liegt; (c) YubiKey Bio. Empfehlung: (b), weil die PIN-Prüfung pro Sitzung erhalten bleibt und nichts davon auf die Platte kommt. Muss noch selbst geprüft werden. |
| L10 | Versionsangabe zu `systemd-creds --user`. | Text sagt jetzt nur „auf systemd 262 geprüft“. |
| Notiz | Label `"tpm"` ist schon heute falsch; Android-Analyse im Wesentlichen richtig, nur H1 fehlte. | Übernommen (Abschnitt 7). |

**Was das Review ausdrücklich für richtig hält:**

- Nur Deskriptoren über den Bus; PIN und `prf_out` bleiben in der App.
- Die App misstraut dem Vermittler.
- `--device=all` und das USB-Portal sind zu Recht verworfen.
- Kein stilles Ausweichen auf einen schwächeren Weg.
- Unterzeichnen ja, überzeichnen nein.
- KS-13b prüft PK-4.
- Getrennte Labels, also kein protokollübergreifender Angriff und keine Korrelation.
- KS-9 bleibt erhalten; TPM und App-PIN sind ehrlich bewertet.

**Prüfung am System (2026-12-18).** Umgebung: Fedora 45 Silverblue, Flatpak `space.symbolon.Desktop` auf
`org.gnome.Platform` 50, mit Wegwerf-Programmen (nicht im Repo).

| Nr. | Frage | Ergebnis |
|---|---|---|
| 1 | Erreicht die App Namen unter ihrer eigenen ID ohne `--talk-name` (Variante A)? | **Ja.** Sie erreicht `space.symbolon.Desktop.Hid` direkt und darf Unter-Namen auch selbst belegen. Einen fremden, nicht freigegebenen Namen sieht sie als `ServiceUnknown`. |
| 2 | Reicht `xdg-dbus-proxy` Deskriptoren durch? | **Ja.** Der Deskriptor kommt aber **blockierend** an (HB-3: `O_NONBLOCK` in der App). |
| 3 | Sind `/proc/devices` und `/sys/dev/char` im Flatpak sichtbar? | **Ja.** `241 hidraw` ist sichtbar, und `/sys/dev/char/241:3` zeigt auf den USB-Pfad des Keys. `HIDIOCGRAWINFO` meldet Bus 3 (USB), `HIDIOCGRDESC` die FIDO-Usage. `/dev/null` landet unter `/devices/virtual/` und scheitert an den HID-Abfragen; HB-3 lehnt es also ab. Direktes Öffnen von `/dev/hidraw*` scheitert wie erwartet (`ENOENT`). |
| 4 | Liefert der Bus `ProcessFD` (Variante B)? | **Ja**, dbus-broker und der klassische `dbus-daemon` 1.16.6. Die PID ist die von `xdg-dbus-proxy`, dessen `.flatpak-info` vom Host lesbar ist (`name=space.symbolon.Desktop`); aus einem Container mit eigenem User-Namensraum nicht (`EACCES`). |
| 5 | Wie sieht der sysfs-Pfad aus? | Direkt am Port: `…/usb1/1-1/1-1:1.1/0003:1050:0407…`. Ein Hub fügt nur Ebenen hinzu (`1-1.2`) und bleibt USB. **Mit Dock nicht getestet.** |
| 6 | Wie verhält sich `hmac-secret` ohne UV? | Gemessen an zwei YubiKey 5, einem mit `FIDO_2_0`, `FIDO_2_1_PRE`, `FIDO_2_1` (Protokolle 2, 1) und einem älteren mit nur `FIDO_2_0`, `FIDO_2_1_PRE` (Protokoll 1). Bei **beiden** ist die Ausgabe mit UV zweimal gleich und ohne UV verschieden; die Flags ohne UV sind `UP=1 UV=0`. Deshalb verlangt KS-14c keine Mindestversion mehr, die Messung entscheidet. Andere Hersteller sind nicht gemessen; genau dafür gibt es die Messung bei jeder Einrichtung. |
| 7 | Nimmt Flathub ein zweites Flatpak mit `--device=all` an? | **Nicht ausgeschlossen.** Breite Rechte müssen im Review begründet werden, die App wird als „potentiell unsicher“ markiert, und die Annahme liegt im Ermessen der Prüfer. Ein Hilfs-Flatpak ohne Netz und ohne Dateien ist gut begründbar. Für eigene Bundles und ein eigenes Remote spielt es keine Rolle. |

Offen bleibt nur Nr. 5 mit Dock und Nr. 6 für andere Hersteller (Nitrokey, Token2, Feitian, SoloKeys).

**Zweites Review (der Spezifikation, 2026-12-18).** Unabhängig, nur gelesen. Alle Befunde sind in `spec/`
übernommen; der Text dort ist maßgeblich.

| ID | Befund | Übernommen als |
|---|---|---|
| H1 | §1.1 passte nicht zu §1, RC-K2 und dem Code (Blatt braucht Codes und Genesis vorher; mehrdeutiges `CreateAccount`; verworfene Einrichtung) | 05 §1.1 neu: alles lokal (Schritt 5), dann Server (Schritt 6) mit SV-2/RB-2 bei verlorener Antwort und `CancelSetup`; 06-Zeile erweitert |
| H2 | Messung ohne UV widerspricht SK-3/SK-5; Fehlerfälle fehlten | Ausnahmen in SK-3/SK-5; KS-14c 2 mit `PUAT_REQUIRED`, `NO_CREDENTIALS`, `alwaysUv`, UV-Flag; Klarstellung: erkennt fehlerhafte, nicht bösartige Keys |
| H3 | KS-16-Grenze falsch beschrieben (am entsperrten Desktop reicht eine Berührung) | KS-16 „Limits“ ehrlich, DV-3 ergänzt, Sperre auf Wunsch verwirft die Sitzungs-Umhüllung, KS-5 nennt die Ausnahme |
| H4 | KS-16 scheitert offen ohne Sperrsignale | KS-16 nur bei aktiver logind-Überwachung, sonst sofort verwerfen; Standard nur bei `LockedHint` (GNOME, KDE) |
| M1 | Aufbewahrter PIN-Hash könnte an einen anderen Key gehen | KS-14e: an Verbindung und Credential gebunden, Ausnahme in SK-6 benannt |
| M2 | Wiederhergestelltes Gerät dürfte keine Passkeys registrieren (UC-2) | 05 §1.1: bis zur Bestätigung nur Anker |
| M3 | `storage` vor dem zweiten Key festgelegt | 05 §1.1 Schritt 4: zweiter Key vor der Genesis; KS-14c nennt die Festlegung |
| M4 | „Derselbe Key“ undefiniert | KS-14f: per Probe auf derselben Verbindung; `check` je Eintrag mit Kopie im versiegelten Zustand; Ausschlussliste |
| M5 | „Nie auf der Platte“ nicht abgesichert | KS-16: `mlock`, `MADV_DONTDUMP`, `PR_SET_DUMPABLE 0`, Sleep-Inhibitor |
| M6 | Lücken in SK-4a | SK-4a 4–6: feindliche Eingaben, `USER_VERIFICATION_BYPASS`, keine Enterprise-Attestierung, Lieferkette mit CI-Abgleich |
| M7 | Verteilung des Vermittlers fehlte in 16 | 16: eigene Zeile, HB-9 verweist auf OI-161 |
| Low | Text der 06-Zeile, `s` ins Salt (Sitzungsbindung, auch gegen die RP-ID-Domain), Pfadprüfung nach dem Öffnen, Produktname aus dem Deskriptor, HB-7 bereinigt, eingebaute UV in §1.1, KS-11 gegen KS-14d, Zählung der Einträge, Probe-Entsperren vor dem Server, `credProtect: 1` | alle übernommen |

## 9. Änderungen an der Spezifikation (Vorschlag)

- **02:**
  - DV-2: `"hardware"` auch für ein `platform_secret`, das nur unter `hmac-secret` mit erzwungener UV und lokal
    geprüfter Attestierung vorliegt (KS-14c).
  - Neue DV-4: `storage` darf unterzeichnen, nie überzeichnen (KS-14d).
- **05:**
  - §1 Schritt 3 wird durch den Ablauf aus Abschnitt 6 präzisiert (Anker vor dem Server).
  - SK-4: lokale Attestierungsprüfung vor `none` (HB-9), optional `salt2`.
  - SK-8: ein oder zwei Salts (32 oder 64 Bytes), Ausgabe entsprechend.
  - SK-2: Positivliste der Befehle (HB-4).
- **07 §2.4:**
  - KS-9 bis KS-11 auf eine Liste von Keys umstellen.
  - Neu: KS-13, KS-14 und KS-15 (Hinweis).
  - Neue Datei `spec/27-hid-broker.md` mit HB-1…HB-9 und den beiden Verpackungen.
- **16:** UP-13 für Variante B: Pfad, Versions-Handshake. Bei Variante A nur Flatpak.
- **06 (neue Zeilen):**
  - ein fremdes Flatpak mit sichtbarem `--talk-name`;
  - ein Namensbesetzer liefert eine Datei, eine Pipe, ein Nicht-FIDO-Gerät, ein virtuelles uhid-Gerät oder ein
    Nicht-USB-Gerät;
  - ein falscher Authenticator bei der Registrierung (Attestierung);
  - eine CTAP-2.0-Ausgabe ohne UV-Trennung;
  - der Server schiebt bei KS-13b einen fremden Credential unter;
  - überzeichnetes `storage`;
  - Entfernen der Autorität auf einem anderen Gerät (kein Aussperren);
  - die kompromittierte App setzt den Key zurück oder verbraucht PIN-Versuche (bekannte Grenze);
  - Abbruch der Einrichtung nach `CreateAccount`.
- **open-issues:**
  - OI-233 zum Teil erledigt;
  - neu: FIDO2-Portal als weiterer Opener;
  - neu: Bindung über `systemd-creds` für den Schlüsselbund-Weg;
  - neu: L9 (Entsperren ohne PIN innerhalb einer Sitzung);
  - neu: gepflegte Liste der Attestierungswurzeln (MDS über TUF).
- **Formale Modelle:** Die Umhüllungen sind lokal, M1–M18b bleiben unverändert. Zwei Salts fallen unter die
  bestehende PRF-Annahme zu `hmac-secret`. Die Attestierung ist kein Teil des Vertraulichkeitsarguments, nur der
  Einstufung `storage`.

## 10. Tests (MC/DC)

- **Vermittler:**
  - jede Bedingung aus HB-2 einzeln falsch (Usage, Bus, virtueller Pfad, Umnummerierung zwischen Prüfung und
    Öffnen);
  - mehr als 8 Geräte;
  - kaputte Deskriptoren (Fuzz-Ziel existiert);
  - Variante B: jede Bedingung der Aufruferprüfung einzeln falsch (UID, App-ID, keine `.flatpak-info`, kein
    `ProcessFD`, Prozess beendet, Symlink).
- **App, HB-3:** Datei, Pipe, Socket, `/dev/null`, hidraw mit falscher Usage, Nicht-USB, virtueller Pfad,
  blockierender Deskriptor. Jede Bedingung einzeln.
- **HB-4:** Jeder verbotene Befehl wird vor dem Senden abgelehnt (Positivliste, Test pro Befehl).
- **KS-13:**
  - zwei Salts gegen `ctaptest`; unabhängige Ausgaben, Testvektor in `prf.json`;
  - KS-13b mit untergeschobenem Credential (PK-4 stoppt, `salt2` wird nicht ausgewertet);
  - KS-13e: Entfernen der Autorität lässt die Umhüllung stehen.
- **KS-14:**
  - Migration;
  - letzter Key nicht entfernbar;
  - unterzeichnen erlaubt, überzeichnen abgelehnt;
  - jede der drei Prüfungen aus KS-14c einzeln falsch → `"software"`;
  - ein zweiter, schwacher Key an einem `"hardware"`-Gerät wird abgelehnt.
- **Abschnitt 6:** Abbruch nach jedem Schritt 3–7 (Faults wie in `faults_test.go`). Nach Schritt 4 bleibt das Gerät
  immer nutzbar.
- **KS-15:** Prompt `/` → Hinweis; mit Prompt → kein Hinweis.
- **Android:** ein Datensatz mit Speicher `security-key` wird abgelehnt; der Bericht zeigt „Hardware“.
- **Ende zu Ende:** Flatpak-Test (`server/internal/e2e/flatpak`) mit `ctaptest` hinter einem Opener-Stub. Echtes
  uhid in der CI nur, wenn verfügbar, und dann als **Negativtest**: Ein virtuelles Gerät muss abgelehnt werden.
