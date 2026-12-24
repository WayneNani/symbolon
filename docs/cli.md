# Symbolon im Terminal (`symbolon`)

Stand: Phasen 1–4 (alle Befehle von `symbolon`; Überblick für Nutzer in [handbuch.md](handbuch.md)). Bei Widersprüchen gilt `spec/`. Der Client
behandelt den Server als Gegner: Alles, was der Server liefert, wird in `core/` geprüft, bevor es Zustand ändert
(Rollback, Fork, fremde Schlüssel, zurückgehaltene Daten). Meldungen, die mit `SECURITY:` beginnen, bedeuten genau
das: Der Server hat etwas vorgelegt, das nicht zu dem passt, was dieses Gerät schon gesehen hat. Dann nicht
weitermachen, sondern nachsehen.

## Grundregeln

- **Keine Secrets auf der Kommandozeile.** Passwörter, API-Schlüssel, Codes und Einladungen werden an einer verdeckten
  Eingabe abgefragt (`golang.org/x/term`, nur wenn stdin ein Terminal ist; aus Pipes wird zeilenweise gelesen).
  Flags wie `--password` oder `--key` schalten nur die Abfrage ein.
- **Secrets auf stdout nur auf ausdrücklichen Wunsch:** `item get --reveal`, `read`, `totp`, `inject -o -`.
  Ein privater SSH-Schlüssel verlässt den Tresor nur nach einer zusätzlichen Rückfrage (spec/09 SA-17), siehe
  [SSH-Schlüssel](#ssh-schlüssel-spec09).
  Eine Zwischenablage gibt es in Phase 1 nicht.
- **Lokale Daten** liegen in `$SYMBOLON_HOME`, sonst `$XDG_DATA_HOME/symbolon`, sonst `~/.local/share/symbolon`
  (Verzeichnis 0700, Dateien 0600). Ein Verzeichnis gehört genau einem Gerät oder einer Maschine.
- **Mehrere Befehle gleichzeitig** (zwei Terminals, ein laufender `ssh-agent`) sind erlaubt (07 CS-4a): Sie arbeiten
  nacheinander, jeder auf dem gespeicherten Stand. Ein Befehl wartet bis zu 30 Sekunden auf einen anderen und bricht
  dann mit einer Meldung ab. Während ein Befehl auf eine Eingabe oder ein anderes Gerät wartet, hält er niemanden auf.
  Hat ein anderer Befehl in dieser Zeit etwas geändert, übernehmen Kopplung, Bestätigung, neue Recovery-Codes und die
  Freigabe von Maschinen den neuen Stand; alle anderen Befehle enden mit der Bitte, sie noch einmal zu starten.

| Datei | Inhalt |
|---|---|
| `platform-secret` | 32 Zufallsbytes, aus denen der Geräte- bzw. Maschinen-KEK abgeleitet wird (02 §7); fehlt bei `--key-store secret-service` und `tpm2` |
| `tpm-<id>` | nur bei `--key-store tpm2`: das vom TPM versiegelte Plattform-Secret (07 KS-18); ohne dieses TPM und die PIN wertlos |
| `device` | Geräte-Datensatz: Server, Konto, Autoritäts-ID, gewrappter Zustandsschlüssel, verschlüsselter Gerätezustand (07 CS-11, CS-12) |
| `journal` | nur während einer Rotation: neuer Gerätezustand und noch nicht hochgeladene Teile (05 §18) |
| `sync/state` | Client-Zustand (Hochwassermarken, Köpfe, Pins, Kopie des eigenen Konto-Logs), verschlüsselt (07 §3, CS-13) |
| `.lock-session`, `sync/.lock-…` | leere Sperrdateien (07 CS-4a); bleiben liegen, das Betriebssystem gibt die Sperre am Ende des Prozesses frei |
| `sync/health` | Cache der Leak-Prüfung (nur MAC-Schlüssel, Treffer-Zahl, Zeit) und der Schalter `hibp off`, verschlüsselt unter dem Zustandsschlüssel (spec/10 HE-22) |
| `machine/…` | Identität, Zustand, Secrets-Cache und die Umschläge späterer Tresorschlüssel (`envelopes-…`) einer Maschine (07 §6) |

**Fehlt `sync/state`**, weiß das Gerät nicht mehr, was es schon gesehen und geprüft hat, und könnte einen älteren Stand
des Servers nicht erkennen. Die CLI macht dann nicht mit einem leeren Zustand weiter, sondern meldet es und schreibt
nichts (07 CS-23). Der beste Weg ist, die Datei aus einer Sicherung zurückzuspielen. Gibt es keine, beginnt
`symbolon status --new-state` nach einer Rückfrage einen neuen Zustand; das Gerät ist danach unbestätigt (nur lesend),
bis `symbolon confirm` mit einem anderen Gerät dessen Marken und verglichene Kontakte zurückholt. Das gilt auch, wenn
noch das Journal einer abgebrochenen Rotation da ist: Deren Rest im persönlichen Tresor erledigt ein bestätigtes
Gerät. Fehlt
`platform-secret`, lässt sich in dem Verzeichnis nichts mehr öffnen: zurückspielen oder das Gerät neu einrichten.

### Schlüsselspeicher: Datei, Secret Service oder TPM (07 KS-6, KS-12, §2.4a)

`init`, `pair`, `recover` und `unlock --key` nehmen `--key-store file|secret-service|tpm2`:

- `file` (Standard, für Server und Skripte): Der KEK hängt an der Datei `platform-secret` (Rechte 0600) und braucht
  **keine Nutzerbestätigung** (02 DV-3 ist nicht erfüllt). Wer die Dateien des Nutzers lesen kann, kann die
  Geräteschlüssel entwrappen.
- `secret-service` (empfohlen auf dem Linux-Desktop): Das Geheimnis liegt wie bei der Desktop-App in der eigenen,
  gesperrten Sammlung „Symbolon“ des Schlüsselbunds (GNOME Keyring, KeePassXC u. a.). Jeder Befehl, der das Gerät
  öffnet, entsperrt die Sammlung über den Dialog des Schlüsselbunds und sperrt sie gleich wieder. Ohne Secret Service
  auf dem Session-Bus bricht der Befehl ab; die CLI weicht nie von selbst auf die Datei aus. Wer den Schlüsselbund
  beim Login automatisch entsperren lässt, verliert die Bestätigung (07 KS-7).

- `tpm2` (Linux mit TPM 2.0): Das TPM versiegelt das Geheimnis unter einer **PIN** (mindestens 6 Zeichen,
  mindestens 10, wenn das TPM das Durchprobieren nicht begrenzt; beim Einrichten zweimal). Jeder Befehl, der das Gerät öffnet, fragt nach der PIN. Das TPM zählt falsche PINs und sperrt
  nach einigen Fehlversuchen (Wörterbuchangriff-Schutz); die Meldung nennt die verbleibenden Versuche. Gegen einen Dieb
  des Rechners hilft das nur mit gesetzter Lockout-Autorisierung, sonst schützt allein eine lange PIN. Die Datei
  `tpm-<id>` im Datenverzeichnis öffnet sich nur mit diesem TPM; ein Backup allein reicht nicht mehr. Details unten.

`file` und `secret-service` melden sich als `storage: software` an, `tpm2` als `storage: hardware`, wenn das TPM
PIN-Raten wirklich begrenzt (Lockout-Autorisierung gesetzt, kein Software-TPM wie swtpm, 07 KS-22); `symbolon status` zeigt den Speicher. Ein bestehendes Gerät wechselt den Speicher
nicht: dafür neu koppeln. Für wertvolle Secrets gilt das Gate G1
(`docs/umsetzungsplan.md`). Der KEK wird wie in 02 §7 mit der Autoritäts-ID als Salz abgeleitet; der gesicherte
Gerätezustand (Status, Beitrittsweg, Recovery-Markierung, misstraute Autoritäten) liegt im Geräte-Datensatz nur
verschlüsselt unter diesem KEK vor (07 CS-12). Geräte-Datensätze älterer Pre-Alpha-Versionen (Version 1) werden
nicht migriert: Verzeichnis löschen und das Gerät neu koppeln bzw. wiederherstellen.

**Verzeichnisse, Konten und verschlüsselte Exporte von 0.1.x** liest keine spätere Version (spec/28 CM-5: vor 1.0
ändert sich das Format ohne Umstellung). Die CLI sagt das und ändert nichts, und der Server lehnt die Anmeldung eines
solchen Kontos mit derselben Begründung ab. `symbolon-admin migrate` stellt eine Datenbank mit solchen Konten nur mit
einem ausdrücklichen Schalter um ([betrieb.md](betrieb.md), „Upgrade“). Wer noch Daten in 0.1.x hat, exportiert sie **mit der alten Version, bevor
der Server aktualisiert wird** (`symbolon account export`), öffnet den Export ebenfalls mit der alten Version
(`symbolon account export --open alice.sym --out alice.json`; das braucht weder Konto noch Server), legt das Konto neu
an, importiert die JSON-Datei mit `symbolon import` und löscht sie danach: Sie enthält alles im Klartext.

#### TPM einrichten (`--key-store tpm2`, 07 KS-17…KS-24)

**Zugriff.** Die CLI spricht das TPM über `/dev/tpmrm0` an (den Ressourcen-Manager des Kernels). Auf Fedora und
Debian gehört das Gerät `root:tss` mit Rechten 0660; der Benutzer muss in die Gruppe `tss`:

```sh
sudo usermod -aG tss "$USER"    # danach ab- und wieder anmelden
ls -l /dev/tpmrm0               # crw-rw----. root tss
```

Ohne TPM meldet die CLI „no TPM 2.0 device“, ohne Gruppe „belongs to the group tss“. Sie weicht nie von selbst auf
einen anderen Speicher aus.

**Was die Gruppe `tss` erlaubt.** Jedes Programm des Benutzers darf dann Befehle an das TPM schicken. Die PIN und das
Geheimnis bekommt es dadurch nicht, aber es kann Fehlversuche verbrauchen (auch die anderer TPM-Nutzer, etwa einer
LUKS-Platte mit TPM und PIN) und, solange die Lockout-Autorisierung des TPM leer ist, den Zähler der Fehlversuche
zurücksetzen und das TPM löschen. Wer das nicht
will, setzt eine Lockout-Autorisierung (z. B. `tpm2_changeauth -c lockout`, Passwort sicher aufbewahren) oder
nimmt `secret-service` bzw. einen Security-Key in der Desktop-App.

**Wie lang muss die PIN sein?** Unter Linux ist die Lockout-Autorisierung des TPM normalerweise **leer**. Dann kann
jeder, der den Rechner in der Hand hat, ein anderes System starten, den Zähler der Fehlversuche immer wieder
zurücksetzen und weiterraten. Die CLI warnt davor beim Einrichten, erinnert bei jedem Entsperren in einer Zeile daran
und meldet das Gerät als `software` an. Dasselbe gilt, wenn das TPM mehr als 100 000 Versuche im Jahr zulässt.

**Mindestlänge.** Auf einem solchen TPM verlangt die CLI für eine **neue** PIN mindestens **10 Zeichen**, sonst 6. Das
gilt für `init`, `pair`, `recover` und `unlock --key`; Grund und Länge stehen in der Warnung vor der Eingabe. Eine
kürzere PIN eines bestehenden Geräts öffnet weiter, auch bei der Umstellung einer älteren Datei. Sicherer wird sie
dadurch nicht: Wer eine kurze PIN auf einem solchen TPM hat, koppelt ein neues Gerät und entfernt das alte. 10 Zeichen
sind die Untergrenze, keine Empfehlung. Was hilft, am besten beides:

- **Lange PIN:** mindestens 12 zufällige Buchstaben und Ziffern oder 5 zufällige Wörter. Buchstaben sind erlaubt.
- **Lockout-Autorisierung setzen, bevor das Gerät eingerichtet wird:** `tpm2_changeauth -c lockout`, das Passwort
  sicher aufbewahren. Für ein bestehendes Gerät wirkt das auch, seine Anmeldung als `software` bleibt aber (02 DV-4).

Wird der Rechner gestohlen, das Gerät sofort von einem anderen aus entfernen (`symbolon devices rm`).

Zur Größenordnung, gerechnet, nicht an einem echten TPM gemessen. Annahmen: Ein TPM prüft etwa 5 PINs pro Sekunde
(je nach Modell mehr oder weniger); ein Argon2id-Lauf dauert 0,3 s auf 4 Kernen eines Desktop-Prozessors (gemessen).
Die Zeiten gelten für alle Möglichkeiten, im Mittel reicht die Hälfte.

| PIN | Möglichkeiten | Raten am TPM, Zähler rücksetzbar | Raten ohne TPM (Geheimnisse des TPM ausgelesen), ein Rechner |
|---|---|---|---|
| 6 Ziffern | 10^6 | etwa 2,3 Tage | etwa 3,5 Tage, mit gemieteter Rechenleistung Stunden oder weniger |
| 8 Ziffern | 10^8 | etwa 8 Monate | etwa 1 Jahr, mit gemieteter Rechenleistung Tage |
| 10 zufällige Ziffern | 10^10 | etwa 63 Jahre | etwa 95 Jahre, mit gemieteter Rechenleistung Monate oder weniger |
| 12 zufällige Kleinbuchstaben und Ziffern | 5 · 10^18 | aussichtslos | aussichtslos |

Eine selbst ausgedachte PIN (Datum, Muster) fällt viel schneller. Mit gesetzter Lockout-Autorisierung und einem
üblichen Intervall von 10 Minuten bleiben dem Dieb am TPM rund 50 000 Versuche im Jahr.

**Argon2id.** Die CLI rechnet die PIN vor dem TPM durch Argon2id (256 MiB, etwa 0,3 s je Befehl) und verdeckt das
Geheimnis zusätzlich mit einem Wert daraus. Das ist eine zweite Schicht für den Fall, dass jemand die Geheimnisse des
TPM selbst ausliest: Er muss dann trotzdem die PIN raten. Das Raten **am** TPM bremst es nicht, weil sich die Werte
vorab berechnen lassen; eine 6-stellige PIN bleibt schwach. Dateien älterer Versionen (`v: 1`) stellt die CLI beim
nächsten erfolgreichen Entsperren um, mit derselben PIN. Alte Kopien in Backups oder Snapshots bleiben auf dem alten
Stand; wer sie nicht löschen kann, koppelt ein neues Gerät und entfernt das alte.

**Voraussetzungen.** Die CLI legt den Speicherschlüssel jedes Mal neu im Owner-Bereich an (nichts bleibt im TPM) und
braucht dafür ein **leeres Owner-Passwort** (der Normalfall unter Linux); mit Owner-Passwort bricht sie ab. Ein TPM
ohne Wörterbuchangriff-Schutz (Lockout-Intervall 0) lehnt sie ab, weil es PIN-Raten nicht bremsen würde.

**Schutz.** Die PIN geht nie im Klartext über den Bus zwischen CPU und TPM, auch das Geheimnis nicht: beide laufen
verschlüsselt in einer Sitzung, die nur das TPM entschlüsseln kann, und die Antworten des TPM tragen einen geprüften
HMAC (07 KS-20). Das hilft gegen jemanden, der den Bus abhört; wer beim Einrichten den Bus aktiv manipuliert, ist
nicht abgedeckt. Es gibt **keine PCR-Bindung**: Firmware- und Kernel-Updates sperren nicht aus.

**Falsche PIN, Sperre.** Jede falsche PIN zählt im TPM. Ist die Grenze erreicht, verweigert das TPM jeden Versuch,
bis es einen Fehlversuch pro Lockout-Intervall vergessen hat (oft Minuten bis Stunden; `tpm2_getcap properties-variable`
zeigt `TPM2_PT_LOCKOUT_COUNTER`, `TPM2_PT_MAX_AUTH_FAIL` und `TPM2_PT_LOCKOUT_INTERVAL`). Sofort zurücksetzen kann nur,
wer die Lockout-Autorisierung hat: `tpm2_dictionarylockout --clear-lockout` (mit `-p`, falls gesetzt). Ist sie leer,
kann das jeder, der das TPM ansprechen darf.

**TPM gelöscht oder Rechner getauscht.** Nach „TPM löschen“ im Firmware-Setup, `tpm2_clear` oder einem neuen
Mainboard ist das Geheimnis verloren („the TPM was cleared“). Dann das Gerät mit dem Wiederherstellungsblatt in ein
neues Datenverzeichnis wiederherstellen (`symbolon recover`) oder von einem anderen Gerät koppeln und das alte Gerät
entfernen. Eine PIN-Änderung gibt es nicht (eine alte Kopie der Datei würde mit der alten PIN weiter öffnen): neues
Gerät koppeln, altes entfernen.

**Tests.** Die Tests des TPM-Speichers laufen gegen swtpm (`apt install swtpm` bzw. `dnf install swtpm`), nur mit
`SYMBOLON_TEST_SWTPM=1`; `make test` und `make mcdc-rest` setzen es, wenn swtpm installiert ist.

## Konto und Geräte

```sh
symbolon init --server https://vault.example.org --handle alice --name laptop
```

Fragt nach dem Einladungs-Token des Betreibers, legt Geräte-Autorität, Konto-Log, persönlichen Tresor und
**8 Recovery-Codes** an und zeigt die Codes **genau einmal** zusammen mit dem Konto-Fingerabdruck. Einen der Codes
muss man zurücktippen (drei Versuche); erst dann wird etwas beim Server gespeichert. Jeder Code ist allein eine volle
Autorität über das Konto: Blatt sicher aufbewahren. Einen FIDO2-Security-Key als Passkey fügt `symbolon passkey add`
hinzu (siehe [Security-Keys](#security-keys-fido2-spec-05-21)).

**RP-ID der Passkeys (spec/02 §13).** `init` legt auch fest, zu welcher Domain die Passkeys des Kontos gehören:
Standard `symbolon.space`, bei einer privaten Installation mit eigener RP-ID `--rp-id passkey.example.org` (muss
`SYMBOLON_RP_ID` des Servers entsprechen, [betrieb.md](betrieb.md#rp-id-der-passkeys)). Die RP-ID gilt für das Konto
für immer und steht als `Passkey RP ID:` mit auf dem Blatt; `symbolon status` zeigt sie. Damit ein Tippfehler nicht
für immer bleibt, fragen `init` und `recover` vorher den Server nach seiner RP-ID und brechen bei einer anderen mit
beiden Werten ab, bevor etwas angelegt oder der Code benutzt wird (02 RI-8); `pair` meldet eine abweichende RP-ID des
Servers nur. Die CLI übernimmt sie nie vom Server: Nennt der Server eine andere, bricht auch `passkey add` bzw.
`unlock --key` ab („the server uses …, this account …“), bevor der Key berührt wird. Gekoppelte Geräte bekommen sie vom koppelnden Gerät. Ohne Kopplung (`recover`,
`unlock --key`, `emergency combine`) gibt man sie mit `--rp-id` an; ein anderes Gerät, das bestätigt
(`confirm --accept`), übergibt danach die RP-ID des Kontos.

**Weiteres Gerät koppeln (05 §3):**

```sh
# auf dem neuen Gerät: zeigt den Kopplungscode und wartet bis zu 10 Minuten
symbolon pair --server https://vault.example.org --account alice --name desktop
# auf einem Gerät, das schon zum Konto gehört: Code eintippen, Gerät bestätigen
symbolon pair --accept
```

Nur Codes eintippen, die das **eigene** neue Gerät anzeigt: Wer den Code kennt und den Server kontrolliert, kann ein
Gerät koppeln. Ein gekoppeltes Gerät ist sofort bestätigt.

**Wiederherstellung mit einem Recovery-Code (05 §4):**

```sh
symbolon recover --server https://vault.example.org --account alice [--rp-id passkey.example.org]
```

Zeigt den Konto-Fingerabdruck zum Vergleich mit dem Blatt und fragt dann nach dem Code. Das neue Gerät ist
**unbestätigt**: Es kann lesen, aber nichts schreiben (07 UC-2). Bestätigen:

```sh
symbolon confirm            # auf dem unbestätigten Gerät: zeigt einen Code und wartet
symbolon confirm --accept   # auf einem anderen, bestätigten Gerät: Code eintippen
symbolon confirm --history  # ohne anderes Gerät: die ganze Autoritäten-Historie prüfen (CF-5)
```

Nach der Bestätigung entfernt das Gerät den benutzten Code und rotiert die Kontoschlüssel. Bei `--history` bleibt ein
Restrisiko (Fork durch eine später entfernte Autorität, spec 05 CF-5): nur bestätigen, wenn man jeden Eintrag kennt.

**Neue Recovery-Codes (05 §7):**

```sh
symbolon recovery-codes new
```

Erzeugt einen neuen Satz aus 8 Codes und zeigt das Blatt wie bei `init` (Codes, Server, Konto, Fingerabdruck,
`Passkey RP ID:`); einen Code muss man zurücktippen, erst dann wird etwas gespeichert. Der neue Satz **ersetzt** den
alten: Die noch aktiven Codes werden entfernt, beim Server gesperrt (RV-5), und die Kontoschlüssel rotieren (Grund
`scheduled`, 03 AL-4). Einen alten Satz zu behalten ist nicht vorgesehen: Wer neue Codes braucht, hat das alte Blatt
verbraucht oder verloren, und mehr als zwei Sätze würde die Wiederherstellung durchprobieren müssen (02 RC-K2). Hat
das Konto keinen aktiven Code mehr, kommt der Satz ohne Rotation dazu. Nach einer Wiederherstellung mit weniger als 4
übrigen Codes weist `confirm` darauf hin. Hat das Konto schon 57 oder mehr aktive Autoritäten, lehnt der Befehl ab:
Alter und neuer Satz sind kurz gleichzeitig aktiv, und mehr als 64 erlaubt das Konto-Log nicht (03 AL-2).

### Security-Keys (FIDO2, spec 05 §2.1)

Ein FIDO2-Security-Key mit `hmac-secret` (z. B. YubiKey 5, Nitrokey 3, SoloKey 2, Token2) wird zu einer
Passkey-Autorität des Kontos (für die RP-ID des Kontos, Standard `symbolon.space`; `passkey add` nennt sie). Die CLI
spricht CTAP2 direkt über USB (`/dev/hidraw*`, eigene Go-Implementierung, kein `libfido2`, kein Browser). Der Key
braucht eine **PIN** oder einen Fingerabdruck; ohne beides lehnt die CLI ihn ab (die PIN setzt man mit dem Werkzeug des
Herstellers, etwa `ykman fido access change-pin`).

```sh
symbolon passkey keys                     # angeschlossene Keys: Versionen, PIN/Fingerabdruck, hmac-secret
symbolon passkey add --name "YubiKey blau" # auf einem bestätigten Gerät; genau ein Key angeschlossen
symbolon unlock --key --server https://vault.example.org --account alice --name laptop2   # neues Gerät
symbolon unlock --key --server https://vault.example.org --account alice --rp-id passkey.example.org   # eigene RP-ID
```

- `passkey add` fragt die PIN einmal (ohne Echo) und verlangt **zwei Berührungen**: Registrierung und die erste
  Auswertung von `hmac-secret`. Der Server bekommt nur den öffentlichen Schlüssel (Attestierung `none`, ohne Modell);
  das Ergebnis von `hmac-secret` verlässt das Gerät nie. Danach steht der Key in `symbolon devices` als `passkey`.
- `unlock --key` meldet ein neues Gerät mit dem Key an (eine Berührung, PIN) und leitet daraus die Passkey-Autorität
  ab. Das Gerät ist danach **unbestätigt** wie nach einer Wiederherstellung: `symbolon confirm` hier und
  `symbolon confirm --accept` auf einem anderen Gerät (oder `confirm --history`).
- Die PIN wird nie gespeichert; die CLI zeigt die verbleibenden Versuche. Nach drei falschen PINs in Folge muss der
  Key abgezogen und wieder eingesteckt werden, nach acht ist er gesperrt (nur ein Reset hilft, der alle Credentials
  löscht).
- Unter Linux braucht der Nutzer Lese- und Schreibrechte auf `/dev/hidraw*` des Keys. Aktuelles systemd gibt sie dem
  angemeldeten Nutzer für FIDO-Geräte (`uaccess`); sonst die udev-Regel des Herstellers
  (`70-u2f.rules` aus `libfido2` bzw. `libu2f-udev`). In Toolbox/Distrobox muss `/dev/hidraw*` im Container
  sichtbar sein. macOS und Windows: noch nicht (OI-230), dort bleibt die Kopplung.
- Nur echte USB-Keys: Die CLI prüft jedes Gerät vor dem ersten Befehl (hidraw-Treiber, USB-Bus, kein virtuelles
  uhid-Gerät, FIDO-Usage; spec/27 HB-3). Software-Authenticatoren über uhid werden abgelehnt („security key refused:
  virtual device (uhid)“). Befehle, die einen Key zurücksetzen oder die PIN ändern, sendet die CLI nie (HB-7).
- Entfernen: `symbolon devices rm <id>` wie jede Autorität (Rotation; der Server löscht das Credential).

**Manueller Test mit einem echten Key (z. B. YubiKey 5 mit PIN):**

1. Key anstecken, `symbolon passkey keys`: Zeile mit `FIDO_2_0`/`FIDO_2_1`, `user verification: PIN`, `usable`.
   Ohne Zeile: Rechte auf `/dev/hidraw*` prüfen (`ls -l /dev/hidraw*`, `getfacl`).
2. Auf einem bestätigten Gerät `symbolon passkey add --name yubi`: PIN eingeben, zweimal berühren, wenn die CLI
   `Touch the security key.` meldet. Erwartet: `Passkey … ("yubi") added`, in `symbolon devices` eine Zeile `passkey`.
3. Denselben Key nochmal registrieren: `this security key is already registered`.
4. In einem leeren Verzeichnis (`SYMBOLON_HOME=$(mktemp -d)`) `symbolon unlock --key --server … --account …`:
   Konto-Fingerabdruck wie bei `symbolon status` des alten Geräts, `UNCONFIRMED`; `symbolon item list` liest.
5. Falsche PIN eingeben: die CLI fragt erneut und zeigt die Restversuche (Zähler im Key sinkt, `ykman fido info`);
   Abbruch mit Ctrl-C während des Wartens auf die Berührung: der Key hört auf zu blinken.
6. Einen zweiten, nicht registrierten Key allein anstecken: `unlock --key` meldet `no connected security key holds a
   credential of this account`.
7. Mit Fingerabdruck-Key (YubiKey Bio): kein PIN-Prompt, der Fingerabdruck ersetzt ihn.
8. `symbolon confirm` auf dem neuen und `confirm --accept` auf dem alten Gerät; danach schreibt das neue Gerät.

**Geräte und Codes verwalten:**

```sh
symbolon devices            # alle Autoritäten: Geräte, Recovery-Codes, entfernte
symbolon devices rm 1a2b3c4d
symbolon devices revoke 1a2b3c4d  # eine fremde Anmeldung beim Server beenden (siehe unten)
symbolon status             # Synchronisation, Bestätigungsstatus, Hinweise
```

`devices rm` entfernt die Autorität, rotiert Kontoschlüssel, Identität und den Schlüssel des persönlichen Tresors
und verankert danach alle Secrets-Tresore neu (03 AN-2). Bricht das Hochladen ab, setzt der nächste Aufruf die Rotation
aus dem `journal` fort. Zeigt der Server die Rotation (noch) nicht, bleibt das Journal liegen, bis sie erscheint; erst
ein anderer Eintrag an ihrer Stelle im Konto-Log verwirft es. Gleich nach dem Hochladen der Rotation, noch vor der Neu-Verankerung, sperrt das Gerät die
entfernte Autorität auch beim Server (Sitzungen und Passkeys, spec 05 RV-5); das gilt ebenso für den benutzten
Recovery-Code nach `confirm` und die Notfall-Autorität nach `emergency veto`/`revoke`. Scheitert die Sperre, bleibt sie
im Client-Zustand vorgemerkt, und jeder weitere Befehl versucht sie erneut (Hinweis `server-side revocation
pending`), bis der Server sie bestätigt. `status` warnt vor unbestätigten Geräten, einer offenen Rotation, einem Fork und Geräten, die
seit 7 Tagen nicht gesehen wurden (der Server könnte sie zurückhalten, 07 XC-4).

**Fremde Anmeldungen (02 LC-2, 05 RV-8):** Bei jeder Synchronisation vergleicht die CLI die beim Server registrierten
Geräte, Codes und Passkeys mit dem geprüften Konto-Log. Was das Log nicht kennt, meldet sie als `WARNING` mit der ID:
Jemand hat mit einer Sitzung des Kontos eine eigene Anmeldung registriert. Sie liest keine Inhalte, kann sich aber
anmelden. `devices revoke <id>` beendet sie nach Rückfrage. In den ersten 10 Minuten nach der Registrierung ist die
Meldung milder, weil gerade ein Gerät hinzukommen kann. Ebenso gemeldet: ein entferntes Gerät, das beim Server noch
registriert ist, und ein anderer Schlüssel als im Log. Ein Server vor dieser Version liefert die Liste nicht; dann
entfällt der Vergleich.

### Fork des Konto-Logs (03 FR-4, FR-5)

```sh
symbolon fork               # beide Einträge an der ersten abweichenden Stelle mit ihren Unterzeichnern
symbolon fork accept        # auf den Zweig des Servers wechseln, nur nach Rückfrage und Prüfung (FR-5)
symbolon fork resolve [--abandoned DATEI]   # Fork mit einem Recovery-Code auflösen (05 §5)
symbolon fork export --out DATEI            # den eigenen Zweig für ein anderes Gerät ausgeben
```

Zeigt der Server ein Konto-Log, das von dem abweicht, was dieses Gerät schon bestätigt hat, stoppt jeder Befehl
(`SECURITY: … fork`, Schreiben gesperrt). Der Client-Zustand enthält dafür eine Kopie des eigenen Zweigs (07 CS-13).
`fork` stellt das Gerät aus dieser Kopie her, prüft den Zweig des Servers vollständig und zeigt dann beide Einträge
mit den Geräten oder Recovery-Codes, die sie signiert haben. Die CLI wechselt nie von selbst. `fork accept` fragt
nach (ohne Terminal: kein Wechsel) und wechselt nur, wenn der Zweig des Servers den Fork nach FR-5 auflöst: ein
`resolve-fork`, der genau den eigenen Eintrag aufgibt, signiert von einem Recovery-Code, der auf dem eigenen Zweig
aktiv ist, und der jede Entfernung des eigenen Zweigs übernimmt. Autoritäten, die der verlassene Zweig entfernt hat,
bleiben auf diesem Gerät gesperrt (vor dem Wechsel gespeichert). Ohne Kopie (Zustand einer älteren Version, bis zum
ersten Lauf dieser Version) lässt sich ein Fork auf diesem Gerät nicht vergleichen. Hat der verlassene Zweig rotiert,
hatte dieses Gerät dabei Tresor- und Org-Logs neu verankert; diese eigenen Einträge des verlassenen Zweigs verwirft
der erste Abgleich nach dem Wechsel und meldet sie (`Dropped 1 entry of an abandoned account branch …`, 03 FR-9,
OI-65). Steht auf dem verlassenen Zweig darüber ein Eintrag eines anderen Kontos oder ein eigener Entzug, bleibt der
Tresor gestoppt und wird wie unten aufgelöst.

**Fork auflösen (05 §5).** Behalten wird immer der Zweig, den der Server zeigt; nur an ihn kann der Server anhängen.
`fork resolve` zeigt beide Einträge, fragt für jede Autorität, die Einträge des aufgegebenen Zweigs signiert hat, ob
sie entfernt werden soll, und dann nach einem Recovery-Code, der auf beiden Zweigen aktiv ist. Danach schreibt das
Gerät `resolve-fork`, übernimmt die Entfernungen des aufgegebenen Zweigs, rotiert die Kontoschlüssel (Grund `fork`),
sperrt die Entfernten beim Server und verankert die Tresore neu. Zwei Fälle:

- **Dieses Gerät steht auf dem aufgegebenen Zweig** (jeder Befehl meldet den Fork): `fork resolve` ohne Datei. Das
  Gerät prüft vor dem Signieren die Org- und Tresor-Logs und die letzten Tresor-Köpfe auf dem Zweig des Servers und
  merkt sich diese Stände (07 CS-13a). Beim Wechsel werden sie seine Stände vor der Rotation (03 AN-2, OI-271): Es
  verankert die Tresore und Orgs selbst neu und schreibt sofort weiter. Was danach noch mit der alten Identität
  dazukommt (ein spätes Schreiben eines anderen Geräts oder eine Fälschung), verankert es nicht; das erledigt der
  nächste Schreibvorgang des anderen Geräts. Bricht der Befehl ab, nachdem die Auflösung beim Server ist, aber bevor
  der Wechsel gespeichert ist, schließt der nächste Befehl ihn aus dem Journal ab; `fork accept` braucht dieses Gerät
  nie.
- **Ein anderes Gerät meldet den Fork, dieses steht auf dem Zweig des Servers:** dort `symbolon fork export --out
  zweig.cbor`, die Datei herüberbringen (sie enthält nur signierte Log-Einträge, keine Geheimnisse), hier
  `symbolon fork resolve --abandoned zweig.cbor`. Das andere Gerät wechselt danach mit `fork accept`.

Ein Code, den der aufgegebene Zweig entfernt hat, wird vor dem Signieren abgelehnt: Die Geräte dort würden die
Auflösung sonst verweigern (FR-5).

### Fork eines Tresor- oder Org-Logs (03 FR-6…FR-10, 05 §5.1)

```sh
symbolon vault fork home            # beide Einträge an der ersten abweichenden Stelle, die Köpfe beider Zweige
symbolon vault fork home accept     # auf den Zweig des Servers wechseln, nur nach Rückfrage und Prüfung (FR-8)
symbolon vault fork home resolve    # als Admin auf dem verlassenen Zweig: Auflösung an den Zweig des Servers hängen
symbolon org fork familie [accept | resolve]
```

Weicht das Log eines Tresors oder einer Org von der Kopie ab, die dieses Gerät im Client-Zustand hält (die letzten 64
Einträge je Log, 07 CS-16), benutzt das Gerät das Log nicht mehr (Abgleich und Schreiben des Tresors schlagen fehl).
`vault fork` zeigt beide Einträge mit den Konten, die sie signiert haben, die Köpfe beider Zweige (zum Vergleich mit
den anderen Mitgliedern auf einem anderen Weg) und jeden Eintrag, der nur auf dem eigenen Zweig steht. Darunter steht,
was der eigene Zweig eingeschränkt hat: Konten mit verringerten Rechten (auch ein früheres Ende einer befristeten
Freigabe), beendete Break-Glass-Einrichtungen, bei einer Org eine erhöhte Schwelle, verschärfte Richtlinien-Schlüssel
und aus Gruppen entfernte Mitglieder oder Manager. Hat der eigene Zweig die Schwelle erhöht, nennt die Ansicht die
Einträge des Servers, die weniger Eigentümer oder Admins signiert haben, als die neue Schwelle verlangt. Zuletzt stehen
die Konten, die nur auf dem eigenen Zweig Rechte haben. Den Tresor benennt ein Name aus dem eigenen Verzeichnis,
`personal` oder der Anfang seiner Kennung (mindestens 8 Hex-Ziffern), die Org ihr lokaler Name oder ihre Kennung.

Beide Befehle, `accept` und `resolve`, zeigen vor der Rückfrage auch:

- Änderungen, die durch den Wechsel **wieder gültig** werden, weil nur der eigene Zweig sie ausgeschlossen hatte.
- Einträge und Änderungen, die mit einer **abgelösten Identität des eigenen Kontos** signiert sind. Ein entferntes Gerät
  könnte sie gefälscht haben: Stammen sie nicht von dir, nicht zustimmen.
- den Hinweis, dass die Liste **unvollständig** sein kann, wenn der Server beschädigte Änderungen liefert.

Kommt während der Frage etwas dazu, sagt die CLI das und fragt mit der neuen Liste noch einmal.

Behalten werden kann nur der Zweig, den der Server ausliefert. `resolve` kann ein Admin des Tresors (bei einer Org:
Eigentümer oder Admin, im Quorum-Format) ausführen, dessen Gerät auf dem verlassenen Zweig steht und der auf beiden
Zweigen Admin ist: die CLI zeigt den Fork und alles, was sie übernimmt, und hängt nach Rückfrage `resolve-fork`, die
Übernahme und beim Tresor eine Rotation an den Zweig des Servers; danach wechselt das Gerät selbst. Übernommen wird
jede Einschränkung des eigenen Zweigs: beim Tresor `revoke` oder `set-role` und `end-breakglass` für jede beendete
Break-Glass-Einrichtung, bei einer Org `remove-member` oder `set-role`, `set-group` für Gruppen ohne die entfernten
Mitglieder und Manager und `set-policy` mit den verschärften Schlüsseln. Hat eine Org auf einem der beiden Zweige
eine Schwelle über 1, wird nur der `resolve-fork` vorgeschlagen (`org approve`); er braucht so viele Zustimmungen,
wie die höhere Schwelle verlangt. Die Übernahme folgt als eigene Änderungen, die erhöhte Schwelle schlagen die Admins
mit `org propose … threshold` neu vor. Die anderen Mitglieder auf dem verlassenen Zweig wechseln mit `accept`, und
nur, wenn die Auflösung genau ihren Eintrag aufgibt, von einem auf beiden Zweigen berechtigten Admin stammt, kein
Konto, dessen Rechte ihr Zweig verringert hat, danach auf dem Zweig des Servers signiert hat und jede Einschränkung
ihres Zweigs übernommen ist (FR-8). Fehlt eine, bleibt das Gerät stehen: eine beendete Break-Glass-Einrichtung wird so
nie wieder aktiv, und ein offener Antrag wird nicht freigegeben. Wer eine übernommene Einschränkung später lockern
will, tut das mit einem eigenen Eintrag nach dem Wechsel. Nach dem Wechsel lädt die CLI die
Schlüssel des Tresors neu und nimmt seine Kopf-Kette neu an (FR-10). Liegt der Fork vor dem Anfang der Kopie, lässt
er sich nicht vergleichen; dann legen die Admins einen neuen Tresor an.

### Fork im Konto-Log eines Kontakts (03 FR-12, OI-189)

```sh
symbolon contact fork bob           # beide Einträge, die Köpfe, eine Auflösung und die Sicherheitsnummer
symbolon contact fork bob accept    # den Pin auf den Zweig des Servers setzen, nur nach Rückfrage und Prüfung
```

Weicht das Konto-Log eines gepinnten Kontos von dem Zweig ab, auf dem der Pin steht, hält der Pin an: Kein Eintrag
dieses Kontos wird mehr anerkannt, nichts wird mit ihm geteilt, Tresore und Orgs, die sein Log brauchen, stehen
ebenfalls (`SECURITY: … diverges`). Der Client-Zustand hält dafür die letzten Einträge jedes gepinnten Kontos (07
CS-16). `contact fork` zeigt beide Einträge an der ersten abweichenden Stelle mit den (Kurz-)Kennungen der Autoritäten,
die sie signiert haben, die Köpfe beider Zweige, die Auflösung (`resolve-fork`) des Servers, wenn sie gegen den
eigenen Pin hält, und die Sicherheitsnummer. Vor `accept` den Kontakt persönlich oder per Anruf fragen, ob er einen
Fork seines Kontos aufgelöst hat (`symbolon fork` zeigt es bei ihm). `accept` setzt den Pin nur, wenn die Auflösung
die Bedingungen von FR-5 gegen den gepinnten Zweig erfüllt (genau der gepinnte Eintrag aufgegeben, ein dort aktiver
Recovery-Code, die Entfernungen des gepinnten Zweigs übernommen), behält den Zustand des Pins (`verified` bleibt
`verified`, die Sicherheitsnummer ändert sich nicht) und quittiert den Fork im Transparenz-Log. Reicht die Kopie
nicht bis zum Fork, bleibt nur das ausdrückliche Neu-Pinnen nach Vergleich der Sicherheitsnummer:
`contact verify --accept-change <name> <nummer>`.

### Nach einem Server-Restore: `reupload` (spec/28 W-B, RU-1…RU-7)

```sh
symbolon reupload        # erst, wenn der Betreiber den Restore angekündigt hat
```

Öffnet das Gerät auf der Kopie seines eigenen Zweigs (07 CS-13), vergleicht jedes Log, das es hält (eigenes Konto-Log,
die letzten Einträge der Tresor- und Org-Logs), mit dem, was der Server liefert, und hängt die Einträge, die dem Server
fehlen, über den normalen Append wieder an: nur wenn der Server ein Präfix der Kopie liefert (sonst `fork`, nichts
wird hochgeladen) und die Kopie weit genug zurückreicht (sonst „this device no longer holds the entries …“). Logs
anderer Konten werden nie hochgeladen. Entfernte Autoritäten unter den nachgeladenen Einträgen meldet der Befehl
danach beim Server ab (05 RV-5). Anschließend synchronisiert er wie jeder Befehl; scheitert das, nennt er den Grund
(typisch: ein Tresor, in den dieses Gerät nach dem Backup geschrieben hat; Köpfe, Einträge und Umschläge lädt der
Befehl nicht nach, RU-6). Exit-Code 1, wenn ein Log nicht nachgeladen werden konnte. Nutzer-Sicht:
[handbuch.md](handbuch.md#nach-einem-backup-restore-des-servers-symbolon-reupload).

### Transparenz-Log (spec/20)

```sh
symbolon transparency status                 # Baumgröße, Zeugen, Konflikte, Alarm
symbolon transparency verify                 # eigenes Konto-Log genau so im Baum (und von frischen Zeugen gedeckt)?
symbolon transparency witness add <Name> <Prüfschlüssel>…   # Zeugen eintragen (Ed25519, ML-DSA-44 oder beide)
symbolon transparency witness remove <Name>
symbolon transparency witness require <K> [--pq-min N]      # so viele müssen gegenzeichnen, N davon post-quantum
symbolon transparency generation <n>         # neue Generation des Baums, vom Betreiber auf zweitem Weg angekündigt
symbolon transparency accept                 # einen Alarm nach Prüfung bestätigen (Ansicht wird neu aufgebaut)
symbolon transparency evidence               # Beweis zu einem Alarm als JSON (zwei signierte Checkpoints, Beweispfad)
```

Ein Zeuge mit beiden Schlüsseln zählt nur, wenn beide Signaturen gültig sind. Ist ein post-quantum-fähiger Zeuge
eingetragen, muss mindestens einer davon unter den K sein (`--pq-min` ändert das). Wechselt der Server die Generation,
prüft die CLI den Baum erst wieder nach `generation <n>`; die bekannten Konto-Einträge müssen im neuen Baum gleich
sein, sonst gibt es einen Alarm. Beim ersten Lauf nach dem Update auf C2SP-Checkpoints verwirft die CLI ihre alte
Ansicht samt Zeugen (ein Alarm bleibt) und verlangt keine Zeugen mehr, bis du sie neu einträgst.

Die CLI gleicht den Transparenz-Log des Servers höchstens stündlich im normalen Lauf ab, bei `status`, `verify` und
`confirm --history` immer, und vor jeder Weitergabe von Schlüsseln an andere Konten ebenfalls: der Baum muss nur wachsen, das eigene Konto-Log und die Logs
der Kontakte müssen genau so im Baum stehen. Ein Widerspruch ist ein **Alarm** (`TRANSPARENCY ALARM`), der bleibt,
bis du ihn mit `accept` bestätigst; solange gibt die CLI keine Schlüssel an andere Konten weiter (Teilen, Rotieren,
Notfallzugriff). Lesen geht weiter. Mit Zeugen (`docs/betrieb.md`, Abschnitt 6b) wartet das Teilen, bis der neueste
Eintrag des Empfängers gegengezeichnet ist (`waiting for witnesses`). `confirm --history` zeigt vor der Rückfrage das
Urteil des Transparenz-Logs und bricht bei einem Widerspruch ab. `fork accept` bestätigt nach dem Wechsel die
Konflikte, die der Fork im Baum hinterlassen hat, nur für das eigene Konto (spec/20 TL-7a); ein Alarm anderer Art oder
zu einem anderen Konto bleibt stehen, und Konflikte anderer Konten werden danach weiter gemeldet.

## Datenexport, Konto löschen, Audit (spec 05 §15)

```sh
symbolon account export --out alice.sym                    # verschlüsselt (Standard), zeigt den Export-Code einmal
symbolon account export --open alice.sym --out alice.json  # fragt nach dem Export-Code, schreibt JSON
symbolon account export --plaintext --out alice.json       # unverschlüsselt, nur nach Eintippen von "plaintext"
symbolon import alice.sym                                  # fragt nach dem Export-Code, importiert in den persönlichen Tresor
symbolon account delete                                    # fragt nach dem Handle, löscht das Konto endgültig
symbolon vault audit home [--limit 50]                     # Abrufe eines Tresors, nur für dessen Admins
symbolon vault release home                                # wartende Einträge freigeben (03 AN-4, nur Admins)
symbolon vault rekey home                                  # einen noch offenen Schlüsselwechsel nachholen (05 RV-7)
```

- **Export (EX-2…EX-4):** alles, was dieses Gerät entschlüsseln kann: jeder Tresor (persönlich, Secrets, geteilt)
  mit jedem Eintrag (auch im Papierkorb, mit Zeitpunkt `trashed`; ohne endgültig gelöschte), dazu die Metadaten, die
  der Server über das Konto hält (`server_data`, EX-1: Autoritäten, Sitzungen, Maschinen, Mitgliedschaften,
  Freigabe-Links, die eigenen Abrufe). Je Eintrag: die aktuelle Revision, die Historie (bis zu 100 frühere
  Revisionen, jede über die Kette geprüft; endet sie früher, sagt `history_end` warum: `window`, `withheld`,
  `no-key`) und der **Inhalt der Anhänge** (Base64url, je Anhang einmal, bei seinem neuesten Vorkommen). Format
  `symbolon-export` Version 2 als JSON; TOTP-Secrets in Base32, Passkey-Schlüssel und andere Bytes in Base64url,
  Anhänge ohne ihren Schlüssel. Verschlüsselt wird mit einem frischen **Export-Code** (Format wie die
  Recovery-Codes, 130 Bit), der nur einmal angezeigt und nirgends gespeichert wird; ohne ihn ist die Datei nicht
  zu öffnen. Die Datei besteht aus Blöcken zu 1 MiB, jeder einzeln authentisiert (Index und „letzter Block“ im
  Schlüsselkontext): abgeschnittene, umsortierte oder angehängte Blöcke fallen beim Öffnen auf, und auch Exporte
  mit Gigabytes an Anhängen brauchen nur einen Block im Speicher. `--open` schreibt bei einem Fehler mittendrin
  keine Ausgabedatei. Ein selbst gewähltes Passwort gibt es bewusst nicht: Dafür bräuchte es eine speicherharte
  Schlüsselableitung, die die zugelassenen Primitive nicht enthalten; die Datei trägt deshalb auch keine
  KDF-Parameter. Dateien werden mit 0600 angelegt und nie überschrieben. `server_data` ist eine Aussage des
  Servers und nicht prüfbar.
- **Wieder einlesen (spec/11 IE-23):** `symbolon import alice.sym` (oder die JSON-Datei) liest den eigenen Export
  wie jedes andere Format im isolierten Worker und fragt beim verschlüsselten Export nach dem Export-Code. Alle
  Tresore landen im Zieltresor (`--vault`); Einträge aus anderen Tresoren als dem persönlichen bekommen den Namen
  ihres Tresors als Tag. Importiert wird die aktuelle Revision mit den Anhängen; Titel, Typ, URLs, Felder, Notizen,
  TOTP, Passkey, Tags und SSH-Regeln bleiben gleich. Nicht importiert werden die Historie (sie bleibt in der Datei),
  Einträge im Papierkorb, Agenten-Einträge (eine Freigabe, keine Daten: neu anlegen mit `symbolon agent`) und die
  eigenen Verzeichniseinträge der CLI (Tags `symbolon:…`: Tresore, Organisationen, Gruppen, Kontakte). Grenze: Ein
  Export über 128 MiB passt nicht in einen Import (OI-273); er bleibt mit `--open` lesbar.
- **Löschen (AD-1…AD-8):** nur auf einem bestätigten Gerät. Die CLI zeigt, was passiert, und verlangt den Handle.
  Das Gerät signiert die Löschanfrage mit seiner Autorität über eine frische Server-Challenge. Löschen darf nur ein
  Gerät oder Passkey, das seit mindestens 7 Tagen beim Server registriert ist, oder das Gerät, mit dem das Konto
  angelegt wurde: Mit einer gestohlenen Sitzung ließe sich sonst ein Gerät anmelden und das Konto sofort löschen. Ein
  jüngeres Gerät nennt den Zeitpunkt, ab dem es löschen darf; Recovery-Codes und die Notfall-Autorität löschen nie.
  Die Löschung selbst ist sofort und endgültig. Solange das Konto einziger
  Admin eines Tresors mit weiteren Mitgliedern oder einziger Owner einer Organisation mit weiteren Mitgliedern ist,
  lehnt der Server ab und die CLI nennt die Tresore und Organisationen: vorher übergeben (`share … --role admin`,
  `org role … owner`) oder die anderen entfernen. Geteilte Tresore behalten, was das Konto geschrieben hat, und sein
  Konto-Log, damit die anderen Mitglieder ihre Daten weiter prüfen können; alles andere löscht der Server. Danach
  entfernt die CLI ihr Datenverzeichnis. Andere Geräte des Kontos können sich nicht mehr anmelden; ihre lokalen
  Daten löscht man selbst. Vorher exportieren.
- **Audit (AU-1…AU-6):** Der Server zeichnet jeden Abruf eines Eintrags, Anhangs und Umschlags auf (Zeit, Konto,
  Gerät bzw. Maschine, Objekt), ohne Inhalt und ohne IP-Adressen, und löscht die Einträge nach der Aufbewahrungsfrist
  des Betreibers (Standard 90 Tage). `vault audit` zeigt sie den Admins des Tresors, die neuesten zuerst, mit dem
  Titel des Eintrags, wenn das Gerät ihn kennt. Wer Admin ist, steht im Tresor-Log und ist für alle Mitglieder
  sichtbar. Die Einträge sind Aussagen des Servers: Ein bösartiger Server kann sie weglassen oder erfinden, und
  Abrufe aus dem lokalen Cache eines Clients sieht er nicht.

## Import und Export für andere Passwortmanager (spec/11)

```sh
symbolon import keepass.kdbx --dry-run                 # zeigt, was importiert würde; schreibt nichts
symbolon import keepass.kdbx --key-file db.key         # fragt nach dem KeePass-Passwort (leer: nur Schlüsseldatei)
symbolon import 1password.1pux --vault familie
symbolon import bitwarden.json                         # passwortgeschützte Exporte: fragt nach dem Datei-Passwort
symbolon import export.csv --map title=Name,url=Site   # Spalten selbst zuordnen
symbolon import keys.cxf                               # FIDO Credential Exchange Format 1.0
symbolon import id_deploy.ppk                          # PuTTY-Schlüssel → ssh-key-Eintrag (OpenSSH-Format)
symbolon import alice.sym                              # eigener Export (account export), fragt nach dem Export-Code
symbolon export --format cxf --out alles.cxf           # Klartext, nur nach Eintippen von "plaintext"
symbolon export --format csv --out logins.csv --vault personal
```

- **Formate:** KeePass KDBX 4.x und 3.1 (AES, ChaCha20, Argon2d/id, AES-KDF, Schlüsseldateien, Anhänge, TOTP,
  KeeAgent, Passkeys von KeePassXC), 1Password `.1pux`, Bitwarden JSON (auch passwortgeschützt), CSV, FIDO CXF 1.0,
  PuTTY PPK 2/3 und der eigene Export von `account export` (verschlüsselt oder als JSON). Das Format wird am Inhalt
  erkannt (`--format` erzwingt eines).
- **Isolierter Parser (IE-1…IE-3):** Die Datei liest nie `symbolon import` selbst, sondern ein kurzlebiger
  Kindprozess `symbolon import-worker` ohne Netz, ohne Sicht auf das Dateisystem (eigene Namespaces mit leerem
  Wurzelverzeichnis, Landlock), ohne Capabilities, mit no-new-privs und Grenzen für CPU-Zeit, Speicher und Dateien.
  Er bekommt die Datei als Dateideskriptor und liefert nur einen geprüften Strom von Einträgen. Die Zusammenfassung
  nennt die erreichte Isolation („Parser isolation: …“); ohne Namespaces und Landlock steht dort „reduced“.
- **Teure Schlüsselableitung (IE-7):** Verlangt eine Datei mehr als 256 MiB Speicher oder 64 Iterationen
  (Argon2), 60 Mio. AES-KDF-Runden oder 2 Mio. PBKDF2-Iterationen, fragt die CLI nach (`--yes` bestätigt). Harte
  Grenzen (2 GiB, 1024 Iterationen) hebt keine Bestätigung auf.
- **Keine Freigaben, keine CLI-Einträge (IE-9):** Einträge vom Typ `agent` und Einträge mit einem Tag
  `symbolon:…` importiert Symbolon aus keinem Format, auch nicht aus einer CSV-Spalte: Ein untergeschobener
  Kontakt-Eintrag würde sonst spätere Freigaben an ein fremdes Konto lenken. Sie erscheinen als übersprungen.
- **Zusammenfassung (IE-19):** Anzahl je Typ, übersprungene Einträge mit Titel und Grund (Papierkorb, Archiv,
  Grenzen, Passkey ohne privaten Schlüssel, …), Duplikate (gleicher Titel, Benutzername und erste URL wie ein
  vorhandener Eintrag; `--allow-duplicates` importiert sie trotzdem) und Hinweise. Werte zeigt sie nie.
- **KeeAgent (IE-14):** Einträge mit KeeAgent-Einstellungen und Schlüssel als Anhang werden ssh-key-Einträge;
  „Bestätigung beim Hinzufügen“ wird zur Regel `confirm` im Eintrag. „Beim Öffnen der Datenbank laden“ und die
  Lebensdauer sind Entscheidungen jedes Geräts: Die Zusammenfassung schlägt `symbolon ssh-key load <Titel>` vor.
- **Export (IE-20…IE-22):** CXF (für Manager, die CXF lesen) und CSV (verlustbehaftet: weitere Felder landen in den
  Notizen). Beide sind Klartext; geschrieben wird nur nach Eintippen von `plaintext`, mit Modus 0600 und nie über
  eine vorhandene Datei. Anhänge enthält keines der Formate (CXF überträgt Dateien nur über CXP). Für Sicherungen
  bleibt `symbolon account export` (verschlüsselt, mit Anhängen und Historie) das Mittel der Wahl.

## Einträge

```sh
symbolon item add --type login --title mail --username alice --url https://mail.example.org --password
symbolon item add --type login --title shop --generate 24
symbolon item add --type note --title notiz --notes < notiz.txt
symbolon item add --type api-key --title github --key --secret
symbolon item add --type ssh-key --title deploy --private-key ~/.ssh/id_ed25519 --public-key ~/.ssh/id_ed25519.pub --passphrase
symbolon item list
symbolon item get mail                         # Secrets maskiert
symbolon item get mail --reveal
symbolon item get mail --field password --reveal
symbolon item edit mail --generate 32 --totp   # neue Revision, TOTP-Secret (Base32) verdeckt eingeben
symbolon item rm mail                          # in den Papierkorb (30 Tage)
symbolon totp mail
```

Einträge werden über den Titel oder einen ID-Präfix (mindestens 4 Hex-Zeichen) gefunden. Ohne `--vault` gilt der
persönliche Tresor. Tags, die mit `symbolon:` beginnen, lehnt `--tag` ab: Sie kennzeichnen die eigenen
Verzeichniseinträge der CLI, und ein solcher Eintrag wäre in keiner Liste zu sehen. Jede Änderung ist eine neue Revision mit frischem Schlüssel, die über `prev` an die vorige
gebunden ist (spec/04 HI-1).

Ändert ein anderes Gerät denselben Eintrag, während ein Befehl läuft oder nach einem Geheimnis fragt, geht nichts still
verloren (04 SY-3a): `item edit` übernimmt die andere Fassung und wendet nur die eigenen Angaben darauf an. Hat das andere
Gerät denselben Teil geändert (z. B. das Passwort), schreibt der Befehl nichts und nennt den Teil. `item restore`,
endgültiges Löschen und das erneute Registrieren eines Agenten ersetzen den ganzen Inhalt und brechen deshalb bei jeder
fremden Änderung ab.

### Anhänge (spec/04 §4)

```sh
symbolon item attach mail scan.pdf                     # verschlüsselt in Stücken à 1 MiB, Typ aus der Endung
symbolon item attach mail ausweis.jpg --name Ausweis --media-type image/jpeg
symbolon item attachments mail                         # ID-Präfix, Name, Typ, Größe
symbolon item download mail scan.pdf --out ~/scan.pdf  # jedes Stück geprüft; ohne --out unter dem Namen im
                                                       # aktuellen Verzeichnis, nie über eine vorhandene Datei
symbolon item detach mail scan.pdf                     # neue Revision ohne den Anhang
```

Ein Anhang ist höchstens 256 MiB groß (die CLI prüft vor dem Verschlüsseln); der Server hat zusätzlich eine Quote je
Tresor und Konto (Standard 2 GiB bzw. 8 GiB, `SYMBOLON_ATTACHMENT_*_QUOTA`). Der Server sieht weder Namen noch Typ
noch genaue Größe, nur aufgefüllte Stückgrößen. `download` schreibt in eine temporäre Datei daneben und benennt sie
erst um, wenn alle Stücke angekommen und geprüft sind; ein abgeschnittener, umsortierter oder fremder Anhang wird
abgelehnt (`missing`, `integrity`). Namen stammen von Mitschreibern und sind nicht vertrauenswürdig: ohne `--out`
wird nur ein einfacher Dateiname ohne Pfad und ohne führenden Punkt akzeptiert. Beim Bearbeiten werden Anhänge
mitgenommen (neu gewickelter Schlüssel, nichts wird neu hochgeladen); `detach` lässt die Stücke für ältere
Revisionen liegen, bis der Eintrag endgültig gelöscht wird.

### Papierkorb (spec/04 §5)

```sh
symbolon item rm mail                 # Revision mit Löschzeitpunkt, Inhalt bleibt für die Wiederherstellung
symbolon trash list                   # gelöschte Einträge, wann sie endgültig gelöscht werden
symbolon trash restore mail
symbolon trash purge mail             # endgültig: Grabstein, der Server löscht ältere Revisionen und Anhänge
symbolon trash purge                  # alle Einträge, die seit 30 Tagen im Papierkorb liegen
symbolon item rm mail --purge --yes   # sofort endgültig (früheres Verhalten von item rm)
```

Der Papierkorb-Zustand steht im verschlüsselten Eintrag; der Server kennt ihn nicht und kann einen Eintrag weder
heimlich wiederherstellen noch verstecken. Die Frist von 30 Tagen setzen die Clients der Schreiber durch; was ein
bösartiger Server aufbewahrt, kann niemand löschen. In geteilten Tresoren brauchen Löschen, Wiederherstellen und
endgültiges Löschen Schreibrecht.

### Verlauf und Vergleich (spec/04 §6)

```sh
symbolon item history mail              # die letzten 10 Revisionen: Autor, Tresor-Log-Position, was sich änderte
symbolon item history mail --depth 50
symbolon item diff mail                 # letzte Änderung; Secrets maskiert
symbolon item diff mail --from 2 --to 5 --reveal
symbolon item restore mail --rev 3      # Inhalt von Revision 3 als neue Revision (HI-8)
symbolon item download mail scan.pdf --rev 3 --out ~/scan-alt.pdf   # Anhang einer älteren Revision
```

Der Verlauf wird über die Kette der Revisionen geprüft: der Server kann ältere Revisionen nicht vertauschen,
umsortieren oder durch eine andere gültig signierte Revision ersetzen. Hält er welche zurück, zeigt `history` die
geprüften und endet mit „the server withholds older revisions“. Der Vergleich läuft nur lokal; Werte geheimer Felder,
Notizen, TOTP und Passkey erscheinen nur mit `--reveal` (TOTP und Passkey nie als Wert). Geänderte Regeln eines
SSH-Schlüssels (`ssh`) und Rechte eines Agenten (`agent`) stehen ebenfalls im Verlauf, immer ohne Werte.

`restore --rev N` schreibt den Inhalt der Revision N als nächste Revision, signiert von diesem Gerät und über `prev`
an die aktuelle gekettet; der Verlauf bleibt, wie er ist. Revision N muss zu den letzten 100 gehören und wird vorher
über die Kette geprüft; hält der Server sie zurück oder liefert er eine andere, bricht der Befehl ab, ohne zu
schreiben. Anhänge der Revision N kommen mit (neu gewickelter Schlüssel), ein Eintrag im Papierkorb ist danach wieder
aktiv, und `pw_changed` gilt wie beim Bearbeiten: Ändert sich das Passwort gegenüber der aktuellen Revision, ist es
jetzt. Typen, die diese Version nicht kennt, werden nicht wiederhergestellt. `download --rev N` liest einen Anhang
aus einer geprüften älteren Revision (auch eines Eintrags im Papierkorb); dafür braucht das Gerät den
Tresorschlüssel der Epoche jener Revision.

## Gesundheit: schwache, mehrfach genutzte, geleakte und alte Passwörter (spec/10)

```sh
symbolon health                 # alle Tresore, die dieses Gerät liest; Exit 3 bei Problemen
symbolon health --no-network    # ohne Leak-Prüfung
symbolon health --json          # maschinenlesbar (keine Passwörter, keine Hashes)
symbolon health hibp off        # Leak-Prüfung auf diesem Gerät dauerhaft aus (on, status)
```

Geprüft werden die Felder vom Typ `password` aller lebenden Einträge im persönlichen Tresor, in den eigenen
Secrets-Tresoren und in den geteilten Tresoren; der Papierkorb zählt nicht. Alles läuft lokal, der Symbolon-Server
erfährt nichts davon.

| Ausgabe | Bedeutung |
|---|---|
| `EXPOSED` | Das Passwort steht so oft in bekannten Leaks (Have I Been Pwned). Ändern. |
| `REUSED` | Dasselbe Passwort steht in mehreren Einträgen, auch über Tresore hinweg (`Reused password n:` nennt die Gruppe). Verglichen wird über MACs mit einem Schlüssel pro Lauf. |
| `WEAK` | Geschätzt unter 50 Bit (kleiner Schätzer mit Mustern und eigener Wortliste, spec/10 §3; Passphrasen aus häufigen Wörtern werden überschätzt) |
| `OLD` | Seit mindestens 365 Tagen unverändert (`pw_changed`, das `item add`/`item edit` setzen; ältere Einträge haben kein Alter). Nur ein Hinweis. |
| `TOTP`, `PASSKEY` | Die Seite der URL bietet TOTP bzw. Passkeys, der Eintrag hat keine (lokale Liste, noch eine kleine Auswahl, OI-63). Nur ein Hinweis. |

Exit-Codes: 0 ohne Probleme, 3 mit Problemen (`EXPOSED`, `REUSED`, `WEAK`), 4 ohne Probleme, aber mit
unvollständiger Leak-Prüfung oder ohne einen Tresor, den dieses Gerät gerade nicht benutzen kann, 1 Fehler, 2 falscher Aufruf.

**Leak-Prüfung (k-Anonymität):** Pro Passwort geht nur der Anfang des SHA-1-Hashes (5 Hex-Ziffern) an
`api.pwnedpasswords.com`, mit `Add-Padding: true`, ohne Cookies, ohne Anmeldung, mit dem User-Agent `symbolon`. Die
CLI verbindet sich zu keinem anderen Host (Allow-List im Dialer, keine Weiterleitungen, kein Proxy: OI-64) und prüft
TLS mit den System-Wurzeln. Ergebnisse bleiben 7 Tage im verschlüsselten Cache. Der Betreiber von HIBP sieht die
Präfixe und die IP-Adresse; ein Mitleser im Netz nur, dass abgefragt wird. Eine ungültige, leere oder zu große
Antwort (höchstens 1 MiB) bricht die Prüfung ab: dann meldet die CLI „incomplete“, und ungeprüfte Passwörter gelten
nicht als sicher.

## Secrets für Dienste

Secrets-Tresore entsprechen den Umgebungen aus konzept §8.1 (z. B. ein Tresor pro Dienst und Umgebung). Die Namen
stehen verschlüsselt im persönlichen Tresor und sind auf allen eigenen Geräten gleich.

```sh
symbolon vault create api-gateway-prod
symbolon item add --vault api-gateway-prod --type api-key --title PAYMENT_API_KEY --key
symbolon read symbolon://api-gateway-prod/PAYMENT_API_KEY
symbolon read -n symbolon://api-gateway-prod/db/username     # ohne Zeilenumbruch, z. B. für Podman
symbolon run --env api-gateway-prod -- ./server
symbolon inject -i app.env.tpl -o /run/app/app.env
```

- **Referenzen:** `symbolon://<tresor>/<eintrag>[/<feld>]`. `<eintrag>` ist der exakte Titel; eine Eintrags-ID
  nur ausdrücklich als `id:<präfix>` mit mindestens 8 Hex-Zeichen. Passen mehrere Einträge, schlägt der Befehl fehl,
  statt den ersten zu nehmen. Ohne Feld gilt der Wert des Eintrags: das Feld mit dem
  Label `value`, sonst das erste Feld der Art `api-key`, `password`, `api-secret`, `hidden`, `ssh-private-key`, `pin`,
  `passphrase`, sonst das erste Feld. Versionen (`…@3`) gibt es noch nicht.
- **`run`** setzt jedes Secret, dessen Titel ein gültiger Variablenname ist, als `TITEL=wert` **nur in der Umgebung
  des Kindprozesses**; gleichnamige geerbte Variablen werden überschrieben (mit Hinweis auf stderr). Secrets, die wie
  Lader-, Shell- oder Interpreter-Hooks heißen (`LD_*`, `DYLD_*`, `PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`,
  `NODE_OPTIONS`, `PYTHON*`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `GIT_*` u. a.), werden übersprungen, außer
  `--allow-env NAME` nennt sie ausdrücklich. Der Exit-Code des Kindes wird durchgereicht.
- **`inject`** ersetzt `{{ symbolon://… }}` im Template. Die Ausgabedatei entsteht mit Rechten 0600 als neue Datei im
  Zielverzeichnis und wird dann umbenannt; ein Symlink oder eine Nicht-Datei am Ziel wird abgelehnt. Am besten auf
  tmpfs schreiben (`/run/…`).

Beispiel für systemd:

```ini
[Service]
ExecStartPre=/usr/local/bin/symbolon inject -i /etc/app/app.env.tpl -o /run/app/app.env
EnvironmentFile=/run/app/app.env
Environment=SYMBOLON_HOME=/var/lib/symbolon-app
```

## Maschinen (05 §10)

Eine Maschine hat ein eigenes Verzeichnis und eine eigene Identität. Sie liest nur (Rolle `read`, MK-3) und meldet
sich mit ihrem eigenen Schlüssel beim Server an (Maschinen-Sitzung, nur Lesen der freigegebenen Tresore).

```sh
# 1. auf einem Gerät des Eigentümers: öffnet das Maschinenfenster (10 Minuten), gibt den init-Befehl mit Server,
#    Konto und Konto-Fingerabdruck aus und wartet auf die Anfrage der Maschine
symbolon machine approve --vault api-gateway-prod web-01
# 2. währenddessen auf der Maschine
symbolon machine init --server https://vault.example.org --account alice --trust <fingerabdruck> --name web-01 --ttl 72h
#    zeigt den Maschinen-Fingerabdruck; diesen am Gerät des Eigentümers abtippen. approve gibt danach die Zeile für
#    die Maschine aus, z. B. "symbolon machine accept --name api-gateway-prod --vault 1a2b3c4d"
# 3. wieder auf der Maschine
symbolon machine accept --name api-gateway-prod --vault 1a2b3c4d
symbolon run --env api-gateway-prod -- ./server
symbolon machine status
```

- **Vertrauensanker:** `--trust` legt den Eigentümer fest (MS-1). Die Maschine speichert nichts, bevor der Admin sie
  freigegeben hat und das Konto-Log des Eigentümers zum Fingerabdruck passt. Sie prüft Konto-Log, Tresor-Log und
  Kopf-Kette selbst und akzeptiert nur Tresore dieses Eigentümers.
- **Fingerabdruck:** Beim ersten `approve` tippt der Admin den Fingerabdruck ab (MK-2); das Gerät merkt ihn sich
  (Maschinen-Pin, wird beim Koppeln weitergegeben). Weitere Tresore für dieselbe Maschine: `machine approve --vault
  <tresor> <id-präfix>` ohne erneutes Abtippen; meldet der Server einen anderen Schlüssel, bricht das Gerät ab.
- **Maschinenfenster (05 MA-7):** Der Server nimmt die Anfrage einer Maschine nur an, solange ein Gerät des Kontos
  sein Maschinenfenster offen hält: `machine approve` (und `agent register`) öffnet es, wenn noch keine passende
  Anfrage wartet, für 10 Minuten und höchstens 8 Anfragen; die beantwortete Anfrage schließt es. Ohne Fenster
  bricht `machine init` mit dem Hinweis ab, zuerst `machine approve` zu starten. So kann niemand mit der Konto-ID die
  Anfrageplätze belegen. Warten mehrere Maschinen (auch fremde Anfragen im offenen Fenster), nennt man die eigene
  beim Namen oder ID-Präfix.
- **Der Server ist nur Bote:** Anfrage und Antwort laufen über den Server, sind aber nicht vertrauenswürdig. Die
  Maschine prüft die Freigabe gegen das Tresor-Log, der Admin die Maschine über den Fingerabdruck. Den lokalen Namen
  des Tresors wählt die Maschine (`accept --name`); `--vault` ist der ID-Präfix, den `approve` ausgibt (ohne
  `--vault` nimmt `accept` den einzigen noch nicht angenommenen Tresor).
- **Neuer Tresorschlüssel (07 MS-7):** Entfernt der Eigentümer ein Gerät, bekommen seine Tresore neue Schlüssel. Die
  Maschine holt ihren beim nächsten Lesen selbst und braucht keine neue Freigabe. Meldet sie, der Server habe den
  Schlüssel nicht geliefert, genügt meist ein Befehl wie `symbolon status` auf dem Gerät, das den Tresor geändert hat:
  Es liefert Ausstehendes nach. Bleibt die Meldung, hält der Server den Schlüssel zurück. „no access“ heißt, dass der
  Maschine der Zugriff entzogen wurde.
- **Cache (07 §6):** Nach jedem erfolgreichen Abruf speichert die Maschine die entschlüsselten Secrets verschlüsselt
  unter ihrem Zustandsschlüssel. Sie fragt immer zuerst den Server. Nur wenn er **nicht erreichbar** ist und der
  Cache jünger als die TTL ist (Standard 72 h, höchstens 30 Tage, nach der Uhr der Maschine), nutzt sie den Cache und
  sagt das auf stderr. Danach schlägt sie fehl, ohne etwas auszugeben. Antwortet der Server mit älteren Daten als im
  Cache, ist das ein Rollback und ebenfalls ein Fehler: Ein Angriff ist kein Ausfall.

## Broker im CI-Job (spec/22 §7)

Im Job einer CI-Plattform tauscht `symbolon broker` das OIDC-ID-Token des Jobs bei `symbolon-broker` gegen
kurzlebige Zugangsdaten (Einrichtung des Brokers: [broker.md](broker.md)). Der Job braucht kein Konto und kein
Datenverzeichnis.

```sh
symbolon broker run    --url https://broker.example.org --role deploy-web --ssh "$RUNNER_TEMP/ssh" -- ./deploy.sh
symbolon broker export --url https://broker.example.org --role migrate-app [--env-file DATEI]
```

- Das Token kommt aus `ACTIONS_ID_TOKEN_REQUEST_URL`/`ACTIONS_ID_TOKEN_REQUEST_TOKEN` (GitHub: `permissions:
  id-token: write`, Forgejo: `enable-openid-connect: true`); die Audience ist die Broker-URL (`--audience`).
- `run` setzt die Werte nur in der Umgebung des Befehls (sie ersetzen geerbte Variablen gleichen Namens), `export`
  hängt sie an `$GITHUB_ENV` an und maskiert sie vorher (`::add-mask::`). Postgres-Nutzer kommen als `PGHOST`,
  `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGSSLMODE`.
- `--ssh DIR` erzeugt einen Ed25519-Schlüssel nur für diesen Job und legt `id_ed25519` und `id_ed25519-cert.pub` in
  `DIR` ab (0600); der Broker sieht nur den öffentlichen Schlüssel.
- `--ca` nennt das CA-Zertifikat des Brokers (sonst die System-CAs). Nur HTTPS, keine Weiterleitungen; Namen wie
  `PATH`, `LD_*`, `GIT_*`, `SSH_*` oder `GITHUB_*` lehnt der Job ab, auch wenn ein Broker sie schickt.

## KI-Agenten (spec/23)

`symbolon agent register|list|approve|deny|revoke` auf deinem Gerät, `symbolon agent request` auf dem Host des
Agenten (Klartext-Modus) und `symbolon-proxy` für die Sandbox des Agenten. `--secret 'H=EINTRAG#totp@HOST+plain'`
gibt TOTP-Einmalcodes statt eines Werts frei. `agent request` nennt auf stderr den Bestätigungscode der Anfrage und
den Fingerabdruck des Agenten, bevor es wartet; `agent list`, `approve` und `deny` zeigen beides zum Vergleich
(spec/23 AG-27). Anleitung und Grenzen: [agents.md](agents.md).

## Teilen: Familie und Team (05 §8, §9)

Geteilt wird über eine **Organisation** (Familie, Team). Der Server zeigt einem Konto ein anderes nur, wenn beide in
einer Organisation oder einem Tresor zusammen sind; in eine Organisation kommt man nur mit einer Einladung (SH-2).
Namen von Organisationen, Gruppen und Kontakten sind lokal (Einträge im persönlichen Tresor); der Name eines geteilten
Tresors steht in einem Eintrag im Tresor selbst.

```sh
# Alice
symbolon org create familie
symbolon org invite familie            # gibt eine Einladung symbolon-org:… aus, über einen vertrauten Weg weitergeben
# Bob
symbolon org join symbolon-org:… --name familie   # zeigt die Sicherheitsnummer der Eigentümerin
# Alice: Sicherheitsnummer mit Bob vergleichen (persönlich, Anruf), dann aufnehmen
symbolon org admit familie
symbolon contact verify bob 12345 67890 …         # Vergleich festhalten (Pin "verified")
symbolon vault create --shared zuhause            # oder: --org familie (Tresor gehört der Organisation)
symbolon share zuhause --with bob --role write    # Rollen: read (Standard), write, admin
symbolon group set familie kinder carol dave me
symbolon share zuhause --with familie/kinder
symbolon org members familie
symbolon unshare zuhause --with bob               # entzieht, rotiert den Tresorschlüssel, listet zu ändernde Einträge
```

- **Wieder beitreten:** Kennt das Gerät die Organisation von früher, sagt die CLI bei jedem Lauf, dass du auf die Aufnahme
  wartest; bis dahin benutzt es die Organisation nicht (SH-3). Bleibt der Hinweis, obwohl dich ein Admin aufgenommen hat,
  hält der Server das Log zurück: Vertraue ihm nicht.
- **`contact add <handle>`** prüft das Konto-Log des anderen ab dessen Genesis, pinnt es (`tofu`) und zeigt die
  Sicherheitsnummer (12 Gruppen à 5 Ziffern, für beide Seiten gleich). `contact verify <name> <nummer>` vergleicht
  und speichert `verified`; `contact list` zeigt die Pins; `contact fork <name>` zeigt einen Fork im Konto-Log des
  Kontakts (siehe „Fork im Konto-Log eines Kontakts“).
- **Schlüsselwechsel:** Zeigt der Server für einen gepinnten Kontakt eine andere Genesis, bricht jedes Teilen ab
  (`SECURITY: a pinned account presents a different key`) und die CLI nennt die neue Sicherheitsnummer. Nur wenn der
  Kontakt diese bestätigt: `contact verify --accept-change <name> <nummer>`. Ein Tresor, in dem das Konto Mitglied
  ist, bleibt bis dahin unbenutzbar (SH-7).
- **Gruppen** werden beim Teilen in einzelne Freigaben aufgelöst (`via` im Tresor-Log). Dafür müssen die Eigentümerin
  der Organisation und alle, die die Gruppe gesetzt oder die Mitglieder aufgenommen haben, als Kontakt angenommen
  sein (OL-4); nur „gesehene“ Konten genügen nicht.
- **`unshare`** nimmt den Entfernten zuerst am Server das Schreibrecht und hängt dann `revoke` und `rotate` an. Beide
  nennen die letzte Änderung des Tresors; ältere Änderungen der Entfernten, die später auftauchen, lehnen die Geräte ab.
  Neue Einträge sind für sie unlesbar (G7). Bricht der Befehl dazwischen ab, holt der
  nächste Befehl eines Tresor-Admins den Rest nach; vorher schreibt sein Gerät nichts Neues in den Tresor. Mitglieder
  ohne Admin-Recht sehen bis dahin bei jedem Befehl einen Hinweis und können weiter schreiben. Alles, was die Entfernten
  vorher lesen konnten, listet der Befehl zum Ändern auf. SSH-Schlüssel stehen dort mit Typ, Fingerabdruck und der
  `authorized_keys`-Zeile, die auf jedem Host zu entfernen ist (ein Entzug macht eine Kopie des Schlüssels nicht
  ungültig, nur ein neuer Schlüssel hilft). Ist die Passphrase nicht im Eintrag gespeichert, kommt die Zeile aus dem
  Feld `ssh-public-key` und ist als ungeprüft markiert.
  Meldet der Befehl **„the server is too old for this“**, muss der Betreiber zuerst den Server aktualisieren; bis dahin gehen
  `unshare`, `vault release`, `vault fork … resolve` und, wenn dein Konto einen geteilten Tresor verwaltet, `devices rm`
  nicht, und es wurde nichts geändert. Meldet er **„other devices changed the same data again and again“**, schreibt ein
  anderes Mitglied ununterbrochen; das Schreibrecht der Entfernten ist am Server schon weg, sie sind aber noch Mitglied. Der
  Befehl nennt die Konten: noch einmal versuchen oder diese Konten zuerst entziehen.
  Warten Änderungen der Entfernten auf ihre Verankerung, zeigt der Befehl sie vorher und fragt: Der Entzug macht sie gültig.
  Hatte ein Konto sein Schreibrecht vorher selbst abgegeben, nimmt der Entzug seine wartenden Änderungen nicht an und zeigt sie
  nicht; dafür gibt es `vault release`.
- **Beschädigte Änderungen (04 HD-12):** Liefert der Server für einen Tresor Änderungen, die die Prüfung nicht bestehen, fehlt
  der Tresor mit einem Hinweis; andere Befehle laufen weiter. Entziehst du dort jemandem den Zugriff oder entfernst ein
  Gerät, fragt die CLI mitten im Vorgang, ob der neue Eintrag genau das Ende nennen darf, das der Server zeigt. **Das ist
  endgültig:** Wer die beschädigten Änderungen bekommt, kann den Tresor nie wieder benutzen. Zeigt der Server den Schaden
  nur dir, trifft es stattdessen die anderen Mitglieder. Frag deshalb vorher jemanden, ob der Tresor dort noch geht. Ohne
  Eingabe (Skript) gilt Nein, eine Option zum Überspringen gibt es nicht. Nach einem Nein behält der Tresor seinen alten
  Schlüssel; `vault rekey <tresor>` holt den Wechsel nach und fragt neu. Reparieren lässt sich ein solcher Tresor nicht:
  einen neuen anlegen.
- **Angehaltener Tresor (04 HD-11):** Widersprechen die Änderungen eines Tresors seinem Log, benutzt die CLI ihn nicht mehr
  und nennt den Unterzeichner, beide Stände und die betroffenen Einträge, soweit bekannt. Sie verwirft nichts, kann die Inhalte
  aber auch nicht zeigen, weil sie nur Verweise speichert. Desktop- und Android-App lesen sie weiter. Der Ausweg ist ein neuer
  Tresor. Befehle über alle Tresore (`account export`, `export`, `health`, SSH-Agent) laufen ohne ihn weiter und nennen ihn:
  **„is left out of the export“** heißt, dass die Datei nicht vollständig ist;
  der Befehl schreibt sie trotzdem und endet mit Exit-Code 4, damit eine Sicherung per Skript es merkt.
- **Gespeichert, aber nicht zurückgelesen:** Sagt ein Befehl „SAVED, but not read back yet“, hat der Server die Änderung angenommen und
  liefert sie noch nicht aus. Nicht wiederholen, sonst steht sie doppelt da.
- **Namen anderer:** In Sicherheitsfragen, Freigabelisten und Meldungen steht hinter einem Kontakt, dessen Sicherheitsnummer
  du nicht verglichen hast, „(not compared, 1a2b3c4d)“. Steuerzeichen in fremden Namen und Titeln zeigt die CLI als `\u001b`,
  Zeilenumbrüche als `\n`; `item get --field`, `read`, `run` und Exporte geben den Wert unverändert aus.
- **Schreiben während einer Änderung:** Kommt dem Schreiben eine andere Änderung zuvor, versucht die CLI es bis zu fünfmal
  innerhalb weniger Sekunden. Hast du das Schreibrecht verloren, sagt sie, dass nichts gespeichert wurde.
- **`org remove`** entfernt ein Mitglied aus der Organisation, aber nicht aus Tresoren (OL-5): dafür `unshare`.
- **Geteilte Tresore** erscheinen bei `vault list` mit „(shared with me)“ und werden bei jedem Befehl synchronisiert.
  Ein geteilter Tresor, der die Prüfung nicht besteht, wird mit Meldung übersprungen.
- **Tresore, die auf Zustimmung warten** (05 SH-11): Teilt ein Konto, das auf diesem Gerät kein Kontakt ist, einen
  Tresor mit dir, benutzt die CLI ihn nicht: Er fehlt in Listen, Suche, Export, Gesundheitsprüfung und SSH-Agent.
  `vault list` zeigt ihn getrennt mit Konto und Sicherheitsnummer, `status` nennt die Anzahl; den Namen, den der
  Tresor sich selbst gibt, zeigt die CLI nicht. Warten sehr viele, nennt `vault list` den Aufruf für die nächste
  Seite (`vault list --after <tresor-id>`). Frag die Person, ob der Tresor von ihr ist, und vergleiche die
  Sicherheitsnummer. **`vault accept <tresor-id> --name <kontakt>`** fragt nach und nimmt das Konto als Kontakt an;
  danach erscheinen alle Tresore, die es mit dir teilt. `contact add <handle>` bewirkt dasselbe. Wer nicht zustimmt,
  muss nichts tun. Für den Tresor einer Organisation braucht es eine Einladung (`org join`).
  Tresore, die schon vor dieser Regel benutzt wurden, bleiben und tragen den Hinweis `owner not accepted`:
  annehmen mit `vault accept`, nicht mehr benutzen mit **`vault decline <tresor>`**. Die Zustimmung gilt für dieses
  Gerät; ein neu gekoppeltes übernimmt sie. Nach einer Wiederherstellung ohne anderes Gerät ist sie neu zu geben.
- **Kein Platz im lokalen Zustand** (07 CS-22): Der Zustand eines Geräts fasst höchstens 16 MiB, das reicht für rund
  100 000 Einträge mit je einigen Änderungen über alle Tresore. Passt ein weiterer großer Tresor nicht hinein, meldet
  das jeder Befehl; der Tresor ist auf diesem Gerät nicht nutzbar, alles andere läuft weiter. Endgültig
  gelöschte Einträge zählen weiter mit. Abhilfe: Ein Admin beendet den Zugriff auf einen großen Tresor (`unshare`),
  danach das Gerät neu koppeln.
- **Nach einer Rotation des eigenen Kontos** (z. B. `devices rm`) rotiert das Gerät jeden Tresor, den das Konto
  verwaltet (neuer Schlüssel für alle Mitglieder), schreibt einen leeren Kopf und verankert jede Organisation, deren
  Eigentümer oder Admin es ist (03 AN-2).
- **`org release <org>`** (03 AN-4, OI-272): Hat ein Konto, das nicht mehr Owner oder Admin ist (es hat sich selbst
  zum Mitglied gemacht oder entfernt, oder es verwaltet eine Gruppe), danach rotiert, wartet das Org-Log auf seine
  Verankerung, die es nicht anhängen darf; jeder Befehl meldet `anchor pending`. Ein Owner oder Admin zeigt mit
  `org release` die wartenden Einträge (Position, Typ, Konto), fragt nach und gibt das Konto frei. Seine Rolle bleibt,
  wie sie ist. Vorher beim Konto nachfragen, ob es diese Änderungen gemacht hat: Ein entferntes Gerät könnte sie
  gefälscht haben.
- **`vault release <tresor>`** (03 AN-4, 04 HD-3, OI-297): dasselbe für einen Tresor. Hat ein Admin seine eigene Rolle
  auf Lesen oder Schreiben gesetzt (mit einem anderen Client oder beim Auflösen eines Log-Forks) und danach rotiert,
  wartet das Tresor-Log auf seine Verankerung; ebenso warten Köpfe, die ein Konto mit seiner alten Identität
  geschrieben hat, wenn es im Tresor weder schreiben noch verwalten darf (es kann keinen verankernden Kopf mehr
  schreiben). Ein Admin des Tresors zeigt mit `vault release` die wartenden Einträge (Position, Typ, Konto) und Köpfe
  (Nummer, Konto), fragt nach und gibt die Konten frei; die Freigabe wird nur auf dem gezeigten Stand angehängt.
  Sie gilt genau für das Gezeigte: Sie nennt die letzte gezeigte Änderung, und ältere, die später auftauchen, lehnen die
  Geräte ab. Unter der Liste stehen die Zahl der Änderungen, die dieses Gerät noch nicht kannte, und die letzte Änderung des
  Tresors. Kommt inzwischen etwas dazu, zeigt der Befehl alles neu und fragt noch einmal (ebenso `org release`). Ein geteilter
  Tresor, der deshalb nicht synchronisiert werden kann, steht nicht in `vault list`: Er wird dann mit den ersten
  mindestens 8 Stellen seiner ID angegeben (die Meldung beim Start nennt sie). Ein eigener Tresor, der auf eine
  Freigabe wartet, wird beim Start nur gemeldet; Befehle auf ihm melden `anchor pending`, bis er freigegeben ist.
  Rotiert ein Admin sein Konto (`devices rm`), während einer seiner Tresore so wartet, rotiert er diesen Tresor einmal,
  meldet ihn und schließt die Rotation für alle anderen ab; den leeren Kopf schreibt er beim ersten Start nach der
  Freigabe nach. Auch hier vorher beim Konto nachfragen. Wer in einem Tresor nur liest, schreibt nach einer Rotation dort keinen
  leeren Kopf mehr. Die Desktop-App bietet die Tresor-Freigabe nicht an.
  Der Befehl zeigt auch Änderungen, die dein Gerät schon angenommen hatte, bevor ihr Autor sein Konto rotiert hat („already
  accepted by this device“): Neue Geräte und Mitglieder warten darauf, auch wenn der Tresor bei dir geht.

### Team: Quorum, Richtlinien, Verwaltung, Austritt (spec/13)

Ein Team ist eine Organisation mit mehreren Ownern und Admins und einem **Schwellwert** über 1. Dann brauchen
Änderungen an Ownern und Admins, am Schwellwert und an der Richtlinie die Zustimmung von so vielen Ownern und Admins
(03 §8). Der Server leitet Vorschläge und Zustimmungen nur weiter; jede Zustimmung prüft der Client selbst.

```sh
symbolon org role team bob admin                    # bei Schwellwert 1 sofort, sonst ein Vorschlag
symbolon org propose team threshold 2               # Schwellwert (1 bis Zahl der Owner und Admins)
symbolon org propose team policy export=false share_links=password share_link_max_days=7
symbolon org proposals team                         # Status, Zustimmungen, nicht prüfbare Zustimmungen
symbolon org approve team 1a2b3c4d                  # zeigt die Änderung, fragt, stimmt zu; hängt bei Quorum an
symbolon org withdraw team 1a2b3c4d [--cancel]      # löschen; --cancel macht Zustimmungen im Log wirkungslos
symbolon org policy team                            # Quorum und Richtlinie
symbolon org members team                           # Rollen, Pins, Geräte (Hardware/Software), Passkeys, Codes
symbolon org invitations team                       # offene und eingelöste Einladungen (Hinweis des Servers)
symbolon org access team                            # wer welche Org-Tresore liest, die dieses Gerät prüfen kann
symbolon org reconcile team                         # admin_access: Owner und Admins in eigene Org-Tresore aufnehmen
symbolon org offboard team dave                     # Austritt: entfernen, entziehen, rotieren, Rotationsliste
```

- **Richtlinie** (13 §3): `share_links` (`allow`, `password`, `forbid`), `share_link_max_days` (1–30),
  `share_link_max_views` (1–100), `min_client`, `device_storage` (`any`, `hardware`), `ssh_confirm`, `breach_check`,
  `export`, `admin_access` (jeweils `true`/`false`), `icons` (`allow`, `forbid`) und `idp` (siehe unten). Sie gilt für Tresore, die der Organisation gehören, und wird von
  ehrlichen Clients durchgesetzt: `share-link create`, `account export`, `health` und der SSH-Agent halten sie ein.
  Gegen ein bösartiges Mitglied schützt sie nicht (es hat den Tresorschlüssel). Die CLI registriert ihre Geräte mit
  Speicherklasse `software`: Mit `device_storage=hardware` benutzt sie die Tresore der Organisation nicht.
- **Anzeige vor der Unterschrift** (03 QU-4a): `org propose`, `org proposals`, `org approve` und `org fork … resolve`
  zeigen jede Einstellung, die sich ändert, mit neuem und altem Wert (`icons = forbid  (was allow)`), auch Schlüssel,
  die diese Version nicht kennt, und darunter die unveränderten; bei Rollen und Schwellwert steht der bisherige Wert
  dabei, bei Mitgliedern die ganze Konto-ID. Was die CLI nicht vollständig anzeigen kann, unterschreibt sie nicht. Ändert
  ein anderer Admin die Organisation, während `org propose … policy` fragt, wird nichts unterschrieben: Befehl
  wiederholen und die Werte neu vergleichen.
- **Notfallzugriff** (spec/12): Ein per Notfallzugriff hinzugefügtes Gerät unterliegt der Richtlinie wie jedes andere
  Gerät des Kontos und kann nicht vorschlagen oder zustimmen, solange es unbestätigt ist (13 TE-1, TE-2, QR-5a).
- **Unbekannte Richtlinie:** Kennt diese Version einen Schlüssel der Richtlinie nicht oder verlangt `min_client` eine
  neuere, bleiben die Tresore der Organisation gesperrt (Meldung bei jedem Befehl), bis Symbolon aktualisiert ist; der
  Rest funktioniert weiter.
- **`admin_access=true`** ist die sichtbare Einstellung „Admins sehen alle Tresore“: `vault list` zeigt sie bei jedem
  Org-Tresor, neue Org-Tresore nehmen Owner und Admins gleich auf, `org reconcile` holt es in bestehenden nach.
- **`org offboard`** entfernt das Mitglied aus der Organisation (bei Admins als Vorschlag), entzieht es aus jedem
  Org-Tresor, den dieses Konto verwaltet, rotiert den Schlüssel und listet die zu ändernden Einträge (SSH-Schlüssel
  mit `authorized_keys`-Zeile). Die Liste liegt verschlüsselt im persönlichen Tresor; ein zweiter Aufruf (auch auf
  einem anderen Gerät) macht weiter und zeigt sie wieder. Tresore anderer Admins nennt der Befehl mit deren Namen.

### Richtlinie „IdP erforderlich“ und Verzeichnis-Vorschläge (spec/24)

Eine Organisation kann per Quorum verlangen, dass ihre Mitglieder sich zusätzlich frisch beim eigenen OpenID-Connect-IdP
(Authentik, Keycloak, Forgejo …) angemeldet haben, bevor ihre Tresore benutzt werden. Der IdP gibt **nur Zugang**: Er
sieht und liefert nie Schlüssel, und wer den IdP verliert, verliert keine Daten (24 §1).

```sh
symbolon org propose team policy idp=https://auth.example.org/application/o/symbolon/,symbolon,12h,symbolon-team
                                                  # issuer,client_id[,max_age[,gruppe]]; max_age 1h…168h (Standard 12h)
symbolon org propose team policy idp=none         # Anforderung wieder entfernen (Quorum)
symbolon org idp login team [--scope profile] [--no-browser]
                                                  # Anmeldung im System-Browser (PKCE, Rückleitung auf 127.0.0.1)
symbolon org idp status team                      # eigene Anmeldung, Server-Spiegel; für Admins: wer abgelaufen ist
symbolon org idp reset team alice                 # Bindung an das IdP-Konto zurücksetzen (Owner/Admin)
symbolon org directory team --file team.txt       # Vorschläge aus einer Namensliste (LLDAP-Export, ldapsearch)
SYMBOLON_SCIM_TOKEN=… symbolon org directory team --scim https://idp.example.org/scim/v2 --group symbolon-team
```

- **Wirkung:** Ohne gültige Anmeldung lädt der Client keine Schlüssel der Org-Tresore (`the org requires a recent login
  at its IdP`), und der Server verweigert die Tresore und Änderungen an der Organisation (nicht das Lesen des Org-Logs:
  daraus kommt der Issuer). Eine Anmeldung gilt `max_age` lang für dieses Gerät; jedes weitere Gerät meldet sich selbst
  an. Ein neu gekoppeltes Gerät wird trotzdem gekoppelt: Es übernimmt die Org-Tresore zunächst ohne Schlüssel und
  Inhalt, `item list --vault …` meldet die fehlende Anmeldung, und nach `org idp login` liest es sie (07 HO-1).
  Persönlicher Bereich, Familie und andere Organisationen bleiben unberührt.
- **Einrichten:** Wer die Richtlinie als Owner oder Admin anhängt, setzt den Spiegel beim Server und verknüpft die
  Org-Tresore, die das Gerät verwaltet. Fehlt der Spiegel (z. B. weil das Quorum auf einem anderen Gerät fertig wurde),
  holt `org idp login` eines Owners oder Admins das nach. Der Server akzeptiert nur Issuer, die der Betreiber
  eingetragen hat (docs/betrieb.md, `SYMBOLON_IDP_ISSUERS`).
- **Bindung:** Die erste Anmeldung bindet das Konto an das IdP-Konto (`sub`); ein anderes IdP-Konto lehnt der Server
  ab, bis ein Owner oder Admin `org idp reset` ausführt.
- **Austritt:** Sperrt der IdP ein Mitglied (oder entfernt es aus der Gruppe), verliert es den Zugang spätestens nach
  `max_age`. `org idp status` zeigt Admins, wessen Anmeldung abgelaufen ist, mit dem Hinweis auf `org offboard`: Die
  Rotation bleibt nötig, denn was das Mitglied entschlüsselt hat, behält es.
- **Grenzen:** Ein bösartiger Server ignoriert seine Sperre; dann schützt nur die Prüfung der ehrlichen Clients. Die
  Anmeldung braucht einen Browser auf demselben Rechner (Rückleitung auf 127.0.0.1; ohne Browser per SSH: OI-255). Die
  Desktop-App meldet sich über „Anmeldung bei Organisationen“ in den Einstellungen an (derselbe Ablauf); Android kann
  sich noch nicht anmelden und benutzt solche Org-Tresore deshalb nicht (OI-250).
- **Verzeichnis:** `org directory` vergleicht die Benutzernamen (= Symbolon-Handles) mit dem Org-Log und schlägt nur
  vor: einladen, nach Vergleich der Sicherheitsnummer aufnehmen, oder austreten lassen. Es ändert nichts (24 DS-1).

### Befristete Freigaben, Zugriffsanfragen, Break-Glass (spec/15)

```sh
symbolon share ops --with bob --until 8h            # befristet: read oder write, höchstens 365 Tage
symbolon vault grant ops --with bob --until 2027-01-15T10:00:00Z   # dasselbe wie share

# Mitglied Dave (die Tresor-ID nennt ihm ein Admin oder ein Kollege)
symbolon vault request 0c8bbe4c30345815c6bc88dbf2162d8c --role write --until 3d --reason "Migration"
symbolon vault requests                             # eigene offene Anfragen (Angabe des Servers)

# Admin Alice
symbolon vault requests ops                         # Anfragen mit Prüfergebnis
symbolon vault approve ops 3fa2c1d4 [--role read] [--until 1d | --permanent]
symbolon vault deny ops 3fa2c1d4

# Break-Glass: Dave darf im Notfall ohne Admin an den Tresor
symbolon breakglass setup ops --responder dave --wait 1h --duration 4h [--role write]
symbolon breakglass request 0c8bbe4c30345815c6bc88dbf2162d8c --reason "Ausfall DB"   # Dave
symbolon breakglass status [ops]                    # Einrichtungen, Anfragen, Erstsichtung, frühestes Freigeben
symbolon breakglass veto ops dave                   # Widerspruch: beendet die Einrichtung, entzieht schon Freigegebenes
```

- **Ablauf** steht signiert in der Freigabe. Der Client des Empfängers hört ab dem Zeitpunkt nach **seiner eigenen
  Uhr** auf, den Tresor zu benutzen; der Client eines Tresor-Admins entzieht die Freigabe beim nächsten Lauf nach
  Ablauf und rotiert den Tresorschlüssel. **Ehrlich:** Bis dahin hält ein bösartiger Empfänger die bisherigen
  Schlüssel, und was er gelesen hat, behält er (Einträge ändern, wenn nötig). Ältere Clients, die das Ablaufdatum
  nicht kennen, lehnen den Tresor ab, statt die Freigabe für dauerhaft zu halten (15 TG-3): Team-Clients aktualisieren.
- **Anfragen** unterschreibt das anfragende Mitglied; der Admin-Client prüft sie gegen Org- und Konto-Log. Die
  Zustimmung ist eine normale Freigabe, die die Anfrage nennt; dieselbe Anfrage gibt nie eine zweite Freigabe. Nur für
  Tresore einer Organisation; höchstens 8 offene Anfragen je Konto, Gültigkeit 7 Tage.
- **Break-Glass:** Jeder Lauf eines Tresor-Admins zeigt offene Break-Glass-Anfragen und gibt sie frei, sobald die
  Wartezeit (0 s bis 3 Tage) **ab der ersten Sicht dieses Geräts** um ist und kein Admin widersprochen hat; die
  Freigabe ist befristet (`--duration`, 15 Minuten bis 7 Tage) und beendet die Einrichtung. `vault approve` gibt sofort
  frei (der schnelle Weg). Eine Anfrage gehört zu der Einrichtung, unter der sie gestellt wurde: Nach einem
  Widerspruch bleibt sie geschlossen, auch wenn ein Admin dasselbe Mitglied neu benennt. Für einen neuen Notfall
  stellt das Mitglied eine neue Anfrage. **Ehrlich:** Freigegeben wird nur, wenn der Client eines Admins läuft;
  einen Widerspruch, den der Server vor diesem Client versteckt, erkennt der widersprechende Admin erst danach als
  Fork des Tresor-Logs.

## Freigabe-Links für Menschen ohne Konto (spec/08)

Ein Freigabe-Link gibt eine **Kopie** eines Eintrags, ausgewählter Felder oder eines Textes an jemanden ohne
Symbolon-Konto. Der Empfänger braucht nur einen Browser; der Server muss die Empfängerseite ausliefern
(`SYMBOLON_SHARE_DIR`, `docs/betrieb.md`).

```sh
symbolon share-link create Router                         # alle Felder des Eintrags, 7 Tage, 1 Abruf
symbolon share-link create Router --field password --views 3 --expires 2d
symbolon share-link create Router --field totp             # das TOTP-Secret nur auf ausdrücklichen Wunsch
echo "PIN 1234" | symbolon share-link create --text --title "Tresor" --password
symbolon share-link create Router --email jo@example.net   # Empfänger bestätigt die Adresse mit einem Code
symbolon share-link list                                   # Zustand, Abrufe (mit Zeit), Fehlversuche, Ablauf, E-Mail
symbolon share-link revoke 3fa2c1d4                        # mindestens 8 Hex-Ziffern der ID aus list
```

- `create` gibt den Link **einmal** auf stdout aus. Link-Schlüssel und Passwort werden nirgends gespeichert; wer den
  Link verliert, legt einen neuen an. Das Passwort (`--password`, verdeckte Abfrage, zweimal) auf einem anderen Weg
  weitergeben (Anruf, SMS); unter 10 Zeichen warnt die CLI.
- `--expires` 1m bis 30d (Standard 7d), `--views` 1 bis 100 (Standard 1). Verborgene Felder (Passwörter, Schlüssel,
  Notizen) zeigt die Seite erst nach „Anzeigen“.
- Nur bestätigte Geräte legen Links an (07 §4).
- `--email ADRESSE` (optional, spec/18 §10): Der Empfänger muss vor dem Öffnen einen 6-stelligen Code eingeben, den
  der Server an diese Adresse schickt (jeder Abruf braucht einen neuen Code). Der Server speichert die Adresse nur
  verschlüsselt mit einem Schlüssel aus dem Link; erst wenn jemand einen Code anfordert, bekommt er den Schlüssel.
  Den Link nie an dieselbe Adresse schicken, sonst ist die Bestätigung wertlos. Braucht einen Server mit
  `SYMBOLON_MAIL_CONFIRM=on` und `symbolon-mailer` (`docs/betrieb.md`); sonst bricht `create` mit einer Meldung ab.
  `list` zeigt je Link, wie viele Codes verschickt und wie viele falsche eingegeben wurden (fünf sperren den Link).
- **Ehrlich:** Ablauf, Abrufzahl und Widerruf setzt der Server durch. Ein bösartiger Server könnte sie ignorieren,
  käme aber nicht an den Inhalt. Er liefert allerdings auch die Empfängerseite aus; wer misstrauisch ist, vergleicht
  sie mit `share/SHA256SUMS` des Releases.

## Anfrage-Links: Menschen ohne Konto schicken dir ein Secret (spec/18)

Statt jemanden zu bitten, ein Passwort per Mail oder Chat zu schicken, schickst du einen Anfrage-Link. Die Person
füllt im Browser die gewünschten Felder aus; die Seite verschlüsselt direkt an einen Schlüssel, den nur du hast. Der
Server muss die Einreichungsseite ausliefern und Anfrage-Links eingeschaltet haben (`SYMBOLON_REQUEST_LINKS=on`,
`docs/betrieb.md`).

```sh
symbolon request-link create --purpose "Zugang zum Kundenserver web-01" --field Benutzer --field Passwort:secret
symbolon request-link create --purpose "PIN des Routers" --password --expires 2d   # ein verdecktes Feld „Secret“
symbolon request-link create --purpose "API-Schlüssel" --field Key:secret --vault team-ops --submissions 3
symbolon request-link create --purpose "WLAN-Passwort" --email ann@example.org     # mit E-Mail-Bestätigung
symbolon request-link list                       # Zustand, Einreichungen, offene, Fehlversuche, Ablauf
symbolon request-link inbox                      # alle offenen Einreichungen, verdeckte Werte maskiert
symbolon request-link inbox 3fa2c1d4 --reveal    # eine Anfrage, verdeckte Werte sichtbar
symbolon request-link accept 3fa2c1d4/1          # zeigen, nachfragen, als neuen Eintrag in den Ziel-Tresor
symbolon request-link discard 3fa2c1d4/2         # ohne Übernahme löschen
symbolon request-link revoke 3fa2c1d4            # keine weiteren Einreichungen; offene bleiben im Posteingang
```

- `create` gibt den Link **einmal** auf stdout aus. Link-Schlüssel und Passwort werden nirgends gespeichert. Felder
  mit `--field NAME`, verdeckt mit `--field NAME:secret` (die Seite zeigt sie als Passwortfeld); ohne `--field` fragt
  der Link nach einem verdeckten Feld „Secret“. `--expires` 1m bis 30d (Standard 7d), `--submissions` 1 bis 10
  (Standard 1), `--vault` der Ziel-Tresor (Standard: der persönliche). Der Ziel-Tresor steht nur verschlüsselt beim
  Server.
- Das optionale Passwort (`--password`) schützt Zweck und Feldnamen vor Leuten, die den Link nur sehen, und
  verhindert Einreichungen ohne Passwort. Lesen kann eine Einreichung in jedem Fall nur dein Konto.
- `--email ADRESSE` (optional, spec/18 §10): Die Person bestätigt die Adresse mit einem 6-stelligen Code, bevor sie
  die Anfrage sieht; derselbe Code geht mit der Einreichung mit. Wer die Einreichung geschickt hat, beweist das nicht
  (der Server setzt die Bestätigung durch); Einreichungen bleiben „unconfirmed“. Voraussetzungen wie bei
  `share-link create --email`.
- `inbox` öffnet den Zustand der Anfrage mit dem Kontoschlüssel; jedes Gerät des Kontos kann das. Eine Einreichung,
  die sich nicht öffnen lässt, erscheint als „damaged“ und kann nur verworfen werden; dieselbe Einreichung zweimal
  (vom Server wiederholt) erscheint als „duplicate“.
- `accept` legt einen neuen Login-Eintrag an: Titel ist der Zweck (oder `--title`), jedes nicht leere Feld wird ein
  Feld des Eintrags (verdeckte als verborgen), die Notiz sagt, woher er kommt. Danach löscht der Server die
  Einreichung. `--yes` überspringt die Rückfrage.
- **Ehrlich:** Wer einreicht, ist **nicht** bestätigt: Jeder mit dem Link (und dem Passwort) kann etwas schicken.
  Wichtige Werte auf einem zweiten Weg gegenprüfen, etwa per Rückruf. Ablauf, Einreichungszahl und Widerruf setzt
  der Server durch. Die Seite verschlüsselt mit X25519, noch nicht post-quanten-sicher (spec/18 §2): Wer gespeicherte
  Einreichungen später mit einem Quantenrechner angreift, braucht zusätzlich den Link. Langfristig wichtige Secrets,
  die so ankommen, nach der Übernahme wechseln. Die Seite liefert der Server aus; wer misstrauisch ist, vergleicht sie
  mit `share/SHA256SUMS` des Releases.

## Notfallzugriff: k von n Vertrauenspersonen (spec/12)

Vertrauenspersonen sind andere Konten, deren Sicherheitsnummer du verglichen hast (`contact verify`). Gemeinsam
(mindestens `k ≥ 2`) können sie nach einer Wartezeit dein Konto übernehmen, wenn du nicht widersprichst.

```sh
# Inhaberin Alice
symbolon emergency setup --trustee bob --trustee carol --trustee dave --threshold 2 --wait 14d
symbolon emergency status                 # eigene Einrichtung, offene Anfragen, gehaltene Anteile
symbolon emergency veto 3fa2c1d4          # Widerspruch: entfernt den Notfallzugriff und rotiert die Schlüssel
symbolon emergency revoke                 # Notfallzugriff beenden (auch zum Ändern: danach neu einrichten)

# Vertrauensperson Bob
symbolon emergency request alice          # Alice wird benachrichtigt und kann widersprechen
symbolon emergency combine 3fa2c1d4 --into ~/alice-symbolon   # nach den Freigaben: neues Gerät für Alices Konto
SYMBOLON_HOME=~/alice-symbolon symbolon confirm --history

# Vertrauensperson Carol
symbolon emergency approve 3fa2c1d4       # erst nach der Wartezeit auf diesem Gerät, nach Rückfrage
```

- Die Wartezeit (3 bis 90 Tage, Standard 14) zählt **jedes Gerät einer Vertrauensperson selbst** ab dem Moment, in
  dem es die Anfrage zum ersten Mal gesehen hat (jeder Lauf mit Sync zeigt offene Anfragen). Zeitangaben des
  Servers zählen nicht.
- Vertrauenspersonen müssen mit Alice verbunden sein (gemeinsamer Tresor oder gemeinsame Organisation), und ein Konto
  hat eine Einrichtung zur Zeit; vor einer neuen die alte mit `emergency revoke` beenden (EA-33).
- Bricht `setup` ab, nachdem der Notfallzugriff im Kontolog steht, haben die Vertrauenspersonen ihre Anteile noch nicht:
  `emergency status` zeigt dann „NOT ready“. Derselbe Befehl auf demselben Gerät schließt die Einrichtung ab (mit den
  zuerst gewählten Angaben), `emergency revoke` entfernt sie. Andere Geräte erkennen den Abbruch nicht (EA-7).
- Nicht prüfbare Anfragen gegen andere Konten zählt die CLI nur; `emergency status` listet sie einzeln. `NOT CHECKED`
  heißt: Das Kontolog war nicht abrufbar, der Befehl lässt sich wiederholen; `INVALID` ist ein Prüfergebnis.
- Vor dem Freigeben fragt die CLI, ob du die Inhaberin persönlich oder telefonisch erreicht hast. Ist sie wohlauf,
  gib nicht frei und sag ihr Bescheid.
- Alice sieht jede offene Anfrage bei jedem Lauf der CLI als Warnung, auch eine, die sich nicht prüfen lässt
  (`INVALID`, `NOT CHECKED`), und einen Hinweis, wenn der Server mehr Anfragen hat, als die CLI liest (EA-22, EA-32). Die Desktop- und
  die Android-App zeigen Notfallanfragen noch nicht. Ihr Widerspruch entfernt die Notfall-Autorität und
  rotiert die Kontoschlüssel: Anteile, die die Vertrauenspersonen halten, sind danach wertlos.
- `combine` setzt die Anteile nur auf Bobs Gerät zusammen und legt in einem leeren Verzeichnis ein **unbestätigtes**
  Gerät für Alices Konto an (wie `recover`). Alices Geräte melden das bei jedem Lauf.
- **Ehrlich:** Ein bösartiger Server kann einen Widerspruch vor Vertrauenspersonen zurückhalten, die ihn noch nicht
  gesehen haben. Deshalb die Rückfrage vor dem Freigeben; `k` Vertrauenspersonen, die zusammenarbeiten, können immer
  übernehmen (spec/12 §9).

## SSH-Schlüssel (spec/09)

SSH-Schlüssel sind Einträge vom Typ `ssh-key`. Der private Schlüssel bleibt Ende-zu-Ende verschlüsselt im Tresor.

```sh
symbolon ssh-key generate --title laptop --comment alice@example.org   # Ed25519; --type ecdsa|rsa
symbolon ssh-key import ~/.ssh/id_ed25519 --title alt                  # Kommentar aus id_ed25519.pub
symbolon ssh-key list                                                  # Typ, Titel, Fingerabdruck
symbolon ssh-key public laptop --out ~/.ssh/laptop.pub                 # authorized_keys-Zeile
symbolon ssh-key export laptop --out ~/.ssh/laptop                     # nur nach Rückfrage (oder --yes)
```

- `import` speichert den Schlüssel, wie er ist (OpenSSH-Format, auch mit Passphrase, oder unverschlüsseltes PEM).
  Alt-PEM mit Passphrase (`Proc-Type: 4,ENCRYPTED`) wird abgelehnt: vorher mit `ssh-keygen -p -f <datei>` ins
  OpenSSH-Format bringen. RSA unter 3072 Bit gibt eine Warnung, DSA und FIDO-Schlüssel (`*-sk`) gehen nicht.
- Der öffentliche Schlüssel wird immer aus dem privaten abgeleitet. Passt das Feld `ssh-public-key` nicht dazu
  (oder überschreitet der Schlüssel die Grenzen: 16 KiB, bcrypt höchstens 1024 Runden, RSA höchstens 8192 Bit),
  zeigt `list` den Eintrag als „not usable“; ein Agent lädt ihn nicht.
- `export` schreibt das OpenSSH-Format, mit der Passphrase des Eintrags, falls es eine gibt. Eine Kopie lässt sich
  nicht zurückholen: Wer einen geteilten Schlüssel entzieht, muss ihn rotieren (`authorized_keys` anpassen).
- Jeder andere Weg, auf dem der private Schlüssel ausgegeben oder weitergegeben würde, fragt ebenso nach (SA-17):
  `item get --reveal` (auch mit `--field`), `item diff --reveal` (wenn sich der Schlüssel geändert hat), `read`,
  `inject` und `run` (wenn ein aufgelöster Wert der Schlüssel ist; eine Rückfrage pro Aufruf) und
  `share-link create`. Ohne Terminal gibt es keine Antwort, der Schlüssel wird dann nicht ausgegeben.
  **`--allow-private-key` ist gefährlich:** Es überspringt die Rückfrage und ist nur für Skripte gedacht, die den
  Schlüssel selbst brauchen. Jede Kopie (Terminal-Verlauf, Logs, Umgebung eines Prozesses, Datei) bleibt gültig,
  bis der Schlüssel rotiert ist; für `ssh` und `git` genügt der Agent, der den Schlüssel nie herausgibt.

### SSH-Agent

Symbolon hat einen eigenen, nur lesenden Agenten: Schlüssel verlassen den Prozess nie, nur Signaturen. Welche
Schlüssel er anbietet, entscheidet jedes Gerät selbst (`ssh-key load`); der Tresor lädt nichts.

```sh
symbolon ssh-key load laptop                         # Standard: Bestätigung pro Nutzung, keine Weiterleitung
symbolon ssh-key load laptop --no-confirm --namespace git --host /etc/ssh/ssh_host_ed25519_key.pub
symbolon ssh-key unload laptop
SSH_ASKPASS=/usr/bin/ssh-askpass symbolon ssh-agent --timeout 8h   # Vordergrund; gibt SSH_AUTH_SOCK aus
symbolon ssh-key log                                 # lokales Signatur-Protokoll (90 Tage, nur auf dem Gerät)
```

- Socket: `$XDG_RUNTIME_DIR/symbolon/ssh-agent.sock` (Verzeichnis 0700, Socket 0600, nur der eigene Nutzer, geprüft
  per `SO_PEERCRED`); unter macOS `~/.symbolon/s/agent.sock`. Bedient schon ein Symbolon-Agent den Socket (die
  Desktop-App, `docs/desktop.md`), startet `symbolon ssh-agent` keinen zweiten, sondern gibt nur `SSH_AUTH_SOCK` aus
  (Kennung `symbolon@symbolon.space` in der Antwort auf `query`, spec/09 SA-24). Die Schlüssel-Einstellungen der CLI
  gelten nur für die CLI; die App hat eigene.
- Bestätigung: über `SSH_ASKPASS` wie bei `ssh-agent -c` (30 s, dann abgelehnt). Ohne `SSH_ASKPASS` lädt der Agent
  nur Schlüssel mit `--no-confirm`. Achtung: Bei der CLI schützt die Askpass-Abfrage nicht gegen Schadprogramme
  unter dem eigenen Nutzer (die können `SSH_ASKPASS` selbst setzen); die Desktop-App fragt in ihrem eigenen Dialog
  (unter X11 mit derselben Grenze, spec/09 SA-23).
- Clients ohne `session-bind` (OpenSSH vor 8.9, PuTTY, JGit, Go-Werkzeuge): Anmeldungen brauchen immer eine
  Bestätigung, Schlüssel mit `--host`/`--ca` werden für sie nie benutzt.
- Signaturen nur für Anmeldungen und SSHSIG (`ssh-keygen -Y sign`, Git) in erlaubten Namespaces; RSA nie mit SHA-1
  (außer `--allow-sha1`).
- Der Agent synchronisiert alle 5 Minuten (`--sync`) und vor einer Signatur, wenn das Intervall abgelaufen ist.
  Verliert das Gerät den Zugriff auf einen Tresor, sind dessen Schlüssel danach weg; bei Rollback oder Fork sperrt
  der Agent. `--timeout` sperrt und beendet ihn. Ein Schlüssel, den jemand im Eintrag austauscht, wird erst nach
  erneutem `ssh-key load` geladen. Andere Befehle laufen neben dem Agenten; jeder Abgleich des Agenten beginnt mit dem
  Stand, den sie gespeichert haben. Arbeitet gerade ein Befehl, behält der Agent seine Schlüssel und versucht es bei
  der nächsten Anfrage wieder. Wird das Gerät aus dem Konto entfernt, sperrt er sich.

### SSH-Agent einbinden

Besser **pro Host** als global: So bleiben FIDO- und Hardware-Schlüssel im System-Agenten nutzbar, und nur die
Hosts, die einen Tresor-Schlüssel brauchen, fragen Symbolon.

```
# ~/.ssh/config
Host web-01.example.org
    IdentityAgent ${XDG_RUNTIME_DIR}/symbolon/ssh-agent.sock
    IdentityFile ~/.ssh/laptop.pub      # symbolon ssh-key public laptop --out ~/.ssh/laptop.pub
    IdentitiesOnly yes                  # nur dieser Schlüssel: kein "Too many authentication failures"
```

- **Global** (`export SSH_AUTH_SOCK=…` aus der Ausgabe von `symbolon ssh-agent`, oder ein systemd-User-Dienst mit
  `ExecStart=symbolon ssh-agent`): dann den gnome-keyring- bzw. gcr-Agenten abschalten
  (`systemctl --user disable --now gcr-ssh-agent.socket`), sonst überschreibt die Sitzung `SSH_AUTH_SOCK`.
- **macOS:** GUI-Programme (z. B. Git-Clients) sehen die Variable erst nach
  `launchctl setenv SSH_AUTH_SOCK ~/.symbolon/s/agent.sock`.
- **Weiterleitung** (`ssh -A`) nur für Schlüssel mit `--allow-forwarding`; sonst sieht der Zielhost keine
  Schlüssel. Lieber `ProxyJump` statt Weiterleitung.

### Git-Commits signieren (spec/09 SA-22)

```sh
git config --global user.email alice@example.org
symbolon ssh git-setup laptop            # --repo: nur das Repository im aktuellen Verzeichnis
git commit -S -m "…"                     # signiert über den Agenten (Namespace "git")
git verify-commit HEAD
```

`git-setup` zeigt die Änderungen und fragt, bevor es bestehende andere Werte überschreibt: `gpg.format=ssh`,
`user.signingKey` (eine `.pub`-Datei unter `~/.config/symbolon/ssh/`), `gpg.ssh.allowedSignersFile` (mit
`namespaces="git"`), und erlaubt dem Schlüssel auf diesem Gerät den Namespace `git` (lädt ihn, falls nötig).
Git für Windows (mit 2.12): `git config --global core.sshCommand "C:/Windows/System32/OpenSSH/ssh.exe"` und
`gpg.ssh.program` auf das `ssh-keygen.exe` von Windows-OpenSSH setzen, damit beide den Agenten finden.

## Updates (spec/16)

```sh
symbolon version            # symbolon 1.4.0 (Entwicklungs-Builds: dev)
symbolon update check       # neueste verifizierte Version, Stand der Metadaten; installiert nichts
symbolon update apply       # fragt [y/N]; --yes für Skripte
```

`update` vertraut keinem Mirror: Es prüft die TUF-Metadaten (Root 2 von 3 Offline-Schlüsseln, Schutz gegen
Rollback und eingefrorene Mirrors), Länge und SHA-256 des Downloads und die Offline-Signatur von `SHA256SUMS`, und
installiert nur eine neuere Version. Das neue Binary muss `symbolon --version` korrekt beantworten, bevor und
nachdem es das alte ersetzt; sonst bleibt bzw. kommt das alte zurück (`symbolon.previous` bleibt liegen). Binaries
in Pfaden ohne Schreibrecht (Paketmanager) werden nicht angefasst. Mirrors: `SYMBOLON_UPDATE_URL`,
`SYMBOLON_UPDATE_TARGETS_URL`; Zustand: `$XDG_STATE_HOME/symbolon/update`. Mehrere Prüfungen
gleichzeitig stören sich nicht: Ältere Metadaten ersetzen nie neuere (UP-19). Einzelheiten: `docs/release.md`.

Jeder Log-Eintrag trägt die niedrigste Formatversion, die ihn beschreibt (03 EV-1; Version 2 sind befristete
Freigaben und Break-Glass). Ein Eintrag mit höherer Version, als dieser Client kennt, hält das Log an und meldet
`update needed: … ('symbolon update check')`; ein Eintrag, dessen Version der Client kennt, der aber Unbekanntes
enthält, bleibt ein Integritätsfehler (`malformed entry`, 03 EV-2).

## Benachrichtigungen (spec/17)

Die CLI bekommt keine Pings: Sie synchronisiert bei jedem Befehl (der SSH-Agent alle 5 Minuten), ein „es gibt
Neues“ brächte ihr nichts. Benachrichtigungen ohne Inhalt gibt es nur in den Handy-Apps (`docs/android.md`).

## Grenzen

- **Netz:** Die Befehle sind gegen den In-Memory-Server der Tests durchgehend geprüft; Kopplung und Maschinen laufen
  auch gegen den echten Server (`core/client`, Ende-zu-Ende-Tests in `server/internal/e2e`, auch fürs Teilen).
- **Recovery-Codes:** Nach `init` lässt sich kein neuer Satz anlegen (OI-75); einen verlorenen Code entfernt
  `devices rm`.
- **Teilen:** Maschinen nur in Tresoren, in die allein der Eigentümer schreibt (OI-42).
- **Schlüsselspeicher:** siehe oben. Security-Keys melden ein Gerät an (`unlock --key`), schützen aber nicht das
  Plattformgeheimnis der CLI; Security-Keys nur über USB unter Linux (NFC, BLE, hybrid: OI-231).
- **Fork des Konto-Logs:** siehe [Fork des Konto-Logs](#fork-des-konto-logs-03-fr-4-fr-5). Eine Auflösung mit
  einem Recovery-Code schreiben (05 §5) kann die CLI noch nicht (OI-66).
- **Fork eines Tresor- oder Org-Logs:** auflösen kann nur ein Admin, dessen Gerät den verlassenen Zweig hält; ein
  Admin auf dem Zweig des Servers kann die Einträge eines Mitglieds noch nicht übernehmen (OI-190).
- **Nach einer Rotation** verankert das rotierende Gerät seine Tresore neu (Tresor-Rotation, siehe oben), außer seit
  der letzten geprüften Position sind Objekte mit der alten Identität aufgetaucht (03 AN-2): dann bleibt der Tresor
  unverankert und die Meldung nennt ihn (mögliche Fälschung durch die entfernte Autorität). Maschinen erhalten den
  neuen Schlüssel ebenfalls; Maschinen entziehen (`revoke` im Tresor-Log, `RevokeMachine`) bietet die CLI noch nicht
  an.
- Keine Zwischenablage (die Desktop-App hat eine mit Ablauf).
