# Handbuch für Nutzer

Stand: Phasen 0–4 umgesetzt und getestet, **nicht extern geprüft**. Nicht für echte
Geheimnisse, bis das Audit (AP 5.1) erledigt ist. Wie Symbolon dich schützt und wo die Grenzen liegen:
[bedrohungsmodell.md](bedrohungsmodell.md). Bei Widersprüchen gilt `spec/`.

Dieses Handbuch erklärt, was jede Funktion tut, wie man sie benutzt und was man über ihre Sicherheit wissen muss.
Alle Befehle im Detail stehen in [cli.md](cli.md); dieses Dokument verweist dorthin, statt sie zu wiederholen.

## Was es gibt

| Programm | Plattform | Wofür | Anleitung |
|---|---|---|---|
| `symbolon` (CLI) | Linux (amd64, arm64) | alles: Konto anlegen, Einträge, Teilen, Team, Secrets für Dienste | [cli.md](cli.md) |
| Desktop-App | Linux (Wayland oder X11) | täglicher Gebrauch: Einträge, Tresore teilen, Verlauf, Links, SSH-Agent, Auto-Type, Freigaben für KI-Agenten | [desktop.md](desktop.md) |
| Browser-Erweiterung | Chrome, Edge, Chromium, Brave, Firefox unter Linux | Ausfüllen und Speichern von Anmeldungen, braucht die Desktop-App | [extension.md](extension.md) |
| Android-App | Android 14+ | Einträge lesen, anlegen, bearbeiten, Tresore teilen, Papierkorb, Verlauf, TOTP, Autofill mit Speichern, Meldungen, Benachrichtigungen, Freigaben für KI-Agenten | [android.md](android.md) |

Die Desktop-App für macOS kommt mit Version 1.0, Windows und iOS folgen später. Einige Funktionen gibt es bisher nur in der CLI; das steht jeweils dabei.
Die Releases vor 1.0 sind Vorabversionen: Eine spätere Version kann verlangen, dass du neu anfängst.

## Begriffe

- **Konto:** gehört dir allein. Es hat keinen Passwort-Login. Zugang haben nur seine **Autoritäten**: deine Geräte,
  deine Passkeys bzw. Security-Keys mit PRF und deine Recovery-Codes. Wer dazugehört, steht in einem signierten
  **Konto-Log**, das jedes Gerät selbst prüft.
- **Gerät:** jede Installation ist ein eigenes Gerät mit eigenem Schlüssel: die CLI, die Desktop-App und die
  Android-App auf demselben Rechner sind drei Geräte.
- **Bestätigt / unbestätigt:** Ein gekoppeltes Gerät ist sofort bestätigt. Ein Gerät, das mit einem Recovery-Code oder
  Security-Key beitritt, ist **unbestätigt**: Es liest, schreibt aber nichts, bis ein anderes Gerät seinen Stand
  bestätigt (Grund: [bedrohungsmodell.md](bedrohungsmodell.md), Totalverlust).
- **Tresor:** Sammlung von Einträgen mit eigenem Schlüssel. Es gibt den persönlichen Tresor, Secrets-Tresore (für
  Dienste) und geteilte Tresore.
- **Organisation:** Familie oder Team. Darüber wird geteilt.
- **Sicherheitsnummer:** 12 Gruppen à 5 Ziffern, für beide Seiten gleich. Wer sie einmal über einen zweiten Weg
  vergleicht (persönlich, Anruf), weiß, dass der Server keinen fremden Schlüssel untergeschoben hat.

## Meldungen, die du ernst nehmen musst

Symbolon behandelt den Server als Gegner. Meldungen, die mit `SECURITY:` beginnen, bedeuten: Der Server hat etwas
vorgelegt, das nicht zu dem passt, was dein Gerät schon gesehen hat (ein älterer Stand, ein Fork, ein anderer
Schlüssel). Dann nicht weitermachen und nichts „wegklicken“, sondern nachsehen (Abschnitt
[Sicherheitsmeldungen](#sicherheitsmeldungen-forks-und-transparenz-alarme)). In der Desktop-App stehen solche Meldungen
unter „Meldungen“; ein Alarm zeigt zusätzlich ein rotes Band über jeder Ansicht.

---

## 1. Erste Schritte

### 1.1 Konto anlegen

Ein Konto legst du in der CLI, in der Desktop-App oder auf dem Handy an. Du brauchst die Adresse des Servers und ein **Einladungs-Token** vom Betreiber
(gültig 24 Stunden, einmal benutzbar).

```sh
symbolon init --server https://vault.example.org --handle alice --name laptop
```

Die CLI fragt nach dem Token, erzeugt den Geräteschlüssel, das Konto-Log und den persönlichen Tresor und zeigt dann
**8 Recovery-Codes** und den **Konto-Fingerabdruck**, genau einmal. Einen Code musst du zurücktippen; erst dann wird
etwas beim Server gespeichert. Details: [cli.md „Konto und Geräte“](cli.md#konto-und-geräte).

Nutzt deine Installation eine **eigene RP-ID** für Passkeys (der Betreiber sagt es dir, z. B. `passkey.example.org`),
gib sie beim Anlegen an: `symbolon init … --rp-id passkey.example.org`. Sie gilt für dein Konto für immer und steht auf
dem Recovery-Blatt. Ohne Angabe gilt `symbolon.space`. Passt sie nicht zum Server, bricht `init` gleich ab und
nennt beide Werte; so bleibt ein Tippfehler nicht hängen. Die CLI stellt nie still auf den Wert des Servers um.

Die Desktop-App legt ein Konto genauso an (Einrichtung → „Neues Konto“, mit Blatt zum Drucken). Die
Android-App ebenso.

### 1.2 Recovery-Kit

Das Recovery-Kit ist das Blatt mit den 8 Codes, dem Konto-Fingerabdruck und der RP-ID der Passkeys. Es ist dein einziger
Weg zurück, wenn du alle Geräte verlierst. Es gibt keine Wiederherstellung durch den Betreiber, keine Familie und keine
Organisation, die dein Konto öffnen kann.

- **Jeder Code ist allein eine volle Autorität.** Wer einen Code hat, kann ein Gerät hinzufügen und alle deine
  anderen entfernen. Deine Geräte sehen das, können es aber nicht rückgängig machen. Aufbewahren wie einen
  Haustürschlüssel: ausgedruckt oder abgeschrieben, an zwei Orten, nicht als Foto im Handy, nicht in der Cloud.
- Der Konto-Fingerabdruck auf dem Blatt ist zum Vergleichen da: Bei einer Wiederherstellung zeigt die CLI ihn vor der
  Code-Abfrage. Passt er nicht, ist es nicht dein Konto.
- Ein benutzter Code wird nach der Bestätigung entfernt. Einen neuen Satz erzeugst du mit
  `symbolon recovery-codes new` oder in der Desktop-App unter Einstellungen → Wiederherstellungscodes; er ersetzt alle
  aktiven Codes, sobald du einen neuen wieder eingetippt hast. Ist ein Code verloren oder vielleicht gesehen, erzeuge
  einen neuen Satz (oder entferne nur diesen Code mit `symbolon devices rm <id>`).
- Zusätzlich zum Blatt: regelmäßig einen verschlüsselten Export auf einen Offline-Datenträger
  ([Abschnitt 10](#10-import-und-export)).

### 1.3 Weitere Geräte koppeln

Koppeln verbindet ein neues Gerät mit einem, das schon zum Konto gehört. **Zuerst das vorhandene Gerät:** Es
meldet dem Server, dass gleich ein neues Gerät kommt, und öffnet dafür ein Fenster von 10 Minuten. Erst dann nimmt
der Server die Anfrage des neuen Geräts an. Das neue Gerät zeigt einen Code, das vorhandene nimmt ihn entgegen.

```sh
symbolon pair --accept                                                             # 1. vorhandenes Gerät: öffnet das Fenster, wartet auf den Code
symbolon pair --server https://vault.example.org --account alice --name desktop   # 2. neues Gerät, binnen 10 Minuten: zeigt den Code
```

Den Code tippst du dann beim wartenden `symbolon pair --accept` ein. In den Apps öffnet „Gerät hinzufügen“ das
Fenster (**Desktop-App:** Einstellungen → Geräte); auf dem neuen Gerät gibst du danach Server, Konto und Gerätenamen
ein. Meldet das neue Gerät, dass kein Gerät des Kontos gerade eine Kopplung erwartet, ist kein Fenster
offen (noch nicht gestartet, abgelaufen oder schon von einer Kopplung verbraucht): auf dem vorhandenen Gerät „Gerät
hinzufügen“ bzw. `symbolon pair --accept` starten und es auf dem neuen Gerät noch einmal versuchen.

- **Warum das Fenster?** Ohne es könnte jeder, der die Konto-ID kennt, mit vielen Adressen die Kopplungsplätze des
  Kontos dauerhaft belegen und so jede Kopplung blockieren (OI-39). Für die Sicherheit der Kopplung selbst ändert es
  nichts; die hängt weiter allein am Code. Wiederherstellung mit Recovery-Code und die Anmeldung mit Passkey oder
  Security-Key brauchen kein Fenster.
- Sind die Plätze eines Fensters trotzdem einmal belegt („zu viele Anfragen“), einfach „Gerät hinzufügen“ bzw.
  `symbolon pair --accept` neu starten: Das öffnet ein frisches Fenster.

- **Nur Codes eintippen, die dein eigenes neues Gerät gerade anzeigt.** Wer einen Code kennt und den Server
  kontrolliert, kann damit ein Gerät koppeln. Niemand außer dir braucht je deinen Kopplungscode; wer danach fragt,
  will dein Konto.
- Der Code hat 130 Bit, das Raten ist ausgeschlossen. Er gilt 10 Minuten und einmal.

### 1.4 Security-Key als Passkey

Ein FIDO2-Security-Key mit `hmac-secret` und PIN (z. B. YubiKey 5, Nitrokey 3) kann eine weitere Autorität des Kontos
werden. Damit kommst du auf einem neuen Rechner auch ohne ein zweites Gerät ins Konto.

```sh
symbolon passkey add --name "YubiKey blau"      # auf einem bestätigten Gerät, PIN, zwei Berührungen
symbolon unlock --key --server https://vault.example.org --account alice --name laptop2   # neues Gerät
```

- Die CLI zeigt, für welche Domain (RP-ID) der Passkey gilt. Bei einer eigenen RP-ID gibst du sie auf dem neuen Gerät
  mit an: `unlock --key … --rp-id passkey.example.org`.
- Ein so beigetretenes Gerät ist **unbestätigt** (siehe 1.5).
- In den Apps: „Security Key“ beim Einrichten und bei den Geräten. Überall nur über USB, auch am Handy (NFC, Bluetooth,
  Handy als Authenticator: OI-231).
- In der Desktop-App kann ein Security-Key zusätzlich das **Entsperren** übernehmen (Einstellungen →
  Sicherheitsschlüssel); er wird dabei auch ein Schlüssel zum Konto, außer du wählst „Nur für dieses Gerät“.
- **Synchronisierte Passkeys** (iCloud, Google) sind bequemer, aber dann kann auch das Plattformkonto deinen Tresor
  öffnen. Gerätegebundene Security-Keys sind die sicherere Wahl.

Details: [cli.md „Security-Keys“](cli.md#security-keys-fido2-spec-05-21).

### 1.5 Wiederherstellen und bestätigen

```sh
symbolon recover --server https://vault.example.org --account alice   # mit einem Recovery-Code
                                                                      # (eigene RP-ID: --rp-id wie auf dem Blatt)
symbolon confirm             # auf dem neuen, unbestätigten Gerät: zeigt einen Code
symbolon confirm --accept    # auf einem anderen, bestätigten Gerät: Code eintippen
symbolon confirm --history   # nur wenn es kein anderes Gerät mehr gibt
```

- Hast du noch ein anderes Gerät, bestätige immer damit (`confirm --accept`).
- `confirm --history` zeigt die ganze Liste der Geräte, Passkeys und Codes, die je zum Konto gehörten. **Bestätige
  nur, wenn du jeden Eintrag kennst.** Ein Server, der mit einem früher entfernten Gerät zusammenarbeitet, könnte hier
  eine gefälschte Historie zeigen. Mit Transparenz-Zeugen zeigt die CLI vorher, ob die Historie gedeckt ist.
- Nach der Bestätigung entfernt das Gerät den benutzten Code und erneuert die Kontoschlüssel.
- In der Desktop-App: Einrichtung → „Wiederherstellen“ (Fingerabdruck vergleichen, dann den Code), danach
  Einstellungen → Gerätebestätigung auf beiden Geräten. Beide Apps zeigen auch die Verlaufsliste.

**Neue Recovery-Codes:** Sind nur noch wenige Codes übrig oder ist das Blatt weg, erzeugt
`symbolon recovery-codes new` einen neuen Satz. Das Blatt erscheint wie bei der Kontoanlage, einen Code tippst du
zurück. Danach gelten nur noch die neuen Codes: Die alten werden entfernt und beim Server gesperrt, die Kontoschlüssel
erneuert. In der Desktop-App: Einstellungen → Wiederherstellungscodes.

### 1.6 Geräte verwalten, Gerät verloren

```sh
symbolon devices             # alle Autoritäten: Geräte, Passkeys, Recovery-Codes, entfernte
symbolon devices rename 1a2b3c4d "Altes Notebook"
symbolon devices rm 1a2b3c4d # entfernen, Schlüssel erneuern, beim Server sperren
symbolon status              # Synchronisation, Bestätigung, Warnungen
```

In der Desktop-App unter „Geräte“, am Handy unter „Geräte und Konto“. Einen neuen Namen sehen alle deine Geräte. Daneben
steht weiter, wie das Gerät eingetragen wurde: Diesen Namen kann niemand mehr ändern, auch kein gestohlenes Gerät. Ein verlorenes oder gestohlenes Gerät **sofort entfernen**. Das erneuert die
Kontoschlüssel und die Schlüssel der Tresore, die du verwaltest. Was das Gerät schon entschlüsselt hat, bleibt
dem Finder: Wichtige Passwörter danach ändern.

`status` warnt vor Geräten, die seit 7 Tagen nicht gesehen wurden: Der Server könnte ihnen Änderungen vorenthalten.

**Warnung „your account log does not list it“:** Beim Server ist eine Anmeldung registriert, die keines deiner Geräte
hinzugefügt hat. Fügst du gerade selbst ein Gerät hinzu, warte ab. Sonst beende sie mit
`symbolon devices revoke <id>`, prüfe `symbolon devices` und entferne das Gerät, dessen Sitzung in fremde Hände geraten
sein kann. Deine Daten konnte die fremde Anmeldung nicht entschlüsseln.

**Achtung bei der CLI:** Ohne weitere Angabe hängt ihr Geräteschlüssel an einer Datei ohne zusätzliche Bestätigung.
Wer deine Dateien lesen kann (Backup, Dieb eines ungesperrten Laptops ohne Plattenverschlüsselung), kann den Tresor
öffnen. Festplattenverschlüsselung ist Pflicht. Auf dem Linux-Desktop legst du den Schlüssel besser in den
Schlüsselbund: `--key-store secret-service` bei `init`, `pair`, `recover` oder `unlock --key`; dann fragt der
Schlüsselbund bei jedem Befehl nach. Hat der Rechner ein TPM 2.0, geht auch `--key-store tpm2`: Das TPM versiegelt
den Schlüssel unter einer PIN und sperrt nach einigen falschen PINs; dafür muss dein Benutzer in der Gruppe `tss`
sein ([cli.md „TPM einrichten“](cli.md#tpm-einrichten---key-store-tpm2-07-ks-17ks-24)). Die Desktop-App bietet
beim Einrichten dieselbe Wahl an: Sicherheitsschlüssel, Schlüsselbund oder TPM mit PIN. Android schützt den Schlüssel
mit dem Keystore und Biometrie.

---

## 2. Tresore und Einträge

Einträge haben einen Typ: `login` (Benutzer, Passwort, URLs, TOTP), `note`, `api-key`, `ssh-key`. Alles am Eintrag
ist verschlüsselt, auch Titel und URL. Jede Änderung ist eine neue Revision mit frischem Schlüssel, signiert vom
Gerät, das sie geschrieben hat.

```sh
symbolon item add --type login --title mail --username alice --url https://mail.example.org --password
symbolon item add --type login --title shop --generate 24
symbolon item list
symbolon item get mail --reveal
symbolon totp mail
symbolon vault create api-gateway-prod      # neuer Secrets-Tresor
```

In der **Desktop-App** legst du Einträge an, bearbeitest sie, deckst Felder auf (30 s sichtbar) und kopierst sie
(Zwischenablage nach 30 s geleert, einstellbar). Die **Android-App** zeigt, sucht, deckt auf, kopiert und zeigt TOTP;
sie legt Einträge an und bearbeitet sie („Neu“ auf der Tresorliste, im Eintrag „Bearbeiten“). Verdeckte Werte lädt
der Editor nie: ein leeres Feld behält den gespeicherten Wert, nur was du neu eingibst, ersetzt ihn.

- **Tags** ordnen Einträge über Tresore hinweg: in den Apps im Eintrag und in der Liste, in der CLI `--tag`.
- **Anmeldewege** halten fest, wie du dich bei einem Konto anmeldest, soweit es nicht im Eintrag liegt: welcher Security Key, ob
  dort ein Passkey liegt, Push-App, SMS, Wiederherstellungscodes, auch mehrere. Schreib nur auf, was und wo es ist, nie den Code selbst.
  Einen Ort, den es schon gibt, wählst du aus; die Suche nach „YubiKey A“ zeigt alle Logins, die ihn nennen.
  Die Desktop-App zeigt im Sicherheitscenter je Ort, welche Konten daran hängen, und liest auf Wunsch die Passkeys eines Security Keys aus.
- **Passkeys von Webseiten** liegen im Login, etwa nach einem Import. Beide Apps zeigen Webseite und Konto, nie den Schlüssel.
  „Passkey entfernen“ nimmt ihn aus dem Eintrag; lösche ihn auch auf der Webseite, und prüfe vorher, ob du noch anders
  hineinkommst. Zurück holt ihn nur der Verlauf, und dann den ganzen Eintrag von damals.
- **Keine Secrets auf der Kommandozeile:** Die CLI fragt Werte verdeckt ab; Flags wie `--password` schalten nur die
  Abfrage ein. Werte erscheinen auf stdout nur mit `--reveal` oder bei `read`, `totp`.
- Die CLI hat keine Zwischenablage.
- Details: [cli.md „Einträge“](cli.md#einträge).

## 3. Anhänge, Papierkorb, Verlauf

```sh
symbolon item attach mail scan.pdf            # höchstens 256 MiB je Anhang
symbolon item download mail scan.pdf --out ~/scan.pdf
symbolon item rm mail                         # in den Papierkorb, 30 Tage
symbolon trash list | restore mail | purge mail
symbolon item history mail
symbolon item diff mail --from 2 --to 5
symbolon item restore mail --rev 3            # alte Version als neue Revision
```

Die Desktop-App hat dieselben Funktionen (Anhänge, Papierkorb, Verlauf mit Vergleich und Wiederherstellen), die
Android-App auch. Beide verschieben und kopieren außerdem Einträge in einen anderen Tresor, auch mehrere auf einmal
([desktop.md](desktop.md#mehrere-einträge-verschieben-kopieren-löschen-spec04-51)). Was 30 Tage im Papierkorb liegt, löschen die
Apps beim Abgleich endgültig, außer KI-Agenten; die CLI tut es mit
`symbolon trash purge`.

- Der Server sieht weder Namen noch Typ noch genaue Größe eines Anhangs, nur aufgefüllte Stückgrößen.
- Jeder Anhang und jede alte Revision wird beim Herunterladen geprüft. Ein vertauschter, gekürzter oder fremder Anhang
  wird abgelehnt. Hält der Server alte Revisionen zurück, sagt `history` das.
- **Dateinamen von Anhängen kommen von Mitschreibern** und sind nicht vertrauenswürdig. Ohne `--out` nimmt die CLI nur
  einfache Namen ohne Pfad.
- Endgültig löschen (`purge`) löscht beim ehrlichen Server. Was ein bösartiger Server aufbewahrt, kann niemand
  löschen; es bleibt aber verschlüsselt.
- Details: [cli.md „Anhänge“, „Papierkorb“, „Verlauf und Vergleich“](cli.md#anhänge-spec04-4).

## 4. Teilen in Familie und Team

Geteilt wird über eine **Organisation**. Wer dazukommt, braucht eine Einladung **und** wird erst nach dem Vergleich
der Sicherheitsnummer aufgenommen.

```sh
symbolon org create familie
symbolon org invite familie                      # Einladung über einen vertrauten Weg weitergeben
symbolon org join symbolon-org:… --name familie  # die andere Person
symbolon org admit familie                       # nach dem Vergleich der Sicherheitsnummer
symbolon contact verify bob 12345 67890 …        # Vergleich festhalten
symbolon vault create --shared zuhause
symbolon share zuhause --with bob --role write   # read, write, admin
symbolon unshare zuhause --with bob              # entziehen, Schlüssel erneuern
```

Teilt jemand einen Tresor mit dir, der noch kein Kontakt ist, wartet der Tresor auf deine Zustimmung: in der Desktop-
und der Android-App unter „Wartende Tresore“, in der CLI in `symbolon vault list` (annehmen mit `symbolon vault accept`).
Vergleiche vorher die Sicherheitsnummer mit der Person. Erwartest du keinen Tresor, musst du nichts tun; Symbolon
benutzt ihn nicht.

Tresore anlegen, Kontakte hinzufügen, teilen und entziehen gehen auch in beiden Apps: „Zugriff“ in der Liste eines Tresors
([desktop.md](desktop.md) „Tresore anlegen und teilen“). Eine Organisation gründen, einladen und aufnehmen geht dort unter
„Familie & Organisation“ ([desktop.md](desktop.md)).

- **Sicherheitsnummer vergleichen, nicht überspringen.** Nur so weißt du, dass der Server dir nicht seinen eigenen
  Schlüssel als „Bob“ zeigt. Vergleichen persönlich oder per Anruf, nicht per Nachricht über denselben Server. In der
  Desktop-App: „Kontakte“ in der Seitenleiste (oder „Vergleichen“ bei einem Mitglied in „Familie & Organisation“), dort
  die Nummer eintippen, die Bob dir vorliest.
- **Schlüsselwechsel:** Zeigt der Server für einen Kontakt plötzlich einen anderen Schlüssel, bricht jedes Teilen ab
  (`SECURITY: a pinned account presents a different key`). Erst nach erneutem Vergleich mit Bob:
  `contact verify --accept-change`.
- **Entziehen schützt nur die Zukunft.** Nach `unshare` kann Bob neue Einträge nicht mehr lesen. Was er schon gesehen
  hat, behält er. `unshare` listet die Einträge, die du ändern solltest, bei SSH-Schlüsseln mit der
  `authorized_keys`-Zeile.
- **Mitschreiber sind nicht neutral.** Wer Schreibrecht hat, kann Einträge anlegen, die wie echte aussehen, etwa eine
  Anmeldung für eine fremde Domain. Schreibrecht nur an Menschen, denen du das zutraust.
- Gruppen (`symbolon group set`) sind Mitgliederlisten; beim Teilen wird jede Person einzeln freigegeben.
- Details: [cli.md „Teilen: Familie und Team“](cli.md#teilen-familie-und-team-05-8-9).

## 5. Teams und Richtlinien

Ein Team ist eine Organisation mit mehreren Ownern und Admins und einer **Schwelle**. Bei Schwelle 2 brauchen
Änderungen an Admins, an der Schwelle und an der Richtlinie die Zustimmung von zwei Ownern oder Admins. Jede
Zustimmung prüft der Client selbst; der Server leitet nur weiter.

```sh
symbolon org propose team threshold 2
symbolon org propose team policy export=false share_links=password share_link_max_days=7
symbolon org proposals team
symbolon org approve team 1a2b3c4d
symbolon org offboard team dave                  # Austritt: entfernen, entziehen, rotieren
```

- **Richtlinien** (Freigabe-Links, Export, Leak-Prüfung, Speicherart der Geräte, SSH-Bestätigung, Icons, …) setzen
  ehrliche Clients durch. Gegen ein bösartiges Mitglied helfen sie nicht: Es hat den Tresorschlüssel.
- Kennt dein Client eine Richtlinie nicht, bleiben die Tresore dieser Organisation gesperrt, bis du aktualisierst.
- **„IdP erforderlich“:** Eine Organisation kann verlangen, dass Mitglieder sich zusätzlich bei ihrem
  OpenID-Connect-IdP anmelden (`symbolon org idp login team`). Der IdP sieht nie Schlüssel; ein ausgefallener IdP
  sperrt nur die Tresore dieser Organisation. In der Desktop-App: Einstellungen, „Anmeldung bei Organisationen“
  (öffnet den Browser des Systems). In der Android-App: „Konto“, „Anmeldung bei Organisationen“.
- `admin_access=true` heißt: Owner und Admins sehen alle Tresore der Organisation. `vault list` zeigt das bei jedem
  betroffenen Tresor an.
- Details: [cli.md „Team“](cli.md#team-quorum-richtlinien-verwaltung-austritt-spec13) und
  [„Richtlinie IdP erforderlich“](cli.md#richtlinie-idp-erforderlich-und-verzeichnis-vorschläge-spec24).

## 6. Befristete Freigaben, Zugriffsanfragen, Break-Glass

```sh
symbolon share ops --with bob --until 8h                     # befristet
symbolon vault request <tresor-id> --role write --until 3d --reason "Migration"   # Mitglied fragt an
symbolon vault requests ops | approve ops 3fa2c1d4 | deny ops 3fa2c1d4            # Admin
symbolon breakglass setup ops --responder dave --wait 1h --duration 4h
symbolon breakglass request <tresor-id> --reason "Ausfall DB"                     # im Notfall
symbolon breakglass veto ops dave
```

In den Apps: „Zugriff“ am Tresor (Frist, Notfallzugriff, Kennung), „Zugriff anfragen“ bei der Organisation und die Antworten in
den „Meldungen“.

- **Befristet** heißt: Der Client des Empfängers hört nach Ablauf auf, und der nächste Lauf eines Admin-Clients
  entzieht und erneuert den Schlüssel. Bis dahin hält ein bösartiger Empfänger die alten Schlüssel, und was er gelesen
  hat, behält er.
- **Break-Glass:** Ein vorher benanntes Mitglied kann im Notfall Zugang anfordern. Freigegeben wird nach der Wartezeit
  ab dem Moment, in dem das Gerät eines Admins die Anfrage zum ersten Mal sieht, und **nur, wenn der Client eines
  Admins läuft** (CLI: bei jedem Befehl; Desktop- und Android-App: bei jedem Abgleich). Einen Widerspruch, den der
  Server versteckt, bemerkt der widersprechende Admin erst hinterher. Eine Anfrage, der widersprochen wurde, lebt auch
  dann nicht wieder auf, wenn ein Admin dasselbe Mitglied neu benennt; es fragt dann neu an.
- Einrichten geht in der CLI und der Desktop-App, anfragen, entscheiden und widersprechen auch am Handy. Details: [cli.md „Befristete Freigaben“](cli.md#befristete-freigaben-zugriffsanfragen-break-glass-spec15).

## 7. Freigabe-Links

Ein Freigabe-Link gibt eine **Kopie** eines Eintrags, einzelner Felder oder eines Textes an jemanden ohne Konto. Der
Empfänger braucht nur einen Browser. Der Server muss Freigabe-Links eingeschaltet haben.

```sh
symbolon share-link create Router --field password --views 1 --expires 2d --password
symbolon share-link list
symbolon share-link revoke 3fa2c1d4
```

In der Desktop-App: „Per Link teilen“ in der Ansicht eines Eintrags; der Link landet in der Zwischenablage.

- Der Schlüssel steht nur im Link (nach dem `#`), der Server sieht ihn nie. **Wer den Link sieht, kann den Inhalt
  lesen** (Chatverlauf, Mail-Archiv, Vorschau-Bots). Für alles Wichtige `--password` und das Passwort über einen
  anderen Weg (Anruf, SMS).
- Ablauf, Abrufzahl, Widerruf und die E-Mail-Bestätigung setzt **nur der Server** durch. Ein bösartiger Server könnte sie ignorieren, käme aber
  nicht an den Inhalt.
- Die Empfängerseite liefert der Server aus. Ein bösartiger Server könnte sie so ändern, dass sie den Schlüssel
  **dieses einen** Links abgreift. Misstrauische vergleichen die Seite mit `share/SHA256SUMS` des Releases.
- Optional `--email`: Der Empfänger muss vorher einen Code aus seinem Postfach eingeben. Das hält Leute ab, die nur den
  Link gefunden haben; den Link nie an dieselbe Adresse schicken. In den Apps ist es das Feld „E-Mail-Adresse des
  Empfängers“. Der Server muss dafür Mails verschicken können ([betrieb.md](betrieb.md)).
- Details: [cli.md „Freigabe-Links“](cli.md#freigabe-links-für-menschen-ohne-konto-spec08).

## 8. Anfrage-Links

Statt jemanden zu bitten, ein Passwort per Mail zu schicken, schickst du einen Anfrage-Link. Die Person füllt im
Browser aus; die Seite verschlüsselt direkt an dein Konto.

```sh
symbolon request-link create --purpose "WLAN-Passwort" --field Passwort:secret --expires 2d
symbolon request-link inbox
symbolon request-link accept 3fa2c1d4/1         # als neuer Eintrag übernehmen
symbolon request-link discard 3fa2c1d4/2
```

In der Desktop-App unter „Anfragen und Links“ (Eingang, Übernehmen, Verwerfen, neue Anfrage).

- **Wer einreicht, ist nicht bestätigt.** Jeder mit dem Link (und dem Passwort) kann etwas schicken. Wichtige Werte
  auf einem zweiten Weg gegenprüfen, etwa per Rückruf. Auch `--email` (in den Apps „E-Mail-Adresse des Absenders“)
  beweist das nicht; es hält nur Leute ab, die den Link gefunden haben.
- Die Seite verschlüsselt mit X25519, **noch nicht post-quanten-sicher**. Langfristig wichtige Secrets, die so
  ankommen, nach der Übernahme ändern.
- Werte mit Steuer- oder Richtungszeichen zeigt die App als `\uXXXX`; trotzdem Vorsicht beim Kopieren in ein Terminal.
- Details: [cli.md „Anfrage-Links“](cli.md#anfrage-links-menschen-ohne-konto-schicken-dir-ein-secret-spec18).

## 9. Gesundheitscheck

Findet geleakte, mehrfach genutzte, schwache und alte Passwörter und Seiten, die TOTP oder Passkeys anbieten. Hast du
Anmeldewege eingetragen (Abschnitt 2), weist er auch auf Konten mit nur einem Weg und auf Codes per SMS oder E-Mail hin.

```sh
symbolon health                  # Exit 3 bei Problemen
symbolon health --no-network     # ohne Leak-Prüfung
symbolon health hibp off         # Leak-Prüfung auf diesem Gerät abschalten
```

In der Desktop-App: „Sicherheitsbericht“; die Leak-Prüfung schaltest du unter Einstellungen. Wie die CLI merkt sich
die App geprüfte Präfixe verschlüsselt auf dem Gerät und fragt sie nicht bei jedem Öffnen neu ab.

- Alles läuft auf deinem Gerät. Der Symbolon-Server erfährt nichts.
- Die Leak-Prüfung schickt pro Passwort nur die ersten 5 Hex-Ziffern seines SHA-1-Hashes an Have I Been Pwned. Der
  Betreiber von HIBP sieht diese Präfixe und deine IP-Adresse, kein Passwort.
- „Schwach“ ist eine Schätzung. Passphrasen aus häufigen Wörtern werden überschätzt.
- Details: [cli.md „Gesundheit“](cli.md#gesundheit-schwache-mehrfach-genutzte-geleakte-und-alte-passwörter-spec10).

## 10. Import und Export

```sh
symbolon import keepass.kdbx --dry-run         # zeigt, was importiert würde
symbolon import bitwarden.json
symbolon account export --out alice.sym        # verschlüsselte Sicherung, zeigt den Export-Code einmal
symbolon import alice.sym                      # Sicherung wieder einlesen (fragt nach dem Export-Code)
symbolon export --format cxf --out alles.cxf   # Klartext für andere Passwortmanager
```

- **Importe:** KeePass (KDBX 3.1, 4.x), 1Password (`.1pux`), Bitwarden JSON, CSV, FIDO CXF, PuTTY-Schlüssel und der
  eigene Export. Die Datei
  liest ein isolierter Kindprozess ohne Netz, ohne Dateisystem und ohne Schlüssel. Die Zusammenfassung sagt, wie gut
  die Isolation war („Parser isolation: …“).
- **Sicherung:** `account export` ist verschlüsselt mit einem zufälligen **Export-Code** (130 Bit), der nur einmal
  angezeigt wird. Ohne den Code ist die Datei wertlos: Code getrennt von der Datei aufbewahren, z. B. beim
  Recovery-Kit. Die Sicherung enthält jeden Eintrag mit seiner Historie (bis zu 100 frühere Versionen), den Inhalt
  der Anhänge und die Einträge im Papierkorb. `symbolon import alice.sym` liest sie wieder ein, auch in ein neues
  Konto: aktuelle Versionen mit Anhängen, ohne Papierkorb und Historie. Sicherungen über 128 MiB lassen sich noch
  nicht in einem Zug importieren (OI-273), bleiben aber mit `account export --open` lesbar.
- **Klartext-Exporte** (CXF, CSV, `--plaintext`) schreibt die CLI nur nach Eintippen von `plaintext`. Danach liegt
  jedes Passwort ungeschützt auf der Platte: sofort weiterverarbeiten und sicher löschen.
- **Desktop-App:** „Importieren“ in der Seitenleiste liest dieselben Formate im selben abgeschotteten Kindprozess,
  fragt nach Passwort oder Export-Code und zeigt vor dem Schreiben die Zusammenfassung (Details:
  [desktop.md „Importieren“](desktop.md#importieren-oi-103-spec11-ie-24)). Schlüsseldateien und `--map` nur in der CLI.
- Details: [cli.md „Import und Export“](cli.md#import-und-export-für-andere-passwortmanager-spec11) und
  [„Datenexport“](cli.md#datenexport-konto-löschen-audit-spec-05-15).

## 11. Notfallzugriff

Vertrauenspersonen (andere Konten, deren Sicherheitsnummer du verglichen hast) können gemeinsam nach einer Wartezeit
dein Konto übernehmen, wenn du nicht widersprichst. Mindestens 2 müssen zusammenkommen.

```sh
symbolon emergency setup --trustee bob --trustee carol --trustee dave --threshold 2 --wait 14d
symbolon emergency status
symbolon emergency veto 3fa2c1d4               # Widerspruch: entfernt den Zugriff, erneuert die Schlüssel
symbolon emergency request alice               # Vertrauensperson
symbolon emergency approve 3fa2c1d4            # Vertrauensperson, erst nach der Wartezeit
```

- **Anfragen gegen dein Konto** zeigt die CLI bei jedem Lauf mit Sync, die Desktop- und die Android-App bei jedem
  Abgleich als Alarm unter „Meldungen“; „Widersprechen …“ geht dort direkt. Das sieht nur, wer eines davon benutzt: Eine
  gesperrte App prüft nichts, und eine Benachrichtigung aufs Handy gibt es dafür nicht. Öffne Symbolon also öfter, als
  die Wartezeit lang ist, und wähle sie danach (3 bis 90 Tage).
- Die Wartezeit zählt jedes Gerät einer Vertrauensperson selbst; der Server kann sie nicht abkürzen.
- **Grenze:** Ein bösartiger Server kann deinen Widerspruch vor Vertrauenspersonen verstecken. Deshalb fragt die CLI
  vor jeder Freigabe, ob die Vertrauensperson dich persönlich oder telefonisch erreicht hat. Als Vertrauensperson:
  ehrlich beantworten. `k` Vertrauenspersonen, die zusammenarbeiten, können immer übernehmen; wähle sie entsprechend.
- Lässt sich eine Anfrage gegen dein Konto nicht prüfen (CLI: `INVALID` oder `NOT CHECKED`) oder ist die Liste
  unvollständig, widersprich im Zweifel.
- Zeigt `emergency status` „NOT ready“, ist die Einrichtung abgebrochen: `emergency setup` auf demselben Gerät noch
  einmal ausführen.
- Als Vertrauensperson geht nur ein Konto, mit dem du verbunden bist (gemeinsamer Tresor oder gemeinsame Organisation).
- Das übernommene Gerät ist unbestätigt; deine Geräte melden es.
- In der Desktop-App geht das alles unter „Einstellungen → Notfallzugang“, in der Android-App alles außer dem Öffnen des
  anderen Kontos. Details: [cli.md „Notfallzugriff“](cli.md#notfallzugriff-k-von-n-vertrauenspersonen-spec12).

## 12. SSH-Schlüssel und SSH-Agent

SSH-Schlüssel liegen als Einträge im Tresor. Symbolons eigener Agent gibt nie den Schlüssel heraus, nur Signaturen,
und fragt standardmäßig bei jeder Nutzung.

```sh
symbolon ssh-key generate --title laptop
symbolon ssh-key load laptop                    # dieses Gerät bietet ihn an (Bestätigung pro Nutzung)
SSH_ASKPASS=/usr/bin/ssh-askpass symbolon ssh-agent --timeout 8h
symbolon ssh git-setup laptop                   # Git-Commits signieren
```

In der Desktop-App lädst du einen Schlüssel im Eintrag unter „SSH-Agent“; die App bestätigt in ihrem eigenen Dialog.

- Besser pro Host einbinden (`IdentityAgent` in `~/.ssh/config`) als global.
- **Weiterleitung (`ssh -A`)** ist pro Schlüssel aus. Lieber `ProxyJump`.
- **Grenze der CLI:** Die Askpass-Abfrage schützt nicht gegen Schadprogramme unter deinem Benutzer. Die Desktop-App
  fragt in ihrem eigenen Fenster; unter **X11** kann ein Programm desselben Benutzers aber auch dieses fernsteuern.
  Wayland trennt die Fenster.
- **Export eines privaten Schlüssels** fragt immer nach. Jede Kopie bleibt gültig, bis der Schlüssel rotiert ist;
  wer einen geteilten Schlüssel entzieht, muss ihn rotieren (`authorized_keys` anpassen).
- Details: [cli.md „SSH-Schlüssel“](cli.md#ssh-schlüssel-spec09), [desktop.md „SSH-Agent“](desktop.md#ssh-agent-ap-212).

## 13. Desktop-App

Die Desktop-App ist ein eigenes Gerät des Kontos und wird per Code gekoppelt (1.3). Entsperren geht über den
Schlüsselbund (Secret Service, eigene Sammlung „Symbolon“) oder einen Security-Key.

- **Sammlung „Symbolon“ nie automatisch entsperren lassen** und ihr kein leeres Passwort geben, sonst fällt die
  Anwesenheitsprüfung weg.
- Sperrt sich nach 5 Minuten ohne Bedienung (einstellbar 1–60), bei Bildschirmsperre, vor dem Ruhezustand und mit
  Strg+L. Dann verwirft sie Schlüssel, Einträge und die Schlüssel des SSH-Agenten.
- Ohne Server (oder wenn er eine Gabelung des Konto-Logs liefert) öffnet die App nur lesend die eigene, bereits
  geprüfte Kopie: Einträge lesen und kopieren geht, Ändern, Anhänge und Links nicht. Die Statusleiste zeigt „lokale
  Kopie“; jeder Sync versucht den Server wieder und wechselt erst zurück, wenn dessen Stand nicht älter ist als der
  geprüfte. Das gilt auch für die Android-App. Wer ein verlorenes Gerät entfernt, sollte die Geheimnisse ändern, die es
  kannte: Die Kopie auf dem Gerät lässt sich mit der Anwesenheitsprüfung des Geräts weiter lesen.
- Konto anlegen, wiederherstellen, ein Gerät bestätigen und das Konto löschen gehen auch in der App (Einrichtung,
  Einstellungen → Gerätebestätigung, Einstellungen → Konto löschen).
- „Meldungen“ zeigt Transparenz-Alarme, Änderungen am Konto durch andere Geräte, Geräte, die sich seit 7 Tagen nicht
  gemeldet haben, unbekannte Anmeldungen beim Server, Notfallanfragen und Zugriffsanfragen. Änderungen nimmst du einzeln zur Kenntnis; Warnungen verschwinden erst mit
  ihrer Ursache. Das Transparenzprotokoll mit den Zeugen steht im Sicherheitscenter.
- Website-Icons: aus, bis du sie unter „Website-Icons“ einschaltest und die Adresse des Icon-Diensts deines Betreibers
  einträgst. Dann erfährt dieser Dienst die Hostnamen aus deinen URL-Feldern und deine IP-Adresse.
- Anleitung und Sicherheitsmodell: [desktop.md](desktop.md).

## 14. Browser-Erweiterung

Die Erweiterung füllt Anmeldungen aus und speichert neue. Sie hält keinen Schlüssel und keinen Index; sie fragt die
laufende, entsperrte Desktop-App.

1. Desktop-App entsperren, im Popup „Mit der Desktop-App koppeln“.
2. Den Code aus dem Popup in der App eintippen, dann den Code aus der App im Popup.
3. Auf einer Anmeldeseite das Popup öffnen (`Alt+Umschalt+S`), „Ausfüllen“.

- Passende Einträge nur bei **gleichem Host**: keine Subdomains, `http`-Seiten bekommen keine `https`-Einträge.
- **Passkeys** schaltest du im Popup je Adresse ein („Passkeys auf dieser Seite benutzen“). Fragt die Seite dann nach einem
  Passkey, antwortest du im Fenster der Desktop-App, nie in der Seite. Ohne das bleibt alles beim Browser.
- Kein Ausfüllen in versteckte Felder und in fremde iframes; Warnung, wenn das Formular an eine andere Domain geht.
- **Grenzen:** Schadcode deines Benutzers kann das Browserprofil lesen und Anfragen stellen, solange die App entsperrt
  ist. Andere Erweiterungen mit Zugriff auf die Seite sehen, was ausgefüllt wurde. Ein Mitschreiber eines geteilten
  Tresors kann einen Eintrag für jede Domain anlegen.
- Noch nicht in den Stores (OI-131, OI-168); Browser aus Snap gehen nicht.
- Anleitung: [extension.md](extension.md).

## 15. Android-App

Koppeln (1.3), danach mit Fingerabdruck oder Geräte-PIN entsperren. Der Geräteschlüssel liegt im Android-Keystore
(StrongBox, wenn vorhanden) und verlangt bei jeder Nutzung eine Bestätigung.

- **Autofill:** in den Android-Einstellungen Symbolon als Autofill-Dienst wählen (der Menüpfad hängt vom Hersteller
  ab). Für
  Apps trägst du im Eintrag eine URL `androidapp://<paketname>` ein. Benutzer und Passwort werden erst geholt, wenn
  du einen Eintrag auswählst. Webseiten füllt die App nur in bekannten Browsern (Chrome, Firefox, Brave, Edge,
  Vivaldi, DuckDuckGo, Samsung Internet und einige Varianten), und nur, wenn der Browser mit dem erwarteten
  Zertifikat signiert ist; eine App, die sich nur als Browser ausgibt, bekommt nichts. Unterstützt die Tastatur
  Vorschläge (z. B. Gboard), stehen die Einträge auch über der Tastatur, mit demselben Text wie in der
  Liste: Ist Symbolon gesperrt, nur „Symbolon entsperren“, ohne Titel und Benutzernamen. Passen mehr Einträge, als
  die Tastatur zeigt, erscheinen alle in der Liste.
- **Passwörter über den Credential Manager:** für Apps über ihr Paket, für Webseiten nur aus denselben Browsern mit
  geprüfter Signatur. Dafür in den Android-Einstellungen Symbolon auch als Anbieter für Passwörter und Passkeys einschalten.
- **Passkeys von Webseiten:** in denselben Browsern. Bietet eine Seite einen Passkey an, erscheint Symbolon in der
  Auswahl von Android. Zum Speichern wählst du einen vorhandenen Login der Seite oder einen Tresor für einen neuen Eintrag;
  zum Anmelden das Konto. Symbolon fragt jedes Mal nach Fingerabdruck oder Geräte-PIN und nennt dabei die Seite; war die App
  gesperrt, fragt sie vorher noch einmal zum Entsperren. Zum Speichern muss der Server erreichbar sein, zum Anmelden nicht.
  Steht „Nicht gespeichert“ da, drücke „Erneut versuchen“: Es entsteht kein zweiter. Nur wenn Symbolon dazwischen gesperrt
  wurde, kann ein zweiter Passkey entstehen. Aus einem geteilten Tresor können sich alle anmelden, die den Eintrag sehen;
  lag der Passkey dort schon, prüfe, ob er zu deinem Konto gehört: Symbolon fragt dich das vor dem Anmelden auf einer
  eigenen Seite. In Apps geht es noch nicht (OI-347).
- **Speichern aus Autofill:** Meldest du dich in einer App oder auf einer Webseite mit einem Passwort an, das Symbolon
  nicht ausgefüllt hat, bietet Android „In Symbolon speichern?“ an. Symbolon fragt dann (nach dem Entsperren), ob ein
  neuer Login angelegt oder das Passwort eines Logins mit derselben Adresse und demselben Benutzernamen ersetzt
  werden soll. Die Adresse des neuen Logins ist genau das Ziel der Anfrage (`https://host` oder
  `androidapp://<paket>`), so dass er später nur dort angeboten wird.
- **Reiter** unten: „Tresor“, „Teilen“, „Sicherheit“ und „Konto“. Darin: Anfragen von Agenten, KI-Agenten (Rechte
  ändern, widerrufen), Meldungen, Sicherheitsbericht (mehrfach verwendete, schwache und alte Passwörter, Geräte und Recovery-Codes; keine Leak-Prüfung), Transparenzprotokoll, Papierkorb, Geteilte
  Links, Gerät hinzufügen (Code eintippen oder den QR-Code des neuen Geräts mit der Kamera scannen), Anmeldung bei
  Organisationen (IdP im Browser, wenn die Richtlinie einer Organisation es verlangt), Einstellungen (Sperre nach
  Leerlauf 1–60 min, Zwischenablage 10–120 s, nur für dieses Gerät). Im Eintrag: Bearbeiten, Verlauf (Versionen
  vergleichen, geheime Änderungen einzeln anzeigen, eine Version wiederherstellen), In den Papierkorb, Per Link
  teilen, Anhänge speichern, hinzufügen und entfernen.
- **Meldungen:** wie in der Desktop-App. Steht ein Alarm, zeigt jede Ansicht oben das Band „Sicherheitsalarm“.
- **Anfragen von KI-Agenten:** Wartet eine geprüfte Anfrage, öffnet die App nach dem Entsperren „Zugangsdaten für
  einen KI-Agenten freigeben?“ mit denselben Angaben wie der Desktop-Dialog, auch dem Bestätigungscode zum
  Vergleichen. „Freigeben“ geht erst nach einer Sekunde, „Zurück“ entscheidet nichts
  ([agents.md „Auf dem Handy entscheiden“](agents.md#auf-dem-handy-entscheiden-android)).
- Keine Screenshots, keine Cloud-Sicherung, Zwischenablage als sensibel markiert und nach 30 s (einstellbar) geleert.
- Beim Koppeln eines neuen Handys zeigt es seinen Code auch als QR-Code.
- Noch kein Release im Play Store (OI-90).
- Anleitung: [android.md](android.md).

## 16. Auto-Type

Tippt Benutzername, Passwort oder TOTP-Code in ein **anderes Programm** (Anmeldedialog, Terminal, Remote-Desktop),
wo die Erweiterung nicht hinkommt. Nur Desktop-App, nur Linux mit Wayland (GNOME, KDE).

1. Einstellungen → „Auto-Type in andere Programme“ einschalten.
2. Im Eintrag „In das vorige Fenster tippen“. Symbolon minimiert sich; nach 3 s wird getippt.
3. Beim ersten Mal fragt das **System** in einem eigenen Dialog, ob Symbolon die Tastatur steuern darf.

- **Symbolon sieht nicht, welches Fenster den Fokus hat.** Wer in den 3 s ein anderes Fenster anklickt, bekommt das
  Passwort. Vor dem Klick das Zielfenster bereithalten.
- Erscheint der Systemdialog, ohne dass du gerade Auto-Type gestartet hast: ablehnen.
- Unter X11 und in X11-Programmen unter XWayland können andere Programme mitlesen; unter X11 gibt es deshalb kein
  Auto-Type.
- Sequenzen enthalten nur Platzhalter (`{USERNAME}`, `{PASSWORD}`, `{TOTP}`, `{TAB}`, `{ENTER}`, `{DELAY:ms}`), keinen
  freien Text.
- Details: [desktop.md „Auto-Type“](desktop.md#auto-type-ap-43-spec25).

## 17. Secrets für Dienste, CI, Kubernetes und KI-Agenten

Kurz, mit Verweis auf die Anleitungen:

- **Dienste auf einem Server:** Maschine anlegen (`symbolon machine init|approve|accept`), dann `symbolon run`, `read`
  oder `inject` ([cli.md „Secrets für Dienste“](cli.md#secrets-für-dienste), [„Maschinen“](cli.md#maschinen-05-10)).
  Den Fingerabdruck der Maschine abtippen, nicht nur bestätigen.
- **CI-Jobs ohne langlebige Secrets:** `symbolon-broker` ([broker.md](broker.md)). Der Broker-Host hält Klartext;
  wer ihn übernimmt, kann alles ausstellen, was er kann.
- **Kubernetes:** `symbolon-eso` für den External Secrets Operator ([kubernetes.md](kubernetes.md)). Im Cluster liegen
  die Werte im Klartext.
- **KI-Agenten:** Freigabe pro Nutzung, am besten über `symbolon-proxy` ([agents.md](agents.md)). Freigaben bestätigst
  du in der Desktop-App, in der Android-App oder mit `symbolon agent approve`. Die Begründung des Agenten ist seine Behauptung; entscheide
  nach Agent, Secret und Ziel. Vergleiche den Bestätigungscode im Dialog mit der Ausgabe des Agenten: Weicht er ab,
  hat eine andere Sitzung gefragt ([agents.md „Bestätigungscode“](agents.md#bestätigungscode-welche-sitzung-fragt)).
  Braucht ein Agent einen zweiten Faktor, gibt ein Secret mit `#totp` ihm nur den aktuellen Einmalcode; der
  TOTP-Schlüssel bleibt auf deinem Gerät ([agents.md „TOTP-Codes“](agents.md#totp-codes)).

## Sicherheitsmeldungen: Forks und Transparenz-Alarme

### Rollback, fehlende Einträge, Fork

Zeigt der Server einen älteren Stand, lässt er Einträge weg oder zeigt er ein Log, das von deinem abweicht, stoppt
die CLI mit `SECURITY: …`; die Apps zeigen einen Alarm unter „Meldungen“. Schreiben ist dann gesperrt. Was du tust (in den
Apps über „Vergleichen …“ in der Meldung):

1. **Nichts überstürzen.** Lesen geht weiter.
2. Beim Betreiber nachfragen, ob der Server aus einem Backup zurückgespielt wurde. Das sieht für Clients genauso aus
   wie ein Angriff.
3. Beim **Konto-Log:** `symbolon fork` zeigt beide Einträge mit den Geräten oder Codes, die sie signiert haben. Kennst
   du einen Unterzeichner nicht, ist ein Recovery-Code oder ein Gerät in fremder Hand: von einem vertrauten Gerät aus
   entfernen. `symbolon fork accept` nur, wenn du die Seite des Servers verstehst. Auflösen kannst du den Fork mit
   einem Recovery-Code: `symbolon fork resolve` auf dem gestoppten Gerät, oder auf einem Gerät mit dem Stand des
   Servers mit `symbolon fork resolve --abandoned DATEI` (die Datei schreibt das gestoppte Gerät mit
   `symbolon fork export --out DATEI`). Das gestoppte Gerät arbeitet danach sofort weiter; bricht `fork resolve`
   ab, nachdem die Auflösung beim Server ist, schließt der nächste Befehl sie ab. Details:
   [cli.md](cli.md#fork-des-konto-logs-03-fr-4-fr-5).
4. Beim **Tresor- oder Org-Log:** `symbolon vault fork <tresor>` zeigt die Köpfe beider Zweige, jeden Eintrag, der
   nur auf deinem Zweig steht, und was dein Zweig eingeschränkt hat (Rechte, Break-Glass, Schwelle, Richtlinie,
   Gruppen). Mit den anderen Mitgliedern auf einem anderen Weg vergleichen, dann auflösen wie in
   [cli.md](cli.md#fork-eines-tresor--oder-org-logs-03-fr-6fr-10-05-51). Die Auflösung übernimmt jede dieser
   Einschränkungen. Eine Auflösung ohne sie nimmt dein Gerät nicht an: ein beendetes Break-Glass bleibt beendet.

### „Beschädigte Änderungen“ in einem Tresor

Fragt Symbolon, ob es beschädigte Änderungen eines Tresors bestätigen soll, sag zuerst **Nein** und frag ein anderes Mitglied, ob
der Tresor dort noch geht.

- **Dort geht er:** Der Server zeigt den Schaden nur dir. Nicht bestätigen, denn sonst bleibt der Tresor bei allen anderen stehen.
  Mit dem Betreiber klären.
- **Dort geht er auch nicht:** Den Betreiber nach einem heilen Backup fragen. Gibt es keins, legt ihr einen neuen Tresor an. Hast
  du jemanden entfernt, kannst du danach bestätigen, damit der alte Tresor einen neuen Schlüssel bekommt
  (`symbolon vault rekey <tresor>` oder in der App „Meldungen“, „Schlüssel erneuern“). Das ist endgültig.

Details: [cli.md](cli.md), „Beschädigte Änderungen“, und [desktop.md](desktop.md).

### Nach einem Backup-Restore des Servers: `symbolon reupload`

Hat der Betreiber den Server aus einem älteren Backup zurückgespielt **und dir das mitgeteilt** (mit dem Zeitpunkt
des Backups), meldet dein Gerät einen Rollback, weil es neuere Einträge kennt als der Server. Diese Einträge hält dein
Gerät noch (eine geprüfte Kopie des eigenen Konto-Logs und die letzten Einträge jedes Tresor- und Org-Logs) und kann
sie wieder hochladen: in den Apps mit „Fehlendes hochladen …“ in der Meldung, in der CLI mit

```sh
symbolon reupload
```

Pro Log steht dann da, was passiert ist: `… entries uploaded again from entry N`, `complete on the server` (nichts
zu tun) oder `not re-uploaded at entry N: …` mit dem Grund. Danach synchronisiert der Befehl wie jeder andere und
prüft dabei alles neu; erst wenn das klappt, ist der Rollback erledigt.

- **Ohne Ankündigung des Betreibers nicht ausführen.** Ein Rollback kann auch ein Angriff sein. Der Befehl schadet
  zwar nicht (er lädt nur hoch, was der Server schon einmal hatte, und dein Gerät prüft danach alles wie sonst), aber
  die Meldung ist dann ein Fall für den Betreiber.
- Meldet der Befehl bei einem Log `fork`, hat der Server dort inzwischen etwas anderes: nichts wird hochgeladen, weiter
  wie bei einem Fork oben. `this device no longer holds the entries …` heißt: dein Gerät hat nicht genug davon; ein
  anderes Gerät (beim Tresor- oder Org-Log eines mit Admin-Rechten) kann es versuchen.
- **Was nicht zurückkommt:** Einträge in Tresoren (neue oder geänderte Passwörter), Anhänge und Schlüssel-Umschläge
  aus der Zeit nach dem Backup hält kein Gerät vollständig. Ein Tresor, in dem dein Gerät nach dem Backup etwas
  geschrieben hat, bleibt deshalb auf diesem Gerät beim Rollback stehen; dann die betroffenen Einträge aus einem
  Export oder aus dem Gedächtnis neu anlegen und den Betreiber fragen. Wurde nach dem Backup eine Schlüsselrotation
  geschrieben (Gerät entfernt, Recovery-Codes erneuert), können andere Geräte sie nicht übernehmen; das betroffene
  Gerät neu koppeln. Ein nach dem Backup gekoppeltes Gerät meldet sich erst wieder an, wenn ein älteres Gerät
  `symbolon reupload` ausgeführt hat; ein danach registrierter Passkey muss neu registriert werden.
- Der Transparenz-Alarm `rollback` (unten) kommt bei einem Restore zusätzlich; ihn bestätigst du nach der Auskunft des
  Betreibers mit `symbolon transparency accept`.
- Gerät entfernt nach dem Backup? `symbolon reupload` lädt die Entfernung wieder hoch und meldet das Gerät danach
  auch beim Server ab.

### Transparenz-Alarm

Der Server führt ein öffentliches Protokoll (Merkle-Baum) aller Konto-Log-Einträge. Jedes Gerät gleicht es ab. Ein
Widerspruch ist ein **Alarm** (`TRANSPARENCY ALARM`). Bis du ihn bestätigst, gibt dein Gerät **keine Schlüssel an
andere Konten** weiter (Teilen, Rotieren, Notfallzugriff); Lesen geht weiter.

```sh
symbolon transparency status     # Art des Alarms, Baumgröße, Zeugen
symbolon transparency verify     # steht dein eigenes Konto-Log genau so im Baum?
symbolon transparency accept     # erst nach Prüfung
```

| Art | Bedeutet | Was du tust |
|---|---|---|
| `rollback` | Der Baum ist kleiner als vorher | Betreiber fragen, ob ein Backup zurückgespielt wurde. Wenn ja und er es angekündigt hat: `accept`. Wenn nein: als Angriff behandeln |
| `split`, `conflict` | Zwei verschiedene Einträge an derselben Stelle eines Konto-Logs, oder ein Baum, der nicht zu einem früheren passt | Betrifft es dein Konto: `symbolon devices` prüfen, unbekannte Autoritäten entfernen. Betrifft es einen Kontakt: Sicherheitsnummer mit ihm auf einem zweiten Weg vergleichen, bevor du wieder mit ihm teilst |
| `unlogged`, `mismatch` | Der Server zeigt einen Eintrag, der nicht (oder anders) im Baum steht | wie `conflict`; dem Betreiber melden |

Ein Alarm ist ein Hinweis auf einen Angriff oder auf einen Fehler beim Betrieb. Bestätige ihn erst, wenn du weißt,
welches von beiden. Transparenz-Zeugen (vom Betreiber unabhängige Programme, die den Baum gegenzeichnen) machen die
Prüfung stärker: `symbolon transparency witness add <Name> <Prüfschlüssel>…` mit den Schlüsseln, die dir der Betreiber
oder der Zeuge selbst über einen zweiten Weg gibt, dann `witness require <Anzahl>`. Meldet dein Gerät eine **andere
Generation** des Protokolls, frag den Betreiber auf einem zweiten Weg; erst wenn er sie angekündigt hat:
`symbolon transparency generation <n>` (in den Apps im „Transparenzprotokoll“). In der Desktop-App: „Meldungen“ → „Prüfen und bestätigen …“ (zeigt den Befund
und verlangt ein Häkchen) und Sicherheitscenter → „Transparenzprotokoll“ (Status, „Zeugen festlegen“). In der
Android-App dasselbe über „Sicherheit“ → „Meldungen“ (oder „Öffnen“ im Alarm-Band) und „Sicherheit“ →
„Transparenzprotokoll“.

## Benachrichtigungen

Nur die Android-App. Eingeschaltet bekommt das Handy einen Ping, wenn es auf dem Server etwas Neues gibt;
der Ping löst nur einen normalen, geprüften Abgleich aus. Zustellung über UnifiedPush (z. B. die App ntfy), ohne
Google-Dienste. Der Betreiber muss einen Push-Dienst erlauben.

- Der Push-Dienst lernt, **wann** auf deinem Konto etwas passiert, nicht was.
- Ein Server, der Pings unterdrückt, verzögert nur; beim Öffnen der App wird immer abgeglichen.
- Fragt ein KI-Agent, nennt die Meldung Agent, Secret, Ziel und seine Begründung. Lesen können das nur deine Geräte.
  Bei allem anderen sagt eine gesperrte App nur „Es gibt Neues“.
- CLI und Desktop-App synchronisieren bei jeder Benutzung und brauchen keine Pings.
- Details: [android.md „Benachrichtigungen“](android.md#benachrichtigungen-ap-38-spec17).

## Updates

```sh
symbolon version
symbolon update check            # prüft nur
symbolon update apply            # fragt [y/N]
```

**„update needed“:** Legt ein neuerer Client Daten in einem Format an, das deiner Version fehlt (zum Beispiel eine
befristete Freigabe für einen Client vor 1.0), hält deiner bei diesem Eintrag an und meldet `update needed`, statt
ihn zu raten. Nichts danach wird benutzt; nach dem Update läuft es weiter. Meldet das die neueste Version, legt der
Server oder ein Mitglied Daten vor, die kein Client kennt: Das ist dann eine Integritätswarnung.

Die Desktop-App prüft höchstens einmal am Tag und fragt in einem Dialog. Installiert wird nur, was die
Offline-Schlüssel des Projekts freigegeben haben, nur eine neuere Version und nur nach deinem Ja. Ein Mirror kann
dir keine alte oder fremde Version unterschieben. Die Browser-Erweiterung kommt später aus den Stores, die
Android-App aus einem App-Store.

Builds mit Version `dev` werden nie aktualisiert. Details: [cli.md „Updates“](cli.md#updates-spec16), [release.md](release.md).

## Konto löschen

```sh
symbolon account export --out alice.sym   # vorher sichern
symbolon account delete                   # fragt nach dem Handle
```

In den Apps: „Konto löschen …“; der Knopf wird erst aktiv, wenn du den Kontonamen eintippst. Exportiere vorher.

Löschen kann nur ein Gerät, das seit mindestens 7 Tagen zum Konto gehört, oder das erste Gerät des Kontos. So kann
niemand mit einer gestohlenen Sitzung schnell ein eigenes Gerät anmelden und alles löschen. Ein jüngeres Gerät nennt
dir den Zeitpunkt, ab dem es geht.

Die Löschung ist sofort und endgültig. Solange du einziger Admin eines geteilten Tresors oder einziger Owner einer
Organisation mit weiteren Mitgliedern bist, lehnt der Server ab: erst übergeben. In geteilten Tresoren bleibt, was du
geschrieben hast, damit die anderen ihre Daten weiter prüfen können. Ein bösartiger Server könnte trotzdem alles
aufbewahren (nur verschlüsselt). Details: [cli.md „Datenexport, Konto löschen, Audit“](cli.md#datenexport-konto-löschen-audit-spec-05-15).

## Grenzen auf einen Blick

- Kein externes Audit. Keine echten Geheimnisse, bis AP 5.1 erledigt ist.
- Ein kompromittiertes, entsperrtes Gerät ist nicht geschützt.
- Ein gestohlener Recovery-Code ist so gut wie dein Konto. Ein verlorenes Blatt ersetzt `symbolon recovery-codes new`
  (alte Codes werden ungültig); bis dahin gilt jeder Code darauf.
- Entziehen schützt nur künftige Daten. Was jemand gelesen hat, behält er.
- Der Server sieht Metadaten: wer, wann, wie oft, wie groß ([bedrohungsmodell.md](bedrohungsmodell.md#was-der-server-sieht-metadaten)).
- Nur Linux und Android; die CLI speichert ihren Geräteschlüssel ohne `--key-store secret-service` oder `tpm2` in
  einer Datei.
- Die Uhr des Geräts muss stimmen (Zeitsynchronisation an): Der Server nimmt Anfragen nur an, wenn deine Uhr höchstens
  60 s nach oder 30 s vor seiner geht. Sonst meldet Symbolon „this device's clock and the server's differ …“ mit
  der Abweichung, die der Server angibt. Diese Angabe ist ungeprüft: die Uhr per NTP stellen, nie nach dem Server;
  stimmt deine Uhr, geht die des Servers falsch, dann dem Betreiber Bescheid geben.
