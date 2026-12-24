# Releases und Updates

Stand: AP 2.10. Normativ ist [spec/16-updates.md](../spec/16-updates.md) (Regeln UP-0…UP-18); dieses Dokument
beschreibt die Abläufe für den Owner. Der Server-Teil des Releases (Image, Betreiber-Prüfung) steht in
[betrieb.md](betrieb.md) „Release“; Entscheidungen in [entscheidungen.md](entscheidungen.md) (2026-11-24, AP 2.10).

## Überblick: wer was signiert

| Rolle | Schlüssel | Schwellwert | Wo | Signiert | Gültig |
|---|---|---|---|---|---|
| root | 3 FIDO2-Credentials `ssh:symbolon-tuf-root`, je ein YubiKey (A, B, C) | 2 | offline beim Owner | alle Schlüssel und Schwellwerte | 1 Jahr |
| targets | FIDO2-Credentials `ssh:symbolon-tuf-targets` auf YubiKey A und B | 1 | offline beim Owner | Länge und SHA-256 jeder Release-Datei | 90 Tage |
| snapshot, timestamp | ein Ed25519-Datei-Schlüssel („Online-Schlüssel“) | 1 | Secret `TUF_ONLINE_KEY` im Environment `tuf-online` | Version und Hash von targets bzw. snapshot | 7 Tage bzw. 1 Tag |
| release | die Schlüssel aus `release/allowed_signers` (`ssh:symbolon-release`, YubiKey A und B) | 1 | offline beim Owner | `SHA256SUMS` jedes Releases (wie bisher) | – |
| cosign | keyless (GitHub OIDC) | – | CI | `SHA256SUMS`, Image | – |
| Pakete (optional) | ein OpenPGP-Schlüssel ohne Passphrase | 1 | Secret `PACKAGE_SIGNING_KEY` im Environment `release-packages` | native Signatur der deb- und rpm-Pakete | bis zum Tausch |

Ein Client installiert ein Binary nur, wenn (1) die TUF-Kette root → timestamp → snapshot → targets gültig,
aktuell und nicht zurückgedreht ist, (2) das Binary genau Länge und SHA-256 seines Targets hat, (3)
`SHA256SUMS.sig` mit einem release-Schlüssel des Roots über `SHA256SUMS` verifiziert und `SHA256SUMS` dasselbe
SHA-256 nennt, (4) die Version neuer als die laufende ist und (5) der Nutzer zugestimmt hat. **Die CI allein kann
keine Version ausliefern:** Sie hält nur den Online-Schlüssel und kann damit nur neu signieren, was targets schon
freigegeben hat.

Der Schlüssel der nativen Paketsignatur liegt online wie der von snapshot und timestamp: Er macht `rpm -K` und
eine spätere Paketquelle möglich, entscheidet aber nichts. Was ein Release enthält, legt die Offline-Signatur über
`SHA256SUMS` fest, und die deckt die Pakete mit ab.

Was die Clients nicht prüfen: cosign und die SLSA-Provenance (dafür bräuchte der Client den Sigstore-Stack, OI-165).
Die Reproduzierbarkeit prüft der Owner vor seiner Signatur (`scripts/release-verify.sh`); Betreiber prüfen
zusätzlich nach `betrieb.md` „Release prüfen“.

## Einmalige Einrichtung (Owner)

### 1. Schlüssel-Zeremonie (offline, etwa 30 Minuten)

Drei YubiKeys (A, B, C; Firmware ≥ 5.2.3 für ed25519-sk, PIN gesetzt). A und B tragen schon den Release-Schlüssel
(`betrieb.md` „Einmalige Einrichtung“). Auf einem vertrauenswürdigen Rechner:

```sh
scripts/tuf/new-key.sh root yubikey-a       # YubiKey A einstecken, PIN, Berührung
scripts/tuf/new-key.sh root yubikey-b
scripts/tuf/new-key.sh root yubikey-c
scripts/tuf/new-key.sh targets yubikey-a
scripts/tuf/new-key.sh targets yubikey-b
ssh-keygen -t ed25519 -N '' -C tuf-online@symbolon.space -f ~/tuf-online   # Online-Schlüssel (Datei)
```

Jede Fingerabdruck-Zeile (`ssh-keygen -l`) auf Papier zum jeweiligen Key legen. YubiKey C kommt danach an einen
anderen Ort (Bankschließfach, Vertrauensperson); A und B bleiben beim Owner. Der Online-Schlüssel wird gleich in
GitHub hinterlegt und danach lokal gelöscht.

### 2. Root anlegen und signieren

```sh
mkdir -p release/tuf
go run ./cmd/symbolon-tuf root -dir release/tuf -expires 365d \
  -root ~/.ssh/id_ed25519_sk_symbolon_tuf_root_yubikey-a.pub \
  -root ~/.ssh/id_ed25519_sk_symbolon_tuf_root_yubikey-b.pub \
  -root ~/.ssh/id_ed25519_sk_symbolon_tuf_root_yubikey-c.pub -root-threshold 2 \
  -targets ~/.ssh/id_ed25519_sk_symbolon_tuf_targets_yubikey-a.pub \
  -targets ~/.ssh/id_ed25519_sk_symbolon_tuf_targets_yubikey-b.pub -targets-threshold 1 \
  -online ~/tuf-online.pub -release-signers release/allowed_signers
go run ./cmd/symbolon-tuf sign -dir release/tuf -key ~/.ssh/id_ed25519_sk_symbolon_tuf_root_yubikey-a release/tuf/1.root.json
go run ./cmd/symbolon-tuf sign -dir release/tuf -key ~/.ssh/id_ed25519_sk_symbolon_tuf_root_yubikey-b release/tuf/1.root.json
go run ./cmd/symbolon-tuf renew -dir release/tuf -expires 90d       # 1.targets.json, noch leer
go run ./cmd/symbolon-tuf sign -dir release/tuf -key ~/.ssh/id_ed25519_sk_symbolon_tuf_targets_yubikey-a release/tuf/1.targets.json
```

Direkt nach der zweiten Root-Signatur, also vor `renew`, den Root als eingebauten Root übernehmen; `symbolon-tuf`
baut nur auf Metadaten auf, die vom eingebauten Root aus gültig signiert sind (UP-17):

```sh
cp release/tuf/1.root.json internal/update/trust/root.json           # der Root, den jedes Binary mitbringt
```

Vor jeder Signatur zeigt `symbolon-tuf sign`, was sich gegenüber der Vorversion ändert (Schlüssel, Schwellwerte,
Releases, Dateien, Ablauf). Lesen, bevor der YubiKey berührt wird. Eine unsignierte Version, die von einem
abgebrochenen Versuch liegen geblieben ist, erst signieren oder löschen; darauf baut das Werkzeug nicht auf.

`symbolon-tuf` liest nur öffentliche Schlüssel; signiert wird mit `ssh-keygen -Y sign` (Namensraum
`symbolon-tuf`), der im Terminal nach PIN und Berührung fragt. Bietet ein Agent die Schlüssel aus `~/.ssh` an
(etwa der des GNOME-Schlüsselbunds, `SSH_AUTH_SOCK=/run/user/…/gcr/ssh`), lehnt er Schlüssel mit PIN-Pflicht ab
(„agent refused operation“): Signier-Befehle dann mit `SSH_AUTH_SOCK=` davor aufrufen. Ohne Netz am Signier-Rechner: `symbolon-tuf payload FILE > p`,
`ssh-keygen -Y sign -f KEY -n symbolon-tuf p` auf dem anderen Rechner, `symbolon-tuf add-signature -dir release/tuf
FILE p.sig`. Ein Schlüssel, der nicht zur Rolle gehört, wird abgelehnt.

Alles per Pull Request (signierte Commits, Review); `release/` (mit `release/tuf/`) und `internal/update/`
(mit `trust/`) stehen in `.github/CODEOWNERS`.

### 3. GitHub

```sh
scripts/github-environments.sh --dry-run      # zeigt die API-Aufrufe
scripts/github-environments.sh                # legt release, tuf-online, release-apple/-windows/-android/-extensions an
gh secret set TUF_ONLINE_KEY --env tuf-online < ~/tuf-online && shred -u ~/tuf-online
```

Optional die native Signatur der deb- und rpm-Pakete (Abschnitt „Pakete“); ohne sie bleiben die Pakete unsigniert
und der Job meldet das:

```sh
export GNUPGHOME="$(mktemp -d)"
gpg --batch --passphrase '' --quick-gen-key 'Symbolon Packages <release@symbolon.space>' rsa4096 sign 3y
gpg --armor --export release@symbolon.space > release/packages.asc       # per Pull Request einchecken
gpg --batch --pinentry-mode loopback --passphrase '' --armor --export-secret-keys release@symbolon.space |
  gh secret set PACKAGE_SIGNING_KEY --env release-packages
rm -rf "$GNUPGHOME"
```

RSA statt Ed25519, weil das rpm von RHEL 8 keine EdDSA-Signaturen prüft. Erst `release/packages.asc` mergen, dann
das Secret setzen: Mit Secret und ohne öffentlichen Schlüssel im Repository bricht der Job ab, und jede
deb-Signatur muss gegen diese Datei verifizieren. Eine Passphrase gibt es nicht; sie läge im selben Secret-Speicher
und schützte nichts.

Von Hand in den Einstellungen des Repos:

- **Pages:** Source „GitHub Actions“; Custom domain `updates.symbolon.space` (DNS: `CNAME updates →
  waynenani.github.io`, DNSSEC und CAA wie bei `symbolon.space`, OI-164); „Enforce HTTPS“.
- **Environments → github-pages** (legt Pages selbst an): Deployment branches nur `main`.
- **Environments → release, release-*:** prüfen, dass der Owner Required Reviewer ist und nur Tags `v*.*.*`
  deployen dürfen (das Skript setzt beides; „Prevent self-review“ bleibt aus, solange es nur einen Maintainer gibt).
- **Rulesets:** `scripts/github-ruleset.sh` (Release-Tags nur durch Admins und unveränderlich, `main` nur per Pull
  Request mit Freigabe eines Code Owners, `ci.md`); „Immutable releases“ an (wie bisher).
- Danach `tuf` einmal von Hand starten (Actions → tuf → Run workflow). Der Workflow prüft die Seite selbst wie ein
  Client; von außen genügt `curl -s https://updates.symbolon.space/metadata/timestamp.json`.

## Einen Release schneiden

**Ein Befehl** (vom Repository aus, auf `main` oder einem beliebigen Branch; der Arbeitsbaum bleibt unberührt):

```
go run ./cmd/symbolon-release vX.Y.Z
```

Er führt die Schritte 1 bis 5 unten nacheinander aus und wartet dazwischen auf GitHub. Zuerst zeigt er, was
veröffentlicht werden soll (nächster Punkt), und wartet auf die Freigabe. Der Owner berührt den
YubiKey zweimal (PIN und Berührung): für die Offline-Signatur von `SHA256SUMS` und für die TUF-Targets. Jeder Schritt
sieht zuerst nach, was auf GitHub schon erledigt ist, und tut nur das Fehlende. Nach einem Abbruch (Fehler, Ctrl-C,
abgelehnte Rückfrage) setzt derselbe Befehl an der richtigen Stelle fort. Scheitert ein Lauf von `ci` oder `release`,
fragt er, ob die fehlgeschlagenen Jobs neu starten sollen.

- **Freigabe des Inhalts (UP-18):** Vor dem Tag, bei einem schon vorhandenen Tag vor der ersten Signatur, zeigt der
  Befehl alle Commits und den Diffstat seit dem letzten offline signierten Release. Mit `!` markiert sind Commits, die
  nicht vom Owner stammen, und geänderte Dateien, die bestimmen, was gebaut, geprüft, signiert oder auf diesem Rechner
  ausgeführt wird (Workflows, Skripte, Release-Werkzeug, Abhängigkeiten, Containerfiles). Weiter geht es erst, wenn der
  Owner den Tag im Terminal eintippt; ohne Terminal bricht der Befehl ab. **Das ist die einzige Stelle, an der ein
  untergeschobener Commit auffällt:** Der Nachbau belegt nur, dass das Binary zum Quelltext passt, nicht, dass der
  Quelltext gut ist. Der Autor eines Commits ist nur eine Angabe, die jeder frei setzen kann. Darum auf Commits
  achten, die man nicht kennt, auch unter dem eigenen Namen, und im Zweifel den angezeigten `git diff` lesen. Die
  Freigabe gilt für genau diesen Stand; nach einem Abbruch fragt der Befehl dafür nicht noch einmal.
- **Voraussetzungen:** `gh` angemeldet (der Befehl pusht über HTTPS mit diesem Login, nie über SSH, damit der
  YubiKey nicht ein drittes Mal gefragt wird), `cosign`, podman (`-podman "distrobox-host-exec podman"` oder
  `PODMAN`), dazu die Werkzeuge von `scripts/release-verify.sh`. Node und nfpm braucht der Rechner nicht: Sie laufen nur
  in frischen Containern ohne eingehängte Verzeichnisse, weil hier auch signiert wird. Die Schlüssel sind die Handles von YubiKey A
  (`~/.ssh/id_ed25519_sk_symbolon_{release,tuf_targets}_yubikey-a`), andere mit `-release-key` und `-targets-key`.
- **Was er mit dem Login des Owners auf GitHub tut:** einen vollen `ci`-Lauf starten, falls keiner da ist, den Tag
  pushen, die signierte `SHA256SUMS.sig` hochladen, den Job `publish` freigeben (erst nach der Offline-Signatur, die
  der Job selbst noch einmal prüft), den Branch `tuf-vX.Y.Z` pushen, den Pull Request öffnen und nach grünen
  Pflicht-Checks mergen (Squash, mit der Review-Umgehung des Owners) und den Branch löschen. Er merged nur den
  selbst gepushten Commit, der genau die signierte Datei hinzufügt. Pull Requests aus Forks mit demselben Branch-Namen
  meldet und ignoriert er; einen aus dem eigenen Repository von einem anderen Konto lässt er stehen und bricht ab.
  Ist `main` inzwischen weiter, lehnt GitHub den Merge ab: den Befehl noch einmal starten, die signierten Targets
  gelten weiter, solange sie noch passen.
- **Zum Schluss** prüft er die veröffentlichten Metadaten wie ein Client (mit der eingebauten Root) und räumt
  `out/release/vX.Y.Z` (Worktrees, nachgebaute Assets, Log) auf.

Die Prüfungen sind dieselben wie von Hand: Der Befehl ersetzt keine davon, er verkettet sie nur. Die Schritte im
Einzelnen, so wie er sie ausführt:

1. Tag `vX.Y.Z` auf dem Kopf des Default-Branches, nachdem `ci` grün ist und alle Jobs einmal voll gelaufen sind
   (`ci` von Hand starten: Actions → ci → Run workflow, oder den nächsten grünen `nightly`-Lauf abwarten). `release.yml` baut (mit
   `SYMBOLON_VERSION=X.Y.Z` und `SYMBOLON_COMMIT` = Commit des Tags; CLI, `symbolon-nm`, `symbolon-server`,
   `symbolon-admin` und die Desktop-App bekommen beides eingebaut, das Image dieselben Werte als Build-Argumente)
   Binaries, die Desktop-App `symbolon-desktop_linux_amd64`, die Flatpak-Bundles `symbolon-desktop.flatpak` und
   `symbolon-hid.flatpak` (Geräte-Vermittler, spec/27), die
   deb- und rpm-Pakete und die Pakete der Browser-Erweiterung, prüft die Reproduzierbarkeit (Desktop-App und
   Flatpak auf zwei Runnern gebaut und byte-genau verglichen, Pakete zweimal gepackt), erstellt SBOMs,
   cosign-Signaturen, Provenance und den Entwurf. Alles, was in `SHA256SUMS` steht, kommt mit Schritt 4 auch in die
   TUF-Targets.
2. Offline: `scripts/release-verify.sh vX.Y.Z` auf einem sauberen Checkout des Tags (baut mit derselben Version und
   demselben Commit nach und vergleicht byte-genau; Desktop-App und Flatpak mit podman, bei einer distrobox
   `PODMAN="distrobox-host-exec podman"`; etwa 30 Minuten und einige GB für die Images; außerdem jq und GNU tar).
   Erweiterung und deb-/rpm-Pakete baut es mit `scripts/rebuild.sh --parts` in frischen Containern, die nur Kopien
   bekommen: kein Zugriff auf Home, `~/.ssh`, Arbeitsbaum oder das GitHub-Token.
   Das Skript prüft auch, dass `SHA256SUMS` genau die erwarteten Assets nennt, und den Inhalt des Server-Images
   (`scripts/image-verify.sh`, `betrieb.md` „Release“). Dann `SHA256SUMS` mit dem Release-Schlüssel signieren und
   hochladen (die Befehle gibt das Skript aus).
3. Den Job `publish` freigeben (Environment `release`).
4. **Update-Metadaten:** `scripts/tuf/add-release.sh vX.Y.Z ~/.ssh/id_ed25519_sk_symbolon_tuf_targets_yubikey-a`
   schreibt `release/tuf/<n>.targets.json` mit allen Assets (gegen `SHA256SUMS` und dessen Signatur geprüft) und
   signiert sie. Als Pull Request einreichen; nach dem Merge veröffentlicht `tuf` die Metadaten.
5. Prüfen: `symbolon update check` auf einem Rechner mit der Vorversion zeigt die neue Version.
6. **Den Stand einfrieren** für die Versionstests (nächster Abschnitt): `scripts/versions.sh freeze vX.Y.Z`, als Pull
   Request einreichen. Vor dem Tag muss der Job `versions` des letzten `nightly`-Laufs grün sein (oder lokal
   `make test-matrix`): Danach läuft der neue Server eine Weile mit alten Clients.

Vorabversionen (`vX.Y.Z-rc1`) kommen nicht in die TUF-Metadaten (UP-10 kennt nur `MAJOR.MINOR.PATCH`).

### Hinweise für die nächste Version

Das muss in die Release-Notizen der ersten Version, die Einträge mit Kopf schreibt (spec/03 §5.1, Migration 00041). Nach dem
Release den Abschnitt leeren. Ausführlich: [betrieb.md](betrieb.md), „Upgrade“, Migration 00041.

1. **Erst der Server.** Mit einem älteren Server verweigern die neuen Clients Entzug, Herabstufung auf Lesen, Rotation, `vault
   release` und das Auflösen eines Tresor-Forks, und meist auch das Entfernen eines Geräts. Kaputt geht dabei nichts.
2. **Dann alle Geräte und Maschinen aller Mitglieder**, bevor jemand mit einem neuen Client entzieht, rotiert oder ein Gerät
   entfernt. Ab dem ersten solchen Eintrag melden ältere Clients für diesen Tresor „update needed“; eine ältere Maschine bekommt
   daraus keine Geheimnisse mehr. Welche Version die anderen haben, zeigt kein Client an.
3. **Kein Zurück:** Ältere Clients lesen einen Tresor mit einem solchen Eintrag nicht mehr. Ein Backup des Servers von vor dem
   Update hilft nur, solange es noch keinen gibt: Geräte, die ihn kennen, halten sonst an.
4. Nach einem **Restore** nichts bestätigen, bevor klar ist, ob ein besseres Backup da ist.
5. **Transparenz-Log (Migration 00042):** Server und alle Geräte zusammen aktualisieren. Zeugen neu einrichten; die Geräte
   verlangen erst wieder Zeugen, wenn die Nutzer sie neu eintragen. Eine Server-Adresse mit Umlauten als `xn--…` eingeben.

Die Clients werden über TUF unabhängig vom Server angeboten: Die Betreiber brauchen den Hinweis, **bevor** die Clients die neue Version
sehen. Außerdem gehört hinein, was unten zu 0.1.x steht (vorher exportieren), und OI-322 (TPM-Geräte neu koppeln).

## Versionstests

`server/internal/e2e/versions` prüft Symbolon über seine eigenen Versionen hinweg, mit den Programmen als eigenen
Prozessen: CLI, Kern der App, Server und `symbolon-admin`.

- **Eingefrorene Stände** (`make test-versions`, in jedem Pull Request): Für jeden Stand liegen Datenverzeichnisse und
  Datenbank im Repository, geschrieben von den Programmen dieses Standes. Alle Migrationen laufen durch, die heutigen
  Clients öffnen die Verzeichnisse, lesen alles, schreiben und öffnen sie wieder. Bricht das erste Öffnen ab oder ist
  die Platte voll, öffnet das Verzeichnis danach trotzdem. Dateien des TPM-Speichers liegen mit dem Zustand ihres
  Software-TPMs in `internal/keystore/tpmstore/testdata`.
- **Alt gegen neu** (`make test-matrix`, jede Nacht): baut die alten Programme aus ihrem Tag und lässt sie in beiden
  Richtungen gegen die heutigen laufen: Server zuerst aktualisiert, Clients zuerst aktualisiert, gemischte Geräte an
  einem Konto, zurück zur alten Version. Dazu das Abbrechen des ersten Öffnens an jeder Stelle. Wo ein neuer Client ein Format
  geschrieben hat, das der alte nicht liest (Entzug mit Kopf, spec/03 §5.1), muss der alte „update needed“ sagen, nichts
  ändern und nach dem Update weiterlaufen.
  Ein Stand mit `apart` in `states_test.go` (vor den C2SP-Checkpoints, spec/20) teilt das Transparenz-Log nicht mit dem heutigen:
  Geprüft wird dann der gemeinsame Umstieg, dass alte Geräte bis dahin weiter lesen und schreiben, und dass sie ein
  Verzeichnis ablehnen und nicht ändern, das ein neuer Client benutzt hat.

Ein Stand, dessen Format nicht mehr gelesen wird (0.1.x, spec/28 CM-5), steht in `states_test.go` mit `refused`: Dann
prüfen die Tests, dass jedes Programm das sagt und nichts verändert; auch `symbolon-admin migrate` bricht vor jeder
Änderung ab und läuft nur mit `--abandon-0.1` weiter ([betrieb.md](betrieb.md), „Upgrade“). Ändert sich das Format vor 1.0
noch einmal, braucht `migrate` dieselbe Prüfung für den dann alten Stand. In die Release-Notizen der ersten Version nach
0.1.x gehört, dass Konten vorher mit 0.1.x exportiert werden müssen. Einen Stand hinzufügen oder ersetzen:
`server/internal/e2e/versions/testdata/README.md`. Beide Aufrufe brauchen `SYMBOLON_TEST_DATABASE_URL` (Superuser-URL
eines Wegwerf-Clusters).

## Regelmäßig

| Wann | Was | Befehl |
|---|---|---|
| alle 6 Stunden, automatisch | timestamp und snapshot neu signieren | Workflow `tuf` (cron `17 */6 * * *`) |
| spätestens alle 30 Tage | targets erneuern (auch ohne Release) | `symbolon-tuf renew -dir release/tuf -expires 90d`, `sign` mit targets-Key, PR |
| spätestens alle 11 Monate | neuen Root (gleiche Schlüssel) | `symbolon-tuf root …` wie oben, mit 2 Root-Keys signieren, PR |

Läuft etwas ab, melden alle Clients „metadata expired“ und installieren nichts (fail closed, UP-8). Ein
Kalendereintrag mit den Daten aus `symbolon update check` („valid until“) genügt.

- **Timestamp:** gilt 1 Tag, der Workflow signiert alle 6 Stunden neu. Drei ausgefallene oder verspätete Läufe
  hintereinander schaden nicht (GitHub verzögert und verwirft geplante Läufe unter Last). GitHub schaltet geplante
  Workflows nach 60 Tagen ohne Aktivität im Repository ab; dann `tuf` in Actions wieder aktivieren.
- **targets monatlich erneuern:** Clients warnen, sobald die targets in weniger als 45 Tagen ablaufen, bei 90 Tagen
  Laufzeit also älter als 45 Tage sind (spec/16 UP-15). Ein Angreifer mit Online-Schlüssel und Mirror kann Clients
  sonst bis zum Ablauf der targets unbemerkt auf dem alten Stand halten. Wer monatlich erneuert (oder einen Release
  schneidet), löst die Warnung nie aus; erscheint sie trotzdem, ist das ein Hinweis auf einen solchen Angriff.

## Schlüssel tauschen, Verlust, Kompromittierung

- **Root-Key verloren (einer von drei):** neuen Key anlegen (`new-key.sh root yubikey-d`), `symbolon-tuf root` mit
  den zwei verbliebenen und dem neuen, `sign` mit zwei alten **und** zwei neuen Root-Keys (UP-6: der Schwellwert
  des alten und des neuen Roots), PR. Zwei verloren: Updates laufen bis zum Ablauf des Roots weiter; danach hilft
  nur ein neues Programm mit neuem mitgeliefertem Root (Neuinstallation von Hand).
- **targets- oder Release-Key verloren oder kompromittiert:** neuer Root ohne den alten Key (bei Release-Keys
  gleichzeitig `release/allowed_signers` ändern; `tuf` prüft, dass beide übereinstimmen), danach targets neu
  signieren.
- **CI oder Online-Schlüssel kompromittiert:** neuen Online-Schlüssel erzeugen, neuer Root mit ihm, Secret
  ersetzen. Clients, die vom Angreifer signierte Timestamps mit hohen Versionen gesehen haben, erholen sich
  automatisch (gespeicherte Dateien prüfen unter dem neuen Root nicht mehr, spec/16 §5). Das wirkt erst, wenn die
  Clients den neuen Root sehen: Kontrolliert der Angreifer auch den Mirror, hält er neue targets und den neuen Root
  zurück und signiert snapshot und timestamp weiter; die Clients bleiben bis zum Ablauf ihrer targets auf dem
  alten Stand und warnen ab 45 Tagen Restlaufzeit (UP-15). Darum zuerst den Mirror (Pages, Domain)
  zurückgewinnen und den Vorfall veröffentlichen.
- **Ein gestohlener YubiKey plus kompromittierte CI** ist nicht abgedeckt (bewusst akzeptiert, OI-274): Liegen
  targets- und Release-Schlüssel auf demselben Key, reicht er zusammen mit dem Online-Schlüssel für ein
  Client-Update. PIN und Berührung bremsen den Dieb nur. Darum: Keys getrennt vom Rechner aufbewahren, einen
  verlorenen Key sofort per Root-Rotation entfernen (oben) und das Secret `TUF_ONLINE_KEY` ersetzen. Abhilfe später:
  targets und Release auf getrennte YubiKeys oder Release-Schwelle 2 (OI-163).
- **Ein bösartiger Release** (vom Owner signiert) ist nicht abgedeckt; dagegen helfen nur Reproduzierbarkeit und
  unabhängige Prüfer (Abschnitt „Selbst nachbauen“, `betrieb.md` „Release prüfen“).

## Selbst nachbauen

Wer dem Owner und der CI nicht vertrauen will, prüft mit **einem Befehl**, dass die Dateien eines Releases genau
aus dem getaggten Quelltext entstehen (umsetzungsplan AP 5.2):

```sh
git clone https://github.com/WayneNani/symbolon && cd symbolon
scripts/rebuild.sh v0.1.1          # oder: make rebuild REF=v0.1.1
# in einer toolbox/distrobox:  PODMAN="distrobox-host-exec podman" scripts/rebuild.sh v0.1.1
# mit docker:                  PODMAN=docker scripts/rebuild.sh v0.1.1
```

**Voraussetzungen:** bash, git, curl, `ssh-keygen` (OpenSSH ab 8.2, wegen der FIDO2-Schlüssel), podman oder docker,
Netz, etwa 2 GB Platz für zwei Images (je etwa 250 MB) und Zwischenstände. Zwei Builds (`--twice`) dauern auf einem
Rechner mit 16 Kernen und vorhandenen Images etwa zweieinhalb Minuten. Es läuft immer nur ein Container, jeder mit
höchstens 6 GB Speicher (`REBUILD_MEMORY`); `REBUILD_MIN_AVAILABLE_GB=6` wartet vor jedem Container, bis so viel
Speicher frei ist.

**Was der Befehl tut:**

1. Er nimmt den Quelltext des Tags mit `git archive` (nur versionierte Dateien, Dateirechte wie bei einem frischen
   Checkout) und packt ihn in einem frischen Container aus.
2. Die Bauumgebung legt der Commit selbst fest, nicht das Skript: die Images für Go und Node aus
   `server/deploy/Containerfile` (per Digest), die Go-Version aus `go.mod`, die npm-Lockfiles, die Flags aus
   `scripts/build-release.sh` und die Liste `RELEASE_PKGS` aus dem `Makefile` des Tags. Ein alter Tag wird also mit
   den Werkzeugen gebaut, mit denen er erschienen ist. `zip` für die Erweiterung kommt aus dem Debian-Snapshot, aus
   dem das Node-Image gebaut wurde.
3. Er lädt `SHA256SUMS` und `SHA256SUMS.sig` des Releases, prüft die Offline-Signatur gegen
   `release/allowed_signers` des Tags und vergleicht jedes nachgebaute Artefakt mit seiner Zeile. Die Link-Seiten
   vergleicht er mit `share/SHA256SUMS` des Tags (diese Hashes stehen auch in den Release-Notizen).
4. Er gibt je Artefakt eine Zeile aus: `identical`, `MISMATCH` (mit beiden Hashes), `NOT-LISTED` oder `not-rebuilt`
   mit dem Grund. Exit-Status 0 nur, wenn alles Verglichene byte-gleich ist. Bei einer Abweichung bleibt
   `out/rebuild.XXXXXX/` liegen, und das Skript nennt die `diffoscope`-Befehle für den Vergleich.

**Zwei Builds statt Release** (`--twice`, Standard für alles, was kein Release-Tag ist, z. B.
`scripts/rebuild.sh --twice HEAD`): Der Befehl baut zweimal und vergleicht die beiden Builds. Sie unterscheiden sich
in Merkmalen, die keine Rolle spielen dürfen:

| Merkmal | Build a | Build b |
|---|---|---|
| Verzeichnis | `/build/symbolon` | `/tmp/rebuild-b/a-different/and-longer-path/to-the/source` |
| Benutzer | root | uid 4711 ohne Eintrag in `/etc/passwd` |
| umask | 022 | 077 |
| Dateizeiten des Quelltexts | Commit-Zeit | jetzt |
| Zeitzone, Locale | UTC, `C.UTF-8` | `Pacific/Auckland` (im Januar 1980, dem Zeitstempel der Zip-Einträge, UTC+13), `de_DE.UTF-8` (im Image nicht vorhanden) |
| Hostname, Parallelität | `rebuild-a`, `-p 4` | `rebuild-b-other-machine`, `-p 2` |
| Caches, Uhrzeit | leer | leer, Minuten später |

Mit `--release --twice` laufen beide Vergleiche. `--desktop` baut zusätzlich die Desktop-App
(`tools/desktop/Containerfile` mit eigenem Debian-Snapshot, etwa 3 GB Images; in Build b ohne Build-Cache, die
übrigen Unterschiede der Tabelle gelten dort nicht, weil der Containerfile die Umgebung festlegt) und damit die
deb- und rpm-Pakete. `--keep` behält das Arbeitsverzeichnis auch bei Erfolg.

**Was nachgebaut wird und was nicht** (Stand 2026-12-21, geprüft gegen v0.1.1: `scripts/rebuild.sh --desktop v0.1.1`
fand 23 der 38 Assets und die sechs Link-Seiten byte-gleich, die übrigen 15 sind 13 SBOMs, der Image-Verweis und
das Flatpak):

| Artefakt | Im Release | `rebuild.sh` | Ergebnis |
|---|---|---|---|
| Go-Binaries `symbolon`, `symbolon-nm`, `symbolon-server`, `symbolon-admin`, `symbolon-witness` (linux amd64, arm64) | ja | ja | v0.1.1: alle 10 byte-gleich mit `SHA256SUMS`; zwei Builds byte-gleich |
| Link-Seiten (`share/`, sechs Dateien) | im Image, Hashes in den Notizen | ja, gegen `share/SHA256SUMS` | byte-gleich in beiden Umgebungen |
| Browser-Erweiterung `symbolon-{chromium,firefox}.zip` | ja | ja | v0.1.1: byte-gleich in der Umgebung des Runners (umask 022, UTC). v0.1.1 hängt aber von Zeitzone und Dateirechten ab, Build b weicht ab; seit 2026-12-21 behoben (unten) |
| Desktop-App `symbolon-desktop_linux_amd64` | ja | mit `--desktop` | v0.1.1: byte-gleich; `release.yml` baut sie zusätzlich auf zwei Runnern und vergleicht |
| deb- und rpm-Pakete (10) | ja | mit `--desktop` (sie enthalten die App) | v0.1.1: alle 10 byte-gleich (ohne native Signatur; mit ihr hilft `scripts/packages.sh verify`) |
| Flatpak-Bundles | ja | nein: `make flatpak` (privilegierter Container) | `release.yml` baut zweimal, `release-verify.sh` baut nach |
| Server-Image | Digest in `symbolon-server-image.txt` | nein | der Digest hängt am Builder (BuildKit); den Inhalt prüft `scripts/image-verify.sh` nach `make release-binaries` (`betrieb.md` „Release prüfen“) |
| SBOMs `*.spdx.json` | ja | nein | syft schreibt Erstellungszeit und einen zufälligen Namensraum hinein; sie beschreiben, sie werden nicht ausgeführt |
| Android `.aar`, APK | nein | nein | nicht geprüft (OI-90): Go-Teil ohne Pfade und Build-ID, Archiv mit `strip-nondeterminism`, APK ohne VCS-Stempel, aber nie zweimal gebaut und verglichen |

**Gefunden und behoben (2026-12-21):**

- **Erweiterung:** `zip` speichert die Dateirechte. `copyFileSync` übernahm sie aus dem Checkout (`popup.html`,
  `popup.css`), `writeFileSync` aus der umask; ein Checkout mit umask 002 oder 077 ergab andere Pakete.
  `extension/scripts/build.mjs` setzt jetzt 0644 wie die festen Dateizeiten. Die Zeitzone (`zip` speichert
  Ortszeit) war schon vorher behoben (`TZ=UTC`), aber erst nach v0.1.1.
- **Go-Binaries:** `scripts/build-release.sh` hielt `GOFLAGS`, `CGO_ENABLED` und die Toolchain fest, nicht aber
  andere Einstellungen der Umgebung: `GOAMD64=v3`, `GOARM64=v9.0` oder `GOFIPS140=latest` in der Shell oder in
  `go env -w` ergaben andere Binaries (nachgeprüft), ebenso wirken `GOEXPERIMENT` und ein `go.work` in einem
  übergeordneten Verzeichnis (andere Modulversionen). Jetzt: `GOENV=off`, `GOWORK=off`, `GOAMD64=v1`,
  `GOARM64=v8.0`, `GOFIPS140=off`, ohne `GOEXPERIMENT` und `GOROOT`. Die Releases ändern sich dadurch nicht (die
  CI hatte diese Werte schon). `make verify-reproducible` baut jetzt alle Release-Binaries für beide Architekturen
  zweimal auf dem eigenen Rechner, das zweite Mal mit umask 077, anderer Zeitzone und gesetzten `GOAMD64`,
  `GOARM64`, `GOFIPS140`, `GOFLAGS` (mit dem alten Skript wichen die amd64-Binaries ab, jetzt sind alle gleich).

**Vertrauen, das bleibt:** Beide Builds nutzen dieselben festgenagelten Images; ein manipuliertes Go- oder
Node-Image von Docker Hub träfe beide und den Release gleich. Wer davon unabhängig sein will, baut die Binaries
zusätzlich mit dem eigenen Go (`SYMBOLON_VERSION=X.Y.Z SYMBOLON_COMMIT=<Commit> make release-binaries`; der
go-Befehl lädt die Toolchain aus `go.mod` gegen die Prüfsummen-Datenbank) und vergleicht mit `SHA256SUMS`.
`release/allowed_signers` kommt aus demselben Repository wie das Skript; die Fingerprints der Release-Schlüssel aus
einer zweiten Quelle vergleichen (`betrieb.md` „Release prüfen“, `symbolon-tuf verify-release`).

**Abweichung gefunden?** Das ist ein Sicherheitsproblem, bis das Gegenteil feststeht: nach `SECURITY.md` melden,
mit der Ausgabe des Skripts und, wenn möglich, dem `diffoscope`-Ergebnis.

**In der CI:** Der Workflow `nightly` baut mit dem Job `rebuild` jede Nacht, in der sich `main` geändert hat, den
Kopf zweimal (`--twice`) und lädt bei einer Abweichung beide Builds als Artefakt hoch. Der Job `rebuild-release`
baut sonntags und bei manuellem Start den neuesten veröffentlichten Release nach und vergleicht mit dessen
`SHA256SUMS`; schlägt er fehl, obwohl sich am Release nichts geändert hat, sind festgenagelte Quellen (Images,
Module, npm-Pakete, Debian-Snapshot) nicht mehr erreichbar oder liefern anderes. Vor der Offline-Signatur bleibt
`scripts/release-verify.sh` der Schritt des Owners (Entwurf statt veröffentlichtem Release, zusätzlich
Desktop-App, Flatpak, Pakete und Image).

## Clients

- **CLI:** `symbolon update check` (nur prüfen) und `symbolon update apply` (fragt `[y/N]`, `--yes` für Skripte).
  Das neue Binary landet neben dem alten, muss `symbolon --version` korrekt beantworten, ersetzt das alte atomar
  und wird noch einmal geprüft; sonst wird das alte zurückgeholt. Das alte bleibt als `symbolon.previous`
  (`mv symbolon.previous symbolon` führt zurück). Ein Binary aus einem Paketmanager oder in `/usr/bin` wird nicht
  angefasst, auch nicht mit `sudo`. Sind die targets älter als 45 Tage, warnt `check` auf stderr (UP-15). Ist
  seit mindestens 7 Tagen keine Prüfung gelungen und an mindestens 3 verschiedenen Tagen eine gescheitert, warnen
  `check` und `apply` ebenfalls (UP-16). Mirrors: `SYMBOLON_UPDATE_URL`, `SYMBOLON_UPDATE_TARGETS_URL` (beide nicht
  vertrauenswürdig, nur `https`); Zustand in `$XDG_STATE_HOME/symbolon/update`.
- **Desktop-App:** prüft einmal je Start, 30 s danach, und höchstens einmal am Tag, und fragt in einem Dialog; nach „Ja“ wird
  installiert, die neue Version läuft nach einem Neustart. Kein Check in Flatpak, in einem Entwicklungs-Build oder
  mit `SYMBOLON_UPDATE_CHECK=off`. Fehlschläge, die auf einen Angriff oder einen defekten oder eingefrorenen
  Mirror deuten (auch unlesbare oder zu große Metadaten), und veraltete targets zeigt sie an. Alle anderen Fehlschläge
  stehen nur im Log; gelingt eine Woche lang keine Prüfung, warnt die App höchstens einmal am Tag und nennt fehlendes
  Netz als harmlose Ursache (UP-16). Das Binary des Releases ist `symbolon-desktop_linux_amd64` (glibc ab 2.34, GTK 3, WebKitGTK 4.1); aus
  dem deb- oder rpm-Paket (`/usr/bin`) oder als Flatpak aktualisiert es sich nicht selbst.
- **Native-Messaging-Host `symbolon-nm`** (Browser-Erweiterung, spec/14): liegt er neben `symbolon` bzw. der
  Desktop-App oder (für die App) in `~/.local/bin`, wird er gleich danach mit denselben Prüfungen ersetzt (eigener
  Selbsttest `symbolon-nm --version`, `.previous`, Rückfall). Die Manifeste der Browser zeigen weiter auf denselben
  Pfad. Scheitert nur der Host, bleibt er auf seiner Version und die Meldung sagt es.
- **Browser-Erweiterung:** Updates kommen aus den Stores (OI-131, OI-168). Jeder Release enthält
  `symbolon-chromium.zip` und `symbolon-firefox.zip` (feste Dateizeiten in UTC, also in jeder Zeitzone dieselben
  Bytes); `scripts/release-verify.sh` baut sie im
  Node-Image aus `server/deploy/Containerfile` nach und vergleicht sie, und `SHA256SUMS` mit der Offline-Signatur deckt
  sie ab. Hochgeladen wird genau dieses Paket.
- **Entwicklungs-Builds** (Version `dev`) werden nie aktualisiert; `update check` zeigt trotzdem die neueste Version.
- Bis zur Root-Zeremonie ist `internal/update/trust/root.json` leer; dann meldet `update` „no trusted update
  root“. Binaries vor dem ersten Release mit Root müssen einmal von Hand ersetzt werden.
- **Zweiter Hash (SHA3-256):** Clients ab v0.1.2 prüfen neben SHA-256 auch SHA3-256, wenn die Metadaten ihn
  nennen; unbekannte Hash-Namen ignorieren sie (spec/16 UP-4). So reicht ein Bruch von SHA-2 allein nicht, und ein
  späterer Wechsel des Verfahrens braucht kein Client-Update vorab. v0.1.1 nimmt nur genau einen Hash an und
  verwirft Metadaten mit zweien komplett. Deshalb schreibt `symbolon-tuf` SHA3-256 nur mit `-sha3` (bei `release`
  und `publish`). Einschalten, sobald keine v0.1.1 mehr aktualisiert werden muss: `-sha3` in
  `internal/releaseflow` (Aufruf von `symbolon-tuf release`) und im Workflow `tuf` (Aufruf von `publish`)
  ergänzen. Bestehende Targets behalten ihre Hashes; ein Release, der erneut hinzugefügt wird, bekommt SHA3-256
  dazu.
- **Hybride Signaturen (vorbereitet, nicht in Betrieb):** `symbolon-tuf` kann Ed25519 + SLH-DSA (spec/16 §10.6):
  `pq-enroll` pro YubiKey mit den SSH-Schlüsseln seiner Rollen (`-root`, `-targets`, `-release`; auf dem
  Offline-System; der erste Root-Schlüssel einer Epoche erzeugt das Root-Kennwort mit `-new-password`, beide
  Papierkopien werden zurückgetippt, weitere Root-Schlüssel prüfen das Kennwort gegen den Prüfwert in
  `pq-credentials.json`, bevor der YubiKey gefragt wird), `online-keygen`, `root -release`, `sign -pq` (genau ein
  YubiKey gesteckt), `sign-release` für `SHA256SUMS.sigs` (`-sig SHA256SUMS.sig` übernimmt die vorhandene
  SSH-Signatur), `slh-sign` (SLH-DSA-Hälfte über ein `payload` für `add-signature -slh`), `publish -slh-key`.
  Unter einem hybriden Root verlangt `symbolon-tuf` SHA3-256 in allen Targets.
  - **Epochenwechsel** (jährliche Root-Erneuerung): `pq-enroll -new-epoch N` (N = aktuelle + 1) legt die alte
    Datei als `pq-credentials-<N-1>.json` ab; die Erneuerungs-Root wird von den Root-Schlüsseln beider Epochen
    signiert (ein Touch pro YubiKey zählt für beide, das Kennwort jeder Epoche wird abgefragt). Das Archiv kann
    weg, sobald die Erneuerungs-Root veröffentlicht ist.
  - **Der Schalter ist der neueste Root in `release/tuf/`:** Hat er hybride Schlüssel, signiert `symbolon-release`
    zusätzlich `SHA256SUMS.sigs` (ein Touch mehr: `sign-release -sig SHA256SUMS.sig -pq`) und die Targets mit
    `-pq`, schreibt SHA3-256 (`release -sha3`); der Job `publish` von `release.yml` prüft `SHA256SUMS.sigs` mit
    `verify-release` gegen diesen Root, und der Workflow `tuf` signiert mit `-sha3 -slh-key` (Secret
    `TUF_ONLINE_SLH_KEY` der Umgebung `tuf-online`, ohne das Secret schlägt er fehl). Mit klassischem Root ändert
    sich nichts. Vor dem Commit des ersten hybriden Roots: Secret anlegen, Zeremonie nach spec/16 §10.5.
  - **Für Betreiber:** `symbolon-tuf verify-release -root ROOT.json -assets DIR` prüft heruntergeladene Assets
    offline: `SHA256SUMS` gegen `SHA256SUMS.sigs` (unter einem klassischen Root `SHA256SUMS.sig`) und die Dateien
    gegen `SHA256SUMS`; zeigt die Release-Schlüssel mit den Fingerprints ihrer SSH-Hälften. Den Root aus einer
    unabhängigen Quelle nehmen (eigene Kopie, nicht vom selben Download).

## Flatpak

Manifest, Desktop-Datei, AppStream-Metadaten und Icon liegen in `packaging/flatpak/` (App-ID
`space.symbolon.Desktop`, GNOME-Runtime 50 mit GTK 3 und WebKitGTK 4.1). Gebaut wird mit
`packaging/flatpak/build.sh` im Container (Image `ghcr.io/flathub-infra/flatpak-github-actions:gnome-50`, per Digest
festgenagelt, privilegiert, weil `flatpak-builder` bubblewrap braucht). Das Skript setzt Version und Commit ins
Manifest, baut mit `SOURCE_DATE_EPOCH` = Zeit des Commits (auch Zeitstempel des OSTree-Commits), installiert das
Bundle für einen Wegwerf-Nutzer und prüft, dass die App in der Sandbox mit `--version` die richtige Version nennt.

```sh
make flatpak PODMAN="distrobox-host-exec podman"   # Ergebnis: out/flatpak/symbolon-{desktop,hid}.flatpak
flatpak install --user out/flatpak/symbolon-desktop.flatpak
flatpak install --user out/flatpak/symbolon-hid.flatpak   # ein Bundle pro Aufruf
```

Daneben baut das Skript den FIDO-Geräte-Vermittler `space.symbolon.Desktop.Hid` (spec/27, Manifest
`space.symbolon.Desktop.Hid.yml`, D-Bus-Service-Datei `space.symbolon.Desktop.Hid.service`): dasselbe Go, dieselbe
Reproduzierbarkeit, eigenes Bundle `symbolon-hid.flatpak`. Es prüft im installierten Bundle `--version`, dass die
Rechte genau die von HB-9 sind (`devices=all`, kein Netz, kein IPC, kein Dateisystem, nur der eigene Bus-Name) und
dass die D-Bus-Service-Datei exportiert ist (Start bei Bedarf). Den Weg App → Vermittler in der Sandbox prüft
`make flatpak-smoke` (unten, OI-280).

Im Release (OI-162) baut `release.yml` das Bundle auf zwei Runnern und vergleicht beide byte-genau (dazu die
Dateiliste mit den OSTree-Prüfsummen, `symbolon-desktop.flatpak.files`, damit ein Unterschied zeigt, welche Datei
abweicht), ebenso das Bundle des Vermittlers; `scripts/release-verify.sh` baut beide noch einmal. Die Bundles stehen
als `symbolon-desktop.flatpak` und `symbolon-hid.flatpak` im Release und damit in `SHA256SUMS`. Wie es zu den
Nutzern kommt (eigenes Repository mit GPG-Schlüssel, nur Bundle,
Flathub), entscheidet der Owner (OI-161); bis dahin: Bundle laden, gegen `SHA256SUMS` prüfen, `flatpak install`.

Sandbox: Fenster (Wayland, X11 nur als Rückfall), GPU, Netz, `org.freedesktop.secrets` (eigene Sammlung im
Schlüsselbund, spec/07 KS-1) und logind auf dem System-Bus (Sperren bei Bildschirmsperre). **Kein Zugriff auf das
Home-Verzeichnis.** Der SSH-Agent-Socket liegt in `$XDG_RUNTIME_DIR/app/space.symbolon.Desktop/symbolon/ssh-agent.sock`
(für den Host unter demselben Pfad sichtbar; `IdentityAgent` entsprechend setzen). Grenzen: Die Dateidialoge von
Wails v2 sind keine Portale und sehen nur die Sandbox (Anhänge, Import, Export; OI-161); die Bestätigung des
SSH-Agenten kann das anfragende Programm nicht nennen (eigener PID-Namensraum). In der Sandbox aktualisiert sich die
App nicht selbst; das macht `flatpak update` aus dem eigenen Repository (OI-161: Repository mit GPG-Schlüssel, später
Flathub).

### Rauchtest in der Sandbox

`make flatpak-smoke` prüft die gebauten Bundles über `--version` hinaus (OI-162, OI-280). Voraussetzung ist
`make flatpak` (beide Bundles in `out/flatpak/`); auf dem Host wird nichts installiert. Dauer rund 1,5 Minuten, davon
60 s Leerlaufzeit des Vermittlers.

```sh
make flatpak flatpak-smoke PODMAN="distrobox-host-exec podman"
```

Ablauf: Das Ziel baut den Test `server/internal/e2e/flatpak` als statisches Binary, startet ein Wegwerf-Postgres
**ohne Netz** (Image wie in `server-checks.yml` per Digest festgenagelt) und dann `packaging/flatpak/smoke.sh` im
festgenagelten Flatpak-Image im Netz-Namensraum der Datenbank (nur Loopback, kein Download). Das Skript installiert
beide Bundles (App und Geräte-Vermittler) für einen Wegwerf-Nutzer; die GNOME-Runtime kommt aus der
System-Installation des Images. Der Test startet zwei private D-Bus-Busse (Session-Bus mit einem
Test-Secret-Service, der wie der Bus einer Desktop-Sitzung die von Flatpak exportierten D-Bus-Service-Dateien
startet; System-Bus mit dem Namen von logind), den API-Server über TLS gegen das Postgres und eine Einladung, und
prüft dann:

- **Rechte:** `flatpak info --show-permissions` beider installierter Bundles entspricht genau den `finish-args` der
  Manifeste (beim Vermittler HB-9: `devices=all` und der eigene Name). Eine neue Freigabe lässt den Test scheitern,
  bis sie dort (mit Begründung in der Spec) nachgetragen ist.
- **Die ausgelieferte App:** `symbolon-desktop` startet in der Sandbox auf einem Xvfb bis zu ihrem Start-Hook
  (Anfrage an logind), hat den Secret Service durch den D-Bus-Filter gefunden und den Socket der Browser-Erweiterung
  unter `$XDG_RUNTIME_DIR/app/space.symbolon.Desktop/symbolon/browser.sock` geöffnet.
- **Anmeldung durch die Sandbox:** Ein Treiber, also der Test selbst, läuft per `flatpak run --command=…` in derselben
  Sandbox (er liegt im App-eigenen Verzeichnis `~/.var/app/space.symbolon.Desktop`, das jede App ohne Freigabe sieht,
  es kommt also kein Recht dazu). Er bedient das Backend der App (`internal/vaultapp` mit Secret-Service-Schlüsselspeicher
  und Agent-Socket wie in `desktop/main.go`) über dieselben Bindings wie die Oberfläche: Konto mit Einladung anlegen,
  sperren, entsperren (Plattform-Geheimnis zurück aus dem Secret Service), SSH-Schlüssel anlegen und in den Agenten
  laden. Der Server kennt danach das Konto; der Secret Service hält genau einen Eintrag in der Sammlung „Symbolon“.
- **D-Bus-Filter:** Aus der Sandbox antworten `org.freedesktop.secrets` und (System-Bus) `org.freedesktop.login1`;
  `org.freedesktop.Notifications`, `org.freedesktop.secrets.Extra`, `org.freedesktop.impl.portal.Secret` und
  `org.freedesktop.systemd1` sind verborgen (`ServiceUnknown`), obwohl sie außerhalb der Sandbox antworten.
- **SSH-Agent von außen:** Unter `$XDG_RUNTIME_DIR/app/space.symbolon.Desktop/symbolon/ssh-agent.sock` listet
  `ssh-add -l` den Schlüssel; eine Login-Signatur kommt nach der Bestätigung (der Treiber bestätigt den Dialog einmal)
  und wird mit `openssl` gegen den öffentlichen Schlüssel geprüft; `ssh-keygen -Y sign` wird ohne Namespace-Regel
  abgelehnt (in der App noch nicht einstellbar, OI-123). Beim Beenden verschwindet der Socket.
- **Geräte-Vermittler (spec/27, OI-280):** Der Session-Bus kennt die exportierte Service-Datei von
  `space.symbolon.Desktop.Hid`, der Name hat noch keinen Besitzer. Ein Treiber in der Sandbox der App ruft den
  Vermittler über denselben Weg wie die App beim Einrichten oder Entsperren mit einem Key (`hidbroker.Broker`):
  `ListFIDODevices` ohne `--talk-name` (der Name liegt unter der App-ID) startet den Vermittler über den Bus, er
  belegt seinen Namen durch seinen eigenen `xdg-dbus-proxy` (der Besitzer ist der Proxy mit der `.flatpak-info` des
  Vermittlers) und antwortet mit einer leeren Liste (im Container steckt kein Key), nicht mit `ServiceUnknown` oder
  `AccessDenied`. 60 s nach dem Aufruf gibt er den Namen ab und beendet sich (`flatpak ps`).
- **Deskriptor durch beide Proxys:** Einen echten Key gibt es im Container nicht. Stattdessen läuft ein Ersatz-
  Vermittler in der Sandbox des Vermittlers (`internal/hidbroker/hidbrokertest`: der Code des Vermittlers mit einer
  Pipe statt eines hidraw-Knotens; er liegt wie der Treiber im App-eigenen Verzeichnis
  `~/.var/app/space.symbolon.Desktop.Hid` und ist nur im Testbinary, nie in einem Release: ein Vermittler, der
  beliebige Deskriptoren herausgibt, wäre zusätzliche Angriffsfläche; ein Lint-Verbot hält ihn aus allem außer
  Tests). Er belegt den Namen durch seinen Proxy; der Treiber der App bekommt mit `OpenFIDODevice` den
  Deskriptor der Pipe durch beide Proxys, und die Prüfung der App (27 HB-3, `hidraw.FromFD`) weist ihn in der
  Sandbox als „not a character device“ ab. Danach gibt der Ersatz seinen Namen mit `ReleaseName` durch seinen
  Proxy ab. Dass `FromFD` einen echten Key annimmt, bleibt eine manuelle Prüfung (`docs/desktop.md`, Punkt 9).

Die Webview selbst wird nicht bedient. Der Test läuft als unprivilegierter Nutzer ohne zusätzliche Capabilities.
bubblewrap baut die Sandbox in einem User-Namensraum und hängt dort ein frisches `/proc` ein; das verweigert der Kernel,
solange die Container-Laufzeit Pfade unter `/proc` maskiert, daher `--security-opt systempaths=unconfined`. Mit
Docker (Release-Workflow) kommen `seccomp=unconfined` (Dockers Profil verbietet neue Namensräume ohne
`CAP_SYS_ADMIN`) und `apparmor=unconfined` (das Profil verbietet `mount`) dazu, und auf dem Wegwerf-Runner wird
Ubuntus Sperre unprivilegierter User-Namensräume aufgehoben. Im Release läuft der Test als Job `flatpak-smoke` gegen
das Bundle von Build a; der Signatur-Job wartet auf ihn.

Behält das Ziel: das Testbinary `out/flatpak/smoke/flatpak.test` (rund 65 MB) neben dem Bundle; die Container werden
entfernt, Images werden keine zusätzlich geladen außer `postgres:18-alpine` (rund 300 MB, wie `server-checks.yml`).

## Pakete (deb, rpm)

`scripts/packages.sh` packt mit nfpm (Version in `release.yml` und im `Makefile` festgenagelt, `go install` prüft
sie gegen die Prüfsummen-Datenbank der Go-Module) aus genau den Binaries des Releases (OI-76):

| Paket | Inhalt | Architekturen | Abhängigkeiten |
|---|---|---|---|
| `symbolon` | `/usr/bin/symbolon`, `/usr/bin/symbolon-nm` | amd64, arm64 | keine (statisch) |
| `symbolon-server` | `/usr/bin/symbolon-server`, `symbolon-admin`, `symbolon-witness` | amd64, arm64 | keine (statisch) |
| `symbolon-desktop` | `/usr/bin/symbolon-desktop`, Desktop-Datei, AppStream, Icon | amd64 | glibc ab der höchsten Symbolversion des Binaries (2.34), GTK 3, WebKitGTK 4.1 |

Dateinamen: `<paket>_<version>_<arch>.deb` und `<paket>-<version>.<arch>.rpm` (`x86_64`, `aarch64`). Keine
Maintainer-Skripte, keine systemd-Units (der Server läuft als Image, `betrieb.md`; wer die Binaries direkt
betreibt, schreibt eigene Units). `symbolon update` lässt Binaries in `/usr/bin` in Ruhe; aktualisiert wird mit
dem Paketmanager.

Reproduzierbar: gleiche Binaries, gleiche Version und `SOURCE_DATE_EPOCH` = Zeit des getaggten Commits ergeben
byte-gleiche Pakete; `release.yml` packt zweimal und vergleicht, `scripts/release-verify.sh` packt nach
(im Container, `scripts/rebuild.sh --parts`). Mit dem Secret `PACKAGE_SIGNING_KEY` bekommen die Pakete zusätzlich ihre native Signatur (rpm:
Header-Signatur, deb: debsign-Signatur `_gpgorigin` über `debian-binary`, `control.tar.gz` und `data.tar.gz`);
`scripts/packages.sh verify` prüft beim Nachbau des Owners und in `release.yml`: Solange `release/packages.asc` fehlt,
müssen die Pakete byte-gleich mit dem Nachbau sein. Liegt der Schlüssel im Repository, darf ein Paket zusätzlich eine
Signatur tragen, die mit ihm verifiziert (deb: `gpg`, rpm: `rpmkeys`, also das Paket `rpm` auf dem Signier-Rechner).

Installieren und prüfen:

```sh
sha256sum --ignore-missing -c SHA256SUMS     # nach der Prüfung von SHA256SUMS.sig (betrieb.md „Release prüfen“)
sudo apt install ./symbolon_X.Y.Z_amd64.deb
sudo dnf install ./symbolon-X.Y.Z.x86_64.rpm
# native Signatur, wenn vorhanden:
sudo rpm --import release/packages.asc && rpm -K symbolon-X.Y.Z.x86_64.rpm
ar p symbolon_X.Y.Z_amd64.deb _gpgorigin > sig.asc
ar p symbolon_X.Y.Z_amd64.deb debian-binary control.tar.gz data.tar.gz | gpg --verify sig.asc -
```

Eine signierte Paketquelle (apt-Repository mit `InRelease`, dnf-Repository mit `repomd.xml.asc`) gibt es noch
nicht; sie hängt an derselben Entscheidung wie das Flatpak-Repository (OI-161).

## Plattform-Signaturen und Stores (offen, Konten fehlen)

Die genauen Schritte stehen in den offenen Punkten; jeweils braucht es zuerst ein Konto und Schlüssel des Owners,
die als Secrets in das passende Environment kommen (`release-apple`, `release-windows`, `release-android`,
`release-extensions`; angelegt von `scripts/github-environments.sh`, mit Freigabe durch den Owner und nur für Tags).

- **Apple** (OI-166): Developer ID Application, Notarisierung mit `notarytool`, Stapling.
- **Windows** (OI-167): Authenticode mit einem Zertifikat auf einem HSM bzw. Azure Trusted Signing.
- **Browser-Stores** (OI-168): Chrome Web Store, AMO, Edge Add-ons mit festen Erweiterungs-IDs.
- **Android** (OI-90): F-Droid bzw. eigenes F-Droid-Repository, später Play.
