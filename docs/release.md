# Releases und Updates

Stand: AP 2.10. Normativ ist [spec/16-updates.md](../spec/16-updates.md) (Regeln UP-0…UP-14); dieses Dokument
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

Ein Client installiert ein Binary nur, wenn (1) die TUF-Kette root → timestamp → snapshot → targets gültig,
aktuell und nicht zurückgedreht ist, (2) das Binary genau Länge und SHA-256 seines Targets hat, (3)
`SHA256SUMS.sig` mit einem release-Schlüssel des Roots über `SHA256SUMS` verifiziert und `SHA256SUMS` dasselbe
SHA-256 nennt, (4) die Version neuer als die laufende ist und (5) der Nutzer zugestimmt hat. **Die CI allein kann
keine Version ausliefern:** Sie hält nur den Online-Schlüssel und kann damit nur neu signieren, was targets schon
freigegeben hat.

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
ssh-keygen -t ed25519 -N '' -C tuf-online@symbolon.tools -f ~/tuf-online   # Online-Schlüssel (Datei)
```

Jede Fingerabdruck-Zeile (`ssh-keygen -l`) auf Papier zum jeweiligen Key legen. YubiKey C kommt danach an einen
anderen Ort (Bankschließfach, Vertrauensperson); A und B bleiben beim Owner. Der Online-Schlüssel wird gleich in
GitHub hinterlegt und danach lokal gelöscht.

### 2. Root anlegen und signieren

```sh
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
cp release/tuf/1.root.json internal/update/trust/root.json           # der Root, den jedes Binary mitbringt
```

`symbolon-tuf` liest nur öffentliche Schlüssel; signiert wird mit `ssh-keygen -Y sign` (Namensraum
`symbolon-tuf`), der nach PIN und Berührung fragt. Ohne Netz am Signier-Rechner: `symbolon-tuf payload FILE > p`,
`ssh-keygen -Y sign -f KEY -n symbolon-tuf p` auf dem anderen Rechner, `symbolon-tuf add-signature -dir release/tuf
FILE p.sig`. Ein Schlüssel, der nicht zur Rolle gehört, wird abgelehnt.

Alles per Pull Request (signierte Commits, Review); `release/tuf/` und `internal/update/trust/` gehören in
CODEOWNERS (wie `release/`).

### 3. GitHub

```sh
scripts/github-environments.sh --dry-run      # zeigt die API-Aufrufe
scripts/github-environments.sh                # legt release, tuf-online, release-apple/-windows/-android/-extensions an
gh secret set TUF_ONLINE_KEY --env tuf-online < ~/tuf-online && shred -u ~/tuf-online
```

Von Hand in den Einstellungen des Repos:

- **Pages:** Source „GitHub Actions“; Custom domain `updates.symbolon.tools` (DNS: `CNAME updates →
  waynenani.github.io`, DNSSEC und CAA wie bei `symbolon.tools`, OI-164); „Enforce HTTPS“.
- **Environments → github-pages** (legt Pages selbst an): Deployment branches nur `main`.
- **Environments → release, release-*:** prüfen, dass der Owner Required Reviewer ist und nur Tags `v*.*.*`
  deployen dürfen (das Skript setzt beides; „Prevent self-review“ bleibt aus, solange es nur einen Maintainer gibt).
- **Rulesets:** Release-Tags nur durch Admins; „Immutable releases“ an (wie bisher).
- Danach `tuf` einmal von Hand starten (Actions → tuf → Run workflow). Der Workflow prüft die Seite selbst wie ein
  Client; von außen genügt `curl -s https://updates.symbolon.tools/metadata/timestamp.json`.

## Einen Release schneiden

1. Tag `vX.Y.Z` auf dem Kopf des Default-Branches, nachdem `ci` grün ist. `release.yml` baut (mit
   `SYMBOLON_VERSION=X.Y.Z` und `SYMBOLON_COMMIT` = Commit des Tags; CLI, `symbolon-nm`, `symbolon-server` und
   `symbolon-admin` bekommen beides eingebaut, das Image dieselben Werte als Build-Argumente) Binaries und die Pakete der
   Browser-Erweiterung, prüft die Reproduzierbarkeit, erstellt SBOMs,
   cosign-Signaturen, Provenance und den Entwurf.
2. Offline: `scripts/release-verify.sh vX.Y.Z` auf einem sauberen Checkout des Tags (baut mit derselben Version und demselben Commit nach
   und vergleicht byte-genau), dann `SHA256SUMS` mit dem Release-Schlüssel signieren und hochladen (die Befehle gibt
   das Skript aus).
3. Den Job `publish` freigeben (Environment `release`).
4. **Update-Metadaten:** `scripts/tuf/add-release.sh vX.Y.Z ~/.ssh/id_ed25519_sk_symbolon_tuf_targets_yubikey-a`
   schreibt `release/tuf/<n>.targets.json` mit allen Assets (gegen `SHA256SUMS` und dessen Signatur geprüft) und
   signiert sie. Als Pull Request einreichen; nach dem Merge veröffentlicht `tuf` die Metadaten.
5. Prüfen: `symbolon update check` auf einem Rechner mit der Vorversion zeigt die neue Version.

Vorabversionen (`vX.Y.Z-rc1`) kommen nicht in die TUF-Metadaten (UP-10 kennt nur `MAJOR.MINOR.PATCH`).

## Regelmäßig

| Wann | Was | Befehl |
|---|---|---|
| täglich, automatisch | timestamp und snapshot neu signieren | Workflow `tuf` (cron 03:17 UTC) |
| spätestens alle 80 Tage | targets erneuern (auch ohne Release) | `symbolon-tuf renew -dir release/tuf -expires 90d`, `sign` mit targets-Key, PR |
| spätestens alle 11 Monate | neuen Root (gleiche Schlüssel) | `symbolon-tuf root …` wie oben, mit 2 Root-Keys signieren, PR |

Läuft etwas ab, melden alle Clients „metadata expired“ und installieren nichts (fail closed, UP-8). Ein
Kalendereintrag mit den Daten aus `symbolon update check` („valid until“) genügt.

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
  automatisch (gespeicherte Dateien prüfen unter dem neuen Root nicht mehr, spec/16 §5).
- **Ein bösartiger Release** (vom Owner signiert) ist nicht abgedeckt; dagegen helfen nur Reproduzierbarkeit und
  unabhängige Prüfer (`betrieb.md` „Release prüfen“).

## Clients

- **CLI:** `symbolon update check` (nur prüfen) und `symbolon update apply` (fragt `[y/N]`, `--yes` für Skripte).
  Das neue Binary landet neben dem alten, muss `symbolon --version` korrekt beantworten, ersetzt das alte atomar
  und wird noch einmal geprüft; sonst wird das alte zurückgeholt. Das alte bleibt als `symbolon.previous`
  (`mv symbolon.previous symbolon` führt zurück). Ein Binary aus einem Paketmanager oder in `/usr/bin` wird nicht
  angefasst. Mirrors: `SYMBOLON_UPDATE_URL`, `SYMBOLON_UPDATE_TARGETS_URL` (beide nicht vertrauenswürdig, nur
  `https`); Zustand in `$XDG_STATE_HOME/symbolon/update`.
- **Desktop-App:** prüft höchstens einmal am Tag, 30 s nach dem Start, und fragt in einem Dialog; nach „Ja“ wird
  installiert, die neue Version läuft nach einem Neustart. Kein Check in Flatpak, in einem Entwicklungs-Build oder
  mit `SYMBOLON_UPDATE_CHECK=off`. Fehlschläge, die auf einen Angriff oder einen eingefrorenen Mirror deuten, zeigt
  sie an. Die Release-Pipeline baut das Desktop-Binary noch nicht (OI-160); bis dahin hat es die Version `dev`.
- **Native-Messaging-Host `symbolon-nm`** (Browser-Erweiterung, spec/14): liegt er neben `symbolon` bzw. der
  Desktop-App oder (für die App) in `~/.local/bin`, wird er gleich danach mit denselben Prüfungen ersetzt (eigener
  Selbsttest `symbolon-nm --version`, `.previous`, Rückfall). Die Manifeste der Browser zeigen weiter auf denselben
  Pfad. Scheitert nur der Host, bleibt er auf seiner Version und die Meldung sagt es.
- **Browser-Erweiterung:** Updates kommen aus den Stores (OI-131, OI-168). Jeder Release enthält
  `symbolon-chromium.zip` und `symbolon-firefox.zip` (feste Dateizeiten); `scripts/release-verify.sh` baut sie mit
  der Node-Version aus `extension/.nvmrc` nach und vergleicht sie, und `SHA256SUMS` mit der Offline-Signatur deckt
  sie ab. Hochgeladen wird genau dieses Paket.
- **Entwicklungs-Builds** (Version `dev`) werden nie aktualisiert; `update check` zeigt trotzdem die neueste Version.
- Bis zur Root-Zeremonie ist `internal/update/trust/root.json` leer; dann meldet `update` „no trusted update
  root“. Binaries vor dem ersten Release mit Root müssen einmal von Hand ersetzt werden.

## Flatpak

Manifest, Desktop-Datei, AppStream-Metadaten und Icon liegen in `packaging/flatpak/` (App-ID
`tools.symbolon.Desktop`, GNOME-Runtime 50 mit GTK 3 und WebKitGTK 4.1). Bauen im Container (Image
`ghcr.io/flathub-infra/flatpak-github-actions:gnome-50`, per Digest festgenagelt, privilegiert, weil
`flatpak-builder` bubblewrap braucht):

```sh
make flatpak PODMAN="distrobox-host-exec podman"   # Ergebnis: out/flatpak/symbolon-desktop.flatpak
flatpak install --user out/flatpak/symbolon-desktop.flatpak
```

Sandbox: Fenster (Wayland, X11 nur als Rückfall), GPU, Netz, `org.freedesktop.secrets` (eigene Sammlung im
Schlüsselbund, spec/07 KS-1) und logind auf dem System-Bus (Sperren bei Bildschirmsperre). **Kein Zugriff auf das
Home-Verzeichnis.** Der SSH-Agent-Socket liegt in `$XDG_RUNTIME_DIR/app/tools.symbolon.Desktop/symbolon/ssh-agent.sock`
(für den Host unter demselben Pfad sichtbar; `IdentityAgent` entsprechend setzen). Grenzen: Die Dateidialoge von
Wails v2 sind keine Portale und sehen nur die Sandbox (Anhänge, Import, Export; OI-161); die Bestätigung des
SSH-Agenten kann das anfragende Programm nicht nennen (eigener PID-Namensraum). In der Sandbox aktualisiert sich die
App nicht selbst; das macht `flatpak update` aus dem eigenen Repository (OI-161: Repository mit GPG-Schlüssel, später
Flathub).

## Plattform-Signaturen und Stores (offen, Konten fehlen)

Die genauen Schritte stehen in den offenen Punkten; jeweils braucht es zuerst ein Konto und Schlüssel des Owners,
die als Secrets in das passende Environment kommen (`release-apple`, `release-windows`, `release-android`,
`release-extensions`; angelegt von `scripts/github-environments.sh`, mit Freigabe durch den Owner und nur für Tags).

- **Apple** (OI-166): Developer ID Application, Notarisierung mit `notarytool`, Stapling.
- **Windows** (OI-167): Authenticode mit einem Zertifikat auf einem HSM bzw. Azure Trusted Signing.
- **Browser-Stores** (OI-168): Chrome Web Store, AMO, Edge Add-ons mit festen Erweiterungs-IDs.
- **Android** (OI-90): F-Droid bzw. eigenes F-Droid-Repository, später Play.
