# CI auf GitHub

Stand: vor dem ersten Push. Dieses Dokument beschreibt die Workflows in `.github/workflows/`, was sie an
Einstellungen, Secrets und Environments brauchen und was beim ersten Lauf zu erwarten ist. Die Abläufe von
Release und Update-Metadaten stehen in [release.md](release.md), der Server-Teil in [betrieb.md](betrieb.md)
„Release“.

Alle Actions sind per Commit-SHA gepinnt (Kommentar mit dem Tag), alle Images per Digest, Werkzeuge mit Version
(und bei Downloads mit SHA-256). Jeder Workflow setzt `permissions` selbst; die Standardrechte des
`GITHUB_TOKEN` spielen keine Rolle.

## Workflows

| Workflow | Auslöser | Jobs | Braucht |
|---|---|---|---|
| `ci.yml` | jeder Pull Request, Push auf `main` | `go`, `mutation-diff` (nur Pull Requests), `server-db`, `ssh-interop`, `lint`, `ui`, `desktop-linux`, `android`, `android-emulator`, `desktop-cross`, `share`, `extension`, `extension-e2e`, `repo-hygiene` | nichts |
| `server-checks.yml` | PR/Push mit Änderungen an `server/`, `api/`, `core/`, `go.mod`, `go.sum`, `.dockerignore`, `Makefile`, `scripts/build-release.sh` oder dem Workflow | `migrations`, `image` | nichts |
| `formal.yml` | PR/Push mit Änderungen an `spec/formal/`, `tools/proverif/` oder dem Workflow | `proverif` | nichts |
| `nightly.yml` | täglich 02:17 UTC, von Hand | `mutation`, `fuzz-packages`, `fuzz` (Matrix), `cbordiff` | nichts |
| `tuf.yml` | täglich 03:17 UTC, Push auf `release/tuf/**`, von Hand | `publish`, `deploy` | Environment `tuf-online` mit Secret `TUF_ONLINE_KEY`, Pages |
| `release.yml` | Tag `v*.*.*` | `gate`, `binaries`, `extension`, `share`, `image`, `sign`, `draft`, `publish` | GHCR, Environment `release`, Offline-Signatur |

### ci.yml

- **go:** `go build`/`go vet`, alle Tests mit `-race` (Zeitlimit 30 min je Testbinary), MC/DC-Gates (mutonce, 100 %) der strengen
  Pakete (`make mcdc`) und der übrigen (`make mcdc-rest`: lokal 17 Minuten mit zwei Testprozessen, fast alles
  `cmd/symbolon`, im Runner mit vier etwa 10–15; im Pull Request statt nachts, weil das ein kleiner Teil des Jobs ist),
  Anweisungs- und Bedingungsabdeckung (`make cover`, `make condcov`), kurzes Fuzzing (`make fuzz`: jedes
  Fuzz-Target 30 s, derzeit 117 Targets, also gut eine Stunde) und `make vuln`. Der längste Job: mit dem
  Race-Lauf und der Abdeckung rund zwei Stunden auf einem Standard-Runner (Limit 6 h).
- **mutation-diff** (nur Pull Requests): mutonce auf den geänderten Zeilen der strengen Pakete
  (`make mutonce MUTONCE_FLAGS="-diff origin/<Basis>"`, Schwelle 95 %, Bericht als Artefakt). Ohne geänderte Zeilen in
  den strengen Paketen ist der Job sofort grün.
- **server-db:** dieselben Server-Tests gegen einen Postgres-18-Service (Digest gepinnt), der Ende-zu-Ende-Test muss
  wirklich laufen, Server-Abdeckung (`make cover-server`, `make condcov-server`), MC/DC der Server-Pakete
  (`make mcdc-server`, 100 %) und `make generate-api` ohne Diff.
- **ssh-interop:** `scripts/interop-ssh.sh` gegen das OpenSSH und Git des Runners, als root über `sudo`.
- **lint:** golangci-lint (Version in der Action, Konfiguration `.golangci.yml`) über das Root-Modul. Renovate
  kennt die Version im `with: version:` der Action nicht; sie wird von Hand angehoben (das Release-Binary muss mit
  einer Go-Version gebaut sein, die mindestens der Sprachversion aus `go.mod` entspricht).
- **ui, share, extension:** `npm ci --ignore-scripts`, `npm audit signatures`, `npm audit --audit-level=moderate`,
  Lint, Typecheck, Tests mit Abdeckung; `share` vergleicht den reproduzierbaren Build mit `share/SHA256SUMS`,
  `extension` packt die ZIPs und prüft die Berechtigungen der Manifeste. Node kommt aus `*/.nvmrc`.
- **extension-e2e:** `make extension-e2e` (Podman des Runners, ohne Container-Grenzen): Erweiterung, Host und App
  im gepinnten Playwright-Image ohne Netz (docs/extension.md „Ende-zu-Ende-Test“); danach `npm audit signatures`
  für `extension/e2e`.
- **desktop-linux:** UI-Bundle bauen und einbetten, `make desktop-check` (mit privatem `dbus-daemon`),
  `make desktop-condcov`, Build mit WebKitGTK 4.1, Rauchtest unter Xvfb.
- **android:** baut das Image `tools/android/Containerfile` (Podman des Runners), bindet den Kern (gomobile), Unit-
  Tests, Android Lint und APKs; lädt die Test-APKs als Artefakt `android-test-apks` hoch.
- **android-emulator:** lädt `android-test-apks`, Emulator mit KVM in `tools/android/Containerfile.emulator`,
  Instrumentierungs- und Rauchtests.
- **desktop-cross:** Cross-Compile der plattformunabhängigen Pakete für darwin und windows.
- **repo-hygiene:** gitleaks über die ganze Historie, actionlint (mit dem shellcheck des Runners), zizmor
  (offline, über `pipx`).

### server-checks.yml

- **migrations:** im Pull Request dürfen angewendete Migrationen sich nicht ändern (Vergleich mit der PR-Basis);
  squawk (Version und SHA-256 gepinnt) prüft alle Migrationen nach `MIGRATIONS_LINT_AFTER` (Makefile, derzeit 25).
- **image:** baut das Server-Image, vergleicht dessen Binaries byte-genau mit denen von `scripts/build-release.sh`
  auf dem Runner und die Link-Seiten im Image mit `share/SHA256SUMS`, prüft User 65532 und fehlende Shell und macht
  einen Rauchtest gegen einen Wegwerf-Postgres, mit `SYMBOLON_SHARE_DIR` auf die Seiten im Image (der Server
  protokolliert ihre Hashes). Läuft auch bei Änderungen in `share/` und `spec/test-vectors/`.

### formal.yml

Baut das ProVerif-Image (`tools/proverif/Containerfile`, Basis per Digest gepinnt) und lässt `spec/formal/run.sh`
alle Modelle prüfen; jedes Modell hat 15 Minuten, der Job 60.

### nightly.yml

Mutationstests aller strengen Pakete mit mutonce (`make mutonce`, Gesamtwert ≥ 90 %) als Artefakt, langes Fuzzing jedes Pakets mit Fuzz-Targets (Matrix, 10 min je
Target) und der Differenztest von `core/cbor` gegen Python cbor2 (hash-gepinnt). Läuft nur auf dem Default-Branch;
in Forks sind Zeitpläne standardmäßig aus.

### tuf.yml

Signiert Snapshot und Timestamp der Update-Metadaten mit dem Online-Schlüssel, prüft die Seite wie ein Client und
veröffentlicht sie auf GitHub Pages. **Solange `release/tuf/1.root.json` fehlt (vor der Root-Zeremonie), endet
der Job mit einem Hinweis und `deploy` wird übersprungen** – der tägliche Lauf ist bis dahin grün. Nach der
Zeremonie schlägt er ohne `TUF_ONLINE_KEY` fehl; das ist Absicht (sonst liefe der Timestamp still ab).

### release.yml

Siehe [release.md](release.md) „Einen Release schneiden“: `gate` verlangt einen grünen `ci`-Lauf (Push) für genau
den getaggten Commit auf dem Default-Branch, dann Binaries, Extension, die Link-Seiten (`share`: reproduzierbarer
Build, muss `share/SHA256SUMS` ergeben; das Image baut sie ein zweites Mal und trägt sie unter
`/usr/share/symbolon/share`, OI-52), Image (nur per Digest), SBOMs, cosign, Provenance und ein Draft-Release, dessen
Notes mit den Hashes der Link-Seiten beginnen. `publish` wartet im Environment `release` auf die Freigabe und **scheitert, solange
`release/allowed_signers` keinen FIDO2-Schlüssel enthält** oder `SHA256SUMS.sig` im Draft fehlt.

## Einstellungen vor dem ersten Lauf

Ohne diese Einstellungen laufen `ci.yml`, `server-checks.yml`, `formal.yml` und `nightly.yml` trotzdem; sie
brauchen keine Secrets.

1. **Actions erlauben:** Settings → Actions → General → „Allow all actions and reusable workflows“ oder mindestens
   „Allow … actions created by GitHub“ plus die Drittanbieter `golangci/golangci-lint-action`,
   `docker/setup-buildx-action`, `docker/login-action` und `sigstore/cosign-installer`. Für Pull Requests aus Forks
   „Require approval for all outside collaborators“.
2. **Environments:** `scripts/github-environments.sh` (legt `release`, `tuf-online` und die späteren
   `release-*` an, Owner als Reviewer, nur Tags `v*.*.*` bzw. nur `main`). GitHub legt ein Environment, das ein
   Job nennt, sonst beim ersten Lauf ohne Schutzregeln selbst an – das Skript also **vor** dem ersten Tag und vor
   dem ersten Lauf von `tuf.yml` ausführen.
3. **Secret `TUF_ONLINE_KEY`** im Environment `tuf-online`, erst nach der Root-Zeremonie nötig (release.md,
   Abschnitt GitHub).
4. **Pages:** Source „GitHub Actions“, Custom Domain `updates.symbolon.space`, „Enforce HTTPS“; das Environment
   `github-pages` (legt Pages an) nur für `main`. Erst nötig, wenn `tuf.yml` etwas veröffentlicht.
5. **Rulesets:** `scripts/github-ruleset.sh` (idempotent, `--dry-run` zeigt die Aufrufe). Für `main`: kein
   Löschen, kein Force-Push, signierte Commits, alle Jobs von `ci.yml` als Required Checks (aus GitHub Actions,
   Branch aktuell), Änderungen nur per Pull Request mit Freigabe eines Code Owners (`.github/CODEOWNERS`). Solange
   der Owner allein ist, mit `--solo`: Admins dürfen einen Pull Request ohne Freigabe mergen (nur per Pull Request,
   nie per direktem Push; Checks und Signaturen gelten weiter), denn GitHub zählt die Freigabe des eigenen Pull
   Requests nie. Die pfadgefilterten Workflows (`server-checks`, `formal`) sind keine Required Checks, sonst
   blockieren PRs ohne passende Änderungen. Nach jeder Änderung an den Jobs von `ci.yml` das Skript erneut laufen
   lassen.
6. **Tags `v*`:** nur Admins legen sie an, niemand verschiebt oder löscht sie (beides im selben Skript);
   „Immutable releases“ an.
7. **GHCR:** Das Paket `symbolon-server` entsteht beim ersten Release privat; danach unter Packages auf öffentlich
   stellen und mit dem Repository verknüpfen (das Label `org.opencontainers.image.source` setzt der Workflow).
8. **Renovate** (`renovate.json`) als GitHub-App installieren, damit Pins und Digests aktuell bleiben.

## Der erste Lauf

Lokal geprüft (Branch `ci-bereit`, 2026-11-25): actionlint 1.7.12 mit shellcheck 0.11.0, zizmor 1.32.0, squawk
2.72.0, golangci-lint 2.15.0 (Release-Binary wie die Action), govulncheck, gitleaks 8.30.1 über alle Refs,
`go mod tidy -diff` in allen Modulen, `make generate-api` ohne Diff, die Befehle der Jobs `go` (Fuzzing mit 3 s
statt 30 s je Target), `server-db` (Postgres 18 mit demselben Digest), `ui`, `share`, `extension` (Node 24.22.2
im Container), `desktop-linux` und `desktop-cross` in einer sauberen Kopie aller versionierten Dateien mit leerem
Build-Cache, `make verify-reproducible` und der Image-Build von `server-checks` mit Podman (Binaries des Images
byte-gleich mit `scripts/build-release.sh`). Gemessen unter Last: `cmd/symbolon` braucht unter `-race` gut 8 min,
der go-Job ohne das lange Fuzzing etwa 45 min.

Lokale Stolperfalle, kein CI-Problem: Die D-Bus-Tests des Desktop-Moduls legen den Bus-Socket unter `TMPDIR` an;
ein langer `TMPDIR` überschreitet die 108 Zeichen eines Unix-Socket-Pfads, dann endet `dbus-daemon` sofort und
`privateBus` meldet `EOF`.

Nur auf GitHub prüfbar und daher beim ersten Lauf am ehesten rot:

- **android, android-emulator:** großer Image-Build (SDK, NDK) mit rootless Podman des Runners, KVM über die
  udev-Regel; Laufzeit und Plattenplatz des Runners (14 GB frei) sind knapp.
- **ssh-interop:** `sshd` als root auf dem Runner, zweiter Benutzer für die Peer-Prüfung.
- **desktop-linux:** Pakete aus Ubuntu 24.04 (WebKitGTK 4.1) statt Debian 13 wie lokal.
- **server-checks/image:** Docker mit BuildKit statt Podman; die Binaries des Images müssen mit denen des Runners
  übereinstimmen (gleiche Go-Version aus `go.mod` und Image).
- **formal:** Laufzeit aller Modelle gegen das 60-Minuten-Limit.
- **nightly:** Laufzeit des vollen mutonce-Laufs (4 Prozesse) und der Fuzz-Matrix.
- **repo-hygiene:** `pipx` und shellcheck kommen aus dem Runner-Image; eine neuere shellcheck-Version kann neue
  Befunde bringen.
- **ui, share, extension:** `npm audit` hängt von der Advisory-Datenbank am Tag des Laufs ab.
- **extension-e2e:** rootless Podman des Runners liest den Checkout als Benutzer `pwuser` des Images; lokal unter
  Podman (Fedora) geprüft, auf dem Runner nicht.

`server-checks.yml` und `formal.yml` sind pfadgefiltert; beim allerersten Push auf ein leeres Repository laufen
sie in der Regel mit, später nur bei passenden Änderungen.

## Lokal nachprüfen

```sh
# actionlint mit shellcheck (Image enthält beide)
podman run --rm -v "$PWD:/repo:ro" -w /repo --security-opt label=disable docker.io/rhysd/actionlint:1.7.12
# zizmor wie in repo-hygiene
podman run --rm -v "$PWD:/repo:ro" -w /repo --security-opt label=disable ghcr.io/zizmorcore/zizmor:1.32.0 \
  --format plain .github/workflows
# squawk: Binary wie in server-checks.yml laden, SHA-256 prüfen, dann
make lint-migrations SQUAWK=/pfad/zu/squawk
# golangci-lint: Release-Binary v2.15.0 (Prüfsummen-Datei des Releases), dann
golangci-lint run ./...
make vuln
go run github.com/zricethezav/gitleaks/v8@v8.30.1 git --redact --exit-code 1 --log-opts=--all .
```
