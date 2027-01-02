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
| `ci.yml` | jeder Pull Request, Push auf `main`, von Hand, aus `nightly.yml` | `changes`, `go`, `race`, `race-core`, `race-vaultapp`, `race-cli` (vier Teile), `runtimesecret`, `gates`, `gates-rest`, `testgen`, `mutation-diff-part` (vier Teile) und `mutation-diff` (nur Pull Requests), `server-db`, `server-gates`, `ssh-interop`, `lint`, `ui`, `desktop-linux`, `android`, `android-emulator`, `desktop-cross`, `runtime`, `share`, `extension`, `extension-e2e` (die drei letzten optional, siehe `changes`), `repo-hygiene` | nichts |
| `macos.yml` | PR mit Änderungen an Code für macOS (`*_darwin*`, Swift, Objective-C, `internal/agentsock`, `internal/ctap`, `internal/sandbox`, Secure Enclave, `macos.sh`) oder dem Workflow, von Hand, aus `nightly.yml` | `macos` | nichts |
| `server-checks.yml` | PR/Push mit Änderungen an `server/`, `api/`, `core/`, `go.mod`, `go.sum`, `.dockerignore`, `Makefile`, `scripts/build-release.sh` oder dem Workflow | `migrations`, `image` | nichts |
| `formal.yml` | PR/Push mit Änderungen an `spec/formal/`, `tools/proverif/` oder dem Workflow | `proverif` | nichts |
| `nightly.yml` | täglich 19:17 UTC, samstags 20:47 UTC, von Hand | `advisories`, `codeql` (Matrix), `changed`, `full-ci` (ruft `ci.yml`), `macos` (ruft `macos.yml`), `mutation`, `typescript` (Matrix), `fuzz-jobs`, `fuzz` (Matrix), `fuzz-corpus`, `cbordiff`, `slhdsa`, `josediff`, `notediff`, `combinations`, `simulation`, `rebuild`, `android-reproducible`, `rebuild-release` | nichts |
| `tuf.yml` | alle 6 Stunden (Minute 17), Push auf `release/tuf/**` und `release/flatpak/**`, von Hand | `flatpak`, `publish`, `deploy` | Environment `tuf-online` mit Secret `TUF_ONLINE_KEY`, Pages |
| `release.yml` | Tag `v*.*.*` | `gate`, `binaries`, `extension`, `share`, `image`, `sign`, `draft`, `publish` | GHCR, Environment `release`, Offline-Signatur |

### ci.yml

Ziel ist ein Lauf von etwa 10 Minuten pro Push oder Pull Request (Abschnitt „Laufzeit“): Die langsamen Teile laufen
in eigenen Jobs parallel. GitHub lässt 20 Jobs zugleich laufen; die kurzen Jobs starten deshalb erst nach
`repo-hygiene`, damit die langen nicht auf einen Platz warten. Alle Go-Test-Jobs legen `TMPDIR` auf `/dev/shm` (RAM; die Fehler-Sweeps von
`cmd/symbolon` schreiben und `fsync`en tausende kleine Dateien).

- **changes:** entscheidet, ob die optionalen Jobs laufen: `android` und `android-emulator` bei Änderungen in
  `android/`, `mobile/` oder `tools/android/`, `extension-e2e` bei Änderungen in `extension/`, `ui/`,
  `cmd/symbolon-nm/`, `internal/`, `core/`, `api/` oder `server/`; beide auch bei `go.mod`, `go.sum`, `Makefile`
  und `ci.yml`. Verglichen wird im Pull Request mit der Basis, beim Push mit dem vorigen Kopf von `main`. Ein
  Start von Hand, der Aufruf aus `nightly.yml` und ein Push ohne brauchbaren Vorgänger lassen alles laufen. Ein
  übersprungener Job zählt für die Required Checks als bestanden.
- **go:** `go build`/`go vet`, die Tests ohne Race-Detektor (im Pull Request und beim Push ohne `cmd/symbolon` und
  `internal/vaultapp`, deren Tests auch in `race-cli`, `race-vaultapp` und `gates-rest` laufen; nachts alle; mit privatem `dbus-daemon` und swtpm für den
  TPM2-Schlüsselspeicher, `SYMBOLON_TEST_SWTPM=1`; die Server-Tests überspringen ohne Datenbank), die Tests von
  `tools/cbordiff` (`core/cbor` gegen den Fall-Generator des nächtlichen Vergleichs, unter einer Sekunde), `make vuln` und
  `make unicode-version` (`TestUnicodeVersion` von `core/text` im Wurzel-, Desktop- und gobind-Modul: die NFC-Tabellen
  jedes ausgelieferten Binarys haben die Unicode-Version des Formats, spec/01 EN-4a; ein Update von
  `golang.org/x/text` oder von Go, das sie ändert, scheitert hier). Fuzzing läuft nur nachts.
- **race-core, race:** `make race-core`, alles unter `core/` mit `-race` (`core/sync` und `core/crypto` in je vier Teilen), und `make race-rest`, alle übrigen Pakete außer `cmd/symbolon`, `internal/vaultapp` und `server/` (mit swtpm).
- **race-vaultapp:** `make race-vaultapp`: die Tests von `internal/vaultapp` in vier Teilen, denn nacheinander nutzen sie nur einen
  Kern; zwei Jobs `race-vaultapp-part` mit je zwei Teilen. `race-vaultapp` ist der Name, den die Regeln von `main` verlangen, und nur grün, wenn
  beide es sind.
- Alle Race-Läufe nehmen sechs Pakete der Standardbibliothek vom Detektor aus (`RACE_ON` im Makefile): die reine
  Rechnung von ML-DSA, ML-KEM, SHA-3, P-384 und Ed25519. Sie teilt keine Daten mit unserem Code, machte das Prüfen einer
  Signatur aber sechsmal so langsam. Unser Code und alles Übrige bleiben überwacht. Nicht mehr auffallen würde nur, dass
  jemand einen Puffer ändert, während allein eines dieser Pakete ihn liest.
- **race-cli-1 … race-cli-4:** `make race-cli SHARD=n SHARDS=4`: die Tests von `cmd/symbolon` in vier etwa gleich langen
  Teilen. `scripts/share-out.sh` verteilt nach der Dauer der langsamen Tests (`SECONDS_…` im Makefile); dass die Teile
  zusammen jeden Test genau einmal enthalten, prüft `TestTestParts`.
- **runtimesecret:** `make runtimesecret`: alles baut mit `GOEXPERIMENT=runtimesecret`, und die Pakete, deren
  Geheimnisse durch `crypto.Erase` laufen (`core/crypto`, Konto, Einträge, Logs, Sync, Notfallzugang, Maschinen,
  Agenten, `internal/vaultapp`), bestehen ihre Tests damit, einschließlich `internal/erasetest` (der Stack ist nach
  `Erase` gelöscht; spec/01 §14, MH-4). Release-Builds für Linux setzen das Experiment auch.
- **gates, gates-rest:** Bedingungsabdeckung und MC/DC mit mutonce, je Paket: in `gates` die strengen Pakete 100 %
  (`make mcdc`), die übrigen ≥ 90 % (`make mcdc-rest`, `cmd/symbolon` in `gates-rest`, der Rest in `gates`; braucht swtpm: die Tests von `internal/tpm2`, `internal/keystore/tpmstore` und dem TPM-Teil von
  `cmd/symbolon` laufen gegen einen Software-TPM), Entscheidungen mit `&&`/`||` überall vollständig; `gates` prüft dazu die
  Anweisungsabdeckung (`make cover`, jedes Paket von `core/` einmal, alle in einem Lauf). swtpm hält seinen Zustand unter `SYMBOLON_SWTPM_DIR=/tmp`, weil Ubuntus
  AppArmor-Profil für swtpm `/dev/shm` (`TMPDIR`) womöglich nicht erlaubt. Bis 2026-12-20 lief die Bedingungsabdeckung mit gobco in den Jobs `condcov` und `condcov-heavy`.
- **testgen:** `make test-testgen`: die Tests von `core/crypto`, `core/account`, `core/sync`, `core/emergency`,
  `core/access` und des Angriffs-Harness mit dem Build-Tag `symbolon_testgen`, also auf Konten der
  Test-Generation (spec/28 CM-17: ML-DSA-65, ML-KEM-768 + P-256, andere Labels und Längen). Danach
  `scripts/testgen-guard.sh`: `build-release.sh` lehnt Build-Tags ab, ein Release-Binary enthält die Test-Generation
  nicht (Marker `symbolon/testgen-`), und `symbolon_testgen` kompiliert nicht zusammen mit `production`.
- **mutation-diff-part, mutation-diff** (nur Pull Requests): mutonce auf den geänderten Zeilen der strengen Pakete in vier
  gleich großen Teilen (`make mutonce MUTONCE_FLAGS="-diff origin/<Basis> -shard n/4"`, Berichte als Artefakt).
  `mutation-diff` zählt sie zusammen (`scripts/mutonce-sum.sh`), nennt die Überlebenden und verlangt 95 %; fehlt ein Teil,
  ist es rot. Ohne geänderte Zeilen in den strengen Paketen sind alle nach einer halben Minute grün.
- **server-db:** die Server-Tests unter `-race` gegen einen Postgres-18-Service (Digest gepinnt), der
  Ende-zu-Ende-Test muss wirklich laufen, und `make generate-api` ohne Diff.
- **server-gates:** gegen denselben Service die Anweisungsabdeckung des Servers (`make cover-server`) sowie
  Bedingungsabdeckung und MC/DC der Server-Pakete (`make mcdc-server`, ≥ 90 % je Paket), danach die
  Ende-zu-Ende-Tests in der Test-Generation (`make test-testgen-server`): echte API und echtes Schema mit den
  größeren Bundles und Signaturen.
- **ssh-interop:** `scripts/interop-ssh.sh` gegen das OpenSSH und Git des Runners, als root über `sudo`.
- **lint:** golangci-lint (Version in der Action, Konfiguration `.golangci.yml`) über das Root-Modul. Renovate
  kennt die Version im `with: version:` der Action nicht; sie wird von Hand angehoben (das Release-Binary muss mit
  einer Go-Version gebaut sein, die mindestens der Sprachversion aus `go.mod` entspricht).
- **ui, share, extension:** `npm ci --ignore-scripts`, `npm audit signatures`, `npm audit --audit-level=moderate`,
  Lint, Typecheck, Tests mit Abdeckung (Eigenschaftstests mit festem Seed und wenigen Läufen); `share` vergleicht den reproduzierbaren Build mit `share/SHA256SUMS`,
  `extension` packt die ZIPs und prüft die Berechtigungen der Manifeste. Node kommt aus `*/.nvmrc`.
- **extension-e2e:** `make extension-e2e` (Podman des Runners, ohne Container-Grenzen): Erweiterung, Host und App
  im gepinnten Playwright-Image ohne Netz (docs/extension.md „Ende-zu-Ende-Test“); im selben Job `make ui-e2e`: die
  Oberfläche der App mit Server und Postgres (docs/desktop.md „Ende-zu-Ende-Test“); danach `npm audit signatures`
  für `extension/e2e`.
- **desktop-linux:** UI-Bundle bauen und einbetten, `make desktop-check` unter Xvfb (mit privatem `dbus-daemon`; der
  Test der Zwischenablage verlangt ein Display),
  `make desktop-mcdc` (mutonce, ≥ 90 % je Paket), Build mit WebKitGTK 4.1, Rauchtest unter Xvfb.
- **android:** baut das Image `tools/android/Containerfile` (Podman des Runners), bindet den Kern (gomobile), Unit-
  Tests, Android Lint und Release-APK (`make android-check`).
- **android-emulator:** baut die Debug- und die Test-APK selbst (`make android-apk`), statt auf `android` zu warten, mit dem Kern nur für die Architektur des Emulators; Emulator mit KVM in `tools/android/Containerfile.emulator`,
  Instrumentierungs- und Rauchtests. Zwei Jobs `android-emulator-part` mit je der Hälfte der Instrumentierungstests;
  `android-emulator` ist nur grün, wenn beide es sind.
- **runtime** (nur Pull Requests): nennt die Dauer jedes Jobs. Über 8 Minuten gibt es eine Warnung, über 12 Minuten ist der
  Job rot (docs/engineering.md, „Testing standard“ 12).
- **desktop-cross:** Cross-Compile der plattformunabhängigen Pakete für darwin und windows.
- **repo-hygiene:** gitleaks über die ganze Historie, actionlint (mit dem shellcheck des Runners), shellcheck
  über alle Skripte (`make lint-shell`, Version gepinnt), zizmor (offline; beide über `pipx`).

### macos.yml

Baut auf einem Mac mit Apple-Chip das App-Bundle (`tools/desktop/macos.sh`: cgo, Objective-C, Swift) und testet die
Pakete mit eigenem Mac-Code. Tests mit Touch ID und Secure Enclave überspringen sich dort; sie laufen von Hand auf einem
echten Mac. Ein eigener Workflow, weil GitHub zeitweise keinen Mac frei hat und den Job dann abbricht: So lässt er sich
sofort allein neu starten und macht `ci` nicht rot. Aus demselben Grund läuft er im PR nur bei Code für macOS: Macht
gemeinsamer Code die Mac-App kaputt, zeigt das der nächste nächtliche Lauf. Ein Release verlangt ihn immer.

### server-checks.yml

- **migrations:** Migrationen aus dem neuesten Release-Tag ab v1.0 dürfen sich nicht ändern (ohne einen solchen Tag
  prüft der Schritt nichts und sagt das); squawk (Version und SHA-256 gepinnt) prüft alle Migrationen.
- **image:** baut das Server-Image, vergleicht dessen Binaries byte-genau mit denen von `scripts/build-release.sh`
  auf dem Runner und die Link-Seiten im Image mit `share/SHA256SUMS`, prüft User 65532 und fehlende Shell und macht
  einen Rauchtest gegen einen Wegwerf-Postgres, mit `SYMBOLON_SHARE_DIR` auf die Seiten im Image (der Server
  protokolliert ihre Hashes). Läuft auch bei Änderungen in `share/` und `spec/test-vectors/`.

### formal.yml

Baut das ProVerif-Image (`tools/proverif/Containerfile`, Basis per Digest gepinnt) und lässt `spec/formal/run.sh`
alle Modelle prüfen; jedes Modell hat 15 Minuten, der Job 60.

### release.yml

Ablauf und Prüfungen stehen in `release.md` und `betrieb.md` „Release“. Für die Übergabe zwischen den Jobs gilt:

- **Artefakte sind nicht vertrauenswürdig.** Jeder Job eines Laufs kann die Artefakte der anderen ersetzen, auch einer
  mit reinen Leserechten, der fremde Werkzeuge ausführt (syft, npm). Job-Outputs kann er nicht ändern. Darum gibt
  jeder Job, der etwas baut, die Prüfsumme seiner Dateien als Output weiter (`scripts/artifact.sh sum`), und jeder Job,
  der sie lädt, vergleicht direkt nach dem Laden (`scripts/artifact.sh check`). Neue Downloads immer mit Namen und
  eigenem Verzeichnis, nie mit `pattern` oder direkt nach `assets/`; `TestReleaseWorkflowArtifacts` prüft das.
- **Der Job `sign`** übernimmt aus SBOMs, Paketen und Erweiterung genau die erwarteten Dateinamen
  (`scripts/artifact.sh take`); eine fehlende oder zusätzliche Datei bricht ab, keine kann ein anderes Asset ersetzen.
- **Grenze:** Der Inhalt der SBOMs ist nur so gut wie der Job, der sie erzeugt (OI-320).
- Die übrigen Workflows geben nur Test-Artefakte weiter (der Fuzz-Korpus für `cbordiff`); sie
  erreichen weder ein Secret noch einen Release.

### nightly.yml

- **advisories** (jede Nacht): `make vuln` und `npm audit --audit-level=moderate` aller Lockfiles (`ui`, `share`,
  `extension`, `extension/e2e`, `tools/stryker`). Das ist der Teil, dessen Ergebnis sich ohne Code-Änderung ändert.
- **codeql** (Matrix Go, TypeScript): verfolgt nicht vertrauenswürdige Eingaben durch den Code (`.github/codeql.yml`: Abfragen
  `security-extended` mit begründeten Ausnahmen). Funde stehen im Repository unter „Security“, sichtbar nur mit
  Schreibrecht, und machen keinen Lauf rot. Kotlin ist nicht dabei. Lokal: CodeQL-CLI, `codeql database create
  --codescanning-config=.github/codeql.yml` und `codeql database analyze`.
- **Uhrzeit und Umfang:** GitHub startet geplante Läufe Stunden später. Der Lauf von 02:17 UTC begann deshalb
  erst gegen 9 Uhr und hielt Pull Requests bis mittags auf (am 2. Januar 2027 wartete ein Job 42 min). Deshalb beginnt er
  abends, und `mutation` und `fuzz` belegen höchstens je fünf Plätze.
- **changed:** Der Rest läuft nur, wenn `main` seit dem letzten erfolgreichen Nachtlauf weitergegangen ist; auf
  demselben Code brächte der Mutationstest dasselbe Ergebnis. Samstags (20:47 UTC) und von Hand läuft immer alles.
- **full-ci:** ruft `ci.yml` auf (`workflow_call`), also jeden Job einschließlich Android und `extension-e2e`.
- **mutation** (Matrix, elf Shards): Mutationstests aller strengen Pakete mit mutonce, `make mutonce-shard SHARD=n
  SHARDS=11` (`scripts/mutonce-shard.sh`): Paket für Paket, jedes für sich ≥ 90 %, Berichte als Artefakt
  `mutation-reports-<n>`. Verteilt wird nach der gemessenen Dauer (`MUTONCE_MINUTES` im Makefile), das längste zuerst,
  immer an den Shard mit der wenigsten Arbeit. `core/sync` und `core/crypto` brauchen am längsten und sind in
  gleich große Teile geteilt (`MUTONCE_SPLIT`, `mutonce -shard`), jeder Teil mit derselben Schwelle. Ein neues Paket ist ohne Eintrag dabei.
  `TestMutonceShards` (`internal/releaseflow`, in jedem Pull Request) prüft, dass die Shards aus `nightly.yml` zusammen
  jedes strenge Paket genau einmal enthalten, ein geteiltes mit allen Teilen.
- **typescript** (Matrix `extension`, `share`, `ui`): zuerst die Eigenschaftstests mit fast-check mit 5000 Läufen und
  zufälligem Seed; ein Fehler nennt Seed, Pfad und das verkleinerte Gegenbeispiel und lässt sich mit
  `PROPERTY_SEED=<seed> PROPERTY_RUNS=5000 npx vitest run property` wiederholen. Danach Mutationstests mit Stryker
  (`scripts/stryker.sh <paket>`, Schwelle je Paket in `tools/stryker/stryker.config.mjs`), Berichte (JSON, HTML) als
  Artefakt `stryker-<paket>`. Pull Requests lassen die Eigenschaftstests mit festem Seed und 100 Läufen in den Jobs
  `ui`, `share` und `extension` mitlaufen, Mutationstests laufen dort nicht.
- **fuzz-jobs, fuzz:** langes Fuzzing aller Fuzz-Targets des Wurzelmoduls (Matrix, 10 min je Target).
  `scripts/fuzz.sh jobs` findet die Targets selbst und teilt ein Paket, das mehr als 50 min bräuchte, auf mehrere Jobs
  auf (`core/crypto` auf fünf); das Zeitlimit eines Jobs folgt aus der Zahl seiner Targets und der `fuzztime`.
  `TestFuzzJobs` prüft, dass jedes Target genau einmal vorkommt. Fehlt ein Target im Paket, ist der Job rot.
- **fuzz-corpus:** legt den erzeugten Korpus aller Fuzz-Jobs (`$GOCACHE/fuzz`) zu dem der vorigen Nächte und speichert
  ihn als einen GitHub-Cache (`fuzz-corpus-all-…`), auch wenn ein Target einen Fehler fand. Jeder Fuzz-Job lädt ihn, damit
  die Suche weitergeht statt beim eingecheckten Korpus neu zu beginnen, gleich in welchem Job ein Target landet. Ein
  manipulierter Korpus könnte nur das Fuzzing verschlechtern, er erreicht keinen Build und keinen Release.
- **cbordiff:** der Differenztest von `core/cbor` gegen Python cbor2 (hash-gepinnt), mit dem Korpus, den die Fuzz-Jobs
  von `core/cbor` in derselben Nacht erzeugt haben; fehlt er, ist der Job rot. Die Hälfte ohne cbor2 läuft auch in `go`.
- **josediff:** der Differenztest der eigenen Prüfung von OIDC-ID-Tokens (`core/crypto` jose.go, `core/oidc`, der
  Verifier des Brokers) gegen `github.com/coreos/go-oidc/v3` und `github.com/go-jose/go-jose/v4` im eigenen Modul
  `tools/josediff` (`make josediff`, nachts mit 10 min Fuzzing): gültige Tokens aller Schlüsselgrößen, ein Katalog
  von Angriffen und JWK-Set-Varianten, die bewussten Abweichungen. Er schlägt fehl, wenn Symbolon ein Token annimmt,
  das die Bibliotheken ablehnen, oder beide es verschieden lesen; strenger als die Bibliotheken darf Symbolon sein.
- **notediff:** der Differenztest der C2SP-Checkpoints des Transparenz-Logs (`core/tlog`, `core/crypto` note.go,
  spec/20 §2) gegen `golang.org/x/mod/sumdb/note` und `github.com/transparency-dev/formats` im eigenen Modul
  `tools/notediff` (`make notediff`, nachts mit 5 min Fuzzing je Target): Parser, Prüfschlüssel und Signaturen in beide
  Richtungen. Er schlägt bei jeder Abweichung fehl, die keine der im Test genannten strengeren Regeln (CP-3) erklärt.
- **combinations:** alle Kombinationen aus Rolle, Tresorart, Gerätezustand, Verbindung, angenommenem Besitzer,
  ausstehender Rotation und Vorgang gegen die Antwort der Spec (`testing/harness/combinations_test.go`, etwa eine
  Minute). Jeder Pull Request prüft in `go`, `race` und `testgen` eine Auswahl davon, in der jedes Paar vorkommt; alle
  laufen von Hand mit `SYMBOLON_COMBINATIONS=all go test -run '^TestCombinations' ./testing/harness`.
- **simulation:** die Simulation mehrerer Konten und Geräte (`testing/harness/simulation_test.go`,
  `scripts/simulation.sh`) mit zufälligem Seed, vier Gruppen nebeneinander, zusammen etwa 20 min. Im Pull Request läuft
  dieselbe Simulation kurz und mit festem Seed als Teil von `go` und `race`. Bei einem Fehler steht der Seed im Log, und
  das Gegenbeispiel liegt als Artefakt `simulation-counterexample` bei: nach `testing/harness/testdata/rapid/` legen
  und mit `go test ./testing/harness -v -run 'TestSimulation$/<Gruppe>' -rapid.steps=60 -rapid.failfile=…` wiederholen
  (dieselbe Schrittzahl wie im Lauf, sonst entsteht ein anderer Ablauf). Länger oder mit anderem Seed:
  `scripts/simulation.sh 1h 42`, Schritte je Lauf mit `SIMULATION_STEPS`.
- **rebuild:** `scripts/rebuild.sh --twice` auf dem Kopf von `main` (nur wenn er sich bewegt hat): Go-Binaries,
  Link-Seiten und Erweiterungs-Pakete zweimal in frischen Containern, die sich in Pfad, Benutzer, umask,
  Dateizeiten, Zeitzone, Locale und Parallelität unterscheiden, byte-genau verglichen; bei einer Abweichung beide
  Builds als Artefakt `rebuild-twice` für `diffoscope` (`release.md` „Selbst nachbauen“).
- **android-reproducible:** `make android-reproducible` baut Android-Bibliothek und Release-APK zweimal in frischen
  Containern (Kopie der eingecheckten Dateien, andere Zeitzone, ohne Go-Caches) und vergleicht sie Byte für Byte.
- **rebuild-release** (sonntags und von Hand): der neueste veröffentlichte Release, nachgebaut wie von Dritten
  (`scripts/rebuild.sh --release`) und gegen sein signiertes `SHA256SUMS` verglichen. Am Release ändert sich nichts;
  ein Fehlschlag heißt, dass festgenagelte Quellen (Images, Module, npm-Pakete, Debian-Snapshot) fehlen oder
  anderes liefern.

Läuft nur auf dem Default-Branch; in Forks sind Zeitpläne standardmäßig aus.

### tuf.yml

Signiert Snapshot und Timestamp der Update-Metadaten mit dem Online-Schlüssel, prüft die Seite wie ein Client und
veröffentlicht sie auf GitHub Pages. **Solange `release/tuf/1.root.json` fehlt (vor der Root-Zeremonie), endet
der Job mit einem Hinweis und `deploy` wird übersprungen** – der tägliche Lauf ist bis dahin grün. Nach der
Zeremonie schlägt er ohne `TUF_ONLINE_KEY` fehl; das ist Absicht (sonst liefe der Timestamp still ab).

### release.yml

Siehe [release.md](release.md) „Einen Release schneiden“: `gate` verlangt für genau den getaggten Commit auf dem
Default-Branch einen grünen vollen Lauf aller Jobs (`ci` von Hand gestartet) und einen grünen Lauf von `macos`, oder
einen grünen `nightly`-Lauf, der beides enthält. Der volle Lauf bricht einen noch laufenden `ci`-Lauf des Pushs ab: Er
enthält dessen Jobs, und nebeneinander warteten beide bis zu einer halben Stunde auf die 20 Plätze (29. Dezember
2026). Dann Binaries, Extension, die Link-Seiten (`share`: reproduzierbarer
Build, muss `share/SHA256SUMS` ergeben; das Image baut sie ein zweites Mal und trägt sie unter
`/usr/share/symbolon/share`, OI-52), Image (nur per Digest), SBOMs, cosign, Provenance und ein Draft-Release, dessen
Notes mit den Hashes der Link-Seiten beginnen. `publish` wartet im Environment `release` auf die Freigabe und **scheitert, solange
`release/allowed_signers` keinen FIDO2-Schlüssel enthält** oder `SHA256SUMS.sig` im Draft fehlt.

## Einstellungen vor dem ersten Lauf

Ohne diese Einstellungen laufen `ci.yml`, `macos.yml`, `server-checks.yml`, `formal.yml` und `nightly.yml` trotzdem; sie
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

## Laufzeit

Gemessen am 9. Dezember 2026 lokal auf 4 Kernen (`taskset`), mit leerem Build-Cache je Schritt wie in einem frischen
Job und `TMPDIR` im RAM: Build und vet 35 s, alle Tests 2,9 min, alle Tests unter `-race` 14,2 min (davon
`cmd/symbolon` 13,6 min, daher die vier Shards), `make mcdc` 0,7 min, `make mcdc-rest` 2,3 min, `make cover` 2,2 min,
`make condcov` (gobco) 7,6 min, `make mcdc-server` 1 min, `make cover-server` 1,2 min, `make condcov-server` 4 min. Mit
`TMPDIR` auf der verschlüsselten btrfs-Platte brauchten die Tests 17 min statt 2,9 und `make condcov` lief in das
10-Minuten-Limit von `cmd/symbolon`. Allein `TestOrgFaults` brauchte unter `-race` 5,2 min, weil seine fünf Sweeps nacheinander auf
den Resten der vorigen liefen; aufgeteilt in fünf Tests (`TestOrgFaults*`) sind es zusammen 17 s. Danach die vier
Shards von `race-cli` je 1,5–3,6 min einschließlich Kompilieren, `make mcdc-rest` 1,5 min und `make condcov-heavy`
1,9 min (auf 8 Kernen), `make condcov-light` 6,2 min. Seit mutonce v0.3.0 auch die einzelnen Bedingungen misst
(20. Dezember 2026, ohne gobco, lokal ohne `taskset`): `make mcdc` 26 s, `make mcdc-rest` 1,5 min, `make mcdc-server`
25 s, `make desktop-mcdc` 2 s; die Jobs `condcov` und `condcov-heavy` entfallen. Die Jobs von `ci.yml` sollten damit je unter 10 Minuten
bleiben; jeder hat ein Limit von 20 Minuten. In dieses Limit lief `race` am 22. Dezember 2026: Argon2id mit 256 MiB für
die TPM-PIN machte `internal/keystore/tpmstore` unter `-race` 8 min lang, `internal/vaultapp` 6 min. Seitdem leiten die
Tests von `tpmstore` jede PIN nur einmal ab (30 s), und `vaultapp` hat einen eigenen Job: lokal auf je 4 Kernen
`make race-rest` 5,7 min und `make race-vaultapp` 2 min.

Auf GitHub brauchte ein großer Pull Request am 24. Dezember 2026 (257 Go-Dateien) 29 min: `mutation-diff` 28 min, weil die
Teilung nach Operatoren einem Job fast die halbe Arbeit gab, und `race` 15 min; bei kleinen war `race` mit 11 bis 14 min der
längste Job. Deshalb die vier gleich großen Teile von `mutation-diff-part` (aus den Zeiten dieses Laufs berechnet: 12 min)
und `race-core`. Der nächste Pull Request brauchte damit 15 min: `gates` 14,8 min, weil drei Prüfungen nacheinander liefen und
die Anweisungsabdeckung die strengen Pakete zweimal testete, und `android-emulator` war erst nach 14,5 min fertig, weil er auf
`android` wartete und dieser 2 min auf einen Platz. Deshalb `gates-rest`, ein gemeinsamer Lauf für `make cover` (lokal
1,3 min statt 4,6 min auf GitHub) und die eigenen APKs in `android-emulator`.

Am 25. Dezember 2026 brauchte ein Pull Request 10 min (`race-core` 10,2, `go` 9,8, `race-cli-3` 8,8, `gates-rest` 8,2). Die
Tests von `cmd/symbolon` liefen dreimal, `core/sync` begann erst zur Hälfte, und die Teile von `race-cli` dauerten 4,8 bis
8,8 min. Deshalb die Auswahl in `go`, die Teile nach gemessener Dauer und die Hälfte von `make mcdc-rest` in `gates`.
Lokal war es fast immer die Platte: `testing.TempDir` nimmt `GOTMPDIR` vor `TMPDIR`, und auf btrfs warten die
Fehler-Sweeps auf `fsync`. `make test` legt die Dateien der Tests deshalb in den RAM (`scripts/ramtest.sh`, mit Obergrenze):
auf 16 Kernen 2,3 min statt fast 30, `make race` 12,5 min; dabei höchstens 0,7 GB Dateien und immer über 6 GB frei.

## Der erste Lauf

Lokal geprüft (Branch `ci-bereit`, 2026-11-25): actionlint 1.7.12 mit shellcheck 0.11.0, zizmor 1.32.0, squawk
2.72.0, golangci-lint 2.15.0 (Release-Binary wie die Action), govulncheck, gitleaks 8.30.1 über alle Refs,
`go mod tidy -diff` in allen Modulen, `make generate-api` ohne Diff, die Befehle der Jobs `go` (Fuzzing mit 3 s
statt 30 s je Target), `server-db` (Postgres 18 mit demselben Digest), `ui`, `share`, `extension` (Node 24.22.2
im Container), `desktop-linux` und `desktop-cross` in einer sauberen Kopie aller versionierten Dateien mit leerem
Build-Cache, `make verify-reproducible` und der Image-Build von `server-checks` mit Podman (Binaries des Images
byte-gleich mit `scripts/build-release.sh`). Laufzeiten der Jobs: Abschnitt „Laufzeit“.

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
- **repo-hygiene:** `pipx` und das shellcheck, mit dem actionlint die Skriptblöcke der Workflows prüft, kommen aus dem
  Runner-Image; eine neuere Version kann dort neue Befunde bringen.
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
# shellcheck wie in repo-hygiene
make lint-shell SHELLCHECK="pipx run --spec shellcheck-py==0.12.0.1 shellcheck"
# squawk: Binary wie in server-checks.yml laden, SHA-256 prüfen, dann
make lint-migrations SQUAWK=/pfad/zu/squawk
# golangci-lint: Release-Binary v2.15.0 (Prüfsummen-Datei des Releases), dann
golangci-lint run ./...
make vuln
make unicode-version
go run github.com/zricethezav/gitleaks/v8@v8.30.1 git --redact --exit-code 1 --log-opts=--all .
```
