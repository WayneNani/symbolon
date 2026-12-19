# Symbolon. Local runs are throttled (nice, -p 4) so the workstation stays usable.
GOFLAGS_LOCAL := -p 4
CORE_PKGS     := ./core/...
# Strict packages (100 % statements and conditions, single-condition decisions). Only existing directories are
# listed, so a missing package never makes `go list` fail and silently empties a gate.
STRICT_DIRS   := $(wildcard core/cbor core/crypto core/logs core/items core/account core/text core/rpid core/sync core/machine core/sharelink core/health core/sshagent core/autofill core/importer core/emergency core/browserext core/tuf core/access core/requestlink core/icons core/mailconfirm core/tlog core/agent core/oidc core/autotype)
STRICT_PKGS   := $(addprefix ./,$(addsuffix /...,$(STRICT_DIRS)))

.PHONY: test race cover condcov fuzz vet vuln check cover-server generate-api

# cmd/symbolon takes about 10 minutes under -race on a loaded machine: longer than go test's default of 10.
TEST_TIMEOUT := 30m

test:
	nice -n 10 go test $(GOFLAGS_LOCAL) -timeout $(TEST_TIMEOUT) -count=1 ./...

race:
	nice -n 10 go test $(GOFLAGS_LOCAL) -timeout $(TEST_TIMEOUT) -race -count=1 ./...

# The CI splits the race run (docs/ci.md): race-rest is every package except cmd/symbolon and server/ (the server
# runs under -race in the server-db job, against Postgres); race-cli runs shard SHARD of SHARDS of cmd/symbolon's
# top-level tests, so SHARD=1..SHARDS together run every test once. Order: the slow tests of RACE_CLI_HEAVY (slowest
# first, measured under -race; a name that no longer exists is skipped), then the others sorted; dealt out like
# cards back and forth (1 2 3 4 4 3 2 1 …), so that the slow ones do not meet in one shard.
SHARDS ?= 4
SHARD  ?= 1
RACE_CLI_HEAVY := TestAnhaengeFaults TestImportExportFaults TestRecoveryReadFaults TestVaultForkFaults \
  TestForkFaults TestAccessCLISweeps TestAnhaengeReadFaults TestRotationReadFaults TestConfirmFaults TestSharingFaults \
  TestRecoveryRevokeFaults TestAccountExportFaults TestDeviceRemovalFaults TestLostRace TestAgentFaults
RACE_CLI_LIST = sed -nE 's/^func (Test[A-Za-z0-9_]+)\(t \*testing\.T\).*/\1/p' cmd/symbolon/*_test.go | LC_ALL=C sort | \
  awk -v heavy="$(RACE_CLI_HEAVY)" -v n=$(SHARDS) -v i=$(SHARD) ' \
    BEGIN { k = split(heavy, h, " "); for (j = 1; j <= k; j++) rank[h[j]] = j } \
    { if ($$0 in rank) H[rank[$$0]] = $$0; else R[++r] = $$0 } \
    END { for (j = 1; j <= k; j++) if (j in H) S[++m] = H[j]; for (j = 1; j <= r; j++) S[++m] = R[j]; \
          for (j = 1; j <= m; j++) { p = (j - 1) % (2 * n); if ((p < n ? p + 1 : 2 * n - p) == i) print S[j] } }'
.PHONY: race-rest race-cli race-cli-list
race-rest:
	@pkgs="$$(go list ./... | grep -v -e '/cmd/symbolon$$' -e '/server/')" && test -n "$$pkgs" && \
	  nice -n 10 go test $(GOFLAGS_LOCAL) -timeout $(TEST_TIMEOUT) -race -count=1 $$pkgs
race-cli-list:
	@$(RACE_CLI_LIST)
race-cli:
	@names="$$($(RACE_CLI_LIST) | paste -sd'|')" && test -n "$$names" && \
	  nice -n 10 go test -timeout $(TEST_TIMEOUT) -race -count=1 -run "^($$names)$$" ./cmd/symbolon

# Statement coverage gate: 100 % for strict packages, 95 % for the rest of core (spec/review-draft0.md C1).
cover:
	@pkgs="$$(go list $(STRICT_PKGS))" && test -n "$$pkgs" && nice -n 10 scripts/stmtcov.sh 100 $$pkgs
	@pkgs="$$(go list $(CORE_PKGS))" && test -n "$$pkgs" && nice -n 10 scripts/stmtcov.sh 95 $$pkgs

# Condition coverage gate (gobco): 100 % for strict packages, 95 % for the packages listed in CONDCOV95_DIRS
# (docs/engineering.md, testing standard 5). The server packages need a database: make condcov-server.
CONDCOV95_DIRS := $(wildcard core/client cmd/symbolon internal/witness internal/agentclient internal/agentproxy internal/agentsock internal/ctap internal/ctap/attestation internal/hidbroker internal/devicelayer internal/eso internal/broker internal/broker/job internal/broker/tokens internal/idpflow internal/importworker internal/directory internal/nmhost internal/pwned internal/keystore internal/keystore/secretbus internal/releaseflow internal/sshlocal internal/tufrepo internal/update internal/vaultapp mobile)
# The CI runs the gate in two parallel halves: the two slow packages (condcov-heavy) and everything else
# (condcov-light); `make condcov` runs both.
CONDCOV_HEAVY_DIRS := cmd/symbolon internal/vaultapp
.PHONY: condcov-light condcov-heavy
condcov: condcov-light condcov-heavy
condcov-light:
	@dirs="$$(go list -f '{{.Dir}}' $(STRICT_PKGS))" && test -n "$$dirs" && \
	  for d in $$dirs; do nice -n 10 scripts/condcov.sh 100 "./$${d#$(CURDIR)/}" || exit 1; done
	@for d in $(filter-out $(CONDCOV_HEAVY_DIRS),$(CONDCOV95_DIRS)); do nice -n 10 scripts/condcov.sh 95 "./$$d" || exit 1; done
condcov-heavy:
	@for d in $(filter $(CONDCOV_HEAVY_DIRS),$(CONDCOV95_DIRS)); do nice -n 10 scripts/condcov.sh 95 "./$$d" || exit 1; done

# Server condition coverage (gobco, >= 95 % per package) against a real Postgres: every package of server/ except
# the end-to-end test (tests only) and the test-database helper, and the broker's Postgres driver
# (internal/broker/pgroles, spec/22 BR-24). Like cover-server it needs
# SYMBOLON_TEST_DATABASE_URL and refuses to run without it, because the database tests would skip.
.PHONY: condcov-server
condcov-server:
	@if [ -z "$$SYMBOLON_TEST_DATABASE_URL" ]; then echo "condcov-server: SYMBOLON_TEST_DATABASE_URL is not set"; exit 1; fi
	@dirs="$$(go list -f '{{.Dir}}' ./server/... ./internal/broker/pgroles | grep -v -e /internal/e2e -e /internal/testdb)" && test -n "$$dirs" && \
	  for d in $$dirs; do nice -n 10 scripts/condcov.sh 95 "./$${d#$(CURDIR)/}" || exit 1; done

# Short fuzz run of every Fuzz target (30 s each, 2 workers).
fuzz:
	@for p in $$(go list ./...); do \
	  for f in $$(go test -list '^Fuzz' $$p 2>/dev/null | grep '^Fuzz'); do \
	    nice -n 10 go test -run='^$$' -fuzz="^$$f$$" -fuzztime=30s -parallel=2 $$p || exit 1; \
	  done; done

vet:
	go vet ./...

vuln:
	go tool -modfile=tools/go.mod govulncheck ./...

check: vet test race cover condcov vuln

# Server: statement coverage of server/ as a whole (>= 85 %, docs/engineering.md) against a real Postgres. Needs
# SYMBOLON_TEST_DATABASE_URL (superuser URL of a disposable cluster); the CI job server-db provides one.
cover-server:
	nice -n 10 scripts/servercov.sh 85

# API contract (Apache-2.0, shared by server and clients): lint the protos in api/ and regenerate api/gen
# (committed). buf runs from its own module (api/tools).
generate-api:
	cd api && go tool -modfile=tools/go.mod buf lint && go tool -modfile=tools/go.mod buf generate

# Mutation testing with mutonce (mutant schemata, a few ms per mutant; pinned in tools/go.mod). Score gate
# MUTONCE_MIN over all mutants of the strict packages, flaky mutants re-checked. MUTONCE points at another binary
# (e.g. a local checkout). Subset: make mutonce MUTONCE_DIRS="core/crypto core/cbor"; lines changed since a ref:
# make mutonce MUTONCE_FLAGS="-diff main" (the PR job, gate 95 %); report: MUTONCE_JSON=out/mutation/mutonce.json.
MUTONCE_DIRS ?= $(STRICT_DIRS)
MUTONCE_MIN  ?= 90

.PHONY: mutonce
mutonce:
	@scripts/mutonce.sh $(MUTONCE_MIN) $(addprefix ./,$(MUTONCE_DIRS))

# MC/DC (docs/engineering.md, testing standard 5) with mutonce: every condition of every decision with && or || shown
# to change the outcome on its own. make mcdc: strict packages, gate 100 % (CI job go). make mcdc-rest: the other
# packages of the root module, gate MCDC_MIN (CI job go). make mcdc-server: the server packages (the set of
# condcov-server), gate MCDC_MIN, against a real Postgres (CI job server-db; refuses to run without
# SYMBOLON_TEST_DATABASE_URL, as the database tests would skip). A decision mutonce cannot instrument counts as not
# covered.
MCDC_DIRS ?= $(CONDCOV95_DIRS) $(wildcard internal/sandbox internal/agentsock/sysdep)
MCDC_MIN  ?= 100

.PHONY: mcdc mcdc-rest mcdc-server
mcdc:
	@scripts/mcdc.sh 100 $(addprefix ./,$(STRICT_DIRS))
mcdc-rest:
	@scripts/mcdc.sh $(MCDC_MIN) $(addprefix ./,$(MCDC_DIRS))
mcdc-server:
	@if [ -z "$$SYMBOLON_TEST_DATABASE_URL" ]; then echo "mcdc-server: SYMBOLON_TEST_DATABASE_URL is not set"; exit 1; fi
	@dirs="$$(go list -f '{{.Dir}}' ./server/... ./internal/broker/pgroles | grep -v -e /internal/e2e -e /internal/testdb)" && \
	  test -n "$$dirs" && scripts/mcdc.sh $(MCDC_MIN) $$(for d in $$dirs; do printf './%s ' "$${d#$(CURDIR)/}"; done)

# Differential CBOR test against Python cbor2 (spec/review-draft0.md C6). tools/cbordiff (own module) writes core/cbor's
# verdict per case as a JSON report; tools/cbordiff/check.py decodes every case with cbor2 and fails only if core/cbor
# accepts what cbor2 rejects or decodes to a different value. Needs a Python with the hash-pinned requirements
# (CBORDIFF_PYTHON, e.g. a venv: pip install --require-hashes -r tools/cbordiff/requirements.txt).
CBORDIFF_PYTHON ?= python3
CBORDIFF_OUT    ?= out/cbordiff

.PHONY: cbordiff
cbordiff:
	@mkdir -p $(CBORDIFF_OUT)
	nice -n 10 go run -C tools/cbordiff . -out "$(CURDIR)/$(CBORDIFF_OUT)/report.json" \
	  -corpus "$(CURDIR)/core/cbor/testdata/fuzz/FuzzUnmarshal" \
	  -corpus "$$(go env GOCACHE)/fuzz/github.com/WayneNani/symbolon/core/cbor/FuzzUnmarshal"
	nice -n 10 $(CBORDIFF_PYTHON) -I tools/cbordiff/check.py "$(CBORDIFF_OUT)/report.json"

# Release builds (scripts/build-release.sh holds the flags). The CLI joins once cmd/symbolon exists.
RELEASE_PKGS  := server/cmd/symbolon-server server/cmd/symbolon-admin $(wildcard cmd/symbolon) $(wildcard cmd/symbolon-nm) $(wildcard cmd/symbolon-witness)
RELEASE_ARCHS := amd64 arm64

.PHONY: release-binaries verify-reproducible image lint-migrations

# Release binaries for linux/amd64 and linux/arm64 in out/release/linux_<arch>/ (scripts/release-verify.sh compares
# them with a draft release before the offline signature).
release-binaries:
	@for a in $(RELEASE_ARCHS); do \
	  GOOS=linux GOARCH=$$a RELEASE_GOFLAGS=-p=4 nice -n 10 scripts/build-release.sh out/release/linux_$$a $(RELEASE_PKGS) || exit 1; \
	done
	@cd out/release && sha256sum linux_*/*

# Builds symbolon-server twice from copies of the working tree in two different directories, the second with an
# empty build cache, and compares the binaries byte for byte (spec/review-draft0.md H6b). Scratch space: out/.
verify-reproducible:
	@mkdir -p out && tmp="$$(mktemp -d "$(CURDIR)/out/reproducible.XXXXXX")" && \
	  trap 'case "$$tmp" in "$(CURDIR)"/out/reproducible.?*) rm -rf -- "$$tmp";; esac' EXIT && \
	  for d in a second-build-b; do \
	    mkdir -p "$$tmp/$$d/src" && \
	    git ls-files -z --cached --others --exclude-standard | \
	      tar --null --ignore-failed-read -T - -cf - 2>/dev/null | tar -xf - -C "$$tmp/$$d/src" || exit 1; \
	  done && \
	  (cd "$$tmp/a/src" && RELEASE_GOFLAGS=-p=4 nice -n 10 scripts/build-release.sh "$$tmp/a/bin" server/cmd/symbolon-server) && \
	  (cd "$$tmp/second-build-b/src" && GOCACHE="$$tmp/gocache" RELEASE_GOFLAGS=-p=4 nice -n 10 \
	    scripts/build-release.sh "$$tmp/second-build-b/bin" server/cmd/symbolon-server) && \
	  (cd "$$tmp" && sha256sum a/bin/symbolon-server second-build-b/bin/symbolon-server) && \
	  cmp "$$tmp/a/bin/symbolon-server" "$$tmp/second-build-b/bin/symbolon-server" && \
	  echo "verify-reproducible: symbolon-server is byte-identical"

# Server container image (one build at a time, throttled). In a toolbox/distrobox: PODMAN="distrobox-host-exec podman".
# The binaries carry the commit of HEAD when the tracked files are unchanged (start-up log, symbolon-admin status);
# with local changes they say "commit unknown" rather than name a commit they were not built from.
PODMAN ?= podman
image:
	commit="$$(git diff --quiet HEAD 2>/dev/null && git rev-parse HEAD)"; \
	nice -n 10 $(PODMAN) build --build-arg "SYMBOLON_COMMIT=$$commit" -f server/deploy/Containerfile -t symbolon-server:dev .

# Optional icon service image (spec/19, docs/betrieb.md "Website-Icons").
.PHONY: image-icons
image-icons:
	nice -n 10 $(PODMAN) build -f server/deploy/Containerfile.icons -t symbolon-icons:dev .

# Kubernetes provider image (spec/21, docs/kubernetes.md): symbolon-eso alone, build context limited by its ignore file.
.PHONY: image-eso
image-eso:
	nice -n 10 $(PODMAN) build --ignorefile packaging/kubernetes/symbolon-eso.dockerignore \
	  -f packaging/kubernetes/Containerfile -t symbolon-eso:dev .

# Broker image (spec/22, docs/broker.md): symbolon-broker alone, build context limited by its ignore file.
.PHONY: image-broker
image-broker:
	nice -n 10 $(PODMAN) build --ignorefile packaging/broker/symbolon-broker.dockerignore \
	  -f packaging/broker/Containerfile -t symbolon-broker:dev .

# Optional mailer image of the email confirmation (spec/18 §10, docs/betrieb.md): symbolon-mailer alone.
.PHONY: image-mailer
image-mailer:
	nice -n 10 $(PODMAN) build -f server/deploy/Containerfile.mailer -t symbolon-mailer:dev .

# Dangerous locking and breaking changes in new migrations (squawk, version and checksum pinned in
# .github/workflows/server-checks.yml). Only the Up part: a Down section drops on purpose. goose wraps each file in a
# transaction unless it says `+goose NO TRANSACTION`. Migrations up to MIGRATIONS_LINT_AFTER are applied and never
# change (a fix is a new migration); they were written before squawk ran in CI and are not linted. Every newer one
# must pass all rules: start it with `SET LOCAL lock_timeout = '5s';` and `SET LOCAL statement_timeout = '5min';`
# (require-lock-timeout, require-statement-timeout) and suppress a deliberate finding on the line before the
# statement with `-- squawk-ignore <rule>` plus a reason.
SQUAWK                ?= squawk
MIGRATIONS_LINT_AFTER := 25
lint-migrations:
	@for f in $(wildcard server/migrations/*.sql); do \
	  n=$${f##*/}; n=$${n%%_*}; [ "$$n" -gt $(MIGRATIONS_LINT_AFTER) ] || continue; \
	  tx=$$(grep -q '^-- +goose NO TRANSACTION' $$f || echo --assume-in-transaction); \
	  sed '/^-- +goose Down/,$$d' $$f | $(SQUAWK) --pg-version 18 --reporter gcc $$tx --stdin-filepath $$f || exit 1; \
	done

# Recipient page of share links (spec/08 §7, SL-1) and submitter page of request links (spec/18 §8): reproducible
# build into share/dist (index.html, share.js, share.css, request.html, request.js, request.css with SRI) and the
# SHA-256 of the six files. share-verify builds in a fresh copy of the working tree
# (out/share.XXXXXX, left for inspection; out/ is ignored) with the locked tools and compares with the published
# hashes in share/SHA256SUMS (part of every release's notes; update it in the same commit as a change of the page).
# The server serves the files from SYMBOLON_SHARE_DIR.
SHARE_NPM ?= npm

.PHONY: share-page share-verify
share-page:
	cd share && $(SHARE_NPM) ci --ignore-scripts && nice -n 10 ./build.sh

share-verify:
	@mkdir -p out && tmp="$$(mktemp -d "$(CURDIR)/out/share.XXXXXX")" && \
	  git ls-files -z --cached --others --exclude-standard -- share spec/test-vectors | \
	    tar --null --ignore-failed-read -T - -cf - 2>/dev/null | tar -xf - -C "$$tmp" && \
	  cd "$$tmp/share" && $(SHARE_NPM) ci --ignore-scripts >/dev/null && nice -n 10 ./build.sh --check

# Browser extension (spec/14, docs/extension.md): lint, typecheck, tests with the coverage gate and the packages
# dist/symbolon-{chromium,firefox}.zip. The native-messaging host is cmd/symbolon-nm (a release binary);
# scripts/install-native-host.sh writes the user-level manifests.
EXTENSION_NPM ?= npm

.PHONY: extension
extension:
	cd extension && $(EXTENSION_NPM) ci --ignore-scripts && nice -n 10 $(EXTENSION_NPM) run lint && \
	  $(EXTENSION_NPM) run typecheck && nice -n 10 $(EXTENSION_NPM) run coverage && nice -n 10 $(EXTENSION_NPM) run zip

# End-to-end test of the extension in Chromium (OI-133, docs/extension.md "Ende-zu-Ende-Test"): the built extension,
# symbolon-nm and the test binary of internal/vaultapp (TestBrowserE2E: the app on the memserver) in the Playwright
# image, pinned by digest; its browser revision belongs to playwright-core in extension/e2e/package-lock.json, so
# both move together. The container has no network, sees the repository read-only and runs as its user pwuser;
# extension/e2e/run.sh installs the host for a throwaway profile and runs the test. In a toolbox:
# PODMAN="distrobox-host-exec podman". The test binary and the host land in out/extension-e2e (run.sh expects them).
PLAYWRIGHT_IMAGE      ?= mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579
EXTENSION_E2E_LIMITS  ?= --memory 3g --pids-limit 4096

.PHONY: extension-e2e
extension-e2e:
	cd extension && $(EXTENSION_NPM) ci --ignore-scripts && nice -n 10 $(EXTENSION_NPM) run build
	cd extension/e2e && $(EXTENSION_NPM) ci --ignore-scripts
	@mkdir -p out/extension-e2e
	CGO_ENABLED=0 nice -n 10 go build -trimpath -o out/extension-e2e/symbolon-nm ./cmd/symbolon-nm
	CGO_ENABLED=0 nice -n 10 go test -c -trimpath -o out/extension-e2e/vaultapp.test ./internal/vaultapp
	nice -n 10 $(PODMAN) run --rm --network none --user pwuser --shm-size 256m $(EXTENSION_E2E_LIMITS) \
	  --security-opt label=disable -v $(CURDIR):/src:ro $(PLAYWRIGHT_IMAGE) /src/extension/e2e/run.sh

# Desktop app (AP 2.2, docs/desktop.md), Linux amd64: reproducible container build (tools/desktop/Containerfile:
# debian 13 with GTK 3 and WebKitGTK 4.1, Go and Node pinned) that runs the desktop module's tests, builds the UI
# bundle, embeds it and starts the binary headless (smoke test). The binary lands in $(DESKTOP_OUT). SYMBOLON_VERSION
# and SYMBOLON_COMMIT (environment or make variables) are embedded as in release-binaries; unset: a "dev" build.
# desktop-check vets and tests the desktop module directly (needs the GTK/WebKitGTK headers and dbus-daemon).
DESKTOP_OUT  ?= out/desktop
DESKTOP_TAGS := desktop,production,webkit2_41

.PHONY: desktop desktop-check desktop-condcov
desktop:
	nice -n 10 $(PODMAN) build --jobs 1 --ignorefile tools/desktop/Containerfile.dockerignore -f tools/desktop/Containerfile \
	  --build-arg "SYMBOLON_VERSION=$(SYMBOLON_VERSION)" --build-arg "SYMBOLON_COMMIT=$(SYMBOLON_COMMIT)" \
	  --target binaries --output type=local,dest=$(DESKTOP_OUT) .
	@sha256sum $(DESKTOP_OUT)/symbolon-desktop

desktop-check:
	cd desktop && nice -n 10 go vet -tags $(DESKTOP_TAGS) ./... && nice -n 10 go test $(GOFLAGS_LOCAL) -count=1 ./...

# Android app (AP 3.1, AP 3.4, docs/android.md): the build environment is the image of tools/android/Containerfile
# (debian 13, OpenJDK 21, Go, gomobile, Android SDK and NDK pinned); the sources are mounted, the Gradle and Go
# caches live in the named volumes symbolon-android-gradle and symbolon-android-go. android-aar binds the core
# (package mobile) into android/app/libs/symbolon-core.aar; android-app runs the Kotlin unit tests and Android Lint
# and builds the debug and the (unsigned, R8) release APK; android-verify rewrites the Gradle dependency
# verification metadata after a dependency change. It starts from an empty Gradle cache (a volume of its own, removed
# afterwards): a warm cache skips metadata that a fresh resolution downloads, as the CI does, and the metadata would
# then lack its checksums.
ANDROID_IMAGE ?= localhost/symbolon-android:1
ANDROID_RUN_WITH = nice -n 10 $(PODMAN) run --rm --security-opt label=disable -v $(CURDIR):/src \
                 -v $(1):/cache/gradle -v symbolon-android-go:/cache/go $(ANDROID_IMAGE)
ANDROID_RUN    = $(call ANDROID_RUN_WITH,symbolon-android-gradle)

.PHONY: android-image android-aar android-app android-verify
android-image:
	nice -n 10 $(PODMAN) build --jobs 1 -f tools/android/Containerfile -t $(ANDROID_IMAGE) tools/android

android-aar:
	$(ANDROID_RUN) tools/android/build.sh aar

android-app:
	$(ANDROID_RUN) tools/android/build.sh app

android-verify:
	-$(PODMAN) volume rm symbolon-android-gradle-verify >/dev/null 2>&1
	$(call ANDROID_RUN_WITH,symbolon-android-gradle-verify) tools/android/build.sh verify
	$(PODMAN) volume rm symbolon-android-gradle-verify >/dev/null

# Emulator tests (docs/android.md "Emulator-Tests", OI-87): the instrumentation tests (Compose UI with the
# accessibility checks, FLAG_SECURE, manifest) and a smoke test of the debug APK on a headless emulator with KVM.
# Run make android-app first (it builds both APKs). The image is debian with the emulator's shared libraries;
# emulator, platform-tools and system image (pinned) live in the volume symbolon-android-emu (about 3.5 GB, remove
# with: podman volume rm symbolon-android-emu). Throttled: two emulator cores, 4 GiB guest RAM (the minimum the
# android-37 image accepts), the container limited to 6 GiB and 4096 processes, nice 10.
ANDROID_EMU_IMAGE ?= localhost/symbolon-android-emu:1
ANDROID_EMU_LIMITS ?= --memory 6g --pids-limit 4096

.PHONY: android-emulator-image android-emulator-test
android-emulator-image:
	nice -n 10 $(PODMAN) build --jobs 1 -f tools/android/Containerfile.emulator -t $(ANDROID_EMU_IMAGE) tools/android

android-emulator-test:
	nice -n 10 $(PODMAN) run --rm --security-opt label=disable --device /dev/kvm $(ANDROID_EMU_LIMITS) \
	  -v $(CURDIR):/src -v symbolon-android-emu:/emu $(ANDROID_EMU_IMAGE) tools/android/emulator.sh test

# Flatpak of the desktop app (AP 2.10, docs/release.md "Flatpak"): packaging/flatpak/build.sh in the image of
# flatpak/flatpak-github-actions (GNOME 50 SDK preinstalled, pinned by digest; --privileged because flatpak-builder
# runs bubblewrap). The sources are mounted read-only; repository, bundle and its file list land in $(FLATPAK_OUT).
# SYMBOLON_VERSION and SYMBOLON_COMMIT as for make desktop; SOURCE_DATE_EPOCH defaults to the time of the HEAD commit.
FLATPAK_IMAGE ?= ghcr.io/flathub-infra/flatpak-github-actions@sha256:f46f3abde0b52dea733a95958147b522fc70b2dfaa821ab26f6d51ff77f6068d
FLATPAK_OUT   ?= out/flatpak

.PHONY: flatpak
flatpak:
	@mkdir -p $(FLATPAK_OUT)
	epoch="$${SOURCE_DATE_EPOCH:-$$(git log -1 --format=%ct)}"; \
	nice -n 10 $(PODMAN) run --rm --privileged --security-opt label=disable -v $(CURDIR):/src:ro \
	  -v $(abspath $(FLATPAK_OUT)):/out -e "SYMBOLON_VERSION=$(or $(SYMBOLON_VERSION),dev)" \
	  -e "SYMBOLON_COMMIT=$(SYMBOLON_COMMIT)" -e "SOURCE_DATE_EPOCH=$$epoch" \
	  $(FLATPAK_IMAGE) /src/packaging/flatpak/build.sh

# Smoke test of the sandboxed app (OI-162, docs/release.md "Flatpak"): needs the bundle of make flatpak in
# $(FLATPAK_OUT). Builds the test binary of server/internal/e2e/flatpak (static), starts a throwaway Postgres without
# any network (pinned like server-checks.yml) and runs packaging/flatpak/smoke.sh in the flatpak image inside the
# database container's network namespace: only loopback, nothing is downloaded. The test runs as an unprivileged user
# without added capabilities; bubblewrap then builds the sandbox in a user namespace and mounts a fresh /proc there,
# which the kernel refuses while the container runtime masks paths below /proc (systempaths=unconfined unmasks them).
# Docker additionally blocks the namespaces in its seccomp profile and the mounts in its AppArmor profile
# (release.yml sets FLATPAK_SMOKE_SECURITY for that). The image has no user with uid 1000 and docker, unlike podman,
# adds none for --user; dbus-daemon then cannot look up the groups of a connecting client and drops every connection
# (the private test buses fail with "broken pipe"). So the test gets the image's passwd and group plus that user.
FLATPAK_PG_IMAGE       ?= docker.io/library/postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71
FLATPAK_SMOKE_SECURITY ?= --security-opt systempaths=unconfined

.PHONY: flatpak-smoke
flatpak-smoke:
	@test -f $(FLATPAK_OUT)/symbolon-desktop.flatpak || { echo "flatpak-smoke: no bundle in $(FLATPAK_OUT) (make flatpak)"; exit 1; }
	@mkdir -p $(FLATPAK_OUT)/smoke
	CGO_ENABLED=0 nice -n 10 go test -c -trimpath -o $(FLATPAK_OUT)/smoke/flatpak.test ./server/internal/e2e/flatpak
	$(PODMAN) run --rm $(FLATPAK_IMAGE) cat /etc/passwd | awk -F: '$$3 != 1000' > $(FLATPAK_OUT)/smoke/passwd
	echo 'smoke:x:1000:1000:smoke:/tmp:/bin/sh' >> $(FLATPAK_OUT)/smoke/passwd
	$(PODMAN) run --rm $(FLATPAK_IMAGE) cat /etc/group | awk -F: '$$3 != 1000' > $(FLATPAK_OUT)/smoke/group
	echo 'smoke:x:1000:' >> $(FLATPAK_OUT)/smoke/group
	db="symbolon-flatpak-smoke-$$$$"; \
	trap '$(PODMAN) rm -f "'"$$db"'" >/dev/null 2>&1 || true' EXIT; \
	$(PODMAN) run -d --rm --name "$$db" --network none -e POSTGRES_PASSWORD=postgres $(FLATPAK_PG_IMAGE) >/dev/null && \
	ready=false && for _ in $$(seq 1 60); do \
	  if $(PODMAN) exec "$$db" pg_isready -q -h 127.0.0.1 -U postgres; then ready=true; break; fi; sleep 1; \
	done && $$ready && \
	nice -n 10 $(PODMAN) run --rm --network "container:$$db" --user 1000:1000 $(FLATPAK_SMOKE_SECURITY) \
	  --security-opt label=disable -v $(abspath $(FLATPAK_OUT)):/out:ro \
	  -v $(abspath $(FLATPAK_OUT))/smoke/passwd:/etc/passwd:ro -v $(abspath $(FLATPAK_OUT))/smoke/group:/etc/group:ro \
	  -v $(CURDIR)/packaging/flatpak/smoke.sh:/smoke.sh:ro \
	  -e "SYMBOLON_TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable" \
	  $(FLATPAK_IMAGE) /bin/sh /smoke.sh

# Distribution packages (OI-76, docs/release.md "Pakete"): deb and rpm of symbolon, symbolon-server and
# symbolon-desktop from out/release (make release-binaries) and out/desktop (make desktop) into $(PACKAGES_OUT), packed
# by nfpm at the version pinned here (go run: module checksum database). SYMBOLON_VERSION is required;
# SOURCE_DATE_EPOCH defaults to the time of the HEAD commit.
NFPM_VERSION ?= v2.49.0
PACKAGES_OUT ?= out/packages

.PHONY: packages
packages:
	@GOBIN="$(abspath out/tools)" go install github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)
	SOURCE_DATE_EPOCH="$${SOURCE_DATE_EPOCH:-$$(git log -1 --format=%ct)}" SYMBOLON_VERSION="$(SYMBOLON_VERSION)" \
	  NFPM="$(abspath out/tools)/nfpm" scripts/packages.sh build $(PACKAGES_OUT)

# Condition coverage (gobco, >= 95 %) of the desktop module's packages without GTK (the D-Bus adapters and the shell
# headers). gobco copies the module into a temporary directory, so the relative replace of desktop/go.mod is
# rewritten to an absolute one in a modfile under out/condcov-desktop.
DESKTOP_CONDCOV_DIRS := internal/dbusapi internal/shell internal/portal
desktop-condcov:
	@mkdir -p out/condcov-desktop && \
	  sed 's#=> \.\./$$#=> $(CURDIR)#' desktop/go.mod > out/condcov-desktop/go.mod && \
	  cp desktop/go.sum out/condcov-desktop/go.sum && \
	  for d in $(DESKTOP_CONDCOV_DIRS); do \
	    CONDCOV_DIR=$(CURDIR)/desktop GOFLAGS=-modfile=$(CURDIR)/out/condcov-desktop/go.mod SYMBOLON_REPO=$(CURDIR) \
	      nice -n 10 scripts/condcov.sh 95 "./$$d" || exit 1; \
	  done
