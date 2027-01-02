# Symbolon. Local runs are throttled (nice, -p 4) so the workstation stays usable.
GOFLAGS_LOCAL := -p 4
CORE_PKGS     := ./core/...
# Strict packages (100 % statements and conditions, single-condition decisions). Only existing directories are
# listed, so a missing package never makes `go list` fail and silently empties a gate.
STRICT_DIRS   := $(wildcard core/cbor core/crypto core/tufpq core/logs core/items core/account core/text core/rpid core/sync core/machine core/sharelink core/health core/sshagent core/autofill core/importer core/emergency core/browserext core/tuf core/access core/requestlink core/linkkey core/icons core/mailconfirm core/tlog core/agent core/oidc core/autotype core/webauthn)
STRICT_PKGS   := $(addprefix ./,$(addsuffix /...,$(STRICT_DIRS)))

.PHONY: test race cover fuzz vet vuln check cover-server generate-api

# Longer than go test's default of 10 minutes, for a loaded machine.
TEST_TIMEOUT := 30m
# The tests' files in RAM, with a limit (scripts/ramtest.sh).
RAMTEST := nice -n 10 scripts/ramtest.sh

# The race detector, for every package but the plain arithmetic of the standard library's cryptography: those share no
# state with our code, and with them a signature check took six times as long as without the detector (docs/ci.md).
RACE_ON := -race $(foreach p,mldsa mlkem sha3 nistec/fiat edwards25519 edwards25519/field, \
  -gcflags=crypto/internal/fips140/$(p)=-race=false)

# Packages whose tests take minutes on one core run in PARTS parallel test runs (part-<n>-<package>), the others as
# usual (test-rest; core-rest and noncore-rest for the CI). test and race run everything. RACE="$(RACE_ON)": race detector.
SPLIT_PKGS := core/crypto core/sync internal/vaultapp
PARTS      := 1 2 3 4
parts       = $(foreach p,$(1),$(foreach n,$(PARTS),part-$(n)-$(p)))
# <test>=<seconds> of the slow tests, only for the balance (scripts/share-out.sh; measured on 2026-12-26, make slow-tests).
SECONDS_core/crypto := TestSLHACVPKeyGen=35 TestSLHFault=28 TestSLH=28 TestSLHACVPSigGen=26 \
  TestImportPrimitiveBoundaries=22 FuzzVerifySLH=21 TestDeriveTPMPIN=10 TestGenerateSSHKey=9 TestSLHSeedOrder=7
SECONDS_core/sync := TestRule_RV9_RaceAnywhere=24 TestRule_RV9_Crash=15 TestRule_RV9_CrashFork=14 \
  TestKeepPositionsFailures=13 TestUploadOrder=10
SECONDS_internal/vaultapp := TestLockSweepRotation=69 TestFaultSweeps=65 TestImportPasswordAndKDF=41 \
  TestWaitingVaultKinds=9 TestCheckContactKey=8 TestSaveToPersonal=7
SECONDS_cmd/symbolon := TestRemovalSweep=58 TestHealthFaults=51 TestAccessCLISweeps=48 TestAccountExportFaults=46 \
  TestSSHKeyReadFailures=45 TestSharingFaults=45 TestRecoveryRevokeFaults=45 TestRotationStoreFaults=44 \
  TestReuploadFaults=44 TestAnhaengeFaults=44 TestKeyChangeFaults=43 TestSSHLocalFiles=41 TestDeviceRemovalFaults=40 \
  TestForkFaults=39 TestSSHAgentStartFaults=38 TestRecoveryReadFaults=35 TestVaultForkFaults=34 \
  TestRotationOrgVault=30 TestTrashPurgeExpiredFaults=29 TestEmergencyFaults=25 TestForkResolveInterrupted=23 \
  TestMachineEdges=21 TestVaultAudit=17 TestAnhaengeReadFaults=17 TestAccountDeleteFaults=15 TestTransportFaults=15 \
  TestImportExportFaults=14 TestStoreFaults=9
# $(1) package directory, $(2) part, $(3) number of parts: the tests of the part, one per line (TestTestParts).
test_part = sed -nE 's/^func ((Test|Fuzz|Example)[A-Za-z0-9_]*)\(([a-z]+ \*testing\.[TF])?\).*/\1/p' $(1)/*_test.go | \
  scripts/share-out.sh $(2) $(3) "$(SECONDS_$(1))"
run_part  = names="$$($(call test_part,$(1),$(2),$(3)) | paste -sd'|' -)" && test -n "$$names" && \
  go test $(RACE) -timeout $(TEST_TIMEOUT) -count=1 -run "^($$names)$$" ./$(1)

.PHONY: test-parallel test-rest core-parallel core-rest noncore-rest $(call parts,$(SPLIT_PKGS))
test:
	@$(RAMTEST) $(MAKE) --no-print-directory -j 5 -Otarget test-parallel
race:
	@$(RAMTEST) $(MAKE) --no-print-directory -j 5 -Otarget test-parallel RACE="$(RACE_ON)"
test-parallel: $(call parts,$(SPLIT_PKGS)) test-rest
core-parallel: $(call parts,$(filter core/%,$(SPLIT_PKGS))) core-rest
define part_rule
part-$(1)-$(2):
	@$$(call run_part,$(2),$(1),$(words $(PARTS)))
endef
$(foreach p,$(SPLIT_PKGS),$(foreach n,$(PARTS),$(eval $(call part_rule,$(n),$(p)))))

# $(1): further grep options for packages to leave out; $(2): grep pattern of the packages to keep.
run_rest = pkgs="$$(go list ./... | grep -v $(foreach p,$(SPLIT_PKGS),-e '/symbolon/$(p)$$') $(1) | grep '$(2)')" && \
  test -n "$$pkgs" && go test $(RACE) $(GOFLAGS_LOCAL) -timeout $(TEST_TIMEOUT) -count=1 $$pkgs
test-rest:
	@$(call run_rest,,.)
core-rest:
	@$(call run_rest,,/symbolon/core/)
noncore-rest:
	@$(call run_rest,-e '/symbolon/core/' -e '/cmd/symbolon$$' -e '/server/',.)

# The race run of the CI (docs/ci.md): race-core is core/, race-vaultapp internal/vaultapp (HALF=1 or 2: two of its
# four parts), race-cli part SHARD of SHARDS of cmd/symbolon, race-rest every other package except server/ (which runs
# under -race in the job server-db, against Postgres).
SHARDS ?= 4
SHARD  ?= 1
.PHONY: race-core race-rest race-cli race-vaultapp test-part-list slow-tests
race-core:
	@$(RAMTEST) $(MAKE) --no-print-directory -j 4 -Otarget core-parallel RACE="$(RACE_ON)"
race-vaultapp:
	@$(RAMTEST) $(MAKE) --no-print-directory -j 4 -Otarget RACE="$(RACE_ON)" \
	  $(foreach n,$(if $(HALF),$(HALF) $(word $(HALF),3 4),$(PARTS)),part-$(n)-internal/vaultapp)
race-rest:
	@$(RAMTEST) $(MAKE) --no-print-directory noncore-rest RACE="$(RACE_ON)"
race-cli: RACE := $(RACE_ON)
race-cli:
	@$(call run_part,cmd/symbolon,$(SHARD),$(SHARDS))

# The tests of part SHARD of SHARDS of a package, and its slowest tests: make slow-tests PKG=core/sync.
PKG ?= core/sync
test-part-list:
	@$(call test_part,$(PKG),$(SHARD),$(SHARDS))
slow-tests:
	@$(RAMTEST) go test -count=1 -timeout $(TEST_TIMEOUT) -v ./$(PKG) | \
	  sed -nE 's/^--- [A-Z]+: ([^ ]+) \(([0-9.]+)s\)/\2 \1/p' | LC_ALL=C sort -rn | head -20

# Test generation (spec/28 CM-17): the tag symbolon_testgen adds a generation with other labels and other lengths
# (ML-DSA-65, ML-KEM-768 + P-256, a 160-byte seed) to core/crypto, and the packages of TESTGEN_PKGS run every test on
# accounts of that generation, so that anything that hard-wires generation 1 fails. scripts/testgen-guard.sh checks
# that no release can contain it. test-testgen-server runs the server's end-to-end tests the same way (needs
# SYMBOLON_TEST_DATABASE_URL, CI job server-db).
TESTGEN_PKGS := ./core/crypto/... ./core/account/... ./core/sync/... ./core/emergency/... ./core/access/... \
  ./testing/harness/...
.PHONY: test-testgen test-testgen-server
test-testgen:
	nice -n 10 go test $(GOFLAGS_LOCAL) -tags symbolon_testgen -count=1 $(TESTGEN_PKGS)
	@nice -n 10 scripts/testgen-guard.sh
test-testgen-server:
	@if [ -z "$$SYMBOLON_TEST_DATABASE_URL" ]; then echo "test-testgen-server: SYMBOLON_TEST_DATABASE_URL is not set"; exit 1; fi
	nice -n 10 go test $(GOFLAGS_LOCAL) -tags symbolon_testgen -count=1 ./server/internal/e2e/

# Statement coverage gate: 100 % for strict packages, 95 % for the rest of core (spec/review-draft0.md C1).
cover:
	@strict="$$(go list $(STRICT_PKGS))" && pkgs="$$(go list $(CORE_PKGS))" && test -n "$$strict" && test -n "$$pkgs" && \
	  nice -n 10 scripts/stmtcov.sh 95 "$$strict" $$pkgs

# runtime/secret (spec/01 §14, MH-4): build everything and test the packages whose secrets go through crypto.Erase
# with GOEXPERIMENT=runtimesecret, among them internal/erasetest (the stack is erased) and core/crypto's check of
# secret mode. Release builds for Linux set it too (scripts/build-release.sh). The toolchain of go.mod is called
# itself: an older go command crashes when it switches toolchains with an experiment it does not know.
RUNTIMESECRET_PKGS := ./core/crypto/... ./core/account ./core/items ./core/logs ./core/sync ./core/emergency \
  ./core/machine ./core/agent ./core/tufpq ./internal/erasetest ./internal/vaultapp
.PHONY: runtimesecret
runtimesecret:
	export PATH="$$(go env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOEXPERIMENT=runtimesecret; \
	  go build ./... && nice -n 10 go test $(GOFLAGS_LOCAL) -timeout $(TEST_TIMEOUT) -count=1 $(RUNTIMESECRET_PKGS)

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

# Unicode version of the NFC check (spec/01 EN-4a, OI-296): TestUnicodeVersion of core/text in every module that
# builds a shipped binary, since the desktop and gobind modules resolve golang.org/x/text on their own (a newer
# version required by one of their dependencies would change the tables of that binary only).
UNICODE_MODULES := . desktop android/gobind
.PHONY: unicode-version
unicode-version:
	@for m in $(UNICODE_MODULES); do \
	  (cd $$m && go test -count=1 -run '^TestUnicodeVersion$$' github.com/WayneNani/symbolon/core/text) || exit 1; \
	done

check: vet test race cover mcdc mcdc-rest vuln unicode-version

# Server: statement coverage of server/ as a whole (>= 85 %, docs/engineering.md) against a real Postgres. Needs
# SYMBOLON_TEST_DATABASE_URL (superuser URL of a disposable cluster); the CI job server-db provides one.
cover-server:
	nice -n 10 scripts/servercov.sh 85

# The checks of the CI jobs server-db and server-gates on this machine, on a throwaway container of the very Postgres
# the CI uses (read from ci.yml): another major version plans queries differently and hides failures. Builds the image
# too: its context leaves out files that a Go build here finds.
PG_IMAGE ?= docker.io/library/$(shell awk '$$1 == "image:" && $$2 ~ /^postgres:/ {print $$2; exit}' .github/workflows/ci.yml)

.PHONY: race-server server-checks
race-server:
	nice -n 10 go test $(GOFLAGS_LOCAL) $(RACE_ON) -count=1 -timeout 30m ./server/...

server-checks: generate-api image
	git diff --exit-code -- api/gen
	@PODMAN="$(PODMAN)" PG_IMAGE="$(PG_IMAGE)" scripts/with-postgres.sh port \
	  $(MAKE) -j2 -Otarget race-server cover-server mcdc-server test-testgen-server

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

# The nightly run in SHARDS parallel jobs (scripts/mutonce-shard.sh): shard SHARD runs its units one after the other,
# each with the gate MUTONCE_MIN of its own. A unit is a strict package; core/sync and core/crypto, which take the
# longest, are split into the equal parts MUTONCE_SPLIT (mutonce -shard). MUTONCE_MINUTES holds the duration of the slow units, for
# the balance only (nightly runs of 2026-12-25 and, for core/crypto, 2026-12-27 and 28: 57 and over 120 minutes). TestMutonceShards: the shards of the nightly run hold every strict package.
MUTONCE_SPLIT   := $(foreach n,1 2 3 4 5 6 7 8,core/sync:$(n)/8) $(foreach n,1 2 3 4,core/crypto:$(n)/4)
MUTONCE_MINUTES := $(addsuffix =50,$(filter core/sync:%,$(MUTONCE_SPLIT))) $(addsuffix =30,$(filter core/crypto:%,$(MUTONCE_SPLIT))) \
  core/logs=30 core/importer=16 core/sshagent=9 core/tuf=4 core/account=3
MUTONCE_SPLIT_DIRS := $(sort $(foreach u,$(MUTONCE_SPLIT),$(firstword $(subst :, ,$(u)))))
MUTONCE_UNITS := $(filter-out $(MUTONCE_SPLIT_DIRS),$(STRICT_DIRS)) \
  $(foreach u,$(MUTONCE_SPLIT),$(if $(filter $(firstword $(subst :, ,$(u))),$(STRICT_DIRS)),$(u)))

.PHONY: mutonce-shard mutonce-shard-list mutonce-strict-dirs mutonce-units
mutonce-shard:
	@MUTONCE_UNITS="$(MUTONCE_UNITS)" MUTONCE_MINUTES="$(MUTONCE_MINUTES)" scripts/mutonce-shard.sh run $(MUTONCE_MIN) $(SHARD) $(SHARDS)
mutonce-shard-list:
	@MUTONCE_UNITS="$(MUTONCE_UNITS)" MUTONCE_MINUTES="$(MUTONCE_MINUTES)" scripts/mutonce-shard.sh list $(SHARD) $(SHARDS)
mutonce-strict-dirs:
	@printf '%s\n' $(STRICT_DIRS)
mutonce-units:
	@printf '%s\n' $(MUTONCE_UNITS)

# MC/DC and condition coverage (docs/engineering.md, testing standard 5) with mutonce (scripts/mcdc.sh): every
# decision, also one with a single condition (an if, for or switch condition, a comparison: seen true and false),
# and in every decision with && or || each condition shown to change the outcome on its own. Gates per package:
# make mcdc: strict packages 100 % (CI job gates). make mcdc-rest: the other packages of the root module (MCDC_DIRS),
# MCDC_MIN per package (CI job gates-rest). make mcdc-server: every package of server/ except the end-to-end test and the
# test-database helper, and the broker's Postgres driver (internal/broker/pgroles, spec/22 BR-24), MCDC_MIN per
# package, against a real Postgres (CI job server-gates; refuses to run without SYMBOLON_TEST_DATABASE_URL, as the
# database tests would skip). In every package each decision with && or || is covered in full, whatever the gate.
# A decision mutonce cannot instrument counts as not covered. MCDC_MIN 90 % of the conditions is the former 95 % of
# gobco, which counted both outcomes of a condition: a condition seen only one way was half a gap there.
MCDC_DIRS ?= $(wildcard core/client cmd/symbolon internal/witness internal/atomicfile internal/agentclient internal/agentproxy internal/agentsock internal/ctap internal/ctap/attestation internal/hidbroker internal/devicelayer internal/eso internal/filelock internal/broker internal/broker/job internal/broker/tokens internal/idpflow internal/importworker internal/machinehost internal/directory internal/nmhost internal/pwned internal/keystore internal/keystore/secretbus internal/keystore/tpmstore internal/tpm2 internal/tpm2/relay internal/releaseflow internal/sshlocal internal/tufrepo internal/update internal/vaultapp mobile)
MCDC_MIN  ?= 90
# Hardening that runs in a child process or only when a system call fails (seccomp, Landlock, namespaces, prctl):
# no floor for the conditions, but every decision with && or || in full.
MCDC_ANDOR_DIRS ?= $(wildcard internal/sandbox internal/agentsock/sysdep)

.PHONY: mcdc mcdc-rest mcdc-server
mcdc:
	@scripts/mcdc.sh 100 $(addprefix ./,$(STRICT_DIRS))
# The TPM2 key store (internal/keystore/tpmstore, internal/tpm2, internal/hidbroker, cmd/symbolon; spec/07 KS-17…KS-25) is tested against swtpm:
# its tests run only with SYMBOLON_TEST_SWTPM set (internal/tpm2/swtpm), so mcdc-rest sets it and needs swtpm in PATH
# (Debian/Ubuntu: apt install swtpm; Fedora: dnf install swtpm). `make test` runs them when swtpm is installed.
SWTPM := $(shell command -v swtpm 2>/dev/null)
export SYMBOLON_TEST_SWTPM ?= $(if $(SWTPM),1,)
# MCDC_PART=1 or 2: half of the packages, for the CI jobs gates-rest and gates (cmd/symbolon takes half of the time).
MCDC_PART ?=
mcdc_dirs  = $(if $(MCDC_PART),$(shell printf '%s\n' $(MCDC_DIRS) | scripts/share-out.sh $(MCDC_PART) 2 "cmd/symbolon=40"),$(MCDC_DIRS))
mcdc-rest:
	@if [ -z "$$SYMBOLON_TEST_SWTPM" ]; then echo "mcdc-rest: swtpm is not installed (the TPM2 key store's tests need it)"; exit 1; fi
	@scripts/mcdc.sh $(MCDC_MIN) $(addprefix ./,$(mcdc_dirs))
	@scripts/mcdc.sh 0 $(addprefix ./,$(MCDC_ANDOR_DIRS))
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

# SLH-DSA (circl's sign/slhdsa behind core/crypto/slh.go, spec/16 §10.1): every ACVP signing vector of this
# package's variant (seven, about 7 s; the normal tests sign one).
.PHONY: slhdsa-acvp
slhdsa-acvp:
	SYMBOLON_SLHDSA_ACVP=all nice -n 10 go test -count=1 -run 'SLH' ./core/crypto

# OIDC ID tokens (core/crypto jose.go, core/oidc and the broker's verifier; spec/24 IP-10, spec/22 BR-15…BR-21) against
# go-oidc and go-jose in their own module tools/josediff: valid tokens, an attack catalogue, JWK set variants, the
# deliberate deviations and JOSEDIFF_FUZZTIME of fuzzing. Symbolon may be stricter than the libraries, never laxer.
JOSEDIFF_FUZZTIME ?= 2m
JOSEDIFF_PARALLEL ?= 2

.PHONY: josediff
josediff:
	nice -n 10 go test -C tools/josediff -count=1 ./...
	nice -n 10 go test -C tools/josediff -run '^$$' -fuzz FuzzVerify -fuzztime $(JOSEDIFF_FUZZTIME) \
	  -parallel $(JOSEDIFF_PARALLEL) .

# C2SP checkpoints of the transparency log (core/tlog note.go and cosigner.go, core/crypto note.go; spec/20 §2) against
# golang.org/x/mod/sumdb/note and github.com/transparency-dev/formats in their own module tools/notediff: parser,
# verifier keys and signatures in both directions, and NOTEDIFF_FUZZTIME of fuzzing per target. Symbolon refuses more
# only by the rules the tests name (CP-3), and accepts nothing the libraries refuse.
NOTEDIFF_FUZZTIME ?= 2m
NOTEDIFF_PARALLEL ?= 2

.PHONY: notediff
notediff:
	nice -n 10 go test -C tools/notediff -count=1 ./...
	for t in FuzzNote FuzzVerifierKey; do \
	  nice -n 10 go test -C tools/notediff -run '^$$' -fuzz "^$$t\$$" -fuzztime $(NOTEDIFF_FUZZTIME) \
	    -fuzzminimizetime 10x -parallel $(NOTEDIFF_PARALLEL) . || exit 1; \
	done

# Release builds (scripts/build-release.sh holds the flags). The CLI joins once cmd/symbolon exists.
RELEASE_PKGS  := server/cmd/symbolon-server server/cmd/symbolon-admin $(wildcard cmd/symbolon) $(wildcard cmd/symbolon-nm) $(wildcard cmd/symbolon-witness) $(wildcard cmd/symbolon-proxy) $(wildcard cmd/symbolon-broker)
RELEASE_ARCHS := amd64 arm64

.PHONY: release-binaries verify-reproducible image lint-migrations lint-shell

# Release binaries for linux/amd64 and linux/arm64 in out/release/linux_<arch>/ (scripts/release-verify.sh compares
# them with a draft release before the offline signature).
release-binaries:
	@for a in $(RELEASE_ARCHS); do \
	  GOOS=linux GOARCH=$$a RELEASE_GOFLAGS=-p=4 nice -n 10 scripts/build-release.sh out/release/linux_$$a $(RELEASE_PKGS) || exit 1; \
	done
	@cd out/release && sha256sum linux_*/*

# Builds every release binary for every release architecture twice on this machine, from copies of the working tree
# in two different directories, and compares them byte for byte (spec/review-draft0.md H6b). The second build runs
# with an empty build cache, umask 077, file times of now, another time zone and locale, and with settings that
# scripts/build-release.sh must override (GOAMD64, GOARM64, GOFIPS140, GOFLAGS). The independent check in fresh
# containers, also against a published release, is make rebuild (scripts/rebuild.sh). Scratch space: out/.
verify-reproducible:
	@mkdir -p out && tmp="$$(mktemp -d "$(CURDIR)/out/reproducible.XXXXXX")" && \
	  trap 'case "$$tmp" in "$(CURDIR)"/out/reproducible.?*) rm -rf -- "$$tmp";; esac' EXIT && \
	  for d in a second-build-b; do \
	    mkdir -p "$$tmp/$$d/src" && \
	    git ls-files -z --cached --others --exclude-standard | \
	      tar --null --ignore-failed-read -T - -cf - 2>/dev/null | tar -xf - -C "$$tmp/$$d/src" || exit 1; \
	  done && \
	  find "$$tmp/second-build-b/src" -exec touch {} + && \
	  for a in $(RELEASE_ARCHS); do \
	    (cd "$$tmp/a/src" && GOOS=linux GOARCH=$$a RELEASE_GOFLAGS=-p=4 nice -n 10 \
	      scripts/build-release.sh "$$tmp/a/bin/linux_$$a" $(RELEASE_PKGS)) && \
	    (cd "$$tmp/second-build-b/src" && umask 077 && GOCACHE="$$tmp/gocache" TZ=Pacific/Auckland LC_ALL=C \
	      GOAMD64=v3 GOARM64=v9.0 GOFIPS140=latest GOFLAGS=-tags=rebuild GOOS=linux GOARCH=$$a RELEASE_GOFLAGS=-p=2 \
	      nice -n 10 scripts/build-release.sh "$$tmp/second-build-b/bin/linux_$$a" $(RELEASE_PKGS)) || exit 1; \
	  done && \
	  (cd "$$tmp/a/bin" && sha256sum linux_*/*) && \
	  for f in "$$tmp"/a/bin/linux_*/*; do cmp "$$f" "$$tmp/second-build-b/bin/$${f#$$tmp/a/bin/}" || exit 1; done && \
	  echo "verify-reproducible: every release binary is byte-identical in both builds"

# Independent rebuild in fresh containers pinned by the commit (scripts/rebuild.sh, docs/release.md "Selbst
# nachbauen"): a release tag is compared with its signed SHA256SUMS, any other REF is built twice in two different
# environments. REBUILD_FLAGS: --release, --twice, --desktop, --keep. One container at a time.
REF           ?= HEAD
REBUILD_FLAGS ?=

.PHONY: rebuild
rebuild:
	PODMAN="$(PODMAN)" scripts/rebuild.sh $(REBUILD_FLAGS) $(REF)

# Server container image (one build at a time, throttled). In a toolbox/distrobox: PODMAN="distrobox-host-exec podman".
# The binaries carry the commit of HEAD when the tracked files are unchanged (start-up log, symbolon-admin status);
# with local changes they say "commit unknown" rather than name a commit they were not built from.
PODMAN ?= podman

# $(call IMAGE_BUILD,<name>,<arguments>) builds <name>:dev and removes what it replaces: the previous image and the
# build stages that are older than six hours (the newer ones are the build cache). Only the stages carry the label, so
# neither the image changes nor does anything of other projects go.
IMAGE_STAGE := space.symbolon.stage=dev
IMAGE_ID     = $(PODMAN) image ls -q --no-trunc $(1):dev
define IMAGE_BUILD
old="$$($(IMAGE_ID))"; \
	nice -n 10 $(PODMAN) build --layer-label $(IMAGE_STAGE) $(2) -t $(1):dev . || exit; \
	if [ -n "$$old" ] && $(PODMAN) image ls -q --no-trunc -f dangling=true | grep -qxF "$$old"; then $(PODMAN) image rm "$$old" >/dev/null; fi; \
	$(PODMAN) image prune -f --filter label=$(IMAGE_STAGE) --filter until=6h >/dev/null
endef

image:
	@commit="$$(git diff --quiet HEAD 2>/dev/null && git rev-parse HEAD)"; \
	$(call IMAGE_BUILD,symbolon-server,--build-arg "SYMBOLON_COMMIT=$$commit" -f server/deploy/Containerfile)

# Optional icon service image (spec/19, docs/betrieb.md "Website-Icons").
.PHONY: image-icons
image-icons:
	@$(call IMAGE_BUILD,symbolon-icons,-f server/deploy/Containerfile.icons)

# Kubernetes provider image (spec/21, docs/kubernetes.md): symbolon-eso alone, build context limited by its ignore file.
.PHONY: image-eso
image-eso:
	@$(call IMAGE_BUILD,symbolon-eso,--ignorefile packaging/kubernetes/symbolon-eso.dockerignore \
	  -f packaging/kubernetes/Containerfile)

# Broker image (spec/22, docs/broker.md): symbolon-broker alone, build context limited by its ignore file.
.PHONY: image-broker
image-broker:
	@$(call IMAGE_BUILD,symbolon-broker,--ignorefile packaging/broker/symbolon-broker.dockerignore \
	  -f packaging/broker/Containerfile)

# Optional mailer image of the email confirmation (spec/18 §10, docs/betrieb.md): symbolon-mailer alone.
.PHONY: image-mailer
image-mailer:
	@$(call IMAGE_BUILD,symbolon-mailer,-f server/deploy/Containerfile.mailer)

# Dangerous locking and breaking changes in migrations (squawk, version and checksum pinned in
# .github/workflows/server-checks.yml). Only the Up part: a Down section drops on purpose. goose wraps each file in a
# transaction unless it says `+goose NO TRANSACTION`. Every migration must pass all rules: start it with
# `set local lock_timeout = '5s';` and `set local statement_timeout = '5min';` (require-lock-timeout,
# require-statement-timeout) and suppress a deliberate finding on the line before the statement with
# `-- squawk-ignore <rule>` plus a reason.
SQUAWK ?= squawk
lint-migrations:
	@for f in $(wildcard server/migrations/*.sql); do \
	  tx=$$(grep -q '^-- +goose NO TRANSACTION' $$f || echo --assume-in-transaction); \
	  sed '/^-- +goose Down/,$$d' $$f | $(SQUAWK) --pg-version 18 --reporter gcc $$tx --stdin-filepath $$f || exit 1; \
	done

# Every shell script of the repository (shellcheck; the version is pinned in .github/workflows/ci.yml). Suppress a
# deliberate finding on the line before with `# shellcheck disable=<code> # <reason>`.
SHELLCHECK ?= shellcheck
lint-shell:
	git ls-files -z '*.sh' | xargs -0 $(SHELLCHECK)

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
# "symbolon-nm install" writes the user-level manifests.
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
# A pull request and a push run the short form (GITHUB_EVENT_NAME), everything else the long one.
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
	  --security-opt label=disable -v $(CURDIR):/src:ro -e GITHUB_EVENT_NAME $(PLAYWRIGHT_IMAGE) /src/extension/e2e/run.sh

# End-to-end test of the user interface (docs/desktop.md "Ende-zu-Ende-Test"): the desktop app's built UI in the same
# Chromium, on the app logic of internal/vaultapp, the API server and a throwaway Postgres (TestUI in
# server/internal/e2e). The containers have no network but each other.
.PHONY: ui-e2e
ui-e2e:
	cd ui && $(EXTENSION_NPM) ci --ignore-scripts && nice -n 10 $(EXTENSION_NPM) run build:desktop
	cd extension/e2e && $(EXTENSION_NPM) ci --ignore-scripts
	@mkdir -p out/ui-e2e
	CGO_ENABLED=0 nice -n 10 go test -c -trimpath -o out/ui-e2e/e2e.test ./server/internal/e2e
	PODMAN="$(PODMAN)" PG_IMAGE="$(PG_IMAGE)" scripts/with-postgres.sh inside sh -c 'exec nice -n 10 $(PODMAN) run --rm \
	  --network "container:$$PG_CONTAINER" --user pwuser --shm-size 256m $(EXTENSION_E2E_LIMITS) \
	  --security-opt label=disable -v $(CURDIR):/src:ro -e E2E_UI=/src/ui/dist-desktop -e E2E_HOST=/src/out/ui-e2e/e2e.test \
	  -e "SYMBOLON_TEST_DATABASE_URL=$$SYMBOLON_TEST_DATABASE_URL" \
	  $(PLAYWRIGHT_IMAGE) node --test --test-reporter=spec /src/extension/e2e/ui.test.mjs'

# Load test (docs/betrieb.md "Lasttest"), by hand only: devices with the real client against the API server and a
# throwaway Postgres that writes to disk. Two minutes; LOAD="accounts items-per-account".
LOAD ?= 100 200

.PHONY: load-test
load-test:
	PG_FSYNC=on PODMAN="$(PODMAN)" PG_IMAGE="$(PG_IMAGE)" SYMBOLON_LOAD="$(LOAD)" scripts/with-postgres.sh port \
	  go test -count=1 -v -run '^TestLoad$$' ./server/internal/e2e

# Desktop app (AP 2.2, docs/desktop.md), Linux amd64: reproducible container build (tools/desktop/Containerfile:
# debian 13 with GTK 3 and WebKitGTK 4.1, Go and Node pinned) that runs the desktop module's tests, builds the UI
# bundle, embeds it and starts the binary headless (smoke test). The binary lands in $(DESKTOP_OUT). SYMBOLON_VERSION
# and SYMBOLON_COMMIT (environment or make variables) are embedded as in release-binaries; unset: a "dev" build.
# desktop-check vets and tests the desktop module directly (needs the GTK/WebKitGTK headers and dbus-daemon).
DESKTOP_OUT  ?= out/desktop
DESKTOP_TAGS := desktop,production,webkit2_41

.PHONY: desktop desktop-check desktop-mcdc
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

.PHONY: android-image android-aar android-app android-check android-apk android-reproducible android-verify
android-image:
	nice -n 10 $(PODMAN) build --jobs 1 -f tools/android/Containerfile -t $(ANDROID_IMAGE) tools/android

# The CI job android-emulator-part needs the core for its emulator only; the job android builds it for every architecture.
android-aar:
	$(ANDROID_RUN) tools/android/build.sh aar $(if $(filter android-emulator-part,$(GITHUB_JOB)),android/amd64)

android-app android-check android-apk:
	$(ANDROID_RUN) tools/android/build.sh $(@:android-%=%)

# Builds the library and the release APK twice and compares them byte for byte: in this tree, then from a copy of its
# tracked files in a fresh container without the Go caches, in another time zone. Both see the sources as /src: Go
# records the path of the core module in the library, so the path is part of the build environment.
ANDROID_COPY ?= out/android-copy
android-reproducible:
	rm -rf android/app/build $(ANDROID_COPY)
	$(ANDROID_RUN) tools/android/build.sh release
	mkdir -p $(ANDROID_COPY) && git ls-files -z | tar --null -T - -c | tar -x -C $(ANDROID_COPY)
	nice -n 10 $(PODMAN) run --rm --security-opt label=disable -e TZ=Pacific/Kiritimati -v $(CURDIR)/$(ANDROID_COPY):/src \
	  -v symbolon-android-gradle:/cache/gradle $(ANDROID_IMAGE) tools/android/build.sh release
	cmp android/app/libs/symbolon-core.aar $(ANDROID_COPY)/android/app/libs/symbolon-core.aar
	cd android/app/build/outputs/apk/release && cmp app-release-unsigned.apk $(CURDIR)/$(ANDROID_COPY)/android/app/build/outputs/apk/release/app-release-unsigned.apk
	rm -rf $(ANDROID_COPY)
	@echo "android-reproducible: the library and the release APK are byte-identical in both builds"

android-verify:
	-$(PODMAN) volume rm symbolon-android-gradle-verify >/dev/null 2>&1
	$(call ANDROID_RUN_WITH,symbolon-android-gradle-verify) tools/android/build.sh verify
	$(PODMAN) volume rm symbolon-android-gradle-verify >/dev/null

# Emulator tests (docs/android.md "Emulator-Tests", OI-87): the instrumentation tests (Compose UI with the
# accessibility checks, FLAG_SECURE, manifest) and a smoke test of the debug APK on a headless emulator with KVM.
# Run make android-apk (or android-app) first. The image is debian with the emulator's shared libraries;
# emulator, platform-tools and system image (pinned) live in the volume symbolon-android-emu (about 3.5 GB, remove
# with: podman volume rm symbolon-android-emu). Throttled: two emulator cores, 4 GiB guest RAM (the minimum the
# android-37 image accepts), the container limited to 6 GiB and 4096 processes, nice 10.
ANDROID_EMU_IMAGE ?= localhost/symbolon-android-emu:1
ANDROID_EMU_LIMITS ?= --memory 6g --pids-limit 4096

.PHONY: android-emulator-image android-emulator-test
android-emulator-image:
	nice -n 10 $(PODMAN) build --jobs 1 -f tools/android/Containerfile.emulator -t $(ANDROID_EMU_IMAGE) tools/android

android-emulator-test:
	nice -n 10 $(PODMAN) run --rm --security-opt label=disable --device /dev/kvm $(ANDROID_EMU_LIMITS) $(if $(HALF),-e HALF=$(HALF)) \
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

# Smoke test of the sandboxed app and its FIDO device broker (OI-162, OI-280, docs/release.md "Flatpak"): needs both
# bundles of make flatpak in $(FLATPAK_OUT). Builds the test binary of server/internal/e2e/flatpak (static), starts a throwaway Postgres without
# any network (the one of the CI, PG_IMAGE) and runs packaging/flatpak/smoke.sh in the flatpak image inside the
# database container's network namespace: only loopback, nothing is downloaded. The test runs as an unprivileged user
# without added capabilities; bubblewrap then builds the sandbox in a user namespace and mounts a fresh /proc there,
# which the kernel refuses while the container runtime masks paths below /proc (systempaths=unconfined unmasks them).
# Docker additionally blocks the namespaces in its seccomp profile and the mounts in its AppArmor profile
# (release.yml sets FLATPAK_SMOKE_SECURITY for that). The image has no user with uid 1000 and docker, unlike podman,
# adds none for --user; dbus-daemon then cannot look up the groups of a connecting client and drops every connection
# (the private test buses fail with "broken pipe"). So the test gets the image's passwd and group plus that user.
FLATPAK_SMOKE_SECURITY ?= --security-opt systempaths=unconfined

.PHONY: flatpak-smoke
flatpak-smoke:
	@for b in symbolon-desktop symbolon-hid; do \
	  test -f $(FLATPAK_OUT)/$$b.flatpak || { echo "flatpak-smoke: no $$b.flatpak in $(FLATPAK_OUT) (make flatpak)"; exit 1; }; \
	done
	@mkdir -p $(FLATPAK_OUT)/smoke
	CGO_ENABLED=0 nice -n 10 go test -c -trimpath -o $(FLATPAK_OUT)/smoke/flatpak.test ./server/internal/e2e/flatpak
	$(PODMAN) run --rm $(FLATPAK_IMAGE) cat /etc/passwd | awk -F: '$$3 != 1000' > $(FLATPAK_OUT)/smoke/passwd
	echo 'smoke:x:1000:1000:smoke:/tmp:/bin/sh' >> $(FLATPAK_OUT)/smoke/passwd
	$(PODMAN) run --rm $(FLATPAK_IMAGE) cat /etc/group | awk -F: '$$3 != 1000' > $(FLATPAK_OUT)/smoke/group
	echo 'smoke:x:1000:' >> $(FLATPAK_OUT)/smoke/group
	PODMAN="$(PODMAN)" PG_IMAGE="$(PG_IMAGE)" scripts/with-postgres.sh inside sh -c 'exec nice -n 10 $(PODMAN) run --rm \
	  --network "container:$$PG_CONTAINER" --user 1000:1000 $(FLATPAK_SMOKE_SECURITY) \
	  --security-opt label=disable -v $(abspath $(FLATPAK_OUT)):/out:ro \
	  -v $(abspath $(FLATPAK_OUT))/smoke/passwd:/etc/passwd:ro -v $(abspath $(FLATPAK_OUT))/smoke/group:/etc/group:ro \
	  -v $(CURDIR)/packaging/flatpak/smoke.sh:/smoke.sh:ro \
	  -e "SYMBOLON_TEST_DATABASE_URL=$$SYMBOLON_TEST_DATABASE_URL" $(FLATPAK_IMAGE) /bin/sh /smoke.sh'

# Test of the Flatpak repository (scripts/flatpak-repo.sh): signing, installing and updating with the flatpak client.
.PHONY: flatpak-repo-test
flatpak-repo-test:
	nice -n 10 $(PODMAN) run --rm --privileged --network none --security-opt label=disable -v $(CURDIR):/src:ro \
	  $(FLATPAK_IMAGE) /src/packaging/flatpak/repo-test.sh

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

# MC/DC and condition coverage (mutonce, MCDC_MIN per package) of the desktop module's packages without GTK (the
# D-Bus adapters and the shell headers).
DESKTOP_MCDC_DIRS := internal/dbusapi internal/shell internal/portal
desktop-mcdc:
	@MCDC_DIR=$(CURDIR)/desktop SYMBOLON_REPO=$(CURDIR) scripts/mcdc.sh $(MCDC_MIN) $(addprefix ./,$(DESKTOP_MCDC_DIRS))
