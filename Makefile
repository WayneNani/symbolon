# Symbolon. Local runs are throttled (nice, -p 4) so the workstation stays usable.
GOFLAGS_LOCAL := -p 4
CORE_PKGS     := ./core/...
# Strict packages (100 % statements and conditions, single-condition decisions). Only existing directories are
# listed, so a missing package never makes `go list` fail and silently empties a gate.
STRICT_DIRS   := $(wildcard core/cbor core/crypto core/logs core/items core/account core/text)
STRICT_PKGS   := $(addprefix ./,$(addsuffix /...,$(STRICT_DIRS)))

.PHONY: test race cover condcov fuzz vet vuln check cover-server generate-server

test:
	nice -n 10 go test $(GOFLAGS_LOCAL) -count=1 ./...

race:
	nice -n 10 go test $(GOFLAGS_LOCAL) -race -count=1 ./...

# Statement coverage gate: 100 % for strict packages, 95 % for the rest of core (spec/review-draft0.md C1).
cover:
	@pkgs="$$(go list $(STRICT_PKGS))" && test -n "$$pkgs" && nice -n 10 scripts/stmtcov.sh 100 $$pkgs
	@pkgs="$$(go list $(CORE_PKGS))" && test -n "$$pkgs" && nice -n 10 scripts/stmtcov.sh 95 $$pkgs

# Condition coverage gate (gobco), 100 % for strict packages.
condcov:
	@dirs="$$(go list -f '{{.Dir}}' $(STRICT_PKGS))" && test -n "$$dirs" && \
	  for d in $$dirs; do nice -n 10 scripts/condcov.sh 100 "./$${d#$(CURDIR)/}" || exit 1; done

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

# Single-condition decisions in strict packages (docs/engineering.md, testing standard 5).
# The analyzer binary is built into the Go build cache directory.
.PHONY: singlecond
singlecond:
	@bin="$$(go env GOCACHE)/symbolon-singlecond" && \
	  nice -n 10 go build -C tools/singlecond -o "$$bin" ./cmd/singlecond && \
	  nice -n 10 go vet $(GOFLAGS_LOCAL) -vettool="$$bin" $(STRICT_PKGS)

# Server: statement coverage of server/ as a whole (>= 85 %, docs/engineering.md) against a real Postgres. Needs
# SYMBOLON_TEST_DATABASE_URL (superuser URL of a disposable cluster); the CI job server-db provides one.
cover-server:
	nice -n 10 scripts/servercov.sh 85

# Server: lint the proto contract and regenerate server/proto/gen (committed). buf runs from its own module.
generate-server:
	cd server/proto && go tool -modfile=../tools/go.mod buf lint && go tool -modfile=../tools/go.mod buf generate
