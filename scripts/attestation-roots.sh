#!/usr/bin/env bash
# Attestation root list (spec/05 SK-4a 3, 6): checks the vendor's signature over its root bundle with the pinned
# signing key, then generates internal/ctap/attestation/roots.json from the sources (or, with --check, fails on any
# difference to the committed list).
# Usage: scripts/attestation-roots.sh [--check]
set -euo pipefail
cd "$(dirname "$0")/.."
src=internal/ctap/attestation/sources

# Yubico: the bundle yubico-ca-certs.txt is signed by a subkey of this primary key, which Yubico lists on
# https://developers.yubico.com/Software_Projects/Software_Signing.html.
yubico_primary=57A9DEED4C6D962A923BB691816F3ED99921835E

home="$(mktemp -d)"
trap 'rm -rf "$home"' EXIT
gpg() { command gpg --homedir "$home" --batch --no-tty --quiet "$@"; }
gpg --import "$src/yubico/signing-key.asc" 2>/dev/null
status="$(gpg --status-fd 1 --verify "$src/yubico/yubico-ca-certs.txt.sig" "$src/yubico/yubico-ca-certs.txt" 2>/dev/null || true)"
# VALIDSIG <signing key fpr> <date> <ts> <expire> <ver> <res> <pubkey algo> <hash algo> <class> <primary fpr>
if ! echo "$status" | awk -v p="$yubico_primary" '$2 == "VALIDSIG" && $NF == p { ok = 1 } END { exit !ok }'; then
  echo "attestation-roots: the Yubico bundle is not signed by $yubico_primary" >&2
  exit 1
fi

if [ "${1:-}" = "--check" ]; then
  go run ./internal/ctap/attestation/gen -check
else
  go run ./internal/ctap/attestation/gen
fi
