#!/usr/bin/env bash
# Creates an offline key of the TUF repository on a FIDO2 security key (spec/16 §2, docs/release.md
# "Schlüssel-Zeremonie"): ed25519-sk, resident, PIN and touch for every signature. The private key never leaves the
# token; the file in ~/.ssh is only a handle (recover it on another machine with ssh-keygen -K). Nothing is
# written into the repository; commit only the .pub file's line into a root via symbolon-tuf root.
#
# Usage: scripts/tuf/new-key.sh root|targets <name>     e.g. scripts/tuf/new-key.sh root yubikey-a
set -euo pipefail
role="${1:?usage: scripts/tuf/new-key.sh root|targets <name>}"
name="${2:?usage: scripts/tuf/new-key.sh root|targets <name>}"
case "$role" in root | targets) ;; *)
  echo "new-key: role must be root or targets (the release key is the one of release/allowed_signers)" >&2
  exit 2
  ;;
esac
case "$name" in *[!a-z0-9-]* | "")
  echo "new-key: name may only contain a-z, 0-9 and -" >&2
  exit 2
  ;;
esac
file="$HOME/.ssh/id_ed25519_sk_symbolon_tuf_${role}_${name}"
if [ -e "$file" ]; then
  echo "new-key: $file exists" >&2
  exit 1
fi
echo "Insert the security key '$name'; ssh-keygen asks for its PIN and a touch."
ssh-keygen -t ed25519-sk -O resident -O verify-required -O "application=ssh:symbolon-tuf-$role" \
  -C "tuf-$role@symbolon.space ($name)" -f "$file"
echo
echo "public key: $file.pub"
echo "fingerprint: $(ssh-keygen -l -f "$file.pub")"
echo "Write the fingerprint on paper next to the token; it is compared at every root ceremony."
