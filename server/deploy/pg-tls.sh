#!/bin/sh
# TLS for Postgres without an internal CA (docs/betrieb.md, "TLS für Postgres"): creates a one-shot mini CA
# (ECDSA P-256) that may only ever sign the one database host name (name constraint), signs the server certificate
# for that name and deletes the CA key before it exits. Nothing else can ever be signed by this CA, so the
# certificate is pinned in effect: the server, the migration and the mailer trust db-ca.crt with
# sslmode=verify-full. Renewal is running the script again and replacing all three files (the Podman secrets
# symbolon-db-tls-cert, symbolon-db-tls-key and symbolon-db-ca).
#
# Usage: server/deploy/pg-tls.sh <db host name> <output directory>
#   e.g. server/deploy/pg-tls.sh symbolon-db /root/pg-tls
# Writes into the directory, which must not hold these files yet:
#   db-ca.crt    the mini CA's certificate (public; secret symbolon-db-ca)
#   server.crt   the database's certificate, SAN DNS:<name> (public; secret symbolon-db-tls-cert)
#   server.key   its private key, mode 0600 (secret symbolon-db-tls-key; delete the file after creating the secret)
# PG_TLS_DAYS sets the validity of both certificates (default 825 days; 1 to 3650).
#
# Prints only file names, the name and the expiry date; never a key. Needs OpenSSL 1.1.1 or newer. The CA key lives
# only in a private temporary directory (mode 0700, under TMPDIR) and is removed on every exit path.
set -eu

usage() {
  echo "usage: server/deploy/pg-tls.sh <db host name> <output directory>" >&2
  exit 2
}
[ "$#" -eq 2 ] || usage
name="$1"
out="$2"

# A DNS name in lowercase: labels of letters, digits and inner hyphens, at most 253 characters. This also keeps the
# name out of any OpenSSL syntax (it is written into a config file below).
case "$name" in
  '' | *[!a-z0-9.-]*) name='!' ;; # anything else, a newline included, fails the pattern below
esac
if [ "${#name}" -gt 253 ] || ! printf '%s\n' "$name" |
  grep -Eqx '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*'; then
  echo "pg-tls: the host name must be a lowercase DNS name such as symbolon-db or db.symbolon.internal" >&2
  exit 2
fi
days="${PG_TLS_DAYS:-825}"
case "$days" in
  '' | *[!0-9]* | 0*)
    echo "pg-tls: PG_TLS_DAYS must be a number of days from 1 to 3650" >&2
    exit 2
    ;;
esac
if [ "$days" -gt 3650 ]; then
  echo "pg-tls: PG_TLS_DAYS must be a number of days from 1 to 3650" >&2
  exit 2
fi
command -v openssl >/dev/null 2>&1 || {
  echo "pg-tls: openssl not found" >&2
  exit 1
}

umask 077
mkdir -p "$out"
for f in db-ca.crt server.crt server.key; do
  if [ -e "$out/$f" ] || [ -L "$out/$f" ]; then
    echo "pg-tls: $out/$f exists; use an empty directory" >&2
    exit 1
  fi
done

work="$(mktemp -d "${TMPDIR:-/tmp}/pg-tls.XXXXXXXXXX")"
cleanup() {
  # The CA key must not outlive the script: first the key itself, then the whole directory.
  rm -f "$work/ca.key"
  case "$work" in
    */pg-tls.??????????) rm -rf -- "$work" ;;
  esac
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

cat >"$work/ca.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Symbolon database CA for $name
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, permitted;DNS:$name
subjectKeyIdentifier = hash
EOF
cat >"$work/server.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $name
[v3_server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$name
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/ca.key" >/dev/null 2>&1
openssl req -new -x509 -config "$work/ca.cnf" -key "$work/ca.key" -sha256 -days "$days" \
  -set_serial "0x$(openssl rand -hex 16)" -out "$work/ca.crt" >/dev/null 2>&1
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/server.key" >/dev/null 2>&1
openssl req -new -config "$work/server.cnf" -key "$work/server.key" -sha256 -out "$work/server.csr" >/dev/null 2>&1
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -sha256 -days "$days" \
  -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/server.cnf" -extensions v3_server \
  -out "$work/server.crt" >/dev/null 2>&1
rm -f "$work/ca.key"

# The chain must verify for exactly this name before anything leaves the temporary directory.
openssl verify -CAfile "$work/ca.crt" -verify_hostname "$name" -x509_strict "$work/server.crt" >/dev/null 2>&1 || {
  echo "pg-tls: the new certificate does not verify; nothing written" >&2
  exit 1
}

cp "$work/server.key" "$out/server.key"
umask 022
cp "$work/ca.crt" "$out/db-ca.crt"
cp "$work/server.crt" "$out/server.crt"
chmod 0644 "$out/db-ca.crt" "$out/server.crt"
chmod 0600 "$out/server.key"

until="$(openssl x509 -in "$out/server.crt" -noout -enddate)"
echo "pg-tls: certificate for DNS:$name, ${until#notAfter=}; the CA key is deleted"
echo "pg-tls: wrote $out/db-ca.crt, $out/server.crt and $out/server.key (0600)"
