#!/bin/sh
# symbolon-admin for the Quadlet deployment (docs/betrieb.md, "symbolon-admin im Container"): runs the image's
# symbolon-admin in a throwaway container on the internal network, as the owner role, with exactly the image,
# database URL and host mapping of symbolon-migrate.container, so it always matches the deployed build and the
# database host name. Install as root:
#   install -m 0755 server/deploy/symbolon-admin-podman.sh /usr/local/sbin/symbolon-admin
# Then: symbolon-admin status | invite | delete-account <handle> [--yes] | audit-retention [<days>] | idp-clear <org>
# migrate normally runs as symbolon-migrate; its switch for a database of version 0.1 goes through this script.
#
# The owner credentials come from the Podman secret symbolon-pgpass-owner and never appear on the command line, in
# the environment of this script or in the journal. invite prints its token only to this terminal. Same hardening
# as the units: read-only root, no capability, no new privileges, own user namespace, non-root uid of the image.
# SYMBOLON_MIGRATE_UNIT points at another unit file (default /etc/containers/systemd/symbolon-migrate.container);
# PODMAN at another podman binary.
set -eu

unit="${SYMBOLON_MIGRATE_UNIT:-/etc/containers/systemd/symbolon-migrate.container}"
podman="${PODMAN:-podman}"
if [ ! -r "$unit" ]; then
  echo "symbolon-admin: cannot read $unit" >&2
  exit 1
fi

# value <key>: the value of the first uncommented line "<key>" of the unit, without the key.
value() {
  sed -n "s|^$1||p" "$unit" | head -n 1
}
image="$(value 'Image=')"
url="$(value 'Environment=SYMBOLON_MIGRATE_DATABASE_URL=')"
addhost="$(value 'AddHost=')"
case "$image" in
  '' | *REPLACE_WITH*)
    echo "symbolon-admin: no image digest in $unit (Image=)" >&2
    exit 1
    ;;
esac
if [ -z "$url" ]; then
  echo "symbolon-admin: no SYMBOLON_MIGRATE_DATABASE_URL in $unit" >&2
  exit 1
fi

set -- --entrypoint /usr/local/bin/symbolon-admin "$image" "$@"
if [ -n "$addhost" ]; then
  set -- --add-host "$addhost" "$@"
fi
# A terminal only when there is one, so the wrapper also works in scripts (status | ...).
if [ -t 0 ] && [ -t 1 ]; then
  set -- -it "$@"
fi
exec "$podman" run --rm --network symbolon --userns auto --read-only --cap-drop all \
  --security-opt no-new-privileges --pids-limit 64 --memory 256m \
  --secret symbolon-pgpass-owner,type=mount,target=/run/secrets/pgpass,uid=65532,gid=65532,mode=0400 \
  --secret symbolon-db-ca,type=mount,target=/run/secrets/db-ca.crt,mode=0444 \
  -e PGPASSFILE=/run/secrets/pgpass -e "SYMBOLON_MIGRATE_DATABASE_URL=$url" "$@"
