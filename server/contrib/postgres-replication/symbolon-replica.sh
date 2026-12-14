#!/bin/sh
# Replication helper for the Quadlet deployment with a second host (server/contrib/postgres-replication/README.md).
# UNSUPPORTED EXAMPLE, not part of Symbolon's releases and without a compatibility promise: read it, adapt it to
# your setup and test it (including a failover) before you rely on it. Install as root on both nodes:
#   install -m 0755 server/contrib/postgres-replication/symbolon-replica.sh /usr/local/sbin/symbolon-replica
#
#   symbolon-replica status
#       role of this node (primary or standby), replication and guard state.
#   symbolon-replica init-standby --primary-host NAME --primary-addr IP --wipe
#       turns THIS node into a standby of the primary: stops symbolon-server and symbolon-replguard here, copies the
#       primary with pg_basebackup inside the running symbolon-db container (same user namespace, so the files get
#       the right owner), swaps the data directory and starts the database as a standby. The old data directory
#       stays next to it as <PGDATA>.old-<time> until you delete it (it holds the same sensitive metadata).
#       NAME must be in the primary's database certificate (sslmode=verify-full); IP is where it is reached.
#   symbolon-replica promote --old-primary-is-down
#       turns THIS standby into the primary. Only after the old primary is fenced (powered off, or symbolon-server
#       and symbolon-db stopped there) and only if the replication was synchronous when it went away (the guard's
#       alert history, README.md): a standby that missed commits makes every client raise a rollback alarm.
#
# Credentials never appear on the command line: the standby reads the replicator password from the Podman secret
# symbolon-pgpass-replicator (mounted by symbolon-db.container.d/50-replication.conf). PODMAN points at another
# podman binary; SYMBOLON_STANDBY_NAME changes the application name (default symbolon_standby, as in the guard).
set -eu

podman="${PODMAN:-podman}"
standby="${SYMBOLON_STANDBY_NAME:-symbolon_standby}"
case "$standby" in
'' | *[!a-z0-9_]*)
  echo "symbolon-replica: SYMBOLON_STANDBY_NAME must match [a-z0-9_]+" >&2
  exit 1
  ;;
esac

die() {
  echo "symbolon-replica: $*" >&2
  exit 1
}

# psql <sql>: one value from the local database as the superuser over the container's socket.
psql() {
  "$podman" exec -u 70 symbolon-db psql -U postgres -d postgres -XAtq -v ON_ERROR_STOP=1 -c "$1"
}

running() {
  [ "$("$podman" container inspect -f '{{.State.Running}}' symbolon-db 2>/dev/null)" = true ]
}

status() {
  running || die "symbolon-db is not running"
  if [ "$(psql 'select pg_is_in_recovery()')" = t ]; then
    echo "role: standby"
    psql "select 'receiver: ' || status || ', last message ' || coalesce(last_msg_receipt_time::text, '-') ||
      ', from ' || coalesce(sender_host, '-') from pg_stat_wal_receiver"
  else
    echo "role: primary"
    echo "synchronous_standby_names: '$(psql 'show synchronous_standby_names')'"
    psql "select 'standby ' || application_name || ': ' || state || ', ' || sync_state || ', lag ' ||
      pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), flush_lsn)) from pg_stat_replication"
    if "$podman" container exists symbolon-replguard; then
      "$podman" exec symbolon-replguard /usr/local/bin/symbolon-replguard status || true
    else
      echo "guard: not running"
    fi
  fi
}

init_standby() {
  host="" addr="" wipe=""
  while [ $# -gt 0 ]; do
    case "$1" in
    --primary-host)
      [ $# -ge 2 ] || die "--primary-host needs a value"
      host="$2"
      shift 2
      ;;
    --primary-addr)
      [ $# -ge 2 ] || die "--primary-addr needs a value"
      addr="$2"
      shift 2
      ;;
    --wipe) wipe=1; shift ;;
    *) die "unknown argument $1" ;;
    esac
  done
  [ -n "$host" ] || die "--primary-host is missing"
  [ -n "$addr" ] || die "--primary-addr is missing"
  case "$host$addr" in *[!A-Za-z0-9.:-]*) die "host name or address has invalid characters" ;; esac
  [ -n "$wipe" ] || die "this replaces the local database; confirm with --wipe"
  running || die "symbolon-db is not running (start it with the replication drop-in first)"
  if [ "$(psql 'select pg_is_in_recovery()')" = f ]; then
    echo "note: this node is a primary now; its data will be replaced by the copy of $host" >&2
  fi

  systemctl stop symbolon-server.service symbolon-replguard.service 2>/dev/null || true
  pgdata="$("$podman" exec symbolon-db printenv PGDATA)"
  [ -n "$pgdata" ] || die "cannot read PGDATA of symbolon-db"
  new="$(dirname "$pgdata")/standby-new"
  conninfo="host=$host hostaddr=$addr port=5432 user=replicator passfile=/run/secrets/replpass sslmode=verify-full sslrootcert=/run/secrets/db-ca.crt application_name=$standby"

  "$podman" exec -u 70 symbolon-db rm -rf "$new"
  echo "copying the primary (pg_basebackup) ..."
  "$podman" exec -u 70 symbolon-db pg_basebackup -D "$new" -X stream -C -S "$standby" -R -c fast -d "$conninfo" ||
    die "pg_basebackup failed (an old slot $standby on the primary? drop it there: select pg_drop_replication_slot('$standby'))"
  # Explicit settings after those of -R (the last line wins): the slot, and no synchronous standby, so that this
  # node, once promoted, does not wait for a standby it does not have yet (the guard turns it back on).
  "$podman" exec -i -u 70 symbolon-db sh -c "cat >> '$new/postgresql.auto.conf'" <<CONF
primary_conninfo = '$conninfo'
primary_slot_name = '$standby'
synchronous_standby_names = ''
CONF

  systemctl stop symbolon-db.service
  mnt="$("$podman" volume mount symbolon-db)"
  rel="${pgdata#/var/lib/postgresql/}"
  [ "$rel" != "$pgdata" ] || die "PGDATA $pgdata is not below the volume /var/lib/postgresql"
  old="$mnt/$rel.old-$(date +%Y%m%d%H%M%S)"
  mv "$mnt/$rel" "$old"
  mv "$mnt/$(dirname "$rel")/standby-new" "$mnt/$rel"
  "$podman" volume unmount symbolon-db >/dev/null
  systemctl start symbolon-db.service
  [ "$(psql 'select pg_is_in_recovery()')" = t ] || die "the database did not start as a standby"
  echo "standby running; old data directory: $old (delete it once the standby is verified)"
  status
}

promote() {
  [ "${1:-}" = --old-primary-is-down ] || die "confirm with --old-primary-is-down (fence the old primary first)"
  running || die "symbolon-db is not running"
  [ "$(psql 'select pg_is_in_recovery()')" = t ] || die "this node is not a standby"
  psql "select 'last message from the old primary: ' || coalesce(last_msg_receipt_time::text, 'never') ||
    ' (status ' || status || ')' from pg_stat_wal_receiver" || true
  psql "alter system set synchronous_standby_names = ''" >/dev/null
  psql 'select pg_reload_conf()' >/dev/null
  [ "$(psql 'select pg_promote(true, 60)')" = t ] || die "pg_promote did not finish within 60 s"
  echo "promoted; next: systemctl start symbolon-server symbolon-replguard, point the reverse proxy or DNS here,"
  echo "then rebuild the old primary as a standby: symbolon-replica init-standby on that node"
}

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
status) status ;;
init-standby) init_standby "$@" ;;
promote) promote "$@" ;;
*) die "usage: symbolon-replica status | init-standby --primary-host NAME --primary-addr IP --wipe | promote --old-primary-is-down" ;;
esac
