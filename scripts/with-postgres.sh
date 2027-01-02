#!/usr/bin/env bash
# Runs a command with a throwaway Postgres container and removes the container afterwards.
#
#   PODMAN=podman PG_IMAGE=postgres:… scripts/with-postgres.sh port|inside <command> [argument]…
#
# The command gets SYMBOLON_TEST_DATABASE_URL (a superuser URL, server/internal/testdb) and PG_CONTAINER, the
# container's name. "port": the database is on a free port of 127.0.0.1. "inside": the container has no network and no
# port; the URL holds for containers started with --network container:$PG_CONTAINER. PG_FSYNC=on writes to disk as in
# production (make load-test).
set -euo pipefail
mode="$1"
shift
read -ra podman <<< "${PODMAN:-podman}" # may be "distrobox-host-exec podman"
export PG_CONTAINER="symbolon-test-db-$$"
case "$mode" in
  port) network=(-p 127.0.0.1::5432) ;;
  inside) network=(--network none) ;;
  *) echo "with-postgres: unknown mode $mode" >&2; exit 2 ;;
esac
trap '"${podman[@]}" rm -f -v "$PG_CONTAINER" >/dev/null 2>&1 || true' EXIT # -v: the data too, 90 MB and more a run
"${podman[@]}" run -d --rm --name "$PG_CONTAINER" "${network[@]}" -e POSTGRES_PASSWORD=postgres "$PG_IMAGE" \
  -c "fsync=${PG_FSYNC:-off}" -c max_connections=300 >/dev/null
ready=false
for _ in $(seq 1 60); do
  if "${podman[@]}" exec "$PG_CONTAINER" pg_isready -q -h 127.0.0.1 -U postgres; then ready=true; break; fi
  sleep 1
done
if ! $ready; then echo "with-postgres: the database did not start" >&2; exit 1; fi
address=127.0.0.1:5432
if [ "$mode" = port ]; then address="$("${podman[@]}" port "$PG_CONTAINER" 5432)"; fi
export SYMBOLON_TEST_DATABASE_URL="postgres://postgres:postgres@$address/postgres?sslmode=disable"
"$@"
