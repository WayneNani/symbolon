-- The server compares the schema version with the migrations it was built with before it serves, and does not start
-- on an older or a newer schema (docs/betrieb.md, "Upgrade"). goose keeps the version in public.goose_db_version, which
-- belongs to app_owner; the runtime role may read the number and nothing else there, neither the times nor write. A
-- database before this migration has no version app_rw can read, which the server takes for what it is: too old.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

grant select (version_id) on public.goose_db_version to app_rw;

-- +goose Down
-- (forward only, like 00002: migrate down past 00001 instead)
