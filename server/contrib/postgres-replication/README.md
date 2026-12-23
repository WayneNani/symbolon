# Synchronous Postgres replication to a second host (contrib, unsupported)

> **Not supported. A starting point, not a part of Symbolon.**
>
> - This directory is an **example** for people who want to build their own replication. It is **not part of
>   Symbolon's releases**: neither the release binaries nor the server image contain `symbolon-replguard`, and
>   nothing here is installed by the shipped deployment (`server/deploy/`).
> - There is **no compatibility promise**: it may change or disappear in any commit, without a migration path.
> - It is **not covered by the project's security reviews or its formal models** (spec/, spec/formal/). The CI only
>   builds it and runs its tests, so it does not rot.
> - **Review and test it for your own setup before you use it**, failover included, and read the scripts and units
>   before you run them as root.
> - **Failover is manual.** Nothing promotes the standby; an operator decides and runs `symbolon-replica promote`.
> - **There is a data-loss window.** The guard switches the primary to asynchronous replication when the standby
>   has not confirmed for 7 s (default timeout) and back to synchronous once the standby has streamed with a flush
>   lag of at most 16 MiB for 5 s. While it is asynchronous (`degraded`, also `restoring`), the standby may lack
>   acknowledged commits; promoting it then loses them, and every client reports that as a server rollback.
> - **For production high availability use an established tool**, for example
>   [Patroni](https://patroni.readthedocs.io/) with `synchronous_mode` (and a three-member DCS such as etcd), or
>   [CloudNativePG](https://cloudnative-pg.io/) on Kubernetes with synchronous replicas.

## What it is

Postgres of a Podman Quadlet deployment (docs/betrieb.md, Variante A) replicates by streaming replication
**synchronously** to a hot standby on a second host. If the primary fails, an operator promotes the standby by
hand.

| Path | What |
|---|---|
| `replguard/` | Go package of the guard: pure state machine, pgx adapter, state file and `status` |
| `cmd/symbolon-replguard/` | the guard (`run`, `status`, `help`), role `repl_guard` |
| `Containerfile` | image of the guard only; build it yourself, none is published |
| `quadlet/symbolon-repl.network` | network of the database for the route to the other node only |
| `quadlet/symbolon-db.container.d/50-replication.conf` | drop-in for `symbolon-db`: replication network, published port, secrets |
| `quadlet/symbolon-replguard.container`, `.volume` | the guard next to the primary, its state file |
| `quadlet/pg_hba-replication.conf` | lines to add to the shipped `pg_hba.conf` |
| `symbolon-replica.sh` | helper on both nodes: `status`, `init-standby`, `promote` |
| `replguard/testdata/repl_guard.sql` | the guard's role for the database tests |

**Why synchronous.** Clients detect every loss of acknowledged writes as a rollback (spec/03 FR-2, spec/07) and
raise a security alarm; witnesses stop co-signing (docs/betrieb.md, 6b). An asynchronous standby that misses the
last seconds when the primary fails triggers exactly that. Synchronously, the primary acknowledges a commit only
after the standby has written it to its disk. Cost: one LAN round trip plus an `fsync` on the standby, about 1–10 ms
per commit depending on the SSD (`pg_test_fsync` in the standby's container measures the disk's part); next to a
sync that goes over the internet and TLS anyway, that does not show.

**What does not fit:** storage replication of the hypervisor (e.g. ZFS replication) copies at intervals and loses
the last commits. Automatic failover needs three votes; with two hosts a second primary can appear, and clients see
that as a fork. That is why this example keeps promotion a deliberate manual step, and why the tools above (with a
third member) are the better choice for automatic failover.

## The guard (`symbolon-replguard`)

Without a standby every synchronous commit would hang. `symbolon-replguard` runs next to the primary and keeps a
missing standby from blocking writes: when the standby has not confirmed (row in `pg_stat_replication` with
`state = 'streaming'` and `sync_state = 'sync'`) for the timeout, it sets `synchronous_standby_names = ''` with
`ALTER SYSTEM` and reloads (mode `degraded`, log `replication degraded`). When the standby has streamed with a flush
lag of at most 16 MiB for 5 s, it sets `FIRST 1 ("<standby>")` again (mode `restoring`); the mode becomes `sync` once
the standby is synchronous and has flushed the WAL position seen at its first synchronous observation (log
`replication synchronous`). At start the mode follows the current setting (non-empty: `sync`, empty: `degraded`).
An error talking to Postgres changes nothing; a setting changed by someone else is adopted as at start (warning).
A client waits at most about the timeout. While the primary is `degraded` or `restoring`, the standby is **not**
current and must not be promoted, so the state belongs in the monitoring (setup, step 8).

Role, created by the operator as superuser (Postgres 15 or later; with Postgres 17 or later `allow_alter_system`
must stay on). The function grant holds in one database only: run it in the database the guard connects to
(`postgres`):

```sql
CREATE ROLE repl_guard LOGIN PASSWORD '…' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT pg_monitor TO repl_guard;
GRANT ALTER SYSTEM ON PARAMETER synchronous_standby_names TO repl_guard;
GRANT EXECUTE ON FUNCTION pg_reload_conf() TO repl_guard;
```

Never pass `synchronous_standby_names` on the server's command line (`-c`, e.g. in the container's command): it
wins over `postgresql.auto.conf`, so the guard's `ALTER SYSTEM` would have no effect. A value in `postgresql.conf`
is fine as the start value; `postgresql.auto.conf` overrides it. The standby connects with
`application_name=<standby>` in its `primary_conninfo`.

| Variable | Meaning |
|---|---|
| `SYMBOLON_REPLGUARD_DATABASE_URL` | role `repl_guard` on the primary, e.g. `postgres://repl_guard@symbolon-db:5432/postgres?sslmode=verify-full&sslrootcert=/run/secrets/db-ca.crt`; password via `PGPASSFILE` (required for `run`) |
| `SYMBOLON_INSECURE_DB` | `true` allows a URL without `verify-full` (local development only) |
| `SYMBOLON_REPLGUARD_STANDBY` | `application_name` of the standby, `[a-z0-9_]{1,63}`; default `symbolon_standby` |
| `SYMBOLON_REPLGUARD_TIMEOUT` | unconfirmed this long → asynchronous; `2s` to `60s`, default `7s` |
| `SYMBOLON_REPLGUARD_INTERVAL` | observation interval; `200ms` to `5s` and shorter than the timeout, default `1s` |
| `SYMBOLON_REPLGUARD_STATE` | absolute path of the state file (required) |

The state file (written atomically, mode 0644) is
`{"mode":"sync|degraded|restoring","since":"<RFC 3339>","lsn":"0/3000060","updated":"<RFC 3339>"}`: `lsn` is the
WAL position at the switch (`degraded`), the position the standby must flush (`restoring`) or where sync began
(`sync`). It is rewritten on every change and otherwise every 5 s, and only after a successful observation.
`symbolon-replguard status` (same environment) prints it in one line and exits 0 for `sync`, 1 for `degraded` or
`restoring`, 2 when the file is missing, unreadable or not updated for more than 3 × interval + 10 s (guard dead or
primary unreachable). Promote the standby only after `status` exited 0: in any other mode it may lack committed
transactions.

## Setup

Both hosts get the same units, so primary and standby can swap roles. In the example the primary is
`db-a.example.internal` (`192.0.2.10`), the standby `db-b.example.internal` (`192.0.2.20`). The subnets
`10.89.250.0/28` (network `symbolon`) and `10.89.253.0/29` (`symbolon-repl`) are examples as in `server/deploy/`.

1. **Image of the guard**, from the repository root, on both hosts (or build once and copy it):
   `podman build -f server/contrib/postgres-replication/Containerfile -t localhost/symbolon-replguard .`
2. **Certificate:** the Postgres certificate of each host also names the host itself
   (`SAN DNS:symbolon-db, DNS:db-a.example.internal`); the standby checks it (`sslmode=verify-full`).
3. **Units:** in addition to Variante A, copy `quadlet/symbolon-repl.network`,
   `quadlet/symbolon-db.container.d/50-replication.conf`, `quadlet/symbolon-replguard.container` and
   `quadlet/symbolon-replguard.volume` to `/etc/containers/systemd/`. In `symbolon-repl.network` enter the address
   of the **other** host (route), in the drop-in the host's **own** address (`PublishPort=`). Add the lines of
   `quadlet/pg_hba-replication.conf` with both host addresses to `/etc/symbolon/pg_hba.conf`, before the final
   `reject` lines. Install `symbolon-replica.sh` as `/usr/local/sbin/symbolon-replica`.
4. **Secrets** on both hosts: `symbolon-pgpass-replicator` (line `*:5432:replication:replicator:<password>`),
   `symbolon-pgpass-replguard` (line `*:5432:postgres:repl_guard:<password>`), plus the existing `symbolon-db-ca`.
5. **Roles and settings** on the primary (`pg_basebackup` copies the settings along; not as `-c` in the Quadlet,
   or the guard cannot change `synchronous_standby_names`):
   ```
   podman exec -it symbolon-db psql -U postgres
   create role replicator login replication;
   \password replicator
   create role repl_guard login;
   \password repl_guard
   grant pg_monitor to repl_guard;
   grant alter system on parameter synchronous_standby_names to repl_guard;
   grant execute on function pg_reload_conf() to repl_guard;
   alter system set wal_sender_timeout = '5s';
   alter system set wal_receiver_timeout = '5s';
   alter system set wal_receiver_status_interval = '1s';
   alter system set max_slot_wal_keep_size = '4GB';
   select pg_reload_conf();
   ```
   `max_slot_wal_keep_size` limits how much WAL the primary keeps for an absent standby; beyond it the standby has
   to be copied again (`init-standby`) instead of the primary's disk filling up.
6. **Firewall** on both hosts (nftables, own table, priority before netavark): to the database on 5432 only the
   other host (the published port passes `forward` after the DNAT), from the replication network only to the other
   host on 5432 (here on the primary; on the standby use the primary's address):
   ```
   table inet symbolon_repl {
   	chain forward {
   		type filter hook forward priority filter - 10; policy accept;
   		ip daddr 10.89.253.2 tcp dport 5432 ip saddr != 192.0.2.20 drop
   		ip saddr 10.89.253.0/29 ip daddr 192.0.2.20 tcp dport 5432 accept
   		ip saddr 10.89.253.0/29 ct state established,related accept
   		ip saddr 10.89.253.0/29 drop
   	}
   }
   ```
   Adjust the hypervisor's firewall accordingly (5432 between the two guests).
7. **Build the standby** on the second host (`symbolon-db` runs there with the drop-in, `symbolon-server` and the
   guard are stopped):
   ```
   symbolon-replica init-standby --primary-host db-a.example.internal --primary-addr 192.0.2.10 --wipe
   ```
   This copies the primary with `pg_basebackup` (creating the slot `symbolon_standby`), swaps the data directory and
   starts the database as a standby. The old directory stays as `….old-<time>` until you delete it.
8. **Guard** on the primary: `systemctl start symbolon-replguard`. It finds the standby and switches to
   synchronous; `symbolon-replica status` shows `sync`.
9. **Monitoring:** poll `podman exec symbolon-replguard /usr/local/bin/symbolon-replguard status` regularly (exit 0
   `sync`, 1 `degraded`/`restoring`, 2 unknown or stale) and alert on ≠ 0. The `degraded` alert with its time must
   arrive **outside** the primary (push, uptime monitor): it decides later whether a failover loses data.

## Standby maintenance

Restarting or updating the standby host: the guard switches to asynchronous after 7 s and back by itself; a client
waits up to 7 s once. To avoid that, switch beforehand:
`podman exec symbolon-db psql -U postgres -c "alter system set synchronous_standby_names = ''" -c 'select
pg_reload_conf()'`. The guard sees the state and switches back once the standby has caught up again.

## Failover (primary failed)

1. **Check that the standby is current:** if there was a `degraded` alert before the failure without a later
   `sync`, the standby lacks commits. Then promote only if the old primary is lost, and inform the users as after a
   restore (docs/betrieb.md, "Backup und Wiederherstellung"). Otherwise bring the old primary back instead.
2. **Fence the old primary:** power it off, or stop `symbolon-server` and `symbolon-db` there. Two primaries at the
   same time are a fork.
3. On the standby: `symbolon-replica promote --old-primary-is-down`, then
   `systemctl start symbolon-server symbolon-replguard`, and point the reverse proxy or DNS at this host. The schema
   came with the replication, and `symbolon-server` starts only on exactly its own schema version (docs/betrieb.md,
   "Upgrade"): change the image digest on both hosts at every upgrade, and run `symbolon-migrate` on the primary only.
4. Later, rebuild the old host as a standby (`init-standby` there, with the name and address of the new primary);
   drop the old slot on the new primary first if there is one (`select pg_drop_replication_slot('symbolon_standby')`).

**Planned switch** (e.g. maintenance of the primary): stop `symbolon-server`; `symbolon-replica status` must show
`sync` and lag 0; then stop `symbolon-db` (it sends the rest of the WAL) and continue as above from step 3.

Replication does not replace backups: an accidental deletion reaches the standby at once. Keep the backups of
docs/betrieb.md running, preferably from the primary.

## Tests

`go test ./server/contrib/postgres-replication/...` runs the unit tests everywhere; the database tests need
`SYMBOLON_TEST_DATABASE_URL` (superuser URL of a disposable Postgres, server/README.md) and create the role
`repl_guard` there (`replguard/testdata/repl_guard.sql`). They set `synchronous_standby_names` and the cluster's
`synchronous_commit` for a moment, so never point them at a cluster that matters. Symbolon's CI runs them with the
other server tests.
