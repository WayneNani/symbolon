// Package e2e holds the end-to-end test of the real stack: core/sync engines that reach the server through the
// Connect client core/client, over TLS, against the API server and a migrated Postgres. It skips without
// SYMBOLON_TEST_DATABASE_URL (internal/testdb); CI runs it in the job server-db.
package e2e
