-- Size limits that hard-wired generation 1 (spec/28 CM-17, CM-20): the test generation (ML-DSA-87, ML-KEM-1024 + P-384)
-- found them. A key bundle of a later generation is larger than 4 KiB (the test generation's is about 4.3 KiB), and so
-- is the emergency request wire, which carries a hybrid signature of the owner's identity (spec/12 §4). The limits
-- follow the client's limits before decoding: crypto.MaxBundleSize and emergency.MaxRequestSize, 8 KiB each, and the
-- API contract (api/symbolon/v1: bundles, hybrid signatures and emergency requests at most 8192 bytes).
-- Raising a limit accepts every row the old check accepted; the new checks are NOT VALID only to avoid a table scan
-- under the lock. Every insert and update is checked.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

-- Each check is replaced in this transaction by a wider one: the guarantee changes on purpose, it does not go away.

-- squawk-ignore ban-drop-constraint
alter table app.authorities drop constraint authorities_bundle_check;
alter table app.authorities add constraint authorities_bundle_check
  check (octet_length(bundle) between 1 and 8192) not valid;

-- squawk-ignore ban-drop-constraint
alter table app.machines drop constraint machines_bundle_check;
alter table app.machines add constraint machines_bundle_check
  check (octet_length(bundle) between 1 and 8192) not valid;

-- squawk-ignore ban-drop-constraint
alter table app.emergency_requests drop constraint emergency_requests_request_check;
alter table app.emergency_requests add constraint emergency_requests_request_check
  check (octet_length(request) between 1 and 8192) not valid;

-- +goose Down
SET LOCAL lock_timeout = '5s';
alter table app.emergency_requests drop constraint emergency_requests_request_check;
alter table app.emergency_requests add constraint emergency_requests_request_check
  check (octet_length(request) between 1 and 4096) not valid;
alter table app.machines drop constraint machines_bundle_check;
alter table app.machines add constraint machines_bundle_check check (octet_length(bundle) between 1 and 4096) not valid;
alter table app.authorities drop constraint authorities_bundle_check;
alter table app.authorities add constraint authorities_bundle_check
  check (octet_length(bundle) between 1 and 4096) not valid;
