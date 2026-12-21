-- Co-signatures from a witness clock that runs ahead (spec/20 TL-15, OI-306).
--
-- Before TL-15 the API server kept a co-signature whatever its witness time. One whose time lay more than 600 seconds
-- after the time the server stored it kept the witness's later, honest co-signatures of the same size out (TL-14
-- keeps the newest: a larger size, or the same size and a later time), and clients that verified it could take it as
-- fresh for as long as the witness's clock was ahead (TL-10). The API server now refuses such a co-signature at
-- AddCosignature; the rows kept before are deleted once, and the witness's next poll (5 minutes by default) stores a
-- valid one.

-- +goose Up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';

delete from app.tlog_cosignatures where witness_time > extract(epoch from updated_at) + 600;

-- +goose Down
-- Nothing to restore: the deleted rows are co-signatures the server refuses (TL-15).
SET LOCAL lock_timeout = '5s';
