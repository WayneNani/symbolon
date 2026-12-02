// Package logs implements the signed, hash-chained logs of spec/03-logs.md: the generic entry format (entry hash
// without signatures, sorted signature list, LV-1…LV-9), freshness and fork detection (FR-1…FR-6), and the replay
// state machines of the account log (a sigchain of authorities, AL-1…AL-12, AK-2, AK-3), the vault log (VL-1…VL-8,
// TK-1…TK-3) and the org log (OL-1…OL-6, quorum format QU-1…QU-3 with threshold 1). Org- and vault-log signers are
// resolved through account logs (SR-1…SR-4) with the anchor rule AN-1.
//
// Replay never trusts the server: every entry is validated against the state after the previous entry, and the
// first invalid entry stops the log with a typed error. All errors are *RuleError values naming the rule; they
// unwrap to one of the sentinels below (and, where relevant, to a crypto error such as crypto.ErrKeyChanged):
//
//	ErrMalformed, ErrChain, ErrUnauthorised, ErrSignature, ErrFork, ErrRollback, ErrBinding, ErrAnchorPending,
//	ErrStaleIdentity, ErrEnvelope, ErrTKCommit, ErrUnconfirmed, ErrUnsupportedVersion, ErrNotSupported,
//	ErrPendingRotation.
//
// Rule-to-error mapping (spec ambiguities resolved here): schema and state-rule violations (LV-3, AU-1, AL-1, AL-2,
// AL-4, AL-5, AL-6, AL-8, AL-9, VL-1…VL-5, VL-7, OL-1…OL-3, QU-1, QU-3) are ErrMalformed; a signer ref that goes
// backwards (SR-3) is ErrStaleIdentity; signer-set and signer-role violations (LV-4, LV-6, SR-1, SR-2, SR-4, QU-2)
// are ErrUnauthorised; a min_version or an entry format version above the supported version is
// ErrUnsupportedVersion ("update needed"), a known version that does not define the entry ErrMalformed (EV-2);
// phase-3 features (set-threshold, set-policy, set-ca, ca_cert) are ErrNotSupported.
//
// VaultAccess is the stable interface core/items uses to decide who may write a vault at a log position.
package logs
