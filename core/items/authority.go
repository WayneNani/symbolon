package items

import "github.com/WayneNani/symbolon/core/crypto"

// WriteAuthority answers the log questions of IT-3, IT-4, IT-6, HD-3 and HD-4. core/logs satisfies it from the
// client's validated copies of the vault log and the authors' account logs. "The state at p" means the vault-log
// state after applying the entry at p.Seq.
//
// Errors are passed through to the caller wrapped, so the typed errors of core/logs (logs.ErrUnauthorised,
// logs.ErrFork, logs.ErrAnchorPending, logs.ErrStaleIdentity, …) reach the API unchanged.
type WriteAuthority interface {
	// VaultEpoch returns the current TK epoch in the state of vault's log at p. A pending rotation does not change
	// it (IT-6). It fails if p is not a position of the validated vault log, including a hash mismatch (IT-4, HD-4).
	VaultEpoch(vault ID, p LogRef) (uint64, error)
	// Writer returns the identity of author.Account that is current at author.Ref, after validating that
	// account's log up to author.Ref (SR-2), and checks that the account holds role write or admin in the state of
	// vault's log at p (IT-3, HD-3). It fails if p is not a position of the validated vault log. It reports whether
	// a later rotate supersedes that identity; VaultState applies AN-1 to heads along its chain.
	Writer(vault ID, p LogRef, author Author) (Identity, error)
	// Barriers returns the entries of the usable part of vault's log that name a head (03 VL-11, HD-11), in log order.
	// It fails if there is no validated log of the vault.
	Barriers(vault ID) ([]Barrier, error)
}

// Identity is an author's identity at an account-log position (SR-2) and its staleness (AN-1).
type Identity struct {
	Bundle *crypto.Bundle
	// Superseded reports that the validated account log contains a rotate at seq RotatedAt > author.Ref.Seq.
	Superseded bool
	RotatedAt  uint64
}

// KeySource returns vault keys from the account's keyring and grants (TK-2, TK-3). The returned key must have
// passed the tk_commit check of its epoch (TK-1, VL-6).
type KeySource interface {
	TK(vault ID, epoch uint64) (crypto.Secret, error)
}

// Reader opens revisions with the log authority and key source of one client.
type Reader struct {
	Authority WriteAuthority
	Keys      KeySource
}
