package sync

import (
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
)

// Resolution is an account-log fork resolution prepared for the user of this device (05 §5 steps 1–2, OI-66). The
// branch to keep is always the one the server serves: the server appends only to its own head, so a resolution of
// another branch could not be uploaded.
type Resolution struct {
	Fork // the first differing seq, both entries there with their signers (Own: the abandoned branch's entry)
	// Keep is the served branch from genesis, validated.
	Keep []*logs.Entry
	// Abandoned is the abandoned branch from genesis when it is not this device's copy (a fork another device
	// reported, given by the caller); nil when this device leaves its own branch.
	Abandoned []*logs.Entry
	// Remove are the authorities active at Keep's head, other than this device, that signed entries of the
	// abandoned branch from the fork point on (05 §5 step 4: pre-selected, the user confirms).
	Remove []ID
	// Envelopes are the AK envelopes of Keep's active recovery authorities (05 §4 steps 4–6 on the kept branch).
	Envelopes account.Envelopes
	// Personal is the served personal vault log, validated against Keep (the rotation of the resolution follows
	// it, AL-6; a device on the abandoned branch holds a copy validated against that branch).
	Personal *logs.VaultLog
	// Switch is true when this device stood on the abandoned branch: publishing the resolution moves it to Keep.
	Switch bool
}

// Params returns the parameters of account.Device.ResolveFork for the recovery code and the authorities the user
// confirmed to remove (from Remove).
func (r Resolution) Params(code string, remove []ID) account.ResolveParams {
	return account.ResolveParams{Keep: r.Keep, Abandon: r.Own.Ref(), Code: code, Envelopes: r.Envelopes,
		Remove: remove, Abandoned: r.Abandoned, Personal: r.Personal}
}

// PrepareResolution prepares a fork resolution with a recovery code (05 §5, OI-66). It fetches the account log from
// genesis and validates it (its replay error otherwise). The abandoned branch is this device's acknowledged copy
// when the served log diverges from it (the persisted mark must be held by the copy, as in AcceptResolution); when
// the served log continues the copy, the device is on the served branch and resolves a fork another device
// reported: abandoned must be that device's branch from genesis (it is validated; the server never serves it). A
// served log that diverges neither from the copy nor from abandoned is ErrInvalid. It fetches the envelopes of the
// kept branch's recovery authorities and pre-selects the authorities to remove. It changes no state (only the
// write counter grows, CS-4).
func (e *Engine) PrepareResolution(ctx context.Context, d *account.Device, abandoned []*logs.Entry) (Resolution,
	error) {
	var r Resolution
	err := e.run(ctx, func(w *ClientState) error {
		served, err := e.fetchLog(ctx, accountLog(d.Log().Account()), 0)
		if err != nil {
			return err
		}
		keep, err := logs.ReplayAccount(d.Log().Account(), served)
		if err != nil {
			return classify(err)
		}
		own, _ := logs.ReplayAccount(d.Log().Account(), d.Log().Entries()[:acknowledged(d)]) // validated before
		if err := contains(own, w.Logs.Account); err != nil {
			return err
		}
		left := own
		f, forked := own.ForkPoint(served)
		r.Switch = forked
		if !forked {
			if left, err = logs.ReplayAccount(d.Log().Account(), abandoned); err != nil {
				return classify(err)
			}
			if f, forked = left.ForkPoint(served); !forked {
				return ErrInvalid
			}
			r.Abandoned = abandoned
		}
		mine, _ := left.Entry(f)
		r.Fork = Fork{Seq: f, Own: mine, Served: served[f], OwnSigners: signers(left, mine),
			ServedSigners: signers(left, served[f])}
		r.Keep = served
		r.Remove = preselect(left, keep, f, d.Authority())
		if r.Personal, err = e.personalOf(ctx, keep); err != nil {
			return err
		}
		r.Envelopes, err = e.recoveryEnvelopes(ctx, keep)
		return err
	})
	return r, err
}

// preselect returns the authorities active at keep's head, other than own, that signed an entry of the abandoned
// branch from seq f on (without duplicates, in the order of the entries). A kid active on keep is that authority on
// both branches (AL-2: kids are unique); identity signatures name no authority.
func preselect(left, keep *logs.AccountLog, f uint64, own ID) []ID {
	var out []ID
	for _, en := range left.Entries()[f:] {
		for _, s := range en.Sigs {
			a, ok := keep.ActiveByKid(s.Kid)
			if !ok || a.ID == own || slices.Contains(out, a.ID) {
				continue
			}
			out = append(out, a.ID)
		}
	}
	return out
}

// personalOf fetches the personal vault log from genesis and validates it against the account log l alone (the
// personal vault has no other member, VL-1).
func (e *Engine) personalOf(ctx context.Context, l *logs.AccountLog) (*logs.VaultLog, error) {
	pv, _ := l.PersonalVault()
	served, err := e.fetchLog(ctx, vaultLog(pv), 0)
	if err != nil {
		return nil, err
	}
	dir := logs.NewDirectory()
	_ = dir.AddAccount(l) // a validated log into an empty directory
	v, err := logs.ReplayVault(pv, dir, served)
	return v, classify(err)
}

// recoveryEnvelopes fetches the AK envelopes of every active recovery authority of the kept branch, keyed by the
// entry their position names (AK-3; ResolveFork opens only the one that matches the newest delivery and ak_commit).
func (e *Engine) recoveryEnvelopes(ctx context.Context, keep *logs.AccountLog) (account.Envelopes, error) {
	envs := account.Envelopes{}
	for _, a := range keep.Authorities() {
		if a.Kind != logs.AuthorityRecovery || a.Removed {
			continue
		}
		kid := a.Kid()
		got, err := e.cfg.Transport.GetEnvelopes(ctx, kid[:], 0)
		if err != nil {
			return nil, err
		}
		for _, env := range got {
			if env.LogSeq == nil {
				continue
			}
			if en, ok := keep.Entry(*env.LogSeq); ok {
				envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: kid}] = env.Payload
			}
		}
	}
	return envs, nil
}

// PublishResolution publishes a fork resolution this device wrote with account.Device.ResolveFork from r (05 §5 step
// 4): the account-log entries first; when the device left its own branch (r.Switch) the switch is recorded in the
// same state write that moves the mark to the new branch (Switch; heads of the own account written at or after the
// fork point are dropped, FR-10; own entries of the abandoned branch at the end of the personal vault log are
// dropped, FR-9; other vault and org logs follow at their next sync). Then the envelopes, wraps and the
// personal-vault rotate are stored (Publish). An upload of the account entries that fails leaves the state as it
// was.
func (e *Engine) PublishResolution(ctx context.Context, r Resolution, out *account.Output) error {
	err := e.run(ctx, func(w *ClientState) error {
		if err := e.appendAll(ctx, out.Account); err != nil {
			return err
		}
		if r.Switch {
			i := slices.IndexFunc(out.Account, func(en *logs.Entry) bool { return en.Type == logs.TypeResolveFork })
			e.dropAbandonedHeads(w, r.Seq)
			w.Switches = append(w.Switches, Switch{Abandoned: r.Own.Ref(), Resolve: out.Account[i].Ref(), At: e.now()})
			w.Logs.Account = LogRef{}
		}
		if _, err := e.syncAccount(ctx, w); err != nil {
			return err
		}
		if r.Switch {
			// The copy of the personal vault may end with own entries of the abandoned branch (its re-anchoring),
			// which the resolution's personal rotate must replace (FR-9). A drop that fails here is done by the
			// next sync; the upload below then reports the divergence.
			_, _ = e.dropOwn(ctx, w, vaultLog(r.Personal.Vault()))
		}
		return nil
	})
	if err != nil {
		return err
	}
	return e.Publish(ctx, &account.Output{Envelopes: out.Envelopes, Blobs: out.Blobs, Vault: out.Vault})
}
