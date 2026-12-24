package sync

import (
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Handover returns this holder's handover for a new or confirmed device (07 §5): high-water marks, heads, pins,
// org pins, machine fingerprints, the minimum format version and the account's pinned RP ID (HO-5). It carries no
// key material (HO-4).
func (e *Engine) Handover() []byte {
	s := e.st
	h := Handover{Logs: s.Logs, Heads: headRefs(s.Heads), Peers: s.Peers, Orgs: s.Orgs, Machines: s.Machines,
		MinVersion: s.MinVersion, Tlog: handoverTlog(s), RPID: s.RPID}
	return h.Encode()
}

// MergeHandover merges a handover received in a pairing or confirmation envelope (07 §5):
//
//   - HO-1: per log and head the higher position is fetched and validated; a position the server does not serve is
//     ErrRollback, the same position with another hash ErrFork. A vault that waits is left out (Uncompared), and its
//     log position becomes the mark. Org-log marks are taken over (org logs are synced
//     from phase 2 on).
//   - HO-2: pins are merged by account: verified wins over tofu and tofu over seen, the earlier since is kept, the higher seen position
//     is kept (equal seq with another hash is ErrFork). Two genesis kids for one account are not resolved: the own pin
//     stays and the account is reported as a key change (PN-3).
//   - HO-3: min_version is the maximum of both (logs.ErrUnsupportedVersion if it exceeds this client's version);
//     org pins and machine fingerprints are merged by id; a conflicting genesis or kid is reported.
//   - HO-5: the receiver takes the handover's RP ID (absent: rpid.Default) as the account's pinned RP ID. The giver is
//     a confirmed device of the same account and the handover is authenticated end to end, so its value wins over
//     the one the receiver was started with (a user's input at recovery or unlock, or the default).
//
// It returns the ids of accounts, orgs and machines with conflicting keys. On error nothing is persisted.
func (e *Engine) MergeHandover(ctx context.Context, raw []byte) ([]ID, error) {
	h, err := DecodeHandover(raw)
	if err != nil {
		return nil, err
	}
	var conflicts []ID
	err = e.run(ctx, func(w *ClientState) error {
		w.MinVersion = max(w.MinVersion, h.MinVersion)
		if w.MinVersion > logs.Version {
			return logs.ErrUnsupportedVersion
		}
		// The pins first: the vaults of the giver are used here only with its acceptances of their owners (05 SH-11), and
		// the vault logs of org-owned vaults validate only against the org pins (PN-4, VL-7).
		conflicts = mergeOrgs(w, h.Orgs)
		peers, err := mergePins(w, h.Peers)
		if err != nil {
			return err
		}
		marks := h.Logs
		marks.Orgs = slices.DeleteFunc(slices.Clone(marks.Orgs), func(o LogHWM) bool {
			return slices.Contains(conflicts, o.ID) // positions of another org log than the pinned one
		})
		e.uncompared = nil
		waits, err := e.compare(ctx, w, marks, h.Heads)
		if err != nil {
			return err
		}
		// The handover comes once: the position of a vault that waits is a floor for its next sync (FR-1); its head
		// comes again with the other device's gossip (XC-2).
		for _, m := range marks.Vaults {
			if slices.Contains(waits, m.ID) {
				if err := floor(&w.Logs.Vaults, m); err != nil {
					return err
				}
			}
		}
		conflicts = append(conflicts, peers...)
		conflicts = append(conflicts, mergeMachines(w, h.Machines)...)
		e.mergeTlog(w, h.Tlog)
		w.RPID = h.RPID
		return nil
	})
	return conflicts, err
}

// mergeHWM keeps the higher of two marks of one log; equal seqs with other hashes are a fork.
func mergeHWM(list []LogHWM, in LogHWM) ([]LogHWM, error) {
	own, ok := lookup(list, in.ID[:], hwmKey)
	if !ok {
		return upsert(list, in, hwmKey), nil
	}
	ref, err := higher(own.HWM, in.HWM)
	if err != nil {
		return nil, err
	}
	return upsert(list, LogHWM{ID: in.ID, HWM: ref}, hwmKey), nil
}

// higher returns the higher of two positions of one log (ErrFork for equal seqs with other hashes).
func higher(a, b LogRef) (LogRef, error) {
	if a.Seq > b.Seq {
		return a, nil
	}
	if a.Seq < b.Seq {
		return b, nil
	}
	if a.Hash != b.Hash {
		return LogRef{}, ErrFork
	}
	return a, nil
}

// mergePins applies HO-2.
func mergePins(w *ClientState, in []Pin) ([]ID, error) {
	var conflicts []ID
	for _, p := range in {
		own, ok := lookup(w.Peers, pinKey(p), pinKey)
		if !ok {
			w.Peers = upsert(w.Peers, p, pinKey)
			continue
		}
		if own.Account.Genesis != p.Account.Genesis {
			conflicts = append(conflicts, own.Account.Account)
			continue
		}
		seen, err := higher(own.Seen, p.Seen)
		if err != nil {
			return nil, err
		}
		own.Seen = seen
		own.Since = min(own.Since, p.Since)
		if pinRank(p.State) > pinRank(own.State) {
			own.State = p.State
		}
		own.Verified = earliest(own.Verified, p.Verified)
		w.Peers = upsert(w.Peers, own, pinKey)
	}
	return conflicts, nil
}

// earliest returns the earlier of two optional verification times.
func earliest(a, b *uint64) *uint64 {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	v := min(*a, *b)
	return &v
}

func orgKey(o OrgPin) []byte { return o.Org.Org[:] }

// mergeOrgs merges org pins (HO-3): verified wins, the earlier since is kept, another genesis is a conflict.
func mergeOrgs(w *ClientState, in []OrgPin) []ID {
	var conflicts []ID
	for _, o := range in {
		own, ok := lookup(w.Orgs, orgKey(o), orgKey)
		if !ok {
			w.Orgs = upsert(w.Orgs, o, orgKey)
			continue
		}
		if own.Org.Genesis != o.Org.Genesis {
			conflicts = append(conflicts, own.Org.Org)
			continue
		}
		own.Since = min(own.Since, o.Since)
		if o.State == PinVerified {
			own.State = PinVerified
		}
		w.Orgs = upsert(w.Orgs, own, orgKey)
	}
	return conflicts
}

func machineKey(m MachinePin) []byte { return m.Machine[:] }

// mergeMachines merges machine fingerprints by machine id (HO-3); a conflicting kid is reported and the own entry
// kept.
func mergeMachines(w *ClientState, in []MachinePin) []ID {
	var conflicts []ID
	for _, m := range in {
		own, ok := lookup(w.Machines, machineKey(m), machineKey)
		if !ok {
			w.Machines = upsert(w.Machines, m, machineKey)
			continue
		}
		if own.Kid != m.Kid {
			conflicts = append(conflicts, m.Machine)
		}
	}
	return conflicts
}

// PinMachine records that the user compared the fingerprint of a machine's bundle (MK-2, 05 §10 MA-1) and persists
// it in the client state. A pin for the same machine with another kid is not replaced (crypto.ErrKeyChanged: the
// machine changed its key, approve it as a new machine).
func (e *Engine) PinMachine(machine ID, kid crypto.Kid) error {
	if p, ok := lookup(e.st.Machines, machine[:], machineKey); ok {
		if p.Kid != kid {
			return crypto.ErrKeyChanged
		}
		return nil
	}
	return e.run(context.Background(), func(w *ClientState) error {
		w.Machines = upsert(w.Machines, MachinePin{Machine: machine, Kid: kid, Verified: e.now()}, machineKey)
		return nil
	})
}

// MachinePin returns the pin of a machine, if the user compared its fingerprint on this or a paired device.
func (e *Engine) MachinePin(machine ID) (MachinePin, bool) {
	return lookup(e.st.Machines, machine[:], machineKey)
}
