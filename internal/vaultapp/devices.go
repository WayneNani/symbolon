package vaultapp

import (
	"context"
	"encoding/hex"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Account maintenance of the app with the device layer shared with the CLI (internal/devicelayer, OI-73): removing a
// device always rotates the account (05 §6) and re-anchors every vault and org log (03 AN-2), with the journal of the
// rotation (RB-4) and the server-side revocation of the removed authority before the re-anchoring (RV-5, OI-140).
// Every unlock and sync also completes what an earlier run left: a journalled rotation, a pending rotation (AL-5),
// pending revocations, sharing follow-ups (SH-9), org pins (PN-4) and org and vault anchors (AN-2, RV-2a; refresh).

// RemovalPlan is what removing an authority does, shown in the confirmation (RemovalPlan in settings-types.ts).
type RemovalPlan struct {
	DeviceID string `json:"deviceId"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	// Vaults are the vaults the removal re-keys or re-anchors: "rotate" where the account is an admin (new vault key
	// for every principal), "anchor" where it only writes or reads.
	Vaults []PlannedVault `json:"vaults"`
	// Orgs is the number of org logs that get an anchor.
	Orgs int `json:"orgs"`
	// Items is the number of items the removed device could read; a lost device's secrets should be changed.
	Items int `json:"items"`
}

// PlannedVault is a vault of a removal plan.
type PlannedVault struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

// layer returns the shared maintenance over this session.
func (s *session) layer() *devicelayer.Session {
	return &devicelayer.Session{Eng: s.eng, D: s.d, Conn: s.conn, Files: s.app.files(),
		Seal:     func(saved []byte) []byte { return sealSaved(s.kek, s.rec.Authority, saved) },
		Save:     s.save,
		Writable: s.writable,
		Notice:   func(string) {}, // the outcome shows in the sync status
		Describe: func(err error) string { return string(codeOf(err)) },
		Vaults:   func() ([]devicelayer.Vault, error) { return s.anchorVaults(), nil },
		Orgs:     func() ([]devicelayer.Org, error) { return s.anchorOrgs(), nil },
	}
}

// anchorVaults are the secrets vaults of the directory and the shared vaults this session synced.
func (s *session) anchorVaults() []devicelayer.Vault {
	var out []devicelayer.Vault
	for _, v := range directory(s.read(s.personal())) {
		out = append(out, devicelayer.Vault{ID: v.id, Name: v.name})
	}
	for _, v := range s.vaults {
		if v.shared {
			out = append(out, devicelayer.Vault{ID: v.id, Name: v.name})
		}
	}
	return out
}

// genesisLabel is the field of an org record with the org's genesis hash, which pins the org (02 PN-4, OI-83).
const genesisLabel = "org-genesis"

// anchorOrgs are the orgs of the directory's org records, with the genesis where the record keeps it (PN-4).
func (s *session) anchorOrgs() []devicelayer.Org { return orgsIn(s.read(s.personal())) }

// hashOf returns the hash in a field of a record, or nil (a record written before it carried the field).
func (r dirRecord) hashOf(label string) *logs.Hash {
	b, err := hex.DecodeString(r.fields[label])
	if err != nil {
		return nil
	}
	if len(b) != logs.HashSize {
		return nil
	}
	h := logs.Hash(b)
	return &h
}

// orgsIn are the orgs of the org records among the personal vault's items.
func orgsIn(personal []*entry) []devicelayer.Org {
	var out []devicelayer.Org
	for _, e := range personal {
		if !hasTag(e.plain, orgTag) {
			continue
		}
		r := dirRecord{name: e.plain.Title, fields: map[string]string{}}
		for _, f := range e.plain.Fields {
			r.fields[f.Label] = f.Value
		}
		id, ok := r.idOf(orgLabel)
		if !ok {
			continue
		}
		out = append(out, devicelayer.Org{ID: id, Name: r.name, Genesis: r.hashOf(genesisLabel)})
	}
	return out
}

// reanchorPending re-anchors after a rotation that the unlock resumed from the journal (AN-2), once the refresh
// synced the vaults.
func (s *session) reanchorPending(ctx context.Context) error {
	if !s.reanchor {
		return nil
	}
	if err := s.layer().Reanchor(ctx); err != nil {
		return err
	}
	s.reanchor = false
	return nil
}

// removable returns an active authority of the account other than this device.
func (s *session) removable(deviceID string) (*logs.Authority, error) {
	id, ok := parseID(deviceID)
	if !ok {
		return nil, CodeNotFound
	}
	a, ok := s.d.Log().Authority(id)
	if !ok {
		return nil, CodeNotFound
	}
	if a.Removed {
		return nil, CodeNotFound
	}
	if id == s.d.Authority() {
		return nil, CodeInvalid // a device does not remove itself (another device does)
	}
	return a, nil
}

// removalPlan describes the removal of an authority.
func (s *session) removalPlan(deviceID string) (RemovalPlan, error) {
	a, err := s.removable(deviceID)
	if err != nil {
		return RemovalPlan{}, err
	}
	p := RemovalPlan{DeviceID: deviceID, Name: s.authorityName(a), Kind: string(a.Kind), Vaults: []PlannedVault{},
		Orgs: len(s.anchorOrgs()), Items: len(s.entries)}
	own := s.d.Log().Account()
	for _, v := range s.anchorVaults() {
		action := "anchor"
		vl := s.eng.VaultLog(v.ID)
		if r, _ := vl.RoleAt(own, vl.Head()); r == logs.RoleAdmin {
			action = "rotate"
		}
		p.Vaults = append(p.Vaults, PlannedVault{Name: v.Name, Action: action})
	}
	return p, nil
}

// removeDevice removes an authority and rotates the account (05 §6): the rotation is journalled and uploaded, the
// authority is revoked at the server, every vault and org log is re-anchored, and the index is rebuilt.
func (s *session) removeDevice(ctx context.Context, deviceID string) error {
	if err := s.writable(); err != nil {
		return err
	}
	a, err := s.removable(deviceID)
	if err != nil {
		return err
	}
	out, err := s.d.RemoveAndRotate(logs.ReasonRemoval, s.eng.VaultLog(s.personal()), a.ID)
	if err != nil {
		return err
	}
	if err := s.layer().RotateUpload(ctx, out, a.ID); err != nil {
		if j, _ := devicelayer.LoadJournal(s.app.files()); j != nil {
			// The upload broke off: the device state here is ahead of the server. Lock, so that the next unlock
			// restores from the server and the journal (RB-4).
			s.app.lockLocked()
			return CodeUnavailable
		}
		s.reanchor = true // uploaded; only the revocation is pending (retried by every sync)
		return err
	}
	s.reanchor = true // until it succeeds, every sync tries again
	if _, err := s.refresh(ctx); err != nil {
		return err
	}
	return s.reanchorPending(ctx)
}

// GetRemovalPlan describes what removing a device (or passkey, or recovery code) does.
func (b *Bindings) GetRemovalPlan(deviceID string) (RemovalPlan, error) {
	return on(b, func(_ context.Context, s *session) (RemovalPlan, error) { return s.removalPlan(deviceID) })
}

// RemoveDevice removes a device after the UI's confirmation and rotates the account. An upload that broke off locks
// the app (the next unlock resumes the rotation).
func (b *Bindings) RemoveDevice(deviceID string) error {
	err := b.write(func(ctx context.Context, s *session) error { return s.removeDevice(ctx, deviceID) })
	if b.app.LockState() == Locked {
		b.app.cfg.OnLock(Locked)
	}
	return err
}
