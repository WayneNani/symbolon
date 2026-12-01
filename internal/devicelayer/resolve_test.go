package devicelayer

import (
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// resolution prepares a fork resolution on the world's device (05 §5, OI-66): a copy of the device appended an
// entry that the server never got (the abandoned branch another device reports); the device keeps the served
// branch with the first code and removes the recovery authority of the second.
func (w *world) resolution() (sync.Resolution, *account.Output, logs.ID) {
	w.t.Helper()
	ghost, err := account.Restore(w.d.Log(), w.d.Saved(), w.opts())
	must(w.t, err)
	_, err = ghost.AddCredential([]byte("ghost"), "ghost")
	must(w.t, err)
	out, err := w.d.AddCredential([]byte("served"), "served")
	must(w.t, err)
	must(w.t, w.eng.Publish(w.ctx, out))
	r, err := w.eng.PrepareResolution(w.ctx, w.d, ghost.Log().Entries())
	must(w.t, err)
	gone := codeOf(w.t, w.d.Log(), w.codes[1])
	out, err = w.d.ResolveFork(r.Params(w.codes[0], []logs.ID{gone}))
	must(w.t, err)
	return r, out, gone
}

// codeOf returns the recovery authority of l that a code derives.
func codeOf(t *testing.T, l *logs.AccountLog, code string) logs.ID {
	t.Helper()
	secret, err := crypto.ParseCode(code)
	must(t, err)
	for _, a := range l.Authorities() {
		k, err := crypto.DeriveAuthorityKeys(secret, a.ID[:])
		must(t, err)
		if a.Kind == logs.AuthorityRecovery && k.Kid() == a.Kid() {
			return a.ID
		}
	}
	t.Fatal("no authority for the code")
	return logs.ID{}
}

// TestResolveUpload (05 §5 step 4, RV-5): the resolution is uploaded with a journal that is cleared afterwards, the
// device record is saved and the removed authority is revoked at the server.
func TestResolveUpload(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	r, out, gone := w.resolution()
	must(t, s.ResolveUpload(w.ctx, r, out, gone))
	if len(w.tr.revoked) != 1 || w.tr.revoked[0] != gone || w.saves != 1 {
		t.Fatalf("revoked %v, saves %d", w.tr.revoked, w.saves)
	}
	if j, err := LoadJournal(w.files); err != nil || j != nil {
		t.Fatalf("journal %v %v", j, err)
	}
	if len(w.d.Pending()) != 0 || w.eng.State().Logs.Account != w.d.Log().Head() {
		t.Fatal("resolution not acknowledged")
	}
}

// TestResolveUploadFailures: each step reports its failure.
func TestResolveUploadFailures(t *testing.T) {
	cases := []struct {
		name string
		prep func(w *world, s *Session)
	}{
		{"stage", func(w *world, _ *Session) { w.estore.failSave = errInjected }},
		{"journal", func(w *world, _ *Session) { w.files.failSave = errInjected }},
		{"upload", func(w *world, _ *Session) { w.tr.fail["AppendLog"] = errInjected }},
		{"save", func(_ *world, s *Session) { s.Save = func() error { return errInjected } }},
		{"clear", func(w *world, s *Session) {
			s.Save = func() error { w.files.failSave = errInjected; return nil }
		}},
		{"revoke", func(w *world, _ *Session) { w.tr.fail["RevokeAuthority"] = errInjected }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			s := w.session()
			r, out, gone := w.resolution()
			c.prep(w, s)
			if err := s.ResolveUpload(w.ctx, r, out, gone); err == nil {
				t.Fatal("no error")
			}
		})
	}
}
