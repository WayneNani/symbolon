package sync_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// lister answers ListAuthorities with a fixed list.
type lister struct {
	r   sync.Registrations
	err error
}

func (l lister) ListAuthorities(context.Context) (sync.Registrations, error) { return l.r, l.err }

// registered lists every active authority of the account log as an honest server would, registered long ago.
func (x *dev) registered() sync.Registrations {
	var r sync.Registrations
	at := time.Unix(int64(x.w.clock), 0).Add(-24 * time.Hour)
	for _, a := range x.d.Log().Authorities() {
		if a.Removed {
			continue
		}
		r.Authorities = append(r.Authorities, sync.RegisteredAuthority{ID: a.ID, Kind: a.Kind, Kid: a.Bundle.B.Kid(), Registered: at})
		if len(a.CredentialID) > 0 {
			r.Credentials = append(r.Credentials, sync.RegisteredCredential{ID: a.CredentialID, Authority: a.ID, Registered: at})
		}
	}
	for _, c := range x.d.Log().Credentials() {
		r.Credentials = append(r.Credentials, sync.RegisteredCredential{ID: c.ID, Registered: at})
	}
	return r
}

// TestRule_LC2_Registrations: every authority and credential the server lets sign in is compared with the validated
// account log; what an honest account has, in every intermediate state of an addition or removal, is no finding or one
// marked as recent.
func TestRule_LC2_Registrations(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	pass := logs.NewID()
	out, err := x.d.AddPasskey(bytes.Repeat([]byte{1}, 32), pass, []byte("key"), true, "key")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	out, err = x.d.AddCredential([]byte("login"), "login")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	now := time.Unix(int64(w.clock), 0)
	old := now.Add(-sync.RegistrationGrace)

	check := func(what string, r sync.Registrations, want ...sync.RegistrationFinding) {
		t.Helper()
		got, err := x.e.CheckRegistrations(w.ctx, lister{r: r})
		ok(t, err)
		if len(got.Findings) != len(want) || got.Truncated != r.Truncated {
			t.Fatalf("%s: %+v, want %+v", what, got, want)
		}
		for i, f := range got.Findings {
			g := want[i]
			if f.Reason != g.Reason || f.Authority != g.Authority || f.Kind != g.Kind || !bytes.Equal(f.Credential, g.Credential) ||
				f.Recent != g.Recent || f.Registered.IsZero() {
				t.Errorf("%s: finding %+v, want %+v", what, f, g)
			}
		}
	}
	check("honest account", x.registered())
	check("nothing registered", sync.Registrations{})

	foreign, foreignKey := logs.NewID(), logs.NewID()
	for name, at := range map[string]time.Time{"long ago": old.Add(-time.Hour), "old": old, "recent": old.Add(time.Second), "server clock ahead": now.Add(time.Minute)} {
		recent := at.After(old)
		r := x.registered()
		r.Truncated = true
		r.Authorities = append(r.Authorities, sync.RegisteredAuthority{ID: foreign, Kind: logs.AuthorityDevice, Registered: at})
		r.Credentials = append(r.Credentials,
			sync.RegisteredCredential{ID: []byte("f1"), Authority: foreign, Registered: at}, // goes with its authority
			sync.RegisteredCredential{ID: []byte("f2"), Authority: foreignKey, Registered: at},
			sync.RegisteredCredential{ID: []byte("f3"), Registered: at})
		check(name, r,
			sync.RegistrationFinding{Reason: sync.RegistrationUnknown, Authority: foreign, Kind: logs.AuthorityDevice, Recent: recent},
			sync.RegistrationFinding{Reason: sync.RegistrationUnknown, Authority: foreignKey, Credential: []byte("f2"), Recent: recent},
			sync.RegistrationFinding{Reason: sync.RegistrationUnknown, Credential: []byte("f3"), Recent: recent})
	}

	r := x.registered()
	r.Authorities[0].Kid = crypto.Kid{1}
	r.Authorities[0].Registered = now
	r.Credentials[0].ID = []byte("another")
	check("another key, another credential", r,
		sync.RegistrationFinding{Reason: sync.RegistrationChanged, Authority: x.holder, Kind: logs.AuthorityDevice},
		sync.RegistrationFinding{Reason: sync.RegistrationChanged, Authority: pass, Credential: []byte("another")})

	// Removals: the log entry comes first (RV-5). The removing device knows that the server's part is pending; another
	// device sees a registration that the log shows removed, whatever its age.
	before := x.registered()
	for i := range before.Authorities {
		before.Authorities[i].Registered = now
	}
	ok(t, x.e.StageRevocations([]logs.ID{y.holder, pass}))
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), y.holder, pass)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	check("revocation pending on this device", before)
	_, err = x.e.RevokeRemoved(w.ctx, &revoker{})
	ok(t, err)
	check("after the revocation", x.registered())
	check("still registered", before,
		sync.RegistrationFinding{Reason: sync.RegistrationRemoved, Authority: y.holder, Kind: logs.AuthorityDevice},
		sync.RegistrationFinding{Reason: sync.RegistrationRemoved, Authority: pass, Kind: logs.AuthorityPasskey})
	check("only the credential is left", sync.Registrations{Credentials: before.Credentials},
		sync.RegistrationFinding{Reason: sync.RegistrationRemoved, Authority: pass, Credential: []byte("key")})

	_, err = x.e.CheckRegistrations(w.ctx, lister{err: errBoom})
	want(t, err, errBoom)
}
