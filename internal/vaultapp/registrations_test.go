package vaultapp

import (
	"slices"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func registrationsOf(t *testing.T, x *desk) map[string]SecurityAlert {
	t.Helper()
	_, err := x.b.SyncNow()
	must(t, err)
	all, err := x.b.GetAlerts()
	must(t, err)
	out := map[string]SecurityAlert{}
	for _, a := range all {
		if len(a.Kind) > 13 && a.Kind[:13] == "registration-" {
			out[a.Kind] = a
		}
	}
	return out
}

// TestRegistrations (05 RV-8, 02 LC-2): every sync names the sign-ins that the server holds and the account log does not
// list; the user ends an unknown or removed one, never one the log lists.
func TestRegistrations(t *testing.T) {
	w, x := paired(t)
	if got := registrationsOf(t, x); len(got) != 0 {
		t.Fatalf("honest server: %+v", got)
	}
	now := w.clock.Now()
	old, fresh, login := logs.NewID(), logs.NewID(), []byte{0xab, 0xcd, 1, 2, 3}
	phone := w.phone.d.Authority()
	w.net.registrations = func(r sync.Registrations) (sync.Registrations, error) {
		for i := range r.Authorities {
			if r.Authorities[i].ID == phone {
				r.Authorities[i].Kid = crypto.Kid{1} // another key under a listed id
			}
		}
		for _, a := range []sync.RegisteredAuthority{
			{ID: old, Kind: logs.AuthorityDevice, Registered: now.Add(-time.Hour)},
			{ID: fresh, Kind: logs.AuthorityPasskey, Registered: now},
		} {
			if !slices.Contains(w.net.revoked, a.ID) {
				r.Authorities = append(r.Authorities, a)
			}
		}
		if len(w.net.revokedCreds) == 0 {
			r.Credentials = append(r.Credentials, sync.RegisteredCredential{ID: login, Registered: now.Add(-time.Hour)})
		}
		r.Truncated = true
		return r, nil
	}
	got := registrationsOf(t, x)
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	recent := got[alertRegistrationRecent]
	if recent.Severity != severityInfo || recent.Detail != "passkey" || *recent.Decision != decisionEnd {
		t.Fatalf("recent %+v", recent)
	}
	changed := got[alertRegistrationChanged]
	if changed.Severity != severityWarning || changed.Decision != nil || changed.Name != phone.String()[:8] {
		t.Fatalf("changed %+v", changed)
	}
	if got[alertRegistrationTruncated].Severity != severityWarning {
		t.Fatalf("truncated %+v", got)
	}
	wantCode(t, x.b.ResolveAlert(changed.ID, decisionEnd), CodeInvalid)

	unknown := func(id string) *SecurityAlert {
		for _, a := range alertsOf(t, x, alertRegistrationUnknown) {
			if a.ID == id {
				return &a
			}
		}
		return nil
	}
	dev, cred := "registration:"+old.String(), "registration:abcd010203"
	if a := unknown(dev); a == nil || a.Detail != "device" || a.Name != old.String()[:8] || a.At == nil {
		t.Fatalf("device %+v", a)
	}
	if a := unknown(cred); a == nil || a.Detail != kindCredential || a.Name != "abcd0102" {
		t.Fatalf("credential %+v", a)
	}
	wantCode(t, x.b.ResolveAlert(dev, decisionAcknowledge), CodeInvalid)
	w.net.revokeErr = client.ErrUnavailable
	wantCode(t, x.b.ResolveAlert(dev, decisionEnd), CodeUnavailable)
	if unknown(dev) == nil {
		t.Fatal("the sign-in is gone although the server did not end it")
	}
	w.net.revokeErr = sync.ErrNotFound // ended meanwhile
	must(t, x.b.ResolveAlert(dev, decisionEnd))
	w.net.revokeErr = nil
	must(t, x.b.ResolveAlert(dev, decisionEnd))
	must(t, x.b.ResolveAlert(cred, decisionEnd))
	if unknown(dev) != nil || unknown(cred) != nil {
		t.Fatal("an ended sign-in stays")
	}
	wantCode(t, x.b.ResolveAlert(dev, decisionEnd), CodeNotFound)
}

// TestRegistrationRemoved: an authority that the log shows removed and the server still lets in is named so.
func TestRegistrationRemoved(t *testing.T) {
	w, x := paired(t)
	id := w.phone.d.Authority()
	must(t, x.b.RemoveDevice(id.String()))
	w.net.revoked = nil // the server kept it
	got := registrationsOf(t, x)[alertRegistrationRemoved]
	if got.ID != "registration:"+id.String() || got.Detail != "device" {
		t.Fatalf("%+v", got)
	}
	must(t, x.b.ResolveAlert(got.ID, decisionEnd))
	if got := registrationsOf(t, x); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

// TestRegistrationListFails: a server that does not answer is a warning of its own and no failed sync; one from before
// the listing is none.
func TestRegistrationListFails(t *testing.T) {
	w, x := paired(t)
	fail := func(err error) map[string]SecurityAlert {
		w.net.registrations = func(sync.Registrations) (sync.Registrations, error) { return sync.Registrations{}, err }
		got := registrationsOf(t, x)
		if st := status(t, x); st.State != "ok" {
			t.Fatalf("%+v", st)
		}
		return got
	}
	if got := fail(client.ErrUnavailable); len(got) != 1 || got[alertRegistrationError].Detail != string(CodeUnavailable) {
		t.Fatalf("%+v", got)
	}
	if got := fail(client.ErrUnimplemented); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}
