package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestForeignRegistration (02 LC-2, 05 RV-8): every command that syncs warns about a sign-in the account log does not
// list, and 'devices revoke' ends exactly that one; the account's own devices give no warning.
func TestForeignRegistration(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	pairWith(w, a, "alice")
	if r := a.run("", "item", "list"); strings.Contains(r.err, "sign") {
		t.Fatalf("honest account: %s", r.err)
	}

	foreign, half := logs.NewID(), logs.NewID()
	cred := []byte("\x01\x02\x03\x04\x05\x06\x07\x08\x09")
	at := time.Unix(w.clock, 0).Add(-time.Hour)
	w.registrations = func(r sync.Registrations) (sync.Registrations, error) {
		if !slices.Contains(w.revoked, foreign) {
			r.Authorities = append(r.Authorities, sync.RegisteredAuthority{ID: foreign, Kind: logs.AuthorityDevice, Registered: at})
		}
		if !slices.Contains(w.revoked, half) {
			r.Credentials = append(r.Credentials, sync.RegisteredCredential{ID: []byte("half"), Authority: half,
				Registered: time.Unix(w.clock, 0)})
		}
		if len(w.revokedCreds) == 0 {
			r.Credentials = append(r.Credentials, sync.RegisteredCredential{ID: cred, Registered: at})
		}
		return r, nil
	}
	fid, hid, cid := shortID(foreign), shortID(half), "01020304"
	r := a.run("", "item", "list")
	hasAll(t, "warnings", r.err, "WARNING: device "+fid, "symbolon devices revoke "+fid, "passkey sign-in "+hid,
		"If you are adding a device or passkey right now", "WARNING: passkey sign-in "+cid)
	if r.code != 0 {
		t.Fatalf("the warning fails the command: %d", r.code)
	}
	a.fail("cancelled", "n\n", "devices", "revoke", fid)
	a.fail("lists no sign-in", "", "devices", "revoke", "ffffffff")
	a.fail("ambiguous", "", "devices", "revoke", "")
	a.fail("invalid usage", "", "devices", "revoke")
	if len(w.revoked) != 0 {
		t.Fatalf("revoked without a confirmation: %v", w.revoked)
	}
	w.revokeErr = errInjected
	a.fail("injected", "y\n", "devices", "revoke", fid)
	w.revoked, w.revokeErr = nil, sync.ErrNotFound // another device was faster
	a.must("y\n", "devices", "revoke", strings.ToUpper(fid))
	w.revokeErr = nil
	a.must("y\n", "devices", "revoke", fid)
	a.must("y\n", "devices", "revoke", hid)
	a.must("y\n", "devices", "revoke", cid)
	if !slices.Equal(w.revoked, []logs.ID{foreign, half}) || len(w.revokedCreds) != 1 || string(w.revokedCreds[0]) != string(cred) {
		t.Fatalf("revoked %v %x", w.revoked, w.revokedCreds)
	}
	if r := a.run("", "item", "list"); strings.Contains(r.err, "sign") {
		t.Fatalf("after the revocation: %s", r.err)
	}
}

// TestRemovalNotStored (04 SY-9): the server acknowledges the removal of a device or a member and does not keep it. The
// command fails and says that nothing was saved; both removals work later.
func TestRemovalNotStored(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob")
	a := cs[0]
	b := pairWith(w, a, "alice")
	bid := lastCode(b.must("", "status"), "This device")
	a.must("", "vault", "create", "--shared", "home")
	a.must("", "share", "home", "--with", "bob")
	w.appendDrop = true
	a.fail("NOT SAVED", "y\n", "devices", "rm", bid)
	a.fail("NOT SAVED", "", "unshare", "home", "--with", "bob")
	w.appendDrop = false
	if len(w.revoked) != 0 {
		t.Fatalf("revoked %v", w.revoked)
	}
	a.must("", "unshare", "home", "--with", "bob")
	a.must("y\n", "devices", "rm", bid)
	if len(w.revoked) != 1 {
		t.Fatalf("revoked %v", w.revoked)
	}
}

// TestRegistrationStates: a removal that never reached the server, a registration with another key, an incomplete
// list, a list that cannot be fetched and a server from before the listing.
func TestRegistrationStates(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	b := pairWith(w, a, "alice")
	bid := lastCode(b.must("", "status"), "This device")
	a.must("y\n", "devices", "rm", bid)
	w.revoked = nil // the server never got it
	hasAll(t, "removed", a.run("", "item", "list").err, "WARNING: device "+bid+" was removed from your account but can still sign in")
	a.must("y\n", "devices", "revoke", bid)

	w.registrations = func(r sync.Registrations) (sync.Registrations, error) {
		r.Authorities[0].Kid[0] ^= 1
		r.Authorities = append(r.Authorities, sync.RegisteredAuthority{ID: logs.NewID()})
		r.Truncated = true
		return r, nil
	}
	aid := lastCode(a.must("", "status"), "This device")
	hasAll(t, "changed", a.run("", "item", "list").err, "another key registered for device "+aid, "symbolon devices rm "+aid,
		"WARNING: authority ", "more sign-ins")
	a.fail("devices rm", "", "devices", "revoke", aid)

	w.registrations = func(sync.Registrations) (sync.Registrations, error) { return sync.Registrations{}, errInjected }
	hasAll(t, "unreachable", a.run("", "item", "list").err, "could not be checked")
	w.registrations = func(sync.Registrations) (sync.Registrations, error) {
		return sync.Registrations{}, client.ErrUnimplemented
	}
	if r := a.run("", "item", "list"); r.code != 0 || strings.Contains(r.err, "sign-in") {
		t.Fatalf("older server: %d %s", r.code, r.err)
	}
}

// TestAccountDeleteTooYoung (05 AD-1): the refusal of a young device names the time and the way out and deletes nothing.
func TestAccountDeleteTooYoung(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	w.deleteErr = &client.DeletionWaitError{From: time.Date(2030, 1, 2, 3, 4, 0, 0, time.UTC)}
	a.fail("cannot delete the account before 2030-01-02 03:04 UTC", "alice\n", "account", "delete")
	w.deleteErr = errInjected
	a.fail("injected", "alice\n", "account", "delete")
	a.must("", "item", "list")
}
