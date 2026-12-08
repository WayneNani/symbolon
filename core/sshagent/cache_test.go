package sshagent

import (
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// TestConfirmationCacheScope (SA-18): "10 minutes" for a login without a session binding is the same as "once":
// its session id and user name come from the client, so a cached yes would hold for any server, any user and any
// program. A bound login is cached per key, user and verified destination host key.
func TestConfirmationCacheScope(t *testing.T) {
	ed, host, host2 := keys(t)["ed"], keys(t)["host"], keys(t)["host2"]
	ta := newTestAgent(t, 0)
	ta.load(t, map[string]Policy{"ed": {Confirm: true}}) // the desktop app always confirms (SA-23)
	ta.decide = func(Request) Decision { return TenMinutes }

	// Unbound: every request asks, also the same one again.
	ide := &session{peer: Peer{Program: "/usr/bin/idea"}}
	other := &session{peer: Peer{Program: "/tmp/malware"}}
	for _, r := range []struct {
		s    *session
		data []byte
	}{{ide, userauthAs(sid(1), "git", ed, nil)}, {ide, userauthAs(sid(1), "git", ed, nil)},
		{other, userauthAs(sid(0xee), "root", ed, nil)}} {
		before := len(ta.asked)
		if ta.sign(t, r.s, ed, r.data, 0) == nil || len(ta.asked) != before+1 {
			t.Fatalf("unbound login: asked %d, before %d", len(ta.asked), before)
		}
	}
	if len(ta.cache) != 0 || !ta.asked[0].Unbound || ta.asked[0].Kind != crypto.SSHSignUserauth {
		t.Fatalf("unbound login cached: %v", ta.cache)
	}
	ta.decide = nil // the user would deny now
	ta.refused(t, ta.sign(t, other, ed, userauthAs(sid(0xef), "root", ed, nil), 0), "not confirmed")

	// Bound: cached for the same user and host only.
	ta.decide = func(Request) Decision { return TenMinutes }
	bound := func(h *crypto.SSHKey, id byte) *session {
		s := &session{}
		ta.run(t, s, bindFrame(t, h, sid(id), false))
		return s
	}
	s := bound(host, 2)
	ta.sign(t, s, ed, userauthAs(sid(2), "git", ed, host.PublicBlob()), 0)
	asked := len(ta.asked)
	ta.decide = nil
	if ta.sign(t, bound(host, 3), ed, userauthAs(sid(3), "git", ed, host.PublicBlob()), 0) == nil ||
		len(ta.asked) != asked {
		t.Fatal("cached bound login not used")
	}
	ta.refused(t, ta.sign(t, bound(host, 4), ed, userauthAs(sid(4), "root", ed, host.PublicBlob()), 0),
		"not confirmed")
	ta.refused(t, ta.sign(t, bound(host2, 5), ed, userauthAs(sid(5), "git", ed, host2.PublicBlob()), 0),
		"not confirmed")
	if len(ta.asked) != asked+2 || ta.asked[asked].User != "root" || ta.asked[asked].Unbound {
		t.Fatalf("asked %d", len(ta.asked))
	}
}
