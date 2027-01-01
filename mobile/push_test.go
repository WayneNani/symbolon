package mobile

import (
	"crypto/ecdh"
	"crypto/rand"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// TestPush: the push calls of the surface (spec/17): configuration, registration, a ping that syncs, the locked
// app.
func TestPush(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	must(t, err)
	auth := make([]byte, 16)
	wantCode(t, p.app.RegisterPush("https://push.example.org/up", k.PublicKey().Bytes(), auth), vaultapp.CodeUnavailable)
	w.srv.SetPushOrigins([]string{"https://push.example.org", "https://ntfy.example.org"})
	must(t, p.app.RegisterPush("https://push.example.org/up", k.PublicKey().Bytes(), auth))
	c, err := read[sync.PushConfig](p.app.PushConfig())
	must(t, err)
	if !c.Enabled || !c.Subscribed || !slices.Equal(c.Origins, []string{"https://push.example.org", "https://ntfy.example.org"}) {
		t.Fatalf("config %+v", c)
	}
	wantCode(t, p.app.RegisterPush("https://push.example.org/up", k.PublicKey().Bytes(), auth[:15]), vaultapp.CodeInvalid)
	w.laptop.put(login("Neu", "https://neu.example.org", "alice", "pw"))
	must(t, p.app.PushReceived())
	list, err := read[[]vaultapp.ItemSummary](p.app.ListItems("all", "neu", "", ""))
	must(t, err)
	if len(list) != 1 {
		t.Fatal("the ping did not sync")
	}
	must(t, p.app.UnregisterPush())
	p.app.Lock()
	wantCode(t, p.app.PushReceived(), vaultapp.CodeLocked)
	_, err = p.app.PushConfig()
	wantCode(t, err, vaultapp.CodeLocked)
}
