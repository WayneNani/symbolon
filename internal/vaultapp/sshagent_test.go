package vaultapp

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/sshlocal"
)

// sshKeyItem puts an ssh-key item with a fresh Ed25519 key into the phone's personal vault and returns its id
// in the app and the key.
func (x *desk) sshKeyItem(title string) (string, *crypto.SSHKey) {
	x.w.t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(x.w.t, err)
	id := logs.NewID()
	x.w.phone.put(x.w.phone.personal(), id, sshPlain(title, k))
	_, err = x.b.SyncNow()
	must(x.w.t, err)
	return itemID(key{vault: x.w.phone.personal(), item: id}), k
}

func sshPlain(title string, k *crypto.SSHKey) *items.Plain {
	return &items.Plain{Type: items.TypeSSHKey, Title: title, Fields: []items.Field{
		{Kind: items.KindSSHPrivateKey, Value: k.MarshalOpenSSH("", nil)},
		{Kind: items.KindSSHPublicKey, Value: k.AuthorizedKey(title + "@example.org")}}}
}

// agentConn is a client of the app's agent.
type agentConn struct {
	t *testing.T
	c net.Conn
}

func (x *desk) dial() *agentConn {
	x.w.t.Helper()
	c, err := net.Dial("unix", x.sock)
	must(x.w.t, err)
	x.w.t.Cleanup(func() { _ = c.Close() })
	return &agentConn{t: x.w.t, c: c}
}

func sshStr(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

// call sends one request and returns the type and body of the answer.
func (c *agentConn) call(typ byte, body []byte) (byte, []byte) {
	c.t.Helper()
	m := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
	m = append(append(m, typ), body...)
	_, err := c.c.Write(m)
	must(c.t, err)
	var h [4]byte
	_, err = io.ReadFull(c.c, h[:])
	must(c.t, err)
	a := make([]byte, binary.BigEndian.Uint32(h[:]))
	_, err = io.ReadFull(c.c, a)
	must(c.t, err)
	return a[0], a[1:]
}

// identities returns the number of listed identities.
func (c *agentConn) identities() int {
	c.t.Helper()
	typ, body := c.call(11, nil)
	if typ != 12 {
		c.t.Fatalf("identities answer %d", typ)
	}
	return int(binary.BigEndian.Uint32(body))
}

// loginData is the sign data of an unbound userauth request of k (it needs a confirmation, SA-14).
func loginData(k *crypto.SSHKey) []byte {
	return userauthData(k, make([]byte, 32), nil)
}

// userauthData is the sign data of a userauth request of k for the user git in the session sid, host-bound to host
// unless host is nil.
func userauthData(k *crypto.SSHKey, sid, host []byte) []byte {
	method := "publickey"
	if host != nil {
		method = "publickey-hostbound-v00@openssh.com"
	}
	b := sshStr(nil, sid)
	b = append(b, 50)
	b = sshStr(b, []byte("git"))
	b = sshStr(b, []byte("ssh-connection"))
	b = sshStr(b, []byte(method))
	b = append(b, 1)
	b = sshStr(b, []byte(k.Type()))
	b = sshStr(b, k.PublicBlob())
	if host != nil {
		b = sshStr(b, host)
	}
	return b
}

// bind sends a session-bind of a fresh host key for sid and returns the host key's blob (SA-11).
func (c *agentConn) bind(sid []byte) []byte {
	c.t.Helper()
	host, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(c.t, err)
	sig, err := host.Sign(sid, host.Type())
	must(c.t, err)
	body := sshStr(sshStr(sshStr(sshStr(nil, []byte("session-bind@openssh.com")), host.PublicBlob()), sid), sig)
	if typ, _ := c.call(27, append(body, 0)); typ != 6 {
		c.t.Fatalf("session-bind answer %d", typ)
	}
	return host.PublicBlob()
}

// sign sends a login sign request of k in the background and returns the channel of the answer type.
func (c *agentConn) sign(k *crypto.SSHKey) chan byte {
	return c.signData(k, loginData(k))
}

// signData sends a sign request of k over data in the background and returns the channel of the answer type.
func (c *agentConn) signData(k *crypto.SSHKey, data []byte) chan byte {
	out := make(chan byte, 1)
	go func() {
		body := sshStr(sshStr(nil, k.PublicBlob()), data)
		typ, _ := c.call(13, binary.BigEndian.AppendUint32(body, 0))
		out <- typ
	}()
	return out
}

// dialog waits for the confirmation dialog.
func (x *desk) dialog() *SSHConfirmation {
	x.w.t.Helper()
	for {
		<-x.ssh
		if d, _ := x.b.GetSshConfirmation(); d != nil { // locked while an unlock on demand runs
			return d
		}
	}
}

func TestSSHAgentFlow(t *testing.T) {
	w, x := paired(t)
	id, k := x.sshKeyItem("deploy")
	info, err := x.b.GetSshKey(id)
	must(t, err)
	if info.Fingerprint != k.Fingerprint() || info.PublicKey != k.AuthorizedKey("deploy@example.org") ||
		info.KeyType != crypto.SSHTypeEd25519 || info.Comment != "deploy@example.org" || info.Load != loadOff ||
		!info.Available || info.Loaded || !info.Confirm || info.Problem != nil {
		t.Fatalf("key %+v", info)
	}
	if _, err := x.b.CopySshPublicKey(id); err != nil || x.clip.get() != info.PublicKey {
		t.Fatalf("copy: %v", err)
	}
	st, err := x.b.GetSshAgent()
	must(t, err)
	if !st.Available || !st.Enabled || st.Running || *st.Socket != x.sock || st.Problem != nil {
		t.Fatalf("agent before a key %+v", st)
	}
	// No key, no socket.
	if _, err := os.Lstat(x.sock); err == nil {
		t.Fatal("socket without a key")
	}
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	st, _ = x.b.GetSshAgent()
	info, _ = x.b.GetSshKey(id)
	if !st.Running || st.LoadedKeys != 1 || info.Load != loadAlways || !info.Loaded {
		t.Fatalf("after load: %+v %+v", st, info)
	}
	c := x.dial()
	if c.identities() != 1 {
		t.Fatal("key not listed")
	}
	// An unbound login needs a confirmation: the dialog shows what the agent parsed.
	got := c.sign(k)
	d := x.dialog()
	if d.Title != "deploy" || d.Comment != "deploy@example.org" || d.Fingerprint != k.Fingerprint() ||
		d.Kind != "login" || d.User != "git" || !d.Unbound || d.Forwarded || d.Destination != "" ||
		d.ExpiresAt != iso(w.clock.Now().Add(confirmTimeout)) {
		t.Fatalf("dialog %+v", d)
	}
	wantCode(t, x.b.AnswerSshConfirmation(d.ID, "maybe"), CodeInvalid)
	wantCode(t, x.b.AnswerSshConfirmation("other", "once"), CodeNotFound)
	must(t, x.b.AnswerSshConfirmation(d.ID, "once"))
	if typ := <-got; typ != 14 {
		t.Fatalf("answer %d", typ)
	}
	// Denied, then the dialog runs out (30 s on the app's clock).
	got = c.sign(k)
	must(t, x.b.AnswerSshConfirmation(x.dialog().ID, "deny"))
	if <-got != 5 {
		t.Fatal("denied request signed")
	}
	got = c.sign(k)
	x.dialog()
	w.clock.advance(confirmTimeout)
	if <-got != 5 {
		t.Fatal("request signed after the timeout")
	}
	if d, _ := x.b.GetSshConfirmation(); d != nil {
		t.Fatal("dialog left open")
	}
	wantCode(t, x.b.AnswerSshConfirmation("1", "once"), CodeNotFound)
	// Ten minutes of an unbound login count as once: the next login is asked again (SA-18).
	got = c.sign(k)
	must(t, x.b.AnswerSshConfirmation(x.dialog().ID, "ten-minutes"))
	<-got
	got = c.sign(k)
	must(t, x.b.AnswerSshConfirmation(x.dialog().ID, "once"))
	if <-got != 14 {
		t.Fatal("login not signed")
	}
	// Ten minutes of a bound login: the next login of the same connection is not asked.
	b := x.dial()
	sid := make([]byte, 32)
	sid[0] = 1
	bound := userauthData(k, sid, b.bind(sid))
	got = b.signData(k, bound)
	if d := x.dialog(); d.Kind != "login" || d.Unbound || d.Destination == "" {
		t.Fatalf("dialog %+v", d)
	} else {
		must(t, x.b.AnswerSshConfirmation(d.ID, "ten-minutes"))
	}
	<-got
	if <-b.signData(k, bound) != 14 {
		t.Fatal("cached confirmation not used")
	}
	// The log, newest first, with the item title.
	log, err := x.b.GetSshLog()
	must(t, err)
	if len(log) != 7 || !log[0].Allowed || log[0].Kind != "login" || log[0].Destination == "" || *log[0].Title != "deploy" ||
		!log[2].Allowed || log[2].Kind != "login" || log[2].User != "git" ||
		log[4].Allowed || log[4].Reason != "not confirmed" {
		t.Fatalf("log %+v", log)
	}
	// Lock: the key and the cache are gone, the socket stays open.
	x.app.Lock()
	if c.identities() != 0 || <-c.sign(k) != 5 {
		t.Fatal("locked agent answers")
	}
	must(t, x.b.Unlock())
	if c.identities() != 1 {
		t.Fatal("key not loaded again at unlock")
	}
	got = b.signData(k, bound)
	x.dialog() // the cached confirmation was dropped at the lock
	x.app.Lock()
	if <-got != 5 {
		t.Fatal("dialog survived the lock")
	}
	must(t, x.b.Unlock())
	// Off: the key leaves the agent.
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadOff}))
	if c.identities() != 0 {
		t.Fatal("key still listed")
	}
	if st, _ := x.b.GetSshAgent(); !st.Running || st.LoadedKeys != 0 {
		t.Fatalf("socket closed without keys: %+v", st)
	}
}

func TestSSHAgentUnlockOnDemand(t *testing.T) {
	_, x := paired(t)
	id, k := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways, OnDemand: true}))
	if info, _ := x.b.GetSshKey(id); !info.OnDemand {
		t.Fatal("on demand not recorded")
	}
	c := x.dial()
	x.app.Lock()
	if c.identities() != 1 {
		t.Fatal("key set to unlock on demand not listed while locked")
	}
	// The user cancels the key store's prompt: refused; the event is written at the next unlock.
	x.store.cancel = true
	if <-c.sign(k) != 5 {
		t.Fatal("signed without unlock")
	}
	// The unlock on demand asked for attention and gave it back (balanced OnSSH).
	var calls []bool
	for len(x.ssh) > 0 {
		calls = append(calls, <-x.ssh)
	}
	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("OnSSH calls %v, want [true false]", calls)
	}
	// Where the user has to unlock in the app (a PIN, a security key) the attention stays.
	x.app.cfg.Store = nil
	if <-c.sign(k) != 5 {
		t.Fatal("signed without unlock")
	}
	x.app.cfg.Store = x.store
	if len(x.ssh) != 1 || !<-x.ssh {
		t.Fatal("the attention ended although the user has to unlock")
	}
	if x.app.LockState() != Locked {
		t.Fatal("unlocked without the prompt")
	}
	// The prompt succeeds: the app unlocks, then the confirmation dialog asks.
	x.store.cancel = false
	got := c.sign(k)
	if begin, end := <-x.ssh, <-x.ssh; !begin || end {
		t.Fatal("the attention for the unlock did not end with it")
	}
	must(t, x.b.AnswerSshConfirmation(x.dialog().ID, "once"))
	if <-got != 14 {
		t.Fatal("request after unlock on demand refused")
	}
	if x.app.LockState() != Unlocked {
		t.Fatal("not unlocked")
	}
	log, err := x.b.GetSshLog()
	must(t, err)
	if len(log) != 3 || log[1].Reason != "not unlocked" || !log[0].Allowed {
		t.Fatalf("log %+v", log)
	}
}

func TestSSHAgentLifetimeAndOnce(t *testing.T) {
	w, x := paired(t)
	id, _ := x.sshKeyItem("deploy")
	id2, _ := x.sshKeyItem("ci")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways, LifetimeMinutes: 2}))
	must(t, x.b.SetSshKey(id2, SSHKeySettings{Load: loadOnce, LifetimeMinutes: 1}))
	c := x.dial()
	if c.identities() != 2 {
		t.Fatal("keys not loaded")
	}
	if i, _ := x.b.GetSshKey(id2); i.Load != loadOnce || i.LifetimeMinutes != 1 || !i.Loaded {
		t.Fatalf("once %+v", i)
	}
	// A sync reloads the keys without restarting their lifetimes.
	w.clock.advance(30 * time.Second)
	_, err := x.b.SyncNow()
	must(t, err)
	w.clock.advance(30 * time.Second)
	if c.identities() != 1 {
		t.Fatal("lifetime of the key loaded once did not end")
	}
	w.clock.advance(time.Minute)
	if c.identities() != 0 {
		t.Fatal("lifetime did not end")
	}
	if i, _ := x.b.GetSshKey(id); i.Loaded || i.Load != loadAlways || i.LifetimeMinutes != 2 {
		t.Fatalf("expired key %+v", i)
	}
	// The next unlock loads the recorded key again; the key loaded once is gone.
	x.app.Lock()
	must(t, x.b.Unlock())
	if c.identities() != 1 {
		t.Fatal("recorded key not loaded after unlock")
	}
	if i, _ := x.b.GetSshKey(id2); i.Load != loadOff {
		t.Fatalf("key loaded once survived the lock: %+v", i)
	}
	// Changing a setting restarts its lifetime; a stale timer of an older lock does nothing.
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways, LifetimeMinutes: 5}))
	w.clock.advance(2 * time.Minute)
	if c.identities() != 1 {
		t.Fatal("old lifetime ended the key")
	}
	gen := x.app.agent.gen
	x.app.Lock()
	x.app.agentExpire(gen, key{})
	must(t, x.b.Unlock())
	// Idle lock (fake clock) suspends the agent like any lock.
	w.clock.advance(DefaultIdleTimeout)
	if x.app.LockState() != Locked || c.identities() != 0 {
		t.Fatal("idle lock left the agent unlocked")
	}
}

func TestSSHAgentSwitchAndBusy(t *testing.T) {
	_, x := paired(t)
	id, _ := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	must(t, x.b.SetSshAgentEnabled(false))
	st, _ := x.b.GetSshAgent()
	if st.Enabled || st.Running || st.LoadedKeys != 0 {
		t.Fatalf("disabled %+v", st)
	}
	if _, err := net.Dial("unix", x.sock); err == nil {
		t.Fatal("socket open while disabled")
	}
	if i, _ := x.b.GetSshKey(id); i.Load != loadAlways || i.Loaded {
		t.Fatalf("setting lost or key loaded: %+v", i)
	}
	// Another agent (the CLI's) holds the socket: busy, and the next load takes it over once it is free.
	other, err := net.Listen("unix", x.sock)
	must(t, err)
	must(t, x.b.SetSshAgentEnabled(true))
	st, _ = x.b.GetSshAgent()
	if st.Running || *st.Problem != agentBusy {
		t.Fatalf("busy %+v", st)
	}
	_ = other.Close()
	_, err = x.b.SyncNow()
	must(t, err)
	st, _ = x.b.GetSshAgent()
	if !st.Running || st.Problem != nil || x.dial().identities() != 1 {
		t.Fatalf("after the other agent stopped %+v", st)
	}
	// A path that cannot be a socket: unavailable.
	must(t, x.b.SetSshAgentEnabled(false))
	must(t, os.WriteFile(x.sock, nil, 0o600))
	must(t, x.b.SetSshAgentEnabled(true))
	if st, _ := x.b.GetSshAgent(); st.Running || *st.Problem != agentUnavailable {
		t.Fatalf("unavailable %+v", st)
	}
	must(t, os.Remove(x.sock))
	// Shutdown closes the socket and removes it.
	_, err = x.b.SyncNow()
	must(t, err)
	x.app.Shutdown()
	if _, err := os.Lstat(x.sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket left after shutdown")
	}
	x.app.Shutdown() // twice is harmless
}

func TestSSHAgentItemChanges(t *testing.T) {
	w, x := paired(t)
	id, k := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	c := x.dial()
	// Another device puts another key into the item: not loaded until enabled again (SA-7).
	ref, _ := parseItemID(id)
	k2, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	w.phone.put(ref.vault, ref.item, sshPlain("deploy", k2))
	_, err = x.b.SyncNow()
	must(t, err)
	if c.identities() != 0 {
		t.Fatal("changed key loaded")
	}
	info, _ := x.b.GetSshKey(id)
	if info.Problem == nil || *info.Problem != "key-changed" || info.Fingerprint == k.Fingerprint() {
		t.Fatalf("changed %+v", info)
	}
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	if c.identities() != 1 {
		t.Fatal("key not loaded after enabling it again")
	}
	// Moving the item to the trash drops the key at once (a write reloads the agent).
	must(t, x.trash(id))
	if c.identities() != 0 {
		t.Fatal("trashed key loaded")
	}
	wantCode(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadOff}), CodeNotFound)
	must(t, x.b.RestoreItem(id))
	if c.identities() != 1 {
		t.Fatal("restored key not loaded")
	}
	// A purged item is gone from the index; its setting loads nothing.
	must(t, x.trash(id))
	must(t, x.b.PurgeItem(id))
	if c.identities() != 0 {
		t.Fatal("purged key loaded")
	}
	id, _ = x.sshKeyItem("deploy2")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	// A sync that detects a rollback locks the agent (SA-19); an unreachable server keeps the keys.
	x.app.mu.Lock()
	x.app.agentSyncedLocked(client.ErrUnavailable)
	x.app.mu.Unlock()
	if c.identities() != 1 {
		t.Fatal("keys dropped while offline")
	}
	x.app.mu.Lock()
	x.app.agentSyncedLocked(sync.ErrRollback)
	x.app.agentReloadLocked() // a write after the attack
	x.app.mu.Unlock()
	if st, _ := x.b.GetSshAgent(); st.Problem == nil || *st.Problem != agentIntegrity || c.identities() != 0 {
		t.Fatalf("after a rollback %+v", st)
	}
}

func TestSSHAgentRefusals(t *testing.T) {
	w, x := paired(t)
	login, err := firstItem(x)
	must(t, err)
	wantCode(t, func() error { _, err := x.b.GetSshKey(login.ID); return err }(), CodeInvalid)
	wantCode(t, func() error { _, err := x.b.GetSshKey("bogus"); return err }(), CodeNotFound)
	wantCode(t, func() error { _, err := x.b.CopySshPublicKey(login.ID); return err }(), CodeInvalid)
	wantCode(t, x.b.SetSshKey(login.ID, SSHKeySettings{Load: loadAlways}), CodeInvalid)
	wantCode(t, x.b.SetSshKey("bogus", SSHKeySettings{Load: loadOff}), CodeNotFound)
	id, _ := x.sshKeyItem("deploy")
	for _, s := range []SSHKeySettings{{Load: "sometimes"}, {Load: loadAlways, LifetimeMinutes: -1},
		{Load: loadAlways, LifetimeMinutes: maxLifetimeMinutes + 1}} {
		wantCode(t, x.b.SetSshKey(id, s), CodeInvalid)
	}
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadOnce, LifetimeMinutes: maxLifetimeMinutes}))
	// An item without a loadable key: shown with a problem, can be switched off but not on.
	bad := logs.NewID()
	w.phone.put(w.phone.personal(), bad, &items.Plain{Type: items.TypeSSHKey, Title: "broken",
		Fields: []items.Field{{Kind: items.KindSSHPrivateKey, Value: "not a key"}}})
	_, err = x.b.SyncNow()
	must(t, err)
	badID := itemID(key{vault: w.phone.personal(), item: bad})
	info, err := x.b.GetSshKey(badID)
	must(t, err)
	if info.Problem == nil || *info.Problem != "invalid" || info.Fingerprint != "" || info.Load != loadOff {
		t.Fatalf("broken %+v", info)
	}
	must(t, x.b.SetSshKey(badID, SSHKeySettings{Load: loadOff}))
	wantCode(t, x.b.SetSshKey(badID, SSHKeySettings{Load: loadOnce}), CodeInvalid)
	// Locked: every call is refused.
	x.app.Lock()
	for _, err := range []error{
		func() error { _, err := x.b.GetSshAgent(); return err }(),
		func() error { _, err := x.b.GetSshKey(id); return err }(),
		func() error { _, err := x.b.GetSshLog(); return err }(),
		func() error { _, err := x.b.GetSshConfirmation(); return err }(),
		func() error { _, err := x.b.CopySshPublicKey(id); return err }(),
		x.b.SetSshAgentEnabled(true), x.b.SetSshKey(id, SSHKeySettings{Load: loadOff}),
		x.b.AnswerSshConfirmation("1", "once"),
	} {
		wantCode(t, err, CodeLocked)
	}
	// A confirmation asked while locked is denied without a dialog.
	if (confirmer{x.app}).Confirm(w.ctx, sshagent.Request{}) != sshagent.Deny {
		t.Fatal("confirmed while locked")
	}
	// Events while locked are kept up to a limit.
	for range maxPending + 1 {
		x.app.agentLog(sshagent.Event{Time: w.clock.Now()})
	}
	if len(x.app.agent.pending) != maxPending {
		t.Fatalf("pending %d", len(x.app.agent.pending))
	}
}

func TestSSHAgentFiles(t *testing.T) {
	_, x := paired(t)
	id, _ := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	// A settings file that does not open stops the agent (CS-11) and every call that needs it.
	must(t, os.WriteFile(x.dir+"/"+sshlocal.FileSettings, []byte{0xa0}, 0o600))
	_, err := x.b.SyncNow()
	must(t, err)
	wantCode(t, func() error { _, err := x.b.GetSshAgent(); return err }(), CodeIntegrity)
	wantCode(t, func() error { _, err := x.b.GetSshKey(id); return err }(), CodeIntegrity)
	wantCode(t, x.b.SetSshAgentEnabled(true), CodeIntegrity)
	if _, err := net.Dial("unix", x.sock); err == nil {
		t.Fatal("socket open with a broken settings file")
	}
	must(t, os.Remove(x.dir+"/"+sshlocal.FileSettings))
	// A log file that does not open: the log is refused, events and pending events report the problem.
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	must(t, os.WriteFile(x.dir+"/"+sshlocal.FileLog, []byte{0xa0}, 0o600))
	wantCode(t, func() error { _, err := x.b.GetSshLog(); return err }(), CodeIntegrity)
	x.app.agentLog(sshagent.Event{})
	x.app.Lock()
	x.app.agentLog(sshagent.Event{})
	must(t, x.b.Unlock())
	if st, _ := x.b.GetSshAgent(); st.Problem == nil || *st.Problem != agentIntegrity || len(x.app.agent.pending) != 1 {
		t.Fatalf("log problem %+v", st)
	}
	// A failing save of the settings.
	must(t, os.Remove(x.dir+"/"+sshlocal.FileLog))
	must(t, os.Chmod(x.dir, 0o500))
	defer func() { _ = os.Chmod(x.dir, 0o700) }()
	if err := x.b.SetSshAgentEnabled(false); err == nil {
		t.Fatal("saved into a read-only directory")
	}
}

func TestSSHAgentWithoutSocket(t *testing.T) {
	w := newWorld(t)
	y := w.desk()
	y.app.cfg.AgentSocket = ""
	y.app.agent = newAgentHost(y.app)
	y.pair()
	id, _ := y.sshKeyItem("deploy")
	st, err := y.b.GetSshAgent()
	must(t, err)
	if st.Available || st.Socket != nil {
		t.Fatalf("status %+v", st)
	}
	info, err := y.b.GetSshKey(id)
	must(t, err)
	if info.Available || info.Fingerprint == "" {
		t.Fatalf("key %+v", info)
	}
	wantCode(t, y.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}), CodeUnavailable)
	if l, err := y.b.GetSshLog(); err != nil || len(l) != 0 {
		t.Fatal("log")
	}
	if d, err := y.b.GetSshConfirmation(); err != nil || d != nil {
		t.Fatal("confirmation")
	}
	wantCode(t, y.b.AnswerSshConfirmation("1", "once"), CodeNotFound)
	must(t, y.trash(id)) // a write without an agent
	y.app.Shutdown()
}

func TestSignKind(t *testing.T) {
	if signKind(crypto.SSHSignUserauth) != "login" || signKind(crypto.SSHSignSSHSIG) != "signature" || signKind(0) != "unknown" {
		t.Fatal("kinds")
	}
}

// TestSSHAddInterop runs the real ssh-add against the app's agent when it is installed (the interop job of the
// CLI covers ssh and git).
func TestSSHAddInterop(t *testing.T) {
	bin, err := exec.LookPath("ssh-add")
	if err != nil {
		t.Skip("ssh-add not installed")
	}
	_, x := paired(t)
	id, k := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	cmd := exec.Command(bin, "-L")
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+x.sock)
	out, err := cmd.Output()
	must(t, err)
	if strings.TrimSpace(string(out)) != k.AuthorizedKey("deploy@example.org") {
		t.Fatalf("ssh-add -L: %q", out)
	}
}

// TestSSHConfirmationIsNoActivity: the UI fetches the dialog on every event of the agent; that must not keep the
// app from its idle lock (a client of the socket could otherwise hold it open).
func TestSSHConfirmationIsNoActivity(t *testing.T) {
	w, x := paired(t)
	w.clock.advance(DefaultIdleTimeout - time.Second)
	if _, err := x.b.GetSshConfirmation(); err != nil {
		t.Fatal(err)
	}
	w.clock.advance(time.Second)
	if x.app.LockState() != Locked {
		t.Fatal("fetching the dialog restarted the idle timer")
	}
}

// login returns the id of a login in the personal vault.
func (x *desk) login() string {
	x.w.t.Helper()
	id, err := x.b.CreateItem(x.app.s.personal().String(), ItemDraft{Type: "login", Title: "Bank"})
	must(x.w.t, err)
	return id
}

// gitData is what Git asks the agent to sign (an SSHSIG of the namespace "git").
func gitData() []byte {
	b := sshStr([]byte("SSHSIG"), []byte("git"))
	b = sshStr(sshStr(b, nil), []byte("sha512"))
	return sshStr(b, make([]byte, 64))
}

// TestGitSigning (09 SA-14 b, SA-22): only a key the user allowed signs commits, still after a confirmation, and only as long
// as the item holds the same key; the commands for Git name the key without its comment.
func TestGitSigning(t *testing.T) {
	w, x := paired(t)
	first, firstKey := x.sshKeyItem("first")
	_, err := x.b.SetUpSshGitSigning(first, firstKey.Fingerprint())
	must(t, err)
	must(t, x.b.SetSshKey(first, SSHKeySettings{Load: loadAlways}))
	if info, _ := x.b.GetSshKey(first); !info.GitSigning {
		t.Fatalf("a new setting took the permission: %+v", info)
	}
	id, k := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadOnce}))
	c := x.dial()
	const refused, signed = 5, 14
	if typ := <-c.signData(k, gitData()); typ != refused {
		t.Fatalf("signed without the setting: %d", typ)
	}
	r, err := x.b.SetUpSshGitSigning(id, k.Fingerprint())
	must(t, err)
	info, err := x.b.GetSshKey(id)
	must(t, err)
	if r.ClearsAfterSeconds == 0 || x.clip.get() != info.GitSetup || !info.GitSigning || info.Load != loadAlways {
		t.Fatalf("allowed %+v, copied %q", info, x.clip.get())
	}
	if want := "git config --global user.signingKey 'key::" + k.AuthorizedKey("") + "'\n"; !strings.Contains(info.GitSetup, want) ||
		strings.Contains(info.GitSetup, info.Comment) {
		t.Fatalf("commands\n%s", info.GitSetup)
	}
	signs := func(k *crypto.SSHKey) {
		t.Helper()
		answer := x.dial().signData(k, gitData())
		d := x.dialog()
		if d.Kind != "signature" || d.Namespace != "git" {
			t.Fatalf("dialog %+v", d)
		}
		must(t, x.b.AnswerSshConfirmation(d.ID, "once"))
		if typ := <-answer; typ != signed {
			t.Fatalf("answer %d", typ)
		}
	}
	signs(k)
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways, LifetimeMinutes: 1}))
	signs(k)
	w.clock.advance(time.Minute)
	if n := x.dial().identities(); n != 1 {
		t.Fatalf("after its lifetime: %d keys", n)
	}
	_, err = x.b.SetUpSshGitSigning(id, k.Fingerprint()) // again: once is enough, and it is loaded again
	must(t, err)
	if info, _ := x.b.GetSshKey(id); info.LifetimeMinutes != 1 || !info.GitSigning || !info.Loaded {
		t.Fatalf("again %+v", info)
	}

	ref, _ := parseItemID(id)
	k2, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	w.phone.put(ref.vault, ref.item, sshPlain("deploy", k2))
	_, err = x.b.SyncNow()
	must(t, err)
	for _, fp := range []string{k.Fingerprint(), "", "~"} { // the key the user saw is gone
		_, err = x.b.SetUpSshGitSigning(id, fp)
		wantCode(t, err, CodeChanged)
	}
	if info, _ := x.b.GetSshKey(id); info.GitSigning || info.Problem == nil {
		t.Fatalf("the permission outlived its key: %+v", info)
	}
	must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	if info, _ := x.b.GetSshKey(id); info.GitSigning || info.Problem != nil {
		t.Fatalf("another key took over the permission: %+v", info)
	}
	if typ := <-x.dial().signData(k2, gitData()); typ != refused {
		t.Fatalf("another key signed: %d", typ)
	}

	_, err = x.b.SetUpSshGitSigning(x.login(), "")
	wantCode(t, err, CodeInvalid)
	_, err = x.b.SetUpSshGitSigning("bogus", "")
	wantCode(t, err, CodeNotFound)
	x.app.agent = nil
	_, err = x.b.SetUpSshGitSigning(id, "")
	wantCode(t, err, CodeUnavailable)
}

// TestGenerateSSHKey: the app makes a key of each kind as an item, which the agent can load.
func TestGenerateSSHKey(t *testing.T) {
	_, x := paired(t)
	vault := x.app.s.personal().String()
	for kind, typ := range map[string]string{crypto.SSHKindEd25519: crypto.SSHTypeEd25519, crypto.SSHKindECDSA: "ecdsa-sha2-nistp256"} {
		id, err := x.b.GenerateSshKey(vault, "  GitHub ", "laptop", kind)
		must(t, err)
		info, err := x.b.GetSshKey(id)
		must(t, err)
		if info.KeyType != typ || info.Comment != "laptop" || info.Problem != nil || x.detail(id).Title != "GitHub" {
			t.Fatalf("%s: %+v", kind, info)
		}
		must(t, x.b.SetSshKey(id, SSHKeySettings{Load: loadAlways}))
	}
	if n := x.dial().identities(); n != 2 {
		t.Fatalf("%d keys in the agent", n)
	}
	for _, c := range []struct {
		vault, title, comment, kind string
		want                        Code
	}{
		{vault, " ", "", "ed25519", CodeInvalid}, {vault, "", "ä", "ed25519", CodeInvalid}, {vault, "t", "ä", "ed25519", CodeInvalid}, {vault, "t", "", "dsa", CodeInvalid},
		{"bogus", "t", "", "ed25519", CodeNotFound}, {logs.NewID().String(), "t", "", "ed25519", CodeNotFound},
	} {
		_, err := x.b.GenerateSshKey(c.vault, c.title, c.comment, c.kind)
		wantCode(t, err, c.want)
	}
}

// TestSaveSSHKey (09 SA-17): the private key leaves the vault only after the key store's prompt, into a file of the user, with
// the passphrase of the item, and not against the org's policy.
func TestSaveSSHKey(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	id, k := x.sshKeyItem("deploy")
	file := filepath.Join(t.TempDir(), "id")
	saved := func(id string) bool {
		t.Helper()
		ok, err := x.b.SaveSshKey(id, "")
		must(t, err)
		return ok
	}
	if saved(id) {
		t.Fatal("saved without a file")
	}
	x.dt.savePath = file
	loads := x.store.loads
	if !saved(id) || x.store.loads != loads+1 {
		t.Fatal("not saved after the prompt")
	}
	stored := func(pass string) *crypto.SSHKey {
		t.Helper()
		raw, err := os.ReadFile(file)
		must(t, err)
		k, err := crypto.ParseSSHPrivateKey(raw, []byte(pass))
		must(t, err)
		return k
	}
	if stored("").Fingerprint() != k.Fingerprint() {
		t.Fatal("another key")
	}
	p := sshPlain("locked", k)
	p.Fields[0].Value = k.MarshalOpenSSH("", []byte("geheim"))
	p.Fields = append([]items.Field{{Kind: items.KindPassphrase, Value: "geheim"}, {Kind: items.KindHidden, Label: "PUK", Value: "1"}}, p.Fields...)
	locked, team := logs.NewID(), logs.NewID()
	f.phone.put(f.phone.personal(), locked, p)
	f.bob.put(f.teamVlt, team, sshPlain("team", k))
	_, err := x.b.SyncNow()
	must(t, err)
	if !saved(itemID(key{vault: x.w.phone.personal(), item: locked})) || stored("geheim").Fingerprint() != k.Fingerprint() {
		t.Fatal("not saved with its passphrase")
	}
	raw, err := os.ReadFile(file)
	must(t, err)
	if _, err := crypto.ParseSSHPrivateKey(raw, nil); !errors.Is(err, crypto.ErrSSHPassphraseNeeded) {
		t.Fatalf("the file opens without the passphrase: %v", err)
	}
	if !saved(itemID(key{vault: f.teamVlt, item: team})) {
		t.Fatal("an org that allows exports")
	}
	pol := logs.DefaultPolicy()
	pol.Export = false
	_, err = f.bob.eng.SetPolicy(f.ctx, f.bob.d, f.bob.eng.State().Orgs[0].Org.Org, pol)
	must(t, err)
	_, err = x.b.SyncNow()
	must(t, err)
	loads = x.store.loads
	for id, want := range map[string]Code{itemID(key{vault: f.teamVlt, item: team}): CodeNoCopies, x.login(): CodeInvalid, "bogus": CodeNotFound} {
		_, err := x.b.SaveSshKey(id, "")
		wantCode(t, err, want)
	}
	if x.store.loads != loads {
		t.Fatal("asked for a key that is not handed out")
	}
	x.store.cancel = true
	_, err = x.b.SaveSshKey(id, "")
	wantCode(t, err, CodeCancelled)
	x.store.cancel = false
	must(t, os.Remove(file))
	x.dt.onSave = func() { must(t, x.trash(id)) }
	_, err = x.b.SaveSshKey(id, "")
	wantCode(t, err, CodeNotFound)
	if fileExists(file) {
		t.Fatal("saved a key that is in the trash by now")
	}
}
