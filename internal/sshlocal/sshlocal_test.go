package sshlocal

import (
	"bytes"
	"errors"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
)

var errStore = errors.New("store failure")

// store is a MemStore whose loads and saves can fail.
type store struct {
	*sync.MemStore
	loadErr, saveErr error
}

func (s *store) Load(name string) ([]byte, error) {
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	return s.MemStore.Load(name)
}

func (s *store) Save(name string, b []byte) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	return s.MemStore.Save(name, b)
}

var now = time.Unix(1_800_000_000, 0)

func files() (Files, *store) {
	st := &store{MemStore: sync.NewMemStore()}
	return Files{Store: st, StateKey: bytes.Repeat([]byte{3}, 32), Holder: logs.ID{1}, Now: func() time.Time { return now }}, st
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSettings(t *testing.T) {
	f, st := files()
	s, err := f.Settings()
	noErr(t, err)
	if s.V != fileV || len(s.Keys) != 0 || s.Counter != 0 || s.Disabled {
		t.Fatalf("empty settings %+v", s)
	}
	a, b := KeySetting{Vault: logs.ID{1}, Item: logs.ID{2}, Fingerprint: "a"}, KeySetting{Vault: logs.ID{1}, Item: logs.ID{3}}
	s.Put(a)
	s.Put(b)
	a.Fingerprint, a.Lifetime, a.OnDemand = "a2", 60, true
	s.Put(a)
	s.Disabled = true
	noErr(t, f.SaveSettings(s))
	got, err := f.Settings()
	noErr(t, err)
	if len(got.Keys) != 2 || got.Keys[0].Fingerprint != "a2" || got.Keys[0].Lifetime != 60 || !got.Keys[0].OnDemand ||
		!got.Disabled || got.Counter != 1 {
		t.Fatalf("settings %+v", got)
	}
	if got.Index(logs.ID{1}, logs.ID{3}) != 1 || got.Index(logs.ID{2}, logs.ID{2}) != -1 || got.Index(logs.ID{1}, logs.ID{4}) != -1 {
		t.Fatal("index")
	}
	if !got.Remove(logs.ID{1}, logs.ID{2}) || got.Remove(logs.ID{1}, logs.ID{2}) || len(got.Keys) != 1 {
		t.Fatal("remove")
	}
	// Failures: a store that fails, a K_state of the wrong size, content that does not encode.
	st.saveErr = errStore
	if err := f.SaveSettings(got); !errors.Is(err, errStore) {
		t.Fatalf("save: %v", err)
	}
	st.saveErr = nil
	st.loadErr = errStore
	if _, err := f.Settings(); !errors.Is(err, errStore) {
		t.Fatalf("load: %v", err)
	}
	if _, err := f.Log(); !errors.Is(err, errStore) {
		t.Fatalf("load log: %v", err)
	}
	if err := f.Record(nil); !errors.Is(err, errStore) {
		t.Fatalf("record: %v", err)
	}
	st.loadErr = nil
	short := f
	short.StateKey = []byte{1}
	if err := short.SaveSettings(got); err == nil {
		t.Fatal("saved with a short key")
	}
	if err := short.save(FileSettings, 1, "x"); err == nil {
		t.Fatal("sealed with a short key")
	}
	if err := f.save(FileSettings, 1, make(chan int)); err == nil {
		t.Fatal("saved content that does not encode")
	}
}

// TestSharedFiles (07 CS-4a): two processes of one device change the files. Neither takes back what the other wrote.
func TestSharedFiles(t *testing.T) {
	f, st := files()
	a, err := f.Settings()
	noErr(t, err)
	b, err := f.Settings()
	noErr(t, err)
	a.Put(KeySetting{Vault: logs.ID{1}, Item: logs.ID{2}})
	noErr(t, f.SaveSettings(a))
	b.Put(KeySetting{Vault: logs.ID{1}, Item: logs.ID{3}})
	if err := f.SaveSettings(b); !errors.Is(err, sync.ErrStateChanged) {
		t.Fatalf("settings of another process replaced: %v", err)
	}
	got, err := f.Settings()
	noErr(t, err)
	if len(got.Keys) != 1 || got.Keys[0].Item != (logs.ID{2}) {
		t.Fatalf("stored %+v", got.Keys)
	}

	var wg stdsync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if err := f.Record([]sshagent.Event{{Time: now, Fingerprint: string(rune('a' + i))}}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	l, err := f.Log()
	noErr(t, err)
	if len(l.Entries) != 8 {
		t.Fatalf("%d of 8 signatures recorded", len(l.Entries))
	}

	st.loadErr = errStore
	if err := f.SaveSettings(got); !errors.Is(err, errStore) {
		t.Fatal(err)
	}
	f.Store = unlockable{st}
	if err := f.SaveSettings(got); !errors.Is(err, errLock) {
		t.Fatal(err)
	}
	if err := f.Record(nil); !errors.Is(err, errLock) {
		t.Fatal(err)
	}
}

var errLock = errors.New("no lock")

// unlockable is a store whose locks fail.
type unlockable struct{ *store }

func (unlockable) TryLock(string) (func(), error) { return nil, errLock }

func TestFileTampering(t *testing.T) {
	f, st := files()
	noErr(t, f.SaveSettings(&Settings{V: fileV}))
	good, _ := st.Load(FileSettings)
	other := f
	other.Holder = logs.ID{9}
	cases := map[string]func(){
		"counter differs from content": func() { noErr(t, f.save(FileSettings, 6, &Settings{V: fileV, Counter: 5})) },
		"flipped byte": func() {
			b := bytes.Clone(good)
			b[len(b)-1] ^= 1
			noErr(t, st.Save(FileSettings, b))
		},
		"oversized": func() { noErr(t, st.Save(FileSettings, make([]byte, maxFile+1))) },
		"not cbor":  func() { noErr(t, st.Save(FileSettings, []byte{0xff})) },
		"other file name": func() {
			noErr(t, f.save(FileLog, 1, &Settings{V: fileV, Counter: 1}))
			b, _ := st.Load(FileLog)
			noErr(t, st.Save(FileSettings, b))
		},
		"other holder": func() { noErr(t, other.save(FileSettings, 1, &Settings{V: fileV, Counter: 1})) },
		"other shape":  func() { noErr(t, f.save(FileSettings, 1, "text")) },
	}
	for name, tamper := range cases {
		tamper()
		if _, err := f.Settings(); !errors.Is(err, ErrFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The limit itself is accepted by the size check (and rejected by the decoder).
	noErr(t, st.Save(FileSettings, make([]byte, maxFile)))
	if _, err := f.Settings(); !errors.Is(err, ErrFile) {
		t.Fatal(err)
	}
	noErr(t, f.save(FileLog, 6, &Log{V: fileV, Counter: 5}))
	if err := f.Record(nil); !errors.Is(err, ErrFile) {
		t.Fatalf("log counter mismatch: %v", err)
	}
}

func TestRecord(t *testing.T) {
	f, _ := files()
	noErr(t, f.save(FileLog, 1, &Log{V: fileV, Counter: 1, Entries: []LogEntry{
		{Time: uint64(now.Add(-LogRetention - time.Second).Unix()), Fingerprint: "old"},
		{Time: uint64(now.Add(-LogRetention).Unix()), Fingerprint: "limit"},
		{Time: uint64(now.Add(-time.Hour).Unix()), Fingerprint: "recent"}}}))
	noErr(t, f.Record([]sshagent.Event{{Time: now, Fingerprint: "new", Kind: crypto.SSHSignUserauth, User: "git",
		Namespace: "ns", Destination: "d", Forwarded: true, Program: "/usr/bin/ssh", Allowed: true, Reason: "r"}}))
	l, err := f.Log()
	noErr(t, err)
	want := LogEntry{Time: uint64(now.Unix()), Fingerprint: "new", Kind: uint64(crypto.SSHSignUserauth), User: "git",
		Namespace: "ns", Destination: "d", Forwarded: true, Program: "/usr/bin/ssh", Allowed: true, Reason: "r"}
	if len(l.Entries) != 3 || l.Entries[0].Fingerprint != "limit" || l.Entries[1].Fingerprint != "recent" ||
		l.Entries[2] != want || l.Counter != 2 {
		t.Fatalf("log %+v", l)
	}
}

// sshItem returns an ssh-key item with a fresh key, optionally passphrase-protected, with rules.
func sshItem(t *testing.T, passphrase string, rules *items.SSHRules) (*items.Plain, *crypto.SSHKey) {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	fields := []items.Field{{Kind: items.KindSSHPrivateKey, Value: k.MarshalOpenSSH("", []byte(passphrase))},
		{Kind: items.KindSSHPublicKey, Value: k.AuthorizedKey("me@example.org")}}
	if passphrase != "" {
		fields = append(fields, items.Field{Kind: items.KindPassphrase, Value: passphrase})
	}
	return &items.Plain{Type: items.TypeSSHKey, Title: "prod root", Fields: fields, SSH: rules}, k
}

func TestKey(t *testing.T) {
	p, k := sshItem(t, "", nil)
	ks := KeySetting{Fingerprint: k.Fingerprint(), NoConfirm: true, OnDemand: true, Namespaces: []string{"git"}}
	got, err := Key(p, ks, false, false)
	noErr(t, err)
	if !bytes.Equal(got.Blob, k.PublicBlob()) || got.Comment != "me@example.org" || got.Policy.Confirm || !got.OnDemand ||
		len(got.Policy.Namespaces) != 1 || Parsed(got) {
		t.Fatalf("key %+v", got)
	}
	sig, err := got.Signer.Sign([]byte("data"), crypto.SSHTypeEd25519)
	noErr(t, err)
	if len(sig) == 0 {
		t.Fatal("no signature")
	}
	// A key that needs a confirmation loads only where the agent can ask; the item can force one.
	if _, err := Key(p, KeySetting{Fingerprint: k.Fingerprint()}, false, false); !errors.Is(err, ErrNoConfirm) {
		t.Fatalf("confirmation: %v", err)
	}
	if got, err := Key(p, KeySetting{Fingerprint: k.Fingerprint()}, false, true); err != nil || !got.Policy.Confirm {
		t.Fatalf("confirmation with a dialog: %v", err)
	}
	// The org's policy forces one (13 PO-2 ssh_confirm): never against it, only tighter.
	if _, err := Key(p, ks, true, false); !errors.Is(err, ErrNoConfirm) {
		t.Fatalf("org confirmation: %v", err)
	}
	if got, err := Key(p, ks, true, true); err != nil || !got.Policy.Confirm {
		t.Fatalf("org confirmation with a dialog: %v", err)
	}
	if OrgConfirm(nil) || OrgConfirm(&logs.Policy{}) || !OrgConfirm(&logs.Policy{SSHConfirm: true}) {
		t.Fatal("OrgConfirm")
	}
	forced, fk := sshItem(t, "", &items.SSHRules{Confirm: true})
	if _, err := Key(forced, KeySetting{Fingerprint: fk.Fingerprint(), NoConfirm: true}, false, false); !errors.Is(err, ErrNoConfirm) {
		t.Fatalf("forced confirmation: %v", err)
	}
	// Another key in the item, an item that is no ssh-key, a trashed item.
	if _, err := Key(p, KeySetting{Fingerprint: "SHA256:other", NoConfirm: true}, false, true); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed: %v", err)
	}
	if _, err := Key(&items.Plain{Type: items.TypeLogin}, ks, false, true); !errors.Is(err, items.ErrSSHItem) {
		t.Fatalf("login: %v", err)
	}
	// A passphrase-protected key stays parsed; a signer whose item no longer parses fails.
	pp, pk := sshItem(t, "pw", nil)
	enc, err := Key(pp, KeySetting{Fingerprint: pk.Fingerprint(), NoConfirm: true}, false, false)
	noErr(t, err)
	if !Parsed(enc) {
		t.Fatal("protected key not kept parsed")
	}
	if _, err := enc.Signer.Sign([]byte("data"), crypto.SSHTypeEd25519); err != nil {
		t.Fatal(err)
	}
	if _, err := (signer{plain: &items.Plain{Type: items.TypeLogin}}).Sign(nil, ""); err == nil {
		t.Fatal("signer of a login")
	}
	if Parsed(sshagent.Key{}) {
		t.Fatal("foreign signer counted as parsed")
	}
	if l := (KeySetting{NoConfirm: true, Forwarding: true, SHA1: true, Namespaces: []string{"a"},
		Hosts: []items.SSHHostRule{{Key: []byte("h")}}}).Local(); !l.NoConfirm || !l.Forwarding || !l.SHA1 ||
		len(l.Namespaces) != 1 || len(l.Hosts) != 1 {
		t.Fatalf("local %+v", l)
	}
}

func TestLocksAgent(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{sync.ErrRollback, true}, {sync.ErrFork, true}, {sync.ErrMissing, true}, {sync.ErrForbidden, true},
		{crypto.ErrKeyChanged, true}, {logs.ErrUnconfirmed, true}, {errStore, false}, {nil, false},
	} {
		if LocksAgent(c.err) != c.want {
			t.Errorf("%v: %v", c.err, !c.want)
		}
	}
}
