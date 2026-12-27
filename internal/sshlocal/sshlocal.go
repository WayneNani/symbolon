// Package sshlocal keeps the device-local files of the SSH agent (spec/09 SA-7, SA-20; spec/07 CS-11) and the rule
// by which a key setting of the device becomes a key of the agent (SA-5, SA-6, SA-7). The CLI (cmd/symbolon) and
// the desktop app (internal/vaultapp) are devices of their own: each keeps these files in its own data directory,
// encrypted under its own K_state.
package sshlocal

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
)

// File names (CS-11) and limits.
const (
	FileSettings = "ssh-agent"
	FileLog      = "ssh-log"
	fileV        = 1
	// LogRetention is how long a signature stays in the log (SA-20).
	LogRetention = 90 * 24 * time.Hour
	// maxFile bounds a stored file before it is decoded.
	maxFile = 4 << 20
)

// KeySetting is the device's setting for one loaded key (SA-7).
type KeySetting struct {
	Vault       logs.ID             `cbor:"vault"`
	Item        logs.ID             `cbor:"item"`
	Fingerprint string              `cbor:"fingerprint"`
	NoConfirm   bool                `cbor:"no_confirm,omitempty"`
	Forwarding  bool                `cbor:"forwarding,omitempty"`
	SHA1        bool                `cbor:"sha1,omitempty"`
	Namespaces  []string            `cbor:"namespaces,omitempty"`
	Hosts       []items.SSHHostRule `cbor:"hosts,omitempty"`
	// Lifetime (seconds) drops the key this long after it was loaded, until the next unlock (desktop app, 2.12).
	Lifetime uint64 `cbor:"lifetime,omitempty"`
	// OnDemand keeps the public key listed while the app is locked; a sign request unlocks it (desktop app, S12).
	OnDemand bool `cbor:"on_demand,omitempty"`
}

// Local returns the device rules of the setting.
func (s KeySetting) Local() sshagent.Local {
	return sshagent.Local{NoConfirm: s.NoConfirm, Forwarding: s.Forwarding, SHA1: s.SHA1, Namespaces: s.Namespaces,
		Hosts: s.Hosts}
}

// Settings is the content of the file ssh-agent.
type Settings struct {
	V    uint64       `cbor:"v"`
	Keys []KeySetting `cbor:"keys"`
	// Disabled switches the agent of the desktop app off while keys stay set to load (2.12).
	Disabled bool   `cbor:"disabled,omitempty"`
	Counter  uint64 `cbor:"counter"`
}

// Index returns the index of the setting of an item, -1 if there is none.
func (s *Settings) Index(vault, item logs.ID) int {
	return slices.IndexFunc(s.Keys, func(k KeySetting) bool { return k.Vault == vault && k.Item == item })
}

// Put stores a key setting, replacing the one of the same item.
func (s *Settings) Put(ks KeySetting) {
	if i := s.Index(ks.Vault, ks.Item); i >= 0 {
		s.Keys[i] = ks
		return
	}
	s.Keys = append(s.Keys, ks)
}

// AllowNamespace lets the key of an item sign in a namespace on this device (SA-14 b) and loads it at every unlock.
func (s *Settings) AllowNamespace(vault, item logs.ID, fingerprint, namespace string) {
	i := s.Index(vault, item)
	if i < 0 {
		i = len(s.Keys)
		s.Keys = append(s.Keys, KeySetting{Vault: vault, Item: item})
	}
	ks := &s.Keys[i]
	ks.Fingerprint = fingerprint
	if !slices.Contains(ks.Namespaces, namespace) {
		ks.Namespaces = append(ks.Namespaces, namespace)
	}
}

// Remove drops the setting of an item and reports whether there was one.
func (s *Settings) Remove(vault, item logs.ID) bool {
	i := s.Index(vault, item)
	if i < 0 {
		return false
	}
	s.Keys = slices.Delete(s.Keys, i, i+1)
	return true
}

// LogEntry is one signature request in the file ssh-log (SA-20).
type LogEntry struct {
	Time        uint64 `cbor:"time"`
	Fingerprint string `cbor:"fingerprint"`
	Kind        uint64 `cbor:"kind,omitempty"`
	User        string `cbor:"user,omitempty"`
	Namespace   string `cbor:"namespace,omitempty"`
	Destination string `cbor:"destination,omitempty"`
	Forwarded   bool   `cbor:"forwarded,omitempty"`
	Program     string `cbor:"program,omitempty"`
	Allowed     bool   `cbor:"allowed,omitempty"`
	Reason      string `cbor:"reason,omitempty"`
}

// Log is the content of the file ssh-log.
type Log struct {
	V       uint64     `cbor:"v"`
	Entries []LogEntry `cbor:"entries"`
	Counter uint64     `cbor:"counter"`
}

// sealed is the stored form (CS-4): the counter in clear, it is part of the associated data.
type sealed struct {
	V       uint64 `cbor:"v"`
	Counter uint64 `cbor:"counter"`
	Sealed  []byte `cbor:"sealed"`
}

// fileAD is the associated data of CS-2.
type fileAD struct {
	Holder  logs.ID `cbor:"holder"`
	File    string  `cbor:"file"`
	Counter uint64  `cbor:"counter"`
}

// ErrFile reports a local SSH file that does not open (wrong key, holder, name or counter, or tampered). It stops
// the agent (CS-11).
var ErrFile = errors.New("the local SSH agent file does not open (tampered or of another device)")

// Files are the SSH files of one device: its store, K_state, its authority id (the holder of CS-2) and its clock.
type Files struct {
	Store    sync.Store
	StateKey crypto.Secret
	Holder   logs.ID
	Now      func() time.Time
}

// save encrypts and stores content (which carries the counter) under the file name.
func (f Files) save(name string, counter uint64, content any) error {
	ad, _ := cbor.Marshal(fileAD{Holder: f.Holder, File: name, Counter: counter}) // fixed types always encode
	pt, err := cbor.Marshal(content)
	if err != nil {
		return err
	}
	ct, err := crypto.CAEADSeal(f.StateKey, "client-state", ad, pt)
	if err != nil {
		return err
	}
	b, _ := cbor.Marshal(sealed{V: fileV, Counter: counter, Sealed: ct})
	return f.Store.Save(name, b)
}

// load reads and decrypts a file into content and checks that content repeats the stored counter; a missing file
// leaves content as it is.
func (f Files) load(name string, content any, counter func() uint64) error {
	b, err := f.Store.Load(name)
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(b) > maxFile {
		return ErrFile
	}
	var s sealed
	if err := cbor.Unmarshal(b, &s); err != nil {
		return ErrFile
	}
	ad, _ := cbor.Marshal(fileAD{Holder: f.Holder, File: name, Counter: s.Counter})
	pt, err := crypto.CAEADOpen(f.StateKey, "client-state", ad, s.Sealed)
	if err != nil {
		return ErrFile
	}
	if err := cbor.Unmarshal(pt, content); err != nil {
		return ErrFile
	}
	if counter() != s.Counter {
		return ErrFile
	}
	return nil
}

// Settings loads the key settings of the device (empty without a file).
func (f Files) Settings() (*Settings, error) {
	s := &Settings{V: fileV}
	if err := f.load(FileSettings, s, func() uint64 { return s.Counter }); err != nil {
		return nil, err
	}
	return s, nil
}

// lockWait bounds the wait for another process that changes one of the files, which takes one read and one write.
const lockWait = 10 * time.Second

// SaveSettings stores the settings with the next counter. Settings that another process has replaced since they were
// loaded are not overwritten (07 CS-4a): sync.ErrStateChanged.
func (f Files) SaveSettings(s *Settings) error {
	release, err := sync.Lock(context.Background(), f.Store, FileSettings, lockWait)
	if err != nil {
		return err
	}
	defer release()
	cur, err := f.Settings()
	if err != nil {
		return err
	}
	if cur.Counter != s.Counter {
		return sync.ErrStateChanged
	}
	s.Counter++
	return f.save(FileSettings, s.Counter, s)
}

// Log loads the signature log of the device (empty without a file).
func (f Files) Log() (*Log, error) {
	l := &Log{V: fileV}
	if err := f.load(FileLog, l, func() uint64 { return l.Counter }); err != nil {
		return nil, err
	}
	return l, nil
}

// Record appends signature events to the log and drops entries older than LogRetention (SA-20). Two agents of one
// device (on two sockets) append one after the other (07 CS-4a).
func (f Files) Record(events []sshagent.Event) error {
	release, err := sync.Lock(context.Background(), f.Store, FileLog, lockWait)
	if err != nil {
		return err
	}
	defer release()
	l, err := f.Log()
	if err != nil {
		return err
	}
	cut := f.Now().Add(-LogRetention)
	l.Entries = slices.DeleteFunc(l.Entries, func(e LogEntry) bool {
		return time.Unix(int64(e.Time), 0).Before(cut) //nolint:gosec // G115: clock seconds
	})
	for _, ev := range events {
		l.Entries = append(l.Entries, LogEntry{Time: uint64(ev.Time.Unix()), Fingerprint: ev.Fingerprint, //nolint:gosec // G115: clock seconds
			Kind: uint64(ev.Kind), User: ev.User, Namespace: ev.Namespace, Destination: ev.Destination,
			Forwarded: ev.Forwarded, Program: ev.Program, Allowed: ev.Allowed, Reason: ev.Reason})
	}
	l.Counter++
	return f.save(FileLog, l.Counter, l)
}

// Why a setting is not loaded (besides the errors of items.Plain.SSHKey).
var (
	// ErrChanged: the item's key is not the one the user enabled (SA-7); the user enables it again.
	ErrChanged = errors.New("the key in the item changed")
	// ErrNoConfirm: the key needs a confirmation and the device cannot ask (the CLI without SSH_ASKPASS, SA-18).
	ErrNoConfirm = errors.New("the key needs a confirmation and this agent cannot ask")
)

// OrgConfirm reports whether the policy of the org that owns a key's vault forces a confirmation per use (spec/13
// PO-2 ssh_confirm; nil: an account-owned vault).
func OrgConfirm(p *logs.Policy) bool {
	if p == nil {
		return false
	}
	return p.SSHConfirm
}

// Key returns the agent key of a setting from the item's plaintext (SA-5, SA-6, SA-7): a loadable ssh-key (not in
// the trash) with the fingerprint the user enabled, the effective policy of device and item, and a signer.
// orgConfirm forces a confirmation per use (the org's policy, 13 PO-2: it can only tighten, S7). canAsk reports
// whether the agent can show a confirmation; without, a key that needs one is ErrNoConfirm. The key is listed while
// suspended if the setting asks for it (OnDemand).
func Key(p *items.Plain, ks KeySetting, orgConfirm, canAsk bool) (sshagent.Key, error) {
	k, err := p.SSHKey()
	if err != nil {
		return sshagent.Key{}, err
	}
	if k.Key.Fingerprint() != ks.Fingerprint {
		return sshagent.Key{}, ErrChanged
	}
	pol := sshagent.Effective(ks.Local(), k.Rules)
	if orgConfirm {
		pol.Confirm = true
	}
	if pol.Confirm {
		if !canAsk {
			return sshagent.Key{}, ErrNoConfirm
		}
	}
	sig := signer{plain: p}
	if k.Key.Encrypted() {
		sig.key = k.Key
	}
	return sshagent.Key{Blob: k.Key.PublicBlob(), Comment: k.Comment, Policy: pol, Signer: sig, OnDemand: ks.OnDemand}, nil
}

// signer signs with the key of an item. An unencrypted key is parsed for each signature and dropped; only a
// passphrase-protected key stays parsed while the agent holds it (SA-21).
type signer struct {
	plain *items.Plain
	key   *crypto.SSHKey
}

func (s signer) Sign(data []byte, alg string) ([]byte, error) {
	if s.key != nil {
		return s.key.Sign(data, alg)
	}
	k, err := s.plain.SSHKey()
	if err != nil {
		return nil, err
	}
	return k.Key.Sign(data, alg)
}

// Parsed reports whether a key of Key keeps its private key parsed (a passphrase-protected key, SA-21).
func Parsed(k sshagent.Key) bool {
	s, _ := k.Signer.(signer)
	return s.key != nil
}

// lockOn are the sync failures that lock the agent (SA-19): an attack or a revocation. Others (the server is
// unreachable) keep the keys.
var lockOn = []error{sync.ErrRollback, sync.ErrFork, sync.ErrMissing, sync.ErrForbidden, crypto.ErrKeyChanged,
	logs.ErrUnconfirmed}

// LocksAgent reports whether a failed sync locks the agent (SA-19).
func LocksAgent(err error) bool {
	return slices.ContainsFunc(lockOn, func(t error) bool { return errors.Is(err, t) })
}
