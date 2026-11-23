package main

import (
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

// Local SSH agent files of a device (spec/09 SA-7, SA-20; spec/07 §3 CS-2): the settings of the loaded keys and the
// signature log, each encrypted as CAEAD(K_state, "client-state", {holder, file, counter}, content). They never
// leave the device.
const (
	fileSSHAgent = "ssh-agent"
	fileSSHLog   = "ssh-log"
	sshFileV     = 1
	// sshLogRetention is how long a signature stays in the log (SA-20).
	sshLogRetention = 90 * 24 * time.Hour
	// maxSSHFile bounds a stored file before it is decoded.
	maxSSHFile = 4 << 20
)

// keySetting is the device's setting for one loaded key (SA-7).
type keySetting struct {
	Vault       logs.ID             `cbor:"vault"`
	Item        logs.ID             `cbor:"item"`
	Fingerprint string              `cbor:"fingerprint"`
	NoConfirm   bool                `cbor:"no_confirm,omitempty"`
	Forwarding  bool                `cbor:"forwarding,omitempty"`
	SHA1        bool                `cbor:"sha1,omitempty"`
	Namespaces  []string            `cbor:"namespaces,omitempty"`
	Hosts       []items.SSHHostRule `cbor:"hosts,omitempty"`
}

func (s keySetting) local() sshagent.Local {
	return sshagent.Local{NoConfirm: s.NoConfirm, Forwarding: s.Forwarding, SHA1: s.SHA1, Namespaces: s.Namespaces,
		Hosts: s.Hosts}
}

// agentSettings is the content of the file ssh-agent.
type agentSettings struct {
	V       uint64       `cbor:"v"`
	Keys    []keySetting `cbor:"keys"`
	Counter uint64       `cbor:"counter"`
}

// logEntry is one signature request in the file ssh-log (SA-20).
type logEntry struct {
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

// agentLog is the content of the file ssh-log.
type agentLog struct {
	V       uint64     `cbor:"v"`
	Entries []logEntry `cbor:"entries"`
	Counter uint64     `cbor:"counter"`
}

// sealedSSHFile is the stored form (CS-4): the counter in clear, it is part of the associated data.
type sealedSSHFile struct {
	V       uint64 `cbor:"v"`
	Counter uint64 `cbor:"counter"`
	Sealed  []byte `cbor:"sealed"`
}

// sshFileAD is the associated data of CS-2.
type sshFileAD struct {
	Holder  logs.ID `cbor:"holder"`
	File    string  `cbor:"file"`
	Counter uint64  `cbor:"counter"`
}

// errSSHFile reports a local SSH file that does not open (wrong key, holder, name or counter, or tampered).
var errSSHFile = errors.New("the local SSH agent file does not open (tampered or of another device)")

// stateKey returns K_state of the device.
func (x *device) stateKey() crypto.Secret {
	sk, err := sync.OpenStateKey(x.kek, x.f.Authority, x.f.StateKey)
	invariant(err) // openDevice opened it with the same inputs
	return sk
}

// saveSSHFile encrypts and stores content (which carries the counter) under the file name.
func (x *device) saveSSHFile(name string, counter uint64, content any) error {
	ad, _ := cbor.Marshal(sshFileAD{Holder: x.f.Authority, File: name, Counter: counter})
	pt, err := cbor.Marshal(content)
	invariant(err)
	ct, err := crypto.CAEADSeal(x.stateKey(), "client-state", ad, pt)
	invariant(err)
	b, _ := cbor.Marshal(sealedSSHFile{V: sshFileV, Counter: counter, Sealed: ct})
	return x.h.files().Save(name, b)
}

// loadSSHFile reads and decrypts a file into content; a missing file leaves content as it is and returns
// counter 0.
func (x *device) loadSSHFile(name string, content any) (uint64, error) {
	b, err := x.h.files().Load(name)
	if errors.Is(err, sync.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if len(b) > maxSSHFile {
		return 0, errSSHFile
	}
	var f sealedSSHFile
	if err := cbor.Unmarshal(b, &f); err != nil {
		return 0, errSSHFile
	}
	ad, _ := cbor.Marshal(sshFileAD{Holder: x.f.Authority, File: name, Counter: f.Counter})
	pt, err := crypto.CAEADOpen(x.stateKey(), "client-state", ad, f.Sealed)
	if err != nil {
		return 0, errSSHFile
	}
	if err := cbor.Unmarshal(pt, content); err != nil {
		return 0, errSSHFile
	}
	return f.Counter, nil
}

// settings loads the agent settings of the device.
func (x *device) settings() (*agentSettings, error) {
	s := &agentSettings{V: sshFileV}
	c, err := x.loadSSHFile(fileSSHAgent, s)
	if err != nil {
		return nil, err
	}
	if s.Counter != c {
		return nil, errSSHFile
	}
	return s, nil
}

// saveSettings stores the settings with the next counter.
func (x *device) saveSettings(s *agentSettings) error {
	s.Counter++
	return x.saveSSHFile(fileSSHAgent, s.Counter, s)
}

// setting returns the index of the setting of an item, -1 if there is none.
func (s *agentSettings) setting(vault, item logs.ID) int {
	return slices.IndexFunc(s.Keys, func(k keySetting) bool { return k.Vault == vault && k.Item == item })
}

// record appends signature events to the log and drops entries older than the retention period (SA-20).
func (x *device) record(events []sshagent.Event) error {
	l := &agentLog{V: sshFileV}
	c, err := x.loadSSHFile(fileSSHLog, l)
	if err != nil {
		return err
	}
	if l.Counter != c {
		return errSSHFile
	}
	cut := x.e.now().Add(-sshLogRetention)
	l.Entries = slices.DeleteFunc(l.Entries, func(e logEntry) bool {
		return time.Unix(int64(e.Time), 0).Before(cut) //nolint:gosec // G115: clock seconds
	})
	for _, ev := range events {
		l.Entries = append(l.Entries, logEntry{Time: uint64(ev.Time.Unix()), Fingerprint: ev.Fingerprint, //nolint:gosec // G115: clock seconds
			Kind: uint64(ev.Kind), User: ev.User, Namespace: ev.Namespace, Destination: ev.Destination,
			Forwarded: ev.Forwarded, Program: ev.Program, Allowed: ev.Allowed, Reason: ev.Reason})
	}
	l.Counter++
	return x.saveSSHFile(fileSSHLog, l.Counter, l)
}
