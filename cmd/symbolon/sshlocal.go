package main

import (
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/sshlocal"
)

// Local SSH agent files of a device (spec/09 SA-7, SA-20; spec/07 §3 CS-2, CS-11): the settings of the loaded keys
// and the signature log, kept by internal/sshlocal under K_state. They never leave the device.
const fileSSHAgent = sshlocal.FileSettings

// keySetting is the device's setting for one loaded key (SA-7).
type keySetting = sshlocal.KeySetting

// stateKey returns K_state of the device.
func (x *device) stateKey() crypto.Secret {
	sk, err := sync.OpenStateKey(x.kek, x.f.Authority, x.f.StateKey)
	invariant(err) // openDevice opened it with the same inputs
	return sk
}

// sshFiles returns the SSH agent files of the device.
func (x *device) sshFiles() sshlocal.Files {
	return sshlocal.Files{Store: x.h.files(), StateKey: x.stateKey(), Holder: x.f.Authority, Now: x.e.now}
}

// settings loads the agent settings of the device.
func (x *device) settings() (*sshlocal.Settings, error) { return x.sshFiles().Settings() }

// saveSettings stores the settings with the next counter.
func (x *device) saveSettings(s *sshlocal.Settings) error { return x.sshFiles().SaveSettings(s) }

// record appends signature events to the log (SA-20).
func (x *device) record(events []sshagent.Event) error { return x.sshFiles().Record(events) }
