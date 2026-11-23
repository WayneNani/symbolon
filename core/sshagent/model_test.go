package sshagent

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// mbind is a binding of the reference model: host index, session index, forwarding flag.
type mbind struct {
	host, sid int
	fwd       bool
}

// model is the reference state machine of bindings, keys, lock and lifetime (SA-12…SA-14, SA-19).
type model struct {
	keys   map[int]Policy // loaded keys by index
	lockAt time.Time
	binds  []mbind
}

func (m *model) permitted(p Policy, hosts []*crypto.SSHKey) bool {
	for _, b := range m.binds {
		if b.fwd && !p.Forwarding {
			return false
		}
		if p.Restricted && !slices.ContainsFunc(p.Hosts, func(h items.SSHHostRule) bool {
			return bytes.Equal(h.Key, hosts[b.host].PublicBlob())
		}) {
			return false
		}
	}
	return true
}

// TestAgentModel runs random sequences of loads, locks, clock steps, bindings, identity lists and sign requests
// against one connection and compares every answer with the reference model.
func TestAgentModel(t *testing.T) {
	all := keys(t)
	ks := []*crypto.SSHKey{all["ed"], all["ed2"], all["ec"]}
	hosts := []*crypto.SSHKey{all["host"], all["host2"]}
	rapid.Check(t, func(rt *rapid.T) {
		ta := newTestAgent(t, time.Hour)
		ta.decide = func(Request) Decision { return Once }
		s := &session{}
		m := &model{keys: map[int]Policy{}}
		rt.Repeat(map[string]func(*rapid.T){
			"load": func(rt *rapid.T) {
				m.keys = map[int]Policy{}
				var list []Key
				for i, k := range ks {
					if !rapid.Bool().Draw(rt, "loaded") {
						continue
					}
					p := Policy{Forwarding: rapid.Bool().Draw(rt, "fwd"), Confirm: rapid.Bool().Draw(rt, "confirm")}
					if rapid.Bool().Draw(rt, "git") {
						p.Namespaces = []string{"git"}
					}
					if rapid.Bool().Draw(rt, "restricted") {
						p.Restricted = true
						for _, h := range hosts {
							if rapid.Bool().Draw(rt, "host") {
								p.Hosts = append(p.Hosts, items.SSHHostRule{Key: h.PublicBlob()})
							}
						}
					}
					m.keys[i] = p
					list = append(list, Key{Blob: k.PublicBlob(), Policy: p, Signer: keySigner{k: k}})
				}
				ta.Load(list)
				m.lockAt = ta.clock.now().Add(time.Hour)
			},
			"lock": func(*rapid.T) {
				ta.Lock()
				m.keys = map[int]Policy{}
			},
			"time": func(rt *rapid.T) {
				ta.clock.add(time.Duration(rapid.IntRange(1, 40).Draw(rt, "minutes")) * time.Minute)
				if !ta.clock.now().Before(m.lockAt) {
					m.keys = map[int]Policy{}
				}
			},
			"bind": func(rt *rapid.T) {
				b := mbind{host: rapid.IntRange(0, 1).Draw(rt, "host"), sid: rapid.IntRange(1, 3).Draw(rt, "sid"),
					fwd: rapid.Bool().Draw(rt, "fwd")}
				valid := rapid.IntRange(0, 4).Draw(rt, "valid") > 0
				f := bindFrame(t, hosts[b.host], sid(byte(b.sid)), b.fwd)
				if !valid { // signed by the other host
					other := hosts[1-b.host]
					sig, err := other.Sign(sid(byte(b.sid)), other.Type())
					noErr(t, err)
					f = ext(extSessionBind, bindBody(hosts[b.host].PublicBlob(), sid(byte(b.sid)), sig, f[len(f)-1]))
				}
				want := m.bind(b, valid)
				if got := ta.run(t, s, f)[0].typ == msgSuccess; got != want {
					rt.Fatalf("bind %+v valid %v: %v, want %v (bindings %+v)", b, valid, got, want, m.binds)
				}
			},
			"identities": func(rt *rapid.T) {
				got := identityList(t, ta.run(t, s, msg(msgRequestIdentities, nil))[0])
				want := 0
				for i, p := range m.keys {
					listed := got[string(ks[i].PublicBlob())] != ""
					if listed != m.permitted(p, hosts) {
						rt.Fatalf("key %d listed %v (bindings %+v, policy %+v)", i, listed, m.binds, p)
					}
					if listed {
						want++
					}
				}
				if len(got) != want {
					rt.Fatalf("%d identities, want %d", len(got), want)
				}
			},
			"login": func(rt *rapid.T) {
				i := rapid.IntRange(0, len(ks)-1).Draw(rt, "key")
				sidN := rapid.IntRange(1, 3).Draw(rt, "sid")
				hb := rapid.IntRange(-1, 1).Draw(rt, "hostbound")
				var host []byte
				if hb >= 0 {
					host = hosts[hb].PublicBlob()
				}
				got := ta.sign(t, s, ks[i], userauth(sid(byte(sidN)), ks[i], host), 0) != nil
				if want := m.login(i, sidN, hb, hosts); got != want {
					rt.Fatalf("login key %d sid %d host %d: %v, want %v (bindings %+v)", i, sidN, hb, got, want, m.binds)
				}
			},
			"sshsig": func(rt *rapid.T) {
				i := rapid.IntRange(0, len(ks)-1).Draw(rt, "key")
				ns := rapid.SampledFrom([]string{"git", "file"}).Draw(rt, "ns")
				got := ta.sign(t, s, ks[i], sshsig(ns), 0) != nil
				p, ok := m.keys[i]
				want := ok && m.permitted(p, hosts) && slices.Contains(p.Namespaces, ns)
				if got != want {
					rt.Fatalf("sshsig key %d %s: %v, want %v", i, ns, got, want)
				}
			},
		})
	})
}

// bind applies a binding to the model (OpenSSH semantics, SA-12) and returns whether it succeeds.
func (m *model) bind(b mbind, valid bool) bool {
	if !valid || len(m.binds) >= MaxBindings {
		return false
	}
	for _, x := range m.binds {
		if !x.fwd {
			return false
		}
		if x.sid == b.sid {
			return x.host == b.host && x.fwd == b.fwd
		}
	}
	m.binds = append(m.binds, b)
	return true
}

// login returns whether the model allows a userauth signature (SA-14 a); confirmations are always given.
func (m *model) login(i, sidN, hb int, hosts []*crypto.SSHKey) bool {
	p, ok := m.keys[i]
	if !ok || !m.permitted(p, hosts) {
		return false
	}
	if len(m.binds) == 0 {
		return !p.Restricted
	}
	last := m.binds[len(m.binds)-1]
	if last.fwd || last.sid != sidN {
		return false
	}
	return hb < 0 || hb == last.host
}
