package sync_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// sampleState returns a valid state with one head, from a device that wrote two items.
func sampleState(t testing.TB) *sync.ClientState {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	x.write(logs.NewID(), login("b"))
	return x.e.State()
}

func encodeState(t testing.TB, s *sync.ClientState) []byte {
	t.Helper()
	b, err := cbor.Marshal(s)
	ok(t, err)
	return b
}

func TestDecodeState(t *testing.T) {
	good := sampleState(t)
	got, err := sync.DecodeState(good.Encode())
	ok(t, err)
	if !bytes.Equal(got.Encode(), good.Encode()) {
		t.Fatal("state does not round-trip")
	}
	if len(good.Heads) != 1 || len(good.Heads[0].IKKids) != 2*items.IDSize {
		t.Fatalf("head state: %+v", good.Heads)
	}
	v := func(n uint64) *uint64 { return &n }
	cases := map[string]func(s *sync.ClientState){
		"version":        func(s *sync.ClientState) { s.V = 2 },
		"joined":         func(s *sync.ClientState) { s.Joined = "magic" },
		"status":         func(s *sync.ClientState) { s.Status = "trusted" },
		"orgs-unsorted":  func(s *sync.ClientState) { s.Logs.Orgs = []sync.LogHWM{{ID: logs.ID{2}}, {ID: logs.ID{1}}} },
		"vaults-dup":     func(s *sync.ClientState) { s.Logs.Vaults = append(s.Logs.Vaults, s.Logs.Vaults[0]) },
		"peers-unsorted": func(s *sync.ClientState) { s.Peers = []sync.Pin{pin(2, sync.PinTOFU), pin(1, sync.PinTOFU)} },
		"orgpins":        func(s *sync.ClientState) { s.Orgs = []sync.OrgPin{orgPin(2, sync.PinTOFU), orgPin(1, sync.PinTOFU)} },
		"machines": func(s *sync.ClientState) {
			s.Machines = []sync.MachinePin{{Machine: logs.ID{2}}, {Machine: logs.ID{1}}}
		},
		"peer-state": func(s *sync.ClientState) { s.Peers = []sync.Pin{pin(1, "trusted")} },
		"org-state":  func(s *sync.ClientState) { s.Orgs = []sync.OrgPin{orgPin(1, "trusted")} },
		"heads-dup":  func(s *sync.ClientState) { s.Heads = append(s.Heads, s.Heads[0]) },
		"gossip-unsorted": func(s *sync.ClientState) {
			s.Gossip = []sync.GossipSeen{{Authority: logs.ID{2}}, {Authority: logs.ID{1}}}
		},
		"head-vault":     func(s *sync.ClientState) { s.Heads[0].Vault = logs.ID{0xff} },
		"head-seq":       func(s *sync.ClientState) { s.Heads[0].Seq++ },
		"head-hash":      func(s *sync.ClientState) { s.Heads[0].Hash[0] ^= 1 },
		"ik-kids-length": func(s *sync.ClientState) { s.Heads[0].IKKids = s.Heads[0].IKKids[1:] },
		"ik-kids-order": func(s *sync.ClientState) {
			k := s.Heads[0].IKKids
			s.Heads[0].IKKids = append(append([]byte{}, k[16:]...), k[:16]...)
		},
		"items": func(s *sync.ClientState) { s.Heads[0].Items = s.Heads[0].Items[1:] },
		"emergency-unsorted": func(s *sync.ClientState) {
			s.Emergency = []sync.EmergencySeen{{Request: logs.Hash{2}}, {Request: logs.Hash{1}}}
		},
		"written-unsorted": func(s *sync.ClientState) {
			s.Written = []sync.HeadRef{{Vault: logs.ID{2}}, {Vault: logs.ID{1}}}
		},
		"breakglass-unsorted": func(s *sync.ClientState) {
			s.BreakGlass = []sync.BreakGlassSeen{{Request: logs.Hash{2}}, {Request: logs.Hash{1}}}
		},
		"idp-unsorted": func(s *sync.ClientState) {
			s.IdP = []sync.IdPLogin{{Org: logs.ID{2}}, {Org: logs.ID{1}}}
		},
		"agents-unsorted": func(s *sync.ClientState) {
			s.Agents = []sync.AgentDecided{{Request: logs.ID{2}}, {Request: logs.ID{1}}}
		},
		"agents-too-many": func(s *sync.ClientState) {
			s.Agents = make([]sync.AgentDecided, sync.MaxAgentDecided+1)
			for i := range s.Agents {
				s.Agents[i].Request = logs.ID{byte(i >> 8), byte(i)}
			}
		},
	}
	for name, fn := range cases {
		s, err := sync.DecodeState(good.Encode())
		ok(t, err)
		fn(s)
		if _, err := sync.DecodeState(encodeState(t, s)); !errors.Is(err, sync.ErrState) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Valid optional values decode.
	s, _ := sync.DecodeState(good.Encode())
	p := pin(1, sync.PinVerified)
	p.Verified = v(5)
	s.Peers = []sync.Pin{p}
	s.Orgs = []sync.OrgPin{orgPin(1, sync.PinVerified)}
	s.Written = []sync.HeadRef{{Vault: logs.ID{1}, Hash: logs.Hash{1}}, {Vault: logs.ID{1}, Hash: logs.Hash{2}}, {Vault: logs.ID{2}}}
	s.Agents = make([]sync.AgentDecided, sync.MaxAgentDecided)
	for i := range s.Agents {
		s.Agents[i] = sync.AgentDecided{Request: logs.ID{byte(i >> 8), byte(i)}, Until: uint64(i)}
	}
	if _, err := sync.DecodeState(encodeState(t, s)); err != nil {
		t.Fatal(err)
	}
	if _, err := sync.DecodeState([]byte{0xff}); !errors.Is(err, sync.ErrState) {
		t.Fatal(err)
	}
}

func pin(b byte, state string) sync.Pin {
	return sync.Pin{Account: logs.AccountRef{Account: logs.ID{b}, Genesis: crypto.Kid{b}}, State: state}
}

func orgPin(b byte, state string) sync.OrgPin {
	return sync.OrgPin{Org: logs.OrgRef{Org: logs.ID{b}, Genesis: logs.Hash{b}}, State: state}
}

func TestDecodeHandover(t *testing.T) {
	h := sync.Handover{Heads: []sync.HeadRef{{Vault: logs.ID{1}}, {Vault: logs.ID{2}}}, Peers: []sync.Pin{pin(1, sync.PinTOFU)}}
	got, err := sync.DecodeHandover(h.Encode())
	ok(t, err)
	if len(got.Heads) != 2 {
		t.Fatal(got)
	}
	bad := map[string][]byte{
		"large": make([]byte, 64<<10+1),
		"cbor":  {0xff},
		"pins": func() []byte {
			x := sync.Handover{Peers: []sync.Pin{pin(1, "x")}}
			return x.Encode()
		}(),
		"heads": func() []byte {
			x := sync.Handover{Heads: []sync.HeadRef{{Vault: logs.ID{2}}, {Vault: logs.ID{1}}}}
			return x.Encode()
		}(),
	}
	for name, b := range bad {
		if _, err := sync.DecodeHandover(b); !errors.Is(err, sync.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSealOpenState(t *testing.T) {
	s := sampleState(t)
	key := bytes.Repeat([]byte{3}, 32)
	b, err := sync.SealState(key, s)
	ok(t, err)
	got, err := sync.OpenState(key, s.Holder, b)
	ok(t, err)
	if !bytes.Equal(got.Encode(), s.Encode()) {
		t.Fatal("state does not survive sealing")
	}
	if _, err := sync.SealState(key[:5], s); !errors.Is(err, sync.ErrInvalid) {
		t.Fatalf("short key: %v", err)
	}
	other := bytes.Repeat([]byte{4}, 32)
	_, err = sync.OpenState(other, s.Holder, b)
	want(t, err, sync.ErrState, crypto.ErrAuth)
	_, err = sync.OpenState(key, logs.ID{1}, b)
	want(t, err, sync.ErrState, crypto.ErrAuth)
	bad := *s
	bad.V = 9
	sealed, err := sync.SealState(key, &bad)
	ok(t, err)
	for name, in := range map[string][]byte{
		"large":         make([]byte, sync.MaxStateFile+1),
		"cbor":          {0xff},
		"version":       reseal(t, b, 2),
		"invalid-state": sealed,
	} {
		if _, err := sync.OpenState(key, s.Holder, in); !errors.Is(err, sync.ErrState) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// reseal rewrites the file version of a sealed state.
func reseal(t testing.TB, b []byte, v uint64) []byte {
	var f map[string]any
	ok(t, cbor.Unmarshal(b, &f))
	f["v"] = v
	out, err := cbor.Marshal(f)
	ok(t, err)
	return out
}

func TestStateKey(t *testing.T) {
	holder := logs.ID{7}
	key, wrap, err := sync.NewStateKey(kek, holder)
	ok(t, err)
	got, err := sync.OpenStateKey(kek, holder, wrap)
	ok(t, err)
	if !bytes.Equal(got, key) {
		t.Fatal("state key differs")
	}
	if _, err := sync.OpenStateKey(kek, logs.ID{8}, wrap); !errors.Is(err, crypto.ErrAuth) {
		t.Fatalf("wrong holder: %v", err)
	}
	if _, _, err := sync.NewStateKey(kek[:3], holder); !errors.Is(err, sync.ErrInvalid) {
		t.Fatalf("short Platform: %v", err)
	}
}

func TestStores(t *testing.T) {
	m := sync.NewMemStore()
	if _, err := m.Load("state"); !errors.Is(err, sync.ErrNotFound) {
		t.Fatal(err)
	}
	ok(t, m.Save("state", []byte("a")))
	if b, err := m.Load("state"); err != nil || string(b) != "a" {
		t.Fatal(b, err)
	}
	dir := t.TempDir()
	f := sync.FileStore{Dir: dir}
	if _, err := f.Load("state"); !errors.Is(err, sync.ErrNotFound) {
		t.Fatal(err)
	}
	ok(t, f.Save("state", []byte("one")))
	ok(t, f.Save("state", []byte("two")))
	if b, err := f.Load("state"); err != nil || string(b) != "two" {
		t.Fatal(b, err)
	}
	for _, name := range []string{"", "../x", "State", "a/b"} {
		if _, err := f.Load(name); !errors.Is(err, sync.ErrInvalid) {
			t.Errorf("load %q: %v", name, err)
		}
		if err := f.Save(name, nil); !errors.Is(err, sync.ErrInvalid) {
			t.Errorf("save %q: %v", name, err)
		}
	}
	// A directory under the file name: Load fails, Save cannot rename over it.
	ok(t, os.MkdirAll(filepath.Join(dir, "busy", "x"), 0o700))
	if _, err := f.Load("busy"); err == nil {
		t.Fatal("load of a directory")
	}
	if err := f.Save("busy", []byte("x")); err == nil {
		t.Fatal("save over a directory")
	}
	if err := (sync.FileStore{Dir: filepath.Join(dir, "missing")}).Save("state", nil); err == nil {
		t.Fatal("save into a missing directory")
	}
}

func FuzzDecodeState(f *testing.F) {
	f.Add(sampleState(f).Encode())
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := sync.DecodeState(b)
		if err != nil {
			return
		}
		if !bytes.Equal(s.Encode(), b) {
			t.Fatal("state does not re-encode to its input")
		}
	})
}

func FuzzOpenState(f *testing.F) {
	key := bytes.Repeat([]byte{3}, 32)
	s := sampleState(f)
	b, err := sync.SealState(key, s)
	ok(f, err)
	f.Add(b, s.Holder[:])
	f.Fuzz(func(t *testing.T, b, holder []byte) {
		var h logs.ID
		copy(h[:], holder)
		if st, err := sync.OpenState(key, h, b); err == nil {
			if st.Holder != h {
				t.Fatal("opened a state of another holder")
			}
		}
	})
}

func FuzzDecodeHandover(f *testing.F) {
	h := sync.Handover{Heads: []sync.HeadRef{{Vault: logs.ID{1}}}, Peers: []sync.Pin{pin(1, sync.PinTOFU)}}
	f.Add(h.Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		if h, err := sync.DecodeHandover(b); err == nil {
			if !bytes.Equal(h.Encode(), b) {
				t.Fatal("handover does not re-encode")
			}
		}
	})
}
