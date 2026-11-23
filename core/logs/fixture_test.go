package logs

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Deterministic keys, cached across tests (key generation dominates test time).
var (
	keyMu    sync.Mutex
	keyCache = map[int]*crypto.AuthorityKeys{}
)

func key(i int) *crypto.AuthorityKeys {
	keyMu.Lock()
	defer keyMu.Unlock()
	if k, ok := keyCache[i]; ok {
		return k
	}
	seed := bytes.Repeat([]byte{byte(i), byte(i >> 8), 0x5a}, 60)[:crypto.AuthoritySeedSize]
	k, err := crypto.AuthorityKeysFromSeed(seed)
	if err != nil {
		panic(err)
	}
	keyCache[i] = k
	return k
}

func id(b byte) ID {
	var i ID
	for j := range i {
		i[j] = b
	}
	return i
}

// idOf returns a distinct id per (tag, n).
func idOf(tag byte, n int) ID {
	var i ID
	i[0], i[1], i[2], i[15] = tag, byte(n), byte(n>>8), 0x77
	return i
}

func ak(b byte) crypto.Secret { return bytes.Repeat([]byte{b}, 32) }

var nameCT = bytes.Repeat([]byte{0xab}, crypto.Overhead+8)

// acct builds account logs with known keys. Key indices: base+0 identity 0, base+1 genesis device, further keys
// are handed out by fresh().
type acct struct {
	t        *testing.T
	id       ID
	base     int
	nextKey  int
	idents   []*crypto.AuthorityKeys
	keys     map[string]*crypto.AuthorityKeys
	ids      map[string]ID
	entries  []*Entry
	pv       ID
	epoch    uint64
	personal uint64
}

func newAcct(t *testing.T, base int) *acct {
	t.Helper()
	a := &acct{t: t, id: idOf(1, base), base: base, nextKey: base + 2, keys: map[string]*crypto.AuthorityKeys{},
		ids: map[string]ID{}, pv: idOf(4, base)}
	a.idents = []*crypto.AuthorityKeys{key(base)}
	a.keys["d0"] = key(base + 1)
	a.ids["d0"] = idOf(2, base+1)
	a.push(a.genesisEntry(a.deviceRecord("d0")))
	return a
}

func (a *acct) fresh() *crypto.AuthorityKeys {
	k := key(a.nextKey)
	a.nextKey++
	return k
}

func (a *acct) identity() *crypto.AuthorityKeys { return a.idents[len(a.idents)-1] }

func (a *acct) deviceRecord(name string) AuthorityRecord {
	return AuthorityRecord{ID: a.ids[name], Kind: AuthorityDevice, Bundle: KeyOf(a.keys[name].Bundle()), Name: nameCT,
		Storage: StorageHardware}
}

func (a *acct) genesisBody(rec AuthorityRecord) GenesisBody {
	return GenesisBody{Account: a.id, Identity: KeyOf(a.idents[0].Bundle()), Authority: rec,
		AKCommit: AKCommit(a.id, 0, ak(0)), PersonalVault: a.pv, MinVersion: 1}
}

func (a *acct) genesisEntry(rec AuthorityRecord) *Entry {
	return a.draft(0, nil, TypeGenesis, a.genesisBody(rec)).Sign(a.idents[0], a.keys["d0"])
}

func (a *acct) draft(seq uint64, prev *Hash, typ string, body any) *Entry {
	a.t.Helper()
	e, err := NewEntry(Draft{Log: LogID{Kind: KindAccount, ID: a.id}, Seq: seq, Prev: prev, Type: typ, Body: body})
	if err != nil {
		a.t.Fatal(err)
	}
	return e
}

// next builds the next unsigned entry after the stored ones.
func (a *acct) next(typ string, body any) *Entry {
	n := len(a.entries)
	h := a.entries[n-1].Hash()
	return a.draft(uint64(n), &h, typ, body)
}

func (a *acct) push(e *Entry) *Entry {
	a.entries = append(a.entries, e)
	return e
}

// add builds, signs (by named authorities) and stores the next entry.
func (a *acct) add(typ string, body any, signers ...string) *Entry {
	var ks []*crypto.AuthorityKeys
	for _, s := range signers {
		ks = append(ks, a.keys[s])
	}
	return a.push(a.next(typ, body).Sign(ks...))
}

// newAuthority registers a key under a name and returns its record of the given kind.
func (a *acct) newAuthority(name string, kind AuthorityKind) AuthorityRecord {
	k := a.fresh()
	a.keys[name] = k
	a.ids[name] = idOf(3, a.nextKey)
	r := AuthorityRecord{ID: a.ids[name], Kind: kind, Bundle: KeyOf(k.Bundle()), Name: nameCT}
	tag := Hash(bytes.Repeat([]byte{1}, 32))
	switch kind {
	case AuthorityDevice:
		r.Storage = StorageSoftware
	case AuthorityPasskey:
		synced := true
		r.Bind, r.CredentialID, r.Synced = &tag, []byte(name), &synced
	case AuthorityRecovery:
		set, idx := id(9), uint64(0)
		r.Bind, r.Set, r.Index = &tag, &set, &idx
	case AuthorityEmergency:
		r.Bind, r.Emergency = &tag, emergencyParams(2, 3)
	}
	return r
}

func (a *acct) addAuthority(name string, kind AuthorityKind, by string) *Entry {
	return a.add(TypeAddAuthority, AddAuthorityBody{Authority: a.newAuthority(name, kind)}, by)
}

func (a *acct) remove(name, by string) *Entry {
	return a.add(TypeRemoveAuthority, RemoveAuthorityBody{Authority: a.ids[name]}, by)
}

func (a *acct) rotateBody(reason string) (RotateBody, *crypto.AuthorityKeys) {
	nid := a.fresh()
	return RotateBody{Epoch: a.epoch + 1, AKCommit: AKCommit(a.id, a.epoch+1, ak(byte(a.epoch+1))),
		AKPrev: Hash{1}, Identity: KeyOf(nid.Bundle()), IdentityWrap: Hash{2}, PersonalEpoch: a.personal + 1,
		Reason: reason}, nid
}

func (a *acct) rotate(by string) *Entry {
	b, nid := a.rotateBody(ReasonRemoval)
	e := a.push(a.next(TypeRotate, b).Sign(a.keys[by], nid))
	a.idents = append(a.idents, nid)
	a.epoch++
	a.personal++
	return e
}

func (a *acct) replay() *AccountLog {
	a.t.Helper()
	l, err := ReplayAccount(a.id, a.entries)
	if err != nil {
		a.t.Fatal(err)
	}
	return l
}

func (a *acct) ref() AccountRef { return AccountRef{Account: a.id, Genesis: a.idents[0].Kid()} }

func (a *acct) head() LogRef {
	e := a.entries[len(a.entries)-1]
	return e.Ref()
}

// wantRule checks the sentinel and the rule of an error.
func wantRule(t *testing.T, err error, sentinel error, rule string) {
	t.Helper()
	if !errors.Is(err, sentinel) {
		t.Fatalf("got %v, want %v", err, sentinel)
	}
	if rule == "" {
		return
	}
	var re *RuleError
	if !errors.As(err, &re) {
		t.Fatalf("not a RuleError: %v", err)
	}
	if re.Rule != rule {
		t.Fatalf("rule %s, want %s (%v)", re.Rule, rule, err)
	}
}

func ok0(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// clone copies the builder; the copy hands out keys from nextKey+skip on.
func (a *acct) clone(skip int) *acct {
	b := *a
	b.nextKey += skip
	b.idents = append(a.idents[:0:0], a.idents...)
	b.entries = append(a.entries[:0:0], a.entries...)
	b.keys = map[string]*crypto.AuthorityKeys{}
	b.ids = map[string]ID{}
	for k, v := range a.keys {
		b.keys[k] = v
	}
	for k, v := range a.ids {
		b.ids[k] = v
	}
	return &b
}

// trusteeRef returns the AccountRef of test trustee n (ids ascending in n).
func trusteeRef(n int) AccountRef {
	return AccountRef{Account: idOf(8, n), Genesis: key(900 + n).Kid()}
}

// emergencyParams returns valid parameters with threshold k and n trustees (AL-13).
func emergencyParams(k uint64, n int) *EmergencyParams {
	p := &EmergencyParams{Threshold: k, Wait: MinEmergencyWait}
	for i := range n {
		p.Trustees = append(p.Trustees, trusteeRef(i+1))
	}
	return p
}
