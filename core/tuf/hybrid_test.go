package tuf

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Hybrid signatures of spec/16 §10 (PQ-2…PQ-7). The SLH half is the stand-in of helpers_test.go except in
// TestRealSLH.

const amd64 = "symbolon_linux_amd64"

func TestHybridRefresh(t *testing.T) {
	w := newHybridWorld(t)
	repo := w.mustRefresh()
	if !repo.root.hybrid {
		t.Fatal("root not hybrid")
	}
	rel, ok := repo.Latest(amd64)
	if !ok || rel.Sig.Path != "v1.0.0/"+SigsName {
		t.Fatal("release", rel.Sig.Path, ok)
	}
	if err := repo.VerifyRelease(rel, w.files["v1.0.0/"+SumsName], w.files["v1.0.0/"+SigsName]); err != nil {
		t.Fatal(err)
	}
	// SHA256SUMS.sig of a classical release is not a release under a hybrid root.
	delete(w.targetMap, "v1.0.0/"+SigsName)
	w.add("v1.0.0/"+SigName, []byte("x"))
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	if _, ok := w.mustRefresh().Latest(amd64); ok {
		t.Fatal("release without SHA256SUMS.sigs selected")
	}
}

// TestVerifySig covers the counting rule of PQ-3 entry by entry.
func TestVerifySig(t *testing.T) {
	h, c := newHybridKey(t), newKey(t)
	hk, err := h.key.parse()
	if err != nil {
		t.Fatal(err)
	}
	ck := must(c.key.parse())
	msg := []byte("m")
	good := h.sign(NamespaceMetadata, msg)
	flipped := []byte(good.SLH)
	flipped[0] ^= 1 // '0'..'f' stay hex with a changed value or become a non-hex character
	other := h.sign(NamespaceMetadata, []byte("n"))
	cases := []struct {
		name string
		key  pubKey
		sig  Signature
		want bool
	}{
		{"hybrid", hk, good, true},
		{"no SLH half", hk, Signature{Sig: good.Sig}, false},
		{"upper-case SLH", hk, Signature{Sig: good.Sig, SLH: strings.ToUpper(good.SLH)}, false},
		{"SLH one byte short", hk, Signature{Sig: good.Sig, SLH: good.SLH[2:]}, false},
		{"SLH changed", hk, Signature{Sig: good.Sig, SLH: string(flipped)}, false},
		{"SLH of another message", hk, Signature{Sig: good.Sig, SLH: other.SLH}, false},
		{"SSHSIG of another message", hk, Signature{Sig: other.Sig, SLH: good.SLH}, false},
		{"SLH of another namespace", hk, Signature{Sig: good.Sig, SLH: h.sign(NamespaceRelease, msg).SLH}, false},
		{"classical", ck, c.sign(NamespaceMetadata, msg), true},
		{"classical with an SLH half", ck, Signature{Sig: c.sign(NamespaceMetadata, msg).Sig, SLH: good.SLH}, false},
		{"no key", pubKey{}, good, false},
	}
	for _, tc := range cases {
		if got := verifySig(tc.key, NamespaceMetadata, msg, tc.sig); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	if err := h.key.VerifySignature(NamespaceMetadata, msg, good); err != nil {
		t.Fatal(err)
	}
	if err := h.key.Verify(NamespaceMetadata, msg, good.Sig); err != ErrSignature {
		t.Fatal("hybrid key verified by its SSHSIG half alone", err)
	}
}

// TestHalvesFromTwoEntries: the SSHSIG half of one entry and the SLH half of another (each with the other half
// broken) do not add up to a signature of the key (PQ-3).
func TestHalvesFromTwoEntries(t *testing.T) {
	k := newHybridKey(t)
	keys := map[string]pubKey{k.id: must(k.key.parse())}
	role := Role{KeyIDs: []string{k.id}, Threshold: 1}
	msg := []byte("m")
	good := k.sign(NamespaceMetadata, msg)
	other := k.sign(NamespaceMetadata, []byte("n"))
	split := []Signature{{KeyID: k.id, Sig: good.Sig, SLH: other.SLH}, {KeyID: k.id, Sig: other.Sig, SLH: good.SLH}}
	if err := verifyRole(msg, split, role, keys, NamespaceMetadata); err != ErrSignature {
		t.Fatal(err)
	}
	if err := verifyRole(msg, append(split, good), role, keys, NamespaceMetadata); err != nil {
		t.Fatal(err)
	}
}

// TestHybridStripped: a timestamp whose SLH half was removed or replaced meets no threshold.
func TestHybridStripped(t *testing.T) {
	for name, edit := range map[string]func(*Signature){
		"stripped": func(s *Signature) { s.SLH = "" },
		"replaced": func(s *Signature) { s.SLH = strings.Repeat("00", crypto.SLHSignatureSize) },
	} {
		w := newHybridWorld(t)
		var env Envelope
		if err := json.Unmarshal(w.timestamp, &env); err != nil {
			t.Fatal(err)
		}
		edit(&env.Signatures[0])
		b, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		w.remote.files[TimestampFile] = b
		_, err = w.refresh()
		if err != ErrSignature {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestParseHybridRoot(t *testing.T) {
	w := newHybridWorld(t)
	k := w.rootKeys[0]
	set := func(key Key) func(map[string]any) {
		return func(d map[string]any) { d["keys"].(map[string]any)[key.ID()] = key }
	}
	// The broken keys are variants of a key that shares no half with the root's keys, so only the broken property
	// refuses them.
	fresh := newHybridKey(t)
	hybrid := func(f func(*Key)) Key {
		key := fresh.key
		f(&key)
		return key
	}
	other := newHybridKey(t)
	sameSSH := must(HybridKey(k.k.PublicBlob(), other.slh))
	sameSLH := must(HybridKey(other.k.PublicBlob(), k.slh))
	// Broken keys are refused by Key.parse itself, not only by the rule that a root does not mix key types.
	broken := map[string]Key{
		"scheme":         hybrid(func(x *Key) { x.Scheme = SchemeSSHSIG }),
		"public set":     hybrid(func(x *Key) { x.KeyVal.Public = x.KeyVal.SSH }),
		"ssh not base64": hybrid(func(x *Key) { x.KeyVal.SSH = "!" }),
		"ssh not a key":  hybrid(func(x *Key) { x.KeyVal.SSH = "AAAA" }),
		"SLH upper case": hybrid(func(x *Key) { x.KeyVal.SLH = strings.ToUpper(x.KeyVal.SLH) }),
		"SLH short":      hybrid(func(x *Key) { x.KeyVal.SLH = x.KeyVal.SLH[2:] }),
		"SLH long":       hybrid(func(x *Key) { x.KeyVal.SLH += "00" }),
		"SLH missing":    hybrid(func(x *Key) { x.KeyVal.SLH = "" }),
	}
	cases := map[string]func(map[string]any){
		"classical key in a hybrid root": set(newKey(t).key),
		"same ssh half":                  set(sameSSH),
		"same SLH half":                  set(sameSLH),
	}
	for name, key := range broken {
		if _, err := key.parse(); err != ErrFormat {
			t.Errorf("%s: parse %v", name, err)
		}
		cases[name] = set(key)
	}
	for name, mutate := range cases {
		doc := rootDoc(t, w)
		mutate(doc)
		if _, err := parse(wrap(t, doc), RoleRoot); err != ErrFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := fresh.key.parse(); err != nil {
		t.Fatal(err)
	}
	// A classical key with a field of the hybrid family.
	c := newWorld(t)
	for name, kv := range map[string]KeyVal{
		"classical with ssh": {Public: c.rootKeys[0].key.KeyVal.Public, SSH: k.key.KeyVal.SSH},
		"classical with SLH": {Public: c.rootKeys[0].key.KeyVal.Public, SLH: k.key.KeyVal.SLH},
	} {
		doc := rootDoc(t, c)
		set(Key{KeyType: KeyTypeEd25519, Scheme: SchemeSSHSIG, KeyVal: kv})(doc)
		if _, err := parse(wrap(t, doc), RoleRoot); err != ErrFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A hybrid root may have a release threshold above 1 (PQ-4); the parse reports the root as hybrid.
	w.relKey = append(w.relKey, newHybridKey(t))
	w.relThr = 2
	m, err := parse(w.rootFile(1), RoleRoot)
	if err != nil || !m.hybrid {
		t.Fatal(err)
	}
	if m, err := parse(c.shipped, RoleRoot); err != nil || m.hybrid {
		t.Fatal("classical root", err)
	}
}

func TestHybridKey(t *testing.T) {
	k := newHybridKey(t)
	if k.key.Check() != nil || !k.key.IsHybrid() || !bytes.Equal(k.key.SSHBlob(), k.k.PublicBlob()) ||
		!bytes.Equal(k.key.SLHPublic(), k.slh) {
		t.Fatal("accessors of a hybrid key")
	}
	c0 := newKey(t)
	if c0.key.Check() != nil || c0.key.IsHybrid() || !bytes.Equal(c0.key.SSHBlob(), c0.k.PublicBlob()) ||
		c0.key.SLHPublic() != nil {
		t.Fatal("accessors of a classical key")
	}
	if (Key{}).Check() != ErrFormat || (Key{}).SSHBlob() != nil {
		t.Fatal("accessors of the zero key")
	}
	if _, err := HybridKey([]byte("x"), k.slh); err != ErrFormat {
		t.Fatal(err)
	}
	if _, err := HybridKey(k.k.PublicBlob(), k.slh[1:]); err != ErrFormat {
		t.Fatal(err)
	}
	if _, err := HybridKey(k.k.PublicBlob(), append(bytes.Clone(k.slh), 0)); err != ErrFormat {
		t.Fatal(err)
	}
	// The key id of a classical key is unchanged by the hybrid fields (omitted when empty).
	c := newKey(t)
	want := `{"keytype":"ssh-ed25519","keyval":{"public":"` + c.key.KeyVal.Public + `"},"scheme":"sshsig-sha512"}`
	if string(canonical(c.key)) != want {
		t.Fatalf("canonical %s", canonical(c.key))
	}
	if !strings.Contains(string(canonical(k.key)), `"slh-dsa-shake-128s":"`+hex.EncodeToString(k.slh)+`"`) {
		t.Fatal("hybrid canonical form")
	}
	if _, err := base64.StdEncoding.DecodeString(k.key.KeyVal.SSH); err != nil {
		t.Fatal(err)
	}
}

// switchToHybrid replaces every key of w by a hybrid key (the switch of spec/16 §10.5): root 2 is signed by the
// given old root keys and two new ones, the targets are re-signed with sha3-256 and the release gets
// SHA256SUMS.sigs.
func (w *world) switchToHybrid(old ...*testKey) {
	w.hybrid = true
	hk := func(n int) []*testKey {
		out := make([]*testKey, n)
		for i := range out {
			out[i] = newHybridKey(w.t)
		}
		return out
	}
	w.rootKeys, w.onlineKeys, w.targetKeys, w.relKey = hk(3), hk(1), hk(2), hk(1)
	w.remote.files["2.root.json"] = w.rootFile(2, append(old, w.rootKeys[:2]...)...)
	w.targetMap = nil
	w.addRelease("1.0.0", amd64)
	w.publish(2, exp(90*day), exp(7*day), exp(day))
}

// TestHybridSwitch: the rotation classical → hybrid is accepted (UP-6 with both thresholds); after it, a classical
// root is refused (PQ-6), by rotation and as the stored root next to a hybrid shipped one.
func TestHybridSwitch(t *testing.T) {
	w := newWorld(t)
	w.mustRefresh()
	classical := w.rootKeys
	w.switchToHybrid(classical[0], classical[1])
	repo := w.mustRefresh()
	if !repo.root.hybrid || repo.Versions()[0] != 2 {
		t.Fatal("switch", repo.Versions())
	}
	// Back to classical keys, signed by the hybrid root keys and the classical ones: refused.
	back := newWorld(t)
	back.rootKeys = classical
	signed := back.rootSigned(3)
	b := envelope(t, signed, w.rootKeys[0], w.rootKeys[1], classical[0], classical[1])
	w.remote.files["3.root.json"] = b
	_, err := w.refresh()
	wantErr(t, err, ErrRollback)
	delete(w.remote.files, "3.root.json")

	// A client that ships the hybrid root 2 ignores a valid classical stored root of a higher version.
	stored := newWorld(t)
	w.store.files[RootFile] = stored.rootFile(5, stored.rootKeys[:2]...)
	w.shipped = w.remote.files["2.root.json"]
	if r := w.mustRefresh(); r.Versions()[0] != 2 {
		t.Fatal("classical stored root used", r.Versions())
	}
	// A client that ships the classical root 1 uses the hybrid stored root 2.
	w.store.files[RootFile] = w.remote.files["2.root.json"]
	w.shipped = w.remote.files["1.root.json"]
	if r := w.mustRefresh(); !r.root.hybrid {
		t.Fatal("hybrid stored root not used")
	}
}

func TestDowngrade(t *testing.T) {
	h, c := &metadata{hybrid: true}, &metadata{}
	for _, tc := range []struct {
		trusted, next *metadata
		want          bool
	}{{h, c, true}, {h, h, false}, {c, c, false}, {c, h, false}, {nil, c, false}, {h, nil, false}} {
		if downgrade(tc.trusted, tc.next) != tc.want {
			t.Fatal(tc)
		}
	}
}

// TestHybridSHA3: targets under a hybrid root list sha3-256 for every target (PQ-7).
func TestHybridSHA3(t *testing.T) {
	w := newHybridWorld(t)
	f := w.targetMap["v1.0.0/"+amd64]
	delete(f.Hashes, HashSHA3)
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	_, err := w.refresh()
	wantErr(t, err, ErrFormat)
	if _, ok := w.store.files[TargetsFile]; ok {
		t.Fatal("refused targets were stored")
	}
}

// TestHybridReleaseThreshold: SHA256SUMS.sigs under a release threshold of 2 (PQ-4, E2).
func TestHybridReleaseThreshold(t *testing.T) {
	w := newHybridWorld(t)
	second := newHybridKey(t)
	w.relKey = append(w.relKey, second)
	w.relThr = 2
	w.shipped = w.rootFile(1, w.rootKeys[:2]...)
	w.remote.files["1.root.json"] = w.shipped
	w.targetMap = nil
	w.addRelease("1.0.0", amd64)
	w.publish(2, exp(90*day), exp(7*day), exp(day))
	repo := w.mustRefresh()
	rel, ok := repo.Latest(amd64)
	if !ok {
		t.Fatal("no release")
	}
	sums := w.files["v1.0.0/"+SumsName]
	one := w.relKey[0]
	for name, tc := range map[string]struct {
		keys []*testKey
		want error
	}{
		"two keys":      {[]*testKey{one, second}, nil},
		"one key":       {[]*testKey{one}, ErrRelease},
		"one key twice": {[]*testKey{one, one}, ErrRelease},
	} {
		if err := repo.VerifyRelease(rel, sums, w.releaseSigs(sums, tc.keys...)); err != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The tools' check with the root file alone.
	if err := VerifyReleaseSignatures(w.shipped, sums, w.releaseSigs(sums, one, second)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReleaseSignatures(w.shipped, sums, w.releaseSigs(sums, one)); err != ErrRelease {
		t.Fatal(err)
	}
	if err := VerifyReleaseSignatures([]byte("{}"), sums, nil); err != ErrFormat {
		t.Fatal(err)
	}
	// A classical signature file is not read under a hybrid root.
	if err := repo.VerifyRelease(rel, sums, armor(one.sigBlob(NamespaceRelease, sums))); err != ErrRelease {
		t.Fatal(err)
	}
}

func TestParseReleaseSignatures(t *testing.T) {
	entry := `{"keyid":"a","sig":"b","slh":"c"}`
	list := func(n int) string {
		return `{"signatures":[` + strings.TrimSuffix(strings.Repeat(entry+",", n), ",") + `]}`
	}
	if got := ParseReleaseSignatures([]byte(list(MaxReleaseSignatures))); len(got) != MaxReleaseSignatures {
		t.Fatal("limit", len(got))
	}
	for name, b := range map[string]string{
		"too many":      list(MaxReleaseSignatures + 1),
		"unknown field": `{"signatures":[],"x":1}`,
		"trailing data": `{"signatures":[]} {}`,
		"not JSON":      `[`,
		"too large":     `{"signatures":[]}` + strings.Repeat(" ", MaxSigsSize),
	} {
		if ParseReleaseSignatures([]byte(b)) != nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Exactly MaxSigsSize bytes reach the decoder.
	b := []byte(`{"signatures":[]}` + strings.Repeat(" ", MaxSigsSize-len(`{"signatures":[]}`)))
	if got := ParseReleaseSignatures(b); got == nil || len(got) != 0 {
		t.Fatal("file of the maximum size", got)
	}
}

// TestRealSLH checks that production verifies the SLH half with crypto.VerifySLH: a real SLH-DSA signature (about
// a second) verifies, which the stand-in would refuse.
func TestRealSLH(t *testing.T) {
	slhVerify = realSLHVerify
	defer func() { slhVerify = fakeSLHVerify }()
	pub, priv, err := crypto.SLHKeyFromSeed(bytes.Repeat([]byte{9}, crypto.SLHSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Wipe()
	ssh := newKey(t)
	key := must(HybridKey(ssh.k.PublicBlob(), pub))
	msg := []byte("signed")
	slh, err := crypto.SLHSign(priv, NamespaceMetadata, msg)
	if err != nil {
		t.Fatal(err)
	}
	s := Signature{Sig: hex.EncodeToString(ssh.sigBlob(NamespaceMetadata, msg)), SLH: hex.EncodeToString(slh)}
	if err := key.VerifySignature(NamespaceMetadata, msg, s); err != nil {
		t.Fatal(err)
	}
	if err := key.VerifySignature(NamespaceMetadata, []byte("other"), s); err != ErrSignature {
		t.Fatal(err)
	}
}
