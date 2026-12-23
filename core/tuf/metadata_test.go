package tuf

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// rootDoc returns the signed part of a valid root of w as a generic JSON object, for mutation by the format tests.
func rootDoc(t *testing.T, w *world) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(w.rootSigned(1).Canonical(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func wrap(t *testing.T, signed any) []byte {
	t.Helper()
	s, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"signatures":[],"signed":` + string(s) + `}`)
}

func TestParseEnvelope(t *testing.T) {
	w := newWorld(t)
	valid := string(w.rootSigned(1).Canonical())
	many := strings.Repeat(`{"keyid":"a","sig":"b"},`, MaxSignatures)
	cases := map[string]string{
		"not json":           `x`,
		"trailing data":      `{"signatures":[],"signed":` + valid + `} {}`,
		"unknown field":      `{"signatures":[],"signed":` + valid + `,"x":1}`,
		"no signed":          `{"signatures":[]}`,
		"too many sigs":      `{"signatures":[` + many + `{"keyid":"a","sig":"b"}],"signed":` + valid + `}`,
		"unknown in signed":  `{"signatures":[],"signed":` + strings.Replace(valid, `{`, `{"x":1,`, 1) + `}`,
		"type before root":   strings.Replace(string(wrap(t, json.RawMessage(valid))), `"_type":"root"`, `"_type":"release"`, 1),
		"wrong type":         strings.Replace(string(wrap(t, json.RawMessage(valid))), `"_type":"root"`, `"_type":"targets"`, 1),
		"spec version 2":     strings.Replace(string(wrap(t, json.RawMessage(valid))), `"spec_version":"1.0.31"`, `"spec_version":"2.0.0"`, 1),
		"version 0":          strings.Replace(string(wrap(t, json.RawMessage(valid))), `"version":1`, `"version":0`, 1),
		"version float":      strings.Replace(string(wrap(t, json.RawMessage(valid))), `"version":1`, `"version":1.0`, 1),
		"expires with zone":  strings.Replace(string(wrap(t, json.RawMessage(valid))), `Z"`, `+00:00"`, 1),
		"expires not a date": strings.Replace(string(wrap(t, json.RawMessage(valid))), `-11-`, `-13-`, 1),
	}
	for name, in := range cases {
		if _, err := parse([]byte(in), RoleRoot); err != ErrFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The maximum number of signatures is accepted.
	in := `{"signatures":[` + strings.TrimSuffix(many, ",") + `],"signed":` + valid + `}`
	if _, err := parse([]byte(in), RoleRoot); err != nil {
		t.Fatal(err)
	}
}

func TestParseRoot(t *testing.T) {
	w := newWorld(t)
	ec := ecdsaKey(t)
	k := w.rootKeys[0]
	// keyWith changes a key and stores it under its new id (else the id check fails first).
	keyWith := func(f func(map[string]any)) func(map[string]any) {
		return func(d map[string]any) {
			keys := d["keys"].(map[string]any)
			m := map[string]any{}
			for key, v := range keys[k.id].(map[string]any) {
				m[key] = v
			}
			f(m)
			b, _ := json.Marshal(m)
			var key Key
			if err := json.Unmarshal(b, &key); err != nil {
				t.Fatal(err)
			}
			keys[key.ID()] = m
		}
	}
	role := func(name string, f func(map[string]any)) func(map[string]any) {
		return func(d map[string]any) { f(d["roles"].(map[string]any)[name].(map[string]any)) }
	}
	cases := map[string]func(map[string]any){
		"not consistent": func(d map[string]any) { delete(d, "consistent_snapshot") },
		"too many keys": func(d map[string]any) {
			keys := d["keys"].(map[string]any)
			for len(keys) <= MaxKeys {
				nk := newKey(t)
				keys[nk.id] = nk.key
			}
		},
		// The prefix must differ from the random id's own first byte, otherwise the "other" id is the same id
		// (1 in 256 runs).
		"key id lower": func(d map[string]any) {
			keys := d["keys"].(map[string]any)
			keys[otherPrefix(k.id, "00", "01")+k.id[2:]] = keys[k.id]
		},
		"key id higher": func(d map[string]any) {
			keys := d["keys"].(map[string]any)
			keys[otherPrefix(k.id, "ff", "fe")+k.id[2:]] = keys[k.id]
		},
		"key type":   keyWith(func(m map[string]any) { m["keytype"] = "ed25519" }),
		"scheme":     keyWith(func(m map[string]any) { m["scheme"] = "ed25519" }),
		"not base64": keyWith(func(m map[string]any) { m["keyval"] = map[string]any{"public": "!"} }),
		"base64 with garbage": keyWith(func(m map[string]any) {
			m["keyval"] = map[string]any{"public": m["keyval"].(map[string]any)["public"].(string) + "!!"}
		}),
		"not a key": keyWith(func(m map[string]any) { m["keyval"] = map[string]any{"public": "AAAA"} }),
		"no type, not a key": keyWith(func(m map[string]any) {
			m["keytype"] = ""
			m["keyval"] = map[string]any{"public": "AAAA"}
		}),
		"type differs (ed25519 as sk)": keyWith(func(m map[string]any) { m["keytype"] = KeyTypeSKEd25519 }),
		"type differs (sk as ed25519)": func(d map[string]any) {
			key := Key{KeyType: KeyTypeEd25519, Scheme: SchemeSSHSIG, KeyVal: KeyVal{Public: base64.StdEncoding.EncodeToString(skBlob())}}
			d["keys"].(map[string]any)[key.ID()] = key
		},
		"unsupported": func(d map[string]any) {
			key := Key{KeyType: ec.Type(), Scheme: SchemeSSHSIG, KeyVal: KeyVal{Public: base64.StdEncoding.EncodeToString(ec.PublicBlob())}}
			d["keys"].(map[string]any)[key.ID()] = key
		},
		"role missing": func(d map[string]any) { delete(d["roles"].(map[string]any), RoleRelease) },
		"role replaced": func(d map[string]any) {
			r := d["roles"].(map[string]any)
			r["x"] = r[RoleRelease]
			delete(r, RoleRelease)
		},
		"extra role":     func(d map[string]any) { r := d["roles"].(map[string]any); r["x"] = r[RoleRelease] },
		"threshold 0":    role(RoleTimestamp, func(m map[string]any) { m["threshold"] = 0 }),
		"threshold high": role(RoleRoot, func(m map[string]any) { m["threshold"] = 4 }),
		"dup key":        role(RoleTargets, func(m map[string]any) { m["keyids"] = []any{k.id, k.id} }),
		"unknown key":    role(RoleTargets, func(m map[string]any) { m["keyids"] = []any{strings.Repeat("0", 64)} }),
		"too many role keys": func(d map[string]any) {
			keys := d["keys"].(map[string]any)
			var l []any
			for range MaxRoleKeys + 1 {
				nk := newKey(t)
				keys[nk.id] = nk.key
				l = append(l, nk.id)
			}
			d["roles"].(map[string]any)[RoleTargets] = map[string]any{"keyids": l, "threshold": 1}
		},
		"release threshold 2": func(d map[string]any) {
			r := d["roles"].(map[string]any)
			r[RoleRelease] = map[string]any{"keyids": []any{w.relKey[0].id, w.targetKeys[0].id}, "threshold": 2}
		},
	}
	for name, mutate := range cases {
		doc := rootDoc(t, w)
		mutate(doc)
		if _, err := parse(wrap(t, doc), RoleRoot); err != ErrFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Boundaries that are valid: MaxKeys keys, MaxRoleKeys keys in a role, threshold equal to the key count.
	doc := rootDoc(t, w)
	keys := doc["keys"].(map[string]any)
	var extra []any
	for len(keys) < MaxKeys {
		nk := newKey(t)
		keys[nk.id] = nk.key
		extra = append(extra, nk.id)
	}
	doc["roles"].(map[string]any)[RoleTargets] = map[string]any{"keyids": extra[:MaxRoleKeys], "threshold": MaxRoleKeys}
	if _, err := parse(wrap(t, doc), RoleRoot); err != nil {
		t.Fatal(err)
	}
}

func TestParseMetaAndTargets(t *testing.T) {
	w := newWorld(t)
	ref := fileRef(1, []byte("x"))
	meta := func(name string, f MetaFile) map[string]any {
		return map[string]any{"_type": RoleTimestamp, "spec_version": SpecVersion, "version": 1, "expires": exp(day),
			"meta": map[string]any{name: f}}
	}
	with := func(f func(*MetaFile)) MetaFile {
		m := ref
		m.Hashes = map[string]string{"sha256": ref.Hashes["sha256"]}
		f(&m)
		return m
	}
	cases := map[string]any{
		"no meta":      map[string]any{"_type": RoleTimestamp, "spec_version": SpecVersion, "version": 1, "expires": exp(day)},
		"two entries":  map[string]any{"_type": RoleTimestamp, "spec_version": SpecVersion, "version": 1, "expires": exp(day), "meta": map[string]any{SnapshotFile: ref, TargetsFile: ref}},
		"wrong entry":  meta(TargetsFile, ref),
		"version 0":    meta(SnapshotFile, with(func(m *MetaFile) { m.Version = 0 })),
		"length 0":     meta(SnapshotFile, with(func(m *MetaFile) { m.Length = 0 })),
		"length > max": meta(SnapshotFile, with(func(m *MetaFile) { m.Length = MaxSnapshotSize + 1 })),
		"five hashes":  meta(SnapshotFile, with(func(m *MetaFile) { m.Hashes["a"], m.Hashes["b"], m.Hashes["c"], m.Hashes["d"] = "", "", "", "" })),
		"bad sha3":     meta(SnapshotFile, with(func(m *MetaFile) { m.Hashes[HashSHA3] = "00" })),
		"no sha256":    meta(SnapshotFile, with(func(m *MetaFile) { m.Hashes = map[string]string{"sha512": ref.Hashes["sha256"]} })),
		"short hash":   meta(SnapshotFile, with(func(m *MetaFile) { m.Hashes["sha256"] = "00" })),
		"long hash":    meta(SnapshotFile, with(func(m *MetaFile) { m.Hashes["sha256"] += "00" })),
		"not hex":      meta(SnapshotFile, with(func(m *MetaFile) { m.Hashes["sha256"] = strings.Repeat("g", 64) })),
	}
	for name, signed := range cases {
		if _, err := parse(wrap(t, signed), RoleTimestamp); err != ErrFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
	ok := meta(SnapshotFile, with(func(m *MetaFile) { m.Length = MaxSnapshotSize }))
	if _, err := parse(wrap(t, ok), RoleTimestamp); err != nil {
		t.Fatal(err)
	}
	// Snapshot: the entry is targets.json, up to MaxTargetsSize.
	snap := meta(TargetsFile, with(func(m *MetaFile) { m.Length = MaxTargetsSize }))
	snap["_type"] = RoleSnapshot
	if _, err := parse(wrap(t, snap), RoleSnapshot); err != nil {
		t.Fatal(err)
	}
	snap["meta"] = map[string]any{TargetsFile: with(func(m *MetaFile) { m.Length = MaxTargetsSize + 1 })}
	if _, err := parse(wrap(t, snap), RoleSnapshot); err != ErrFormat {
		t.Fatal(err)
	}

	tf := targetFile([]byte("x"))
	targets := func(m map[string]TargetFile) map[string]any {
		return map[string]any{"_type": RoleTargets, "spec_version": SpecVersion, "version": 1, "expires": exp(day),
			"targets": m}
	}
	many := map[string]TargetFile{}
	for i := range MaxTargets + 1 {
		many[hex.EncodeToString([]byte{byte(i >> 8), byte(i)})] = tf
	}
	bad := map[string]map[string]TargetFile{
		"too many":   many,
		"bad path":   {"../x": tf},
		"bad length": {"x": {Length: MaxTargetLength + 1, Hashes: tf.Hashes}},
	}
	for name, m := range bad {
		if _, err := parse(wrap(t, targets(m)), RoleTargets); err != ErrFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
	delete(many, "0000")
	if _, err := parse(wrap(t, targets(many)), RoleTargets); err != nil {
		t.Fatal(err)
	}
	_ = w
}

func TestErrorText(t *testing.T) {
	if ErrFormat.Error() != "tuf: malformed metadata" {
		t.Fatal(ErrFormat.Error())
	}
}

func TestTargetPath(t *testing.T) {
	good := []string{"x", "v1.0.0/symbolon_linux_amd64", "a/b/c", ".x", "a-b_c", strings.Repeat("a", MaxTargetPath),
		"a/" + strings.Repeat("a", MaxTargetPath-2)}
	bad := []string{"", "/x", "x/", "a//b", ".", "..", "a/../b", "a/./b", "a b", "ä", strings.Repeat("a", MaxTargetPath+1),
		"a/" + strings.Repeat("a", MaxTargetPath-1)} // the whole path counts, not only each segment
	for _, p := range good {
		if !TargetPathOK(p) {
			t.Errorf("%q refused", p)
		}
	}
	for _, p := range bad {
		if TargetPathOK(p) {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestKeys(t *testing.T) {
	k := newKey(t)
	got, err := KeyFromSSH(k.k.AuthorizedKey("comment"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID() != k.id {
		t.Fatal("key id differs")
	}
	if _, err := KeyFromSSH("ssh-ed25519 !"); err != ErrFormat {
		t.Fatal(err)
	}
	if _, err := KeyFromBlob([]byte("x")); err != ErrFormat {
		t.Fatal(err)
	}
	if _, err := KeyFromBlob(ecdsaKey(t).PublicBlob()); err != ErrFormat {
		t.Fatal(err)
	}
	if sk, err := KeyFromBlob(skBlob()); err != nil || sk.KeyType != KeyTypeSKEd25519 {
		t.Fatal(sk, err)
	}
}

func ecdsaKey(t *testing.T) *crypto.SSHKey {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindECDSA)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// skBlob returns the wire encoding of a FIDO2 Ed25519 public key (type, 32-byte key, application).
func skBlob() []byte {
	var b []byte
	for _, f := range [][]byte{[]byte(KeyTypeSKEd25519), make([]byte, 32), []byte("ssh:x")} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

func TestCanonical(t *testing.T) {
	got := canonicalValue(map[string]any{"b": []any{nil, true, false, json.Number("12")}, "a": `q"\x`, "": []any{},
		"c": map[string]any{}})
	want := `{"":[],"a":"q\"\\x","b":[null,true,false,12],"c":{}}`
	if got != want {
		t.Fatalf("got %s", got)
	}
	// Types the JSON decoder never produces are not written.
	if got := canonicalValue(1); got != "" {
		t.Fatalf("got %s", got)
	}
	defer func() {
		if recover() != invariantPanic {
			t.Fatal("no invariant panic")
		}
	}()
	canonical(func() {})
}

func TestParseUnverifiedAndKeyVerify(t *testing.T) {
	w := newWorld(t)
	s, sigs, err := ParseUnverified(w.shipped, RoleRoot)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != 1 {
		t.Fatalf("version %d", s.Version)
	}
	if len(sigs) != 2 {
		t.Fatalf("signatures %d", len(sigs))
	}
	if err := w.rootKeys[0].key.Verify(NamespaceMetadata, s.Canonical(), sigs[0].Sig); err != nil {
		t.Fatal(err)
	}
	if err := w.rootKeys[1].key.Verify(NamespaceMetadata, s.Canonical(), sigs[0].Sig); err != ErrSignature {
		t.Fatal(err)
	}
	// Not hex (a valid signature with garbage after it decodes partly; it must not count).
	if err := w.rootKeys[0].key.Verify(NamespaceMetadata, s.Canonical(), sigs[0].Sig+"zz"); err != ErrSignature {
		t.Fatal(err)
	}
	if err := (Key{}).Verify(NamespaceMetadata, s.Canonical(), sigs[0].Sig); err != ErrFormat {
		t.Fatal(err)
	}
	if _, _, err := ParseUnverified(w.shipped, RoleTargets); err != ErrFormat {
		t.Fatal(err)
	}
	release := `{"signatures":[],"signed":{"_type":"release","spec_version":"1.0.31","version":1,"expires":"` + exp(day) + `"}}`
	if _, _, err := ParseUnverified([]byte(release), RoleRelease); err != ErrFormat {
		t.Fatal(err)
	}
}

// otherPrefix returns want unless id already starts with it, then alt.
func otherPrefix(id, want, alt string) string {
	if id[:2] == want {
		return alt
	}
	return want
}
