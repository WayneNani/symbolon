package tufpq

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/tuf"
)

// newKeyID returns a random key id (lowercase hex of 32 bytes).
func newKeyID(t *testing.T) string {
	t.Helper()
	b := make([]byte, keyIDSize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// validCredentials has YubiKey A with every role and B with root.
func validCredentials(t *testing.T) *Credentials {
	t.Helper()
	c, err := NewCredentials(1, vectorNonce)
	if err != nil {
		t.Fatal(err)
	}
	a := Credential{Name: "A", ID: strings.Repeat("ab", 47) + "01",
		Roles: map[string]string{tuf.RoleRoot: newKeyID(t), tuf.RoleTargets: newKeyID(t), tuf.RoleRelease: newKeyID(t)}}
	b := Credential{Name: "B", ID: strings.Repeat("ab", 47) + "02", Roles: map[string]string{tuf.RoleRoot: newKeyID(t)}}
	for _, k := range []Credential{a, b} {
		if err := c.Put(k); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestCredentialsRoundTrip(t *testing.T) {
	c := validCredentials(t)
	got, err := ParseCredentials(c.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Marshal()) != string(c.Marshal()) {
		t.Fatal("round trip differs")
	}
	if string(got.NonceBytes()) != string(vectorNonce) {
		t.Fatal("nonce")
	}
	for _, want := range got.Keys {
		for role, id := range want.Roles {
			k, r, ok := got.Find(id)
			if !ok || k.Name != want.Name || r != role || len(k.CredentialID()) != 48 {
				t.Fatal(k, r, ok)
			}
		}
	}
	if _, _, ok := got.Find(newKeyID(t)); ok {
		t.Fatal("found a foreign key")
	}
	// Put replaces the entry of the same name and keeps its own copy of the roles.
	k := got.Keys[1]
	roles := map[string]string{tuf.RoleTargets: newKeyID(t)}
	k.Roles = roles
	if err := got.Put(k); err != nil || len(got.Keys) != 2 || got.Keys[1].Roles[tuf.RoleTargets] == "" {
		t.Fatal(err, got.Keys)
	}
	roles[tuf.RoleTargets] = "x"
	if got.Keys[1].Roles[tuf.RoleTargets] == "x" {
		t.Fatal("roles shared with the caller")
	}
	// Replacing the first entry keeps the others (names sort after it).
	first := got.Keys[0]
	first.Roles = map[string]string{tuf.RoleRelease: newKeyID(t)}
	if err := got.Put(first); err != nil || len(got.Keys) != 2 || got.Keys[1].Name != first.Name {
		t.Fatal(err, got.Keys)
	}
	// A Put that breaks the file leaves it unchanged.
	bad := got.Keys[0]
	bad.Name = "C"
	if err := got.Put(bad); err != ErrCredentials || len(got.Keys) != 2 {
		t.Fatal(err)
	}
}

func TestNewCredentials(t *testing.T) {
	if _, err := NewCredentials(0, vectorNonce); err != ErrCredentials {
		t.Fatal(err)
	}
	if _, err := NewCredentials(1, vectorNonce[1:]); err != ErrNonce {
		t.Fatal(err)
	}
}

func TestParseCredentials(t *testing.T) {
	doc := func(t *testing.T) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(validCredentials(t).Marshal(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	key := func(m map[string]any, i int) map[string]any { return m["keys"].([]any)[i].(map[string]any) }
	roles := func(m map[string]any, i int) map[string]any { return key(m, i)["roles"].(map[string]any) }
	set := func(field string, v any) func(map[string]any) {
		return func(m map[string]any) { key(m, 0)[field] = v }
	}
	setRoot := func(v string) func(map[string]any) {
		return func(m map[string]any) { roles(m, 0)[tuf.RoleRoot] = v }
	}
	cases := map[string]func(map[string]any){
		"epoch 0":           func(m map[string]any) { m["epoch"] = 0 },
		"nonce short":       func(m map[string]any) { m["nonce"] = m["nonce"].(string)[2:] },
		"nonce upper":       func(m map[string]any) { m["nonce"] = strings.ToUpper(m["nonce"].(string)) },
		"nonce odd length":  func(m map[string]any) { m["nonce"] = m["nonce"].(string) + "0" },
		"unknown field":     func(m map[string]any) { m["x"] = 1 },
		"unknown key field": set("x", 1),
		"too many keys": func(m map[string]any) {
			var l []any
			for i := range MaxKeys + 1 {
				l = append(l, map[string]any{"name": string(rune('a' + i)), "credential": hex.EncodeToString([]byte{byte(i)}),
					"roles": map[string]any{tuf.RoleRoot: newKeyID(t)}})
			}
			m["keys"] = l
		},
		"empty name":           set("name", ""),
		"long name":            set("name", strings.Repeat("a", maxName+1)),
		"name with space":      set("name", "A B"),
		"name with umlaut":     set("name", "Ä"),
		"name with slash":      set("name", "A/B"),
		"key id not hex":       setRoot(strings.Repeat("zz", keyIDSize)),
		"key id short":         setRoot(strings.Repeat("ab", keyIDSize-1)),
		"key id long":          setRoot(strings.Repeat("ab", keyIDSize+1)),
		"key id upper":         setRoot(strings.Repeat("AB", keyIDSize)),
		"key id odd length":    setRoot(strings.Repeat("ab", keyIDSize) + "a"),
		"credential empty":     set("credential", ""),
		"credential upper":     set("credential", "AB"),
		"credential too long":  set("credential", strings.Repeat("ab", maxCredentialID+1)),
		"no roles":             set("roles", map[string]any{}),
		"roles missing":        func(m map[string]any) { delete(key(m, 0), "roles") },
		"unknown role":         func(m map[string]any) { roles(m, 0)["snapshot"] = newKeyID(t) },
		"same name":            func(m map[string]any) { key(m, 1)["name"] = key(m, 0)["name"] },
		"same key in a key":    func(m map[string]any) { roles(m, 0)[tuf.RoleTargets] = roles(m, 0)[tuf.RoleRoot] },
		"same key in two keys": func(m map[string]any) { roles(m, 1)[tuf.RoleRoot] = roles(m, 0)[tuf.RoleRelease] },
		"same credential":      func(m map[string]any) { key(m, 1)["credential"] = key(m, 0)["credential"] },
	}
	for name, mutate := range cases {
		m := doc(t)
		mutate(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseCredentials(b); err != ErrCredentials {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := validCredentials(t).Marshal()
	for name, b := range map[string][]byte{
		"trailing data": append(slices.Clone(good), '{', '}'),
		"not JSON":      []byte("["),
		// Valid JSON with trailing white space: only the limit refuses it.
		"too large": append(slices.Clone(good), []byte(strings.Repeat(" ", MaxCredentialsSize-len(good)+1))...),
	} {
		if _, err := ParseCredentials(b); err != ErrCredentials {
			t.Errorf("%s: %v", name, err)
		}
	}
	exact := append(slices.Clone(good), []byte(strings.Repeat(" ", MaxCredentialsSize-len(good)))...)
	if _, err := ParseCredentials(exact); err != nil {
		t.Fatal("file of the maximum size", err)
	}
	// The boundaries that are valid: 16 keys, a name of 32 characters and every allowed character, a credential id
	// of 1023 bytes.
	m := doc(t)
	var l []any
	for i := range MaxKeys - 1 {
		l = append(l, map[string]any{"name": strings.Repeat("x", maxName-1) + string("0123456789abcdef"[i]),
			"credential": strings.Repeat("cd", maxCredentialID-1) + hex.EncodeToString([]byte{byte(i)}),
			"roles":      map[string]any{tuf.RoleRelease: newKeyID(t)}})
	}
	key(m, 0)["name"] = nameChars[:maxName]
	m["keys"] = append(l, key(m, 0))
	b, _ := json.Marshal(m)
	if _, err := ParseCredentials(b); err != nil {
		t.Fatal(err)
	}
	m = doc(t)
	key(m, 0)["name"] = nameChars[maxName:]
	b, _ = json.Marshal(m)
	if _, err := ParseCredentials(b); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveFile(t *testing.T) {
	if ArchiveFile(12) != "pq-credentials-12.json" {
		t.Fatal(ArchiveFile(12))
	}
}

func TestPasswordCheckValue(t *testing.T) {
	c := validCredentials(t)
	p := Password(vectorPassword)
	if c.CheckPassword(p) != ErrNoPassword {
		t.Fatal("check without a value")
	}
	if err := c.SetPassword(p); err != nil {
		t.Fatal(err)
	}
	if c.SetPassword(p) != ErrPasswordSet {
		t.Fatal("set twice")
	}
	got, err := ParseCredentials(c.Marshal())
	if err != nil || got.CheckPassword(p) != nil {
		t.Fatal(err)
	}
	other := Password(strings.Repeat("a", PasswordLength))
	if got.CheckPassword(other) != ErrPasswordWrong {
		t.Fatal("wrong password accepted")
	}
	// The value binds the epoch and the nonce.
	next := *got
	next.Epoch = 2
	if next.CheckPassword(p) != ErrPasswordWrong {
		t.Fatal("epoch not bound")
	}
	if string(PasswordCheck(1, vectorNonce, p)) == string(PasswordCheck(1, make([]byte, NonceSize), p)) {
		t.Fatal("nonce not bound")
	}
	// Malformed check values.
	for _, v := range []string{"ab", strings.Repeat("AB", 32), strings.Repeat("ab", 33)} {
		var m map[string]any
		_ = json.Unmarshal(c.Marshal(), &m)
		m["password"] = v
		b, _ := json.Marshal(m)
		if _, err := ParseCredentials(b); err != ErrCredentials {
			t.Errorf("%s: %v", v, err)
		}
	}
	// A repeated member name is refused (case folded too).
	if _, err := ParseCredentials(append([]byte(`{"Epoch":2,`), c.Marshal()[1:]...)); err != ErrCredentials {
		t.Fatal(err)
	}
}
