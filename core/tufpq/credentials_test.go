package tufpq

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
)

func newSSH(t *testing.T) string {
	t.Helper()
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicBlob())
}

// validCredentials has YubiKey A with every role and B with root.
func validCredentials(t *testing.T) *Credentials {
	t.Helper()
	c, err := NewCredentials(1, vectorNonce)
	if err != nil {
		t.Fatal(err)
	}
	a := Credential{Name: "A", ID: strings.Repeat("ab", 47) + "01",
		Roles: map[string]string{tuf.RoleRoot: newSSH(t), tuf.RoleTargets: newSSH(t), tuf.RoleRelease: newSSH(t)}}
	b := Credential{Name: "B", ID: strings.Repeat("ab", 47) + "02", Roles: map[string]string{tuf.RoleRoot: newSSH(t)}}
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
		for role := range want.Roles {
			blob := want.SSHKey(role)
			k, r, ok := got.Find(blob)
			if !ok || k.Name != want.Name || r != role || len(k.CredentialID()) != 48 {
				t.Fatal(k, r, ok)
			}
		}
	}
	if got.Keys[1].SSHKey(tuf.RoleTargets) != nil {
		t.Fatal("SSH half of a role the key does not sign")
	}
	if _, _, ok := got.Find([]byte("x")); ok {
		t.Fatal("found a foreign key")
	}
	// Put replaces the entry of the same name and keeps its own copy of the roles.
	k := got.Keys[1]
	roles := map[string]string{tuf.RoleTargets: newSSH(t)}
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
	first.Roles = map[string]string{tuf.RoleRelease: newSSH(t)}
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
					"roles": map[string]any{tuf.RoleRoot: newSSH(t)}})
			}
			m["keys"] = l
		},
		"empty name":        set("name", ""),
		"long name":         set("name", strings.Repeat("a", maxName+1)),
		"name with space":   set("name", "A B"),
		"name with umlaut":  set("name", "Ä"),
		"name with slash":   set("name", "A/B"),
		"ssh not base64":    setRoot("!"),
		"ssh not canonical": func(m map[string]any) { roles(m, 0)[tuf.RoleRoot] = roles(m, 0)[tuf.RoleRoot].(string) + "\n" },
		"ssh newline inside": func(m map[string]any) {
			v := roles(m, 0)[tuf.RoleRoot].(string)
			roles(m, 0)[tuf.RoleRoot] = v[:1] + "\n" + v[1:]
		},
		"ssh not a key":        setRoot("AAAA"),
		"credential empty":     set("credential", ""),
		"credential upper":     set("credential", "AB"),
		"credential too long":  set("credential", strings.Repeat("ab", maxCredentialID+1)),
		"no roles":             set("roles", map[string]any{}),
		"roles missing":        func(m map[string]any) { delete(key(m, 0), "roles") },
		"unknown role":         func(m map[string]any) { roles(m, 0)["snapshot"] = newSSH(t) },
		"same name":            func(m map[string]any) { key(m, 1)["name"] = key(m, 0)["name"] },
		"same ssh in a key":    func(m map[string]any) { roles(m, 0)[tuf.RoleTargets] = roles(m, 0)[tuf.RoleRoot] },
		"same ssh in two keys": func(m map[string]any) { roles(m, 1)[tuf.RoleRoot] = roles(m, 0)[tuf.RoleRelease] },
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
			"roles":      map[string]any{tuf.RoleRelease: newSSH(t)}})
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
