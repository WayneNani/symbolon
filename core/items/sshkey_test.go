package items

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

var (
	sshOnce      sync.Once
	sshA, sshB   *crypto.SSHKey
	sshEncrypted string
)

// sshKeys returns two Ed25519 keys and the first one passphrase-protected ("pw").
func sshKeys(t testing.TB) (*crypto.SSHKey, *crypto.SSHKey, string) {
	t.Helper()
	sshOnce.Do(func() {
		sshA, _ = crypto.GenerateSSHKey(crypto.SSHKindEd25519)
		sshB, _ = crypto.GenerateSSHKey(crypto.SSHKindEd25519)
		sshEncrypted = sshA.MarshalOpenSSH("", []byte("pw"))
	})
	return sshA, sshB, sshEncrypted
}

func sshItem(t testing.TB, fields ...Field) *Plain {
	t.Helper()
	a, _, _ := sshKeys(t)
	if len(fields) == 0 {
		fields = []Field{{Kind: KindSSHPrivateKey, Value: a.MarshalOpenSSH("", nil)},
			{Kind: KindSSHPublicKey, Value: a.AuthorizedKey("laptop@example.org")}}
	}
	return &Plain{Type: TypeSSHKey, Title: "prod root", Fields: fields}
}

func hostRules(t testing.TB, n int) []SSHHostRule {
	a, _, _ := sshKeys(t)
	out := make([]SSHHostRule, n)
	for i := range out {
		out[i] = SSHHostRule{Key: a.PublicBlob(), CA: i%2 == 1}
	}
	return out
}

func namespaces(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.Repeat("n", i+1)
	}
	return out
}

func TestSSHRulesSchema(t *testing.T) {
	sshKeys(t)
	ok := []*SSHRules{
		{Confirm: true},
		{Hosts: hostRules(t, 1)},
		{Namespaces: []string{"git"}},
		{Hosts: hostRules(t, MaxSSHHosts), Namespaces: namespaces(MaxSSHNamespaces)},
	}
	for i, r := range ok {
		p := sshItem(t)
		p.SSH = r
		b, err := p.encode()
		if err != nil {
			t.Fatalf("rules %d: %v", i, err)
		}
		back, err := ParsePlain(b)
		if err != nil {
			t.Fatalf("rules %d: %v", i, err)
		}
		if len(back.SSH.Hosts) != len(r.Hosts) || back.SSH.Confirm != r.Confirm {
			t.Fatalf("rules %d changed", i)
		}
	}
	bad := map[string]*Plain{
		"empty rules":         {Type: TypeSSHKey, SSH: &SSHRules{}},
		"rules on a login":    {Type: TypeLogin, SSH: &SSHRules{Confirm: true}},
		"too many hosts":      {Type: TypeSSHKey, SSH: &SSHRules{Hosts: hostRules(t, MaxSSHHosts+1)}},
		"invalid host key":    {Type: TypeSSHKey, SSH: &SSHRules{Hosts: []SSHHostRule{{Key: []byte{1}}}}},
		"too many namespaces": {Type: TypeSSHKey, SSH: &SSHRules{Namespaces: namespaces(MaxSSHNamespaces + 1)}},
		"invalid namespace":   {Type: TypeSSHKey, SSH: &SSHRules{Namespaces: []string{"g it"}}},
		"unknown type, bad":   {Type: "future-type", SSH: &SSHRules{}},
	}
	for name, p := range bad {
		if p.validate() {
			t.Errorf("%s: accepted", name)
		}
	}
	if !(&Plain{Type: "future-type", SSH: &SSHRules{Confirm: true}}).validate() {
		t.Error("unknown type with valid rules rejected")
	}
}

// TestSSHRulesFailClosed: rule keys this version does not know (a newer client's rule) and explicit default values
// make the whole item unsupported (IT-13), never a key without its rules.
func TestSSHRulesFailClosed(t *testing.T) {
	for name, rules := range map[string]map[string]any{
		"unknown rule key": {"confirm": true, "forward": true},
		"confirm false":    {"confirm": false},
		"empty map":        {},
	} {
		b, err := cbor.Marshal(map[string]any{"type": TypeSSHKey, "ssh": rules})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePlain(b); !errors.Is(err, ErrUnknownFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlainSSHKey(t *testing.T) {
	a, b, enc := sshKeys(t)
	p := sshItem(t)
	p.SSH = &SSHRules{Confirm: true}
	k, err := p.SSHKey()
	if err != nil {
		t.Fatal(err)
	}
	if k.Comment != "laptop@example.org" || !k.Rules.Confirm || k.Key.Fingerprint() != a.Fingerprint() {
		t.Fatalf("%+v", k)
	}
	// Without public key field and rules.
	k, err = sshItem(t, Field{Kind: KindSSHPrivateKey, Value: a.MarshalOpenSSH("", nil)}).SSHKey()
	if err != nil || k.Comment != "" || k.Rules.Confirm {
		t.Fatalf("%+v %v", k, err)
	}
	// Passphrase-protected.
	k, err = sshItem(t, Field{Kind: KindSSHPrivateKey, Value: enc}, Field{Kind: KindPassphrase, Value: "pw"}).SSHKey()
	if err != nil || !k.Key.Encrypted() {
		t.Fatalf("encrypted: %v", err)
	}
	priv := Field{Kind: KindSSHPrivateKey, Value: a.MarshalOpenSSH("", nil)}
	pub := Field{Kind: KindSSHPublicKey, Value: a.AuthorizedKey("")}
	cases := []struct {
		name string
		p    *Plain
		want error
	}{
		{"login", &Plain{Type: TypeLogin, Fields: []Field{priv}}, ErrSSHItem},
		{"in the trash", &Plain{Type: TypeSSHKey, Fields: []Field{priv, pub}, Trashed: 1}, ErrSSHItem},
		{"no private key", sshItem(t, pub), ErrSSHItem},
		{"two private keys", sshItem(t, priv, priv), ErrSSHItem},
		{"two passphrases", sshItem(t, priv, Field{Kind: KindPassphrase, Value: "a"}, Field{Kind: KindPassphrase, Value: "b"}), ErrSSHItem},
		{"two public keys", sshItem(t, priv, pub, pub), ErrSSHItem},
		{"garbage key", sshItem(t, Field{Kind: KindSSHPrivateKey, Value: "x"}), crypto.ErrSSHKey},
		{"missing passphrase", sshItem(t, Field{Kind: KindSSHPrivateKey, Value: enc}), crypto.ErrSSHPassphraseNeeded},
		{"public key of another key", sshItem(t, priv, Field{Kind: KindSSHPublicKey, Value: b.AuthorizedKey("")}), ErrSSHPublicKey},
		{"malformed public key", sshItem(t, priv, Field{Kind: KindSSHPublicKey, Value: "ssh-ed25519 !"}), ErrSSHPublicKey},
	}
	for _, c := range cases {
		if _, err := c.p.SSHKey(); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestFieldOf(t *testing.T) {
	fs := []Field{{Kind: "a", Value: "1"}, {Kind: "b", Value: "2"}, {Kind: "a", Value: "3"}}
	if v, n := fieldOf(fs, "a"); v != "1" || n != 2 {
		t.Fatalf("%q %d", v, n)
	}
	if v, n := fieldOf(fs, "c"); v != "" || n != 0 {
		t.Fatalf("%q %d", v, n)
	}
}
