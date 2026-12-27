package devicelayer

import (
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestSSHExposed(t *testing.T) { // spec/09 SA-17
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	pub := k.AuthorizedKey("deploy")
	item := func(fs ...items.Field) *items.Plain {
		return &items.Plain{Type: items.TypeSSHKey, Title: "deploy", Fields: fs, Trashed: 5}
	}
	private := items.Field{Kind: items.KindSSHPrivateKey, Value: k.MarshalOpenSSH("deploy", nil)}
	public := items.Field{Kind: items.KindSSHPublicKey, Value: pub}
	p := item(private, public)
	if got := SSHExposed(p); got != (SSHExposure{Type: "ssh-ed25519", Fingerprint: k.Fingerprint(), Line: pub, Checked: true}) || p.Trashed != 5 {
		t.Errorf("a key in the trash: %+v", got)
	}
	if got := SSHExposed(item(public)); got != (SSHExposure{Type: "ssh-ed25519", Fingerprint: k.Fingerprint(), Line: pub}) {
		t.Errorf("without the private key: %+v", got)
	}
	if got := SSHExposed(item(items.Field{Kind: items.KindUsername, Value: "x"}, public)); got.Line != pub {
		t.Errorf("the public key after another field: %+v", got)
	}
	for _, p := range []*items.Plain{item(), item(items.Field{Kind: items.KindSSHPublicKey, Value: strings.Repeat("x", 9)})} {
		if got := SSHExposed(p); got != (SSHExposure{}) {
			t.Errorf("no key: %+v", got)
		}
	}
}

// TestExposed: every item somebody could read is named, those in the trash and those of a newer client, too, but no records and agents.
func TestExposed(t *testing.T) { // spec/05 §9 step 3
	w := newWorld(t)
	v := w.ownVault(logs.RoleRead, 0)
	k, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	must(t, err)
	pub := k.AuthorizedKey("")
	for _, p := range []*items.Plain{
		{Type: items.TypeLogin, Title: "wlan"},
		{Type: items.TypeSSHKey, Title: "Deploy", Trashed: 5, Fields: []items.Field{{Kind: items.KindSSHPrivateKey, Value: k.MarshalOpenSSH("ci", nil)}}},
		agentRecord("bot", 1, 0),
		NewRecord(TagVaultName, "Ops", nil),
	} {
		w.putPlain(w.eng, w.d, v, p)
	}
	var ids []items.ID
	for _, h := range w.eng.VaultState(v).Triples() {
		ids = append(ids, h.Item)
	}
	ids = append(ids, items.ID(logs.NewID()))
	got := w.session().Exposed(v, ids)
	slices.Reverse(ids)
	if again := w.session().Exposed(v, ids); !slices.Equal(got, again) {
		t.Fatalf("the order follows the ids: %+v, %+v", got, again)
	}
	want := []Exposed{{Title: "Deploy", Type: items.TypeSSHKey, SSH: SSHExposure{Type: "ssh-ed25519", Fingerprint: k.Fingerprint(), Line: pub, Checked: true}},
		{Title: "wlan", Type: items.TypeLogin}}
	if !slices.Equal(got, want) {
		t.Fatalf("exposed %+v", got)
	}
	if e, ok := exposed(nil); !ok || e != (Exposed{}) {
		t.Fatalf("an item outside the schema: %+v", e)
	}
	if _, ok := exposed(&items.Plain{Type: items.TypeTombstone}); ok {
		t.Fatal("a deleted item")
	}
}
