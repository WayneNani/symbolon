package vaultapp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

const shopOrigin = "https://www.shop.example"

// storeOfKind is a memStore under another name.
type storeOfKind struct {
	*memStore
	kind string
}

func (s storeOfKind) Kind() string { return s.kind }

// locksWith gives the device a key store of a kind: verifying ones ask for the user each time (29 PA-5).
func (x *desk) locksWith(kind string) {
	x.w.t.Helper()
	x.app.cfg.Store, x.app.s.rec.KeyStore = storeOfKind{x.store, kind}, kind
	must(x.w.t, x.app.saveRecord(x.app.s.rec))
}

func registration(verification string, exclude ...[]byte) PasskeyRequest {
	o := map[string]any{"rp": map[string]any{"id": "shop.example", "name": "Shop"},
		"user":      map[string]any{"id": "dXNlci0x", "name": "alice@example.org", "displayName": "Alice"},
		"challenge": "Y2hhbGxlbmdl", "pubKeyCredParams": []any{map[string]any{"type": "public-key", "alg": -7}},
		"authenticatorSelection": map[string]any{"userVerification": verification}}
	var list []any
	for _, id := range exclude {
		list = append(list, map[string]any{"type": "public-key", "id": base64.RawURLEncoding.EncodeToString(id)})
	}
	o["excludeCredentials"] = list
	raw, _ := json.Marshal(o)
	return PasskeyRequest{Options: raw, Origin: shopOrigin}
}

func signIn(rpID, verification string, allow ...string) PasskeyRequest {
	o := map[string]any{"rpId": rpID, "challenge": "Y2hhbGxlbmdl", "userVerification": verification}
	var list []any
	for _, id := range allow {
		list = append(list, map[string]any{"type": "public-key", "id": id})
	}
	o["allowCredentials"] = list
	raw, _ := json.Marshal(o)
	return PasskeyRequest{Options: raw, Origin: "https://" + rpID}
}

// sitePasskey is a passkey of a website with its public key.
func sitePasskey(rpID, user string) (*items.Passkey, *ecdsa.PublicKey) {
	k, public := crypto.GeneratePasskey()
	pub, _ := x509.ParsePKIXPublicKey(public)
	id := sha256.Sum256(public)
	return &items.Passkey{CredentialID: id[:], RPID: rpID, UserHandle: []byte("user-" + user), UserName: user, PrivateKey: k},
		pub.(*ecdsa.PublicKey)
}

func passkeyItem(title string, k *items.Passkey) *items.Plain {
	return &items.Plain{Type: items.TypeLogin, Title: title, URLs: []string{"https://" + k.RPID},
		Fields: []items.Field{user(k.UserName)}, Passkey: k}
}

type pageAnswer struct {
	ID       string `json:"id"`
	Response struct {
		ClientJSON string `json:"clientDataJSON"`
		AuthData   string `json:"authenticatorData"`
		Signature  string `json:"signature"`
		PublicKey  string `json:"publicKey"`
	} `json:"response"`
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	must(t, err)
	return b
}

// verifiedIn checks the signature of an answer, if it has one, and returns whether UV is set.
func verifiedIn(t *testing.T, raw string, pub *ecdsa.PublicKey, hash []byte) bool {
	t.Helper()
	var a pageAnswer
	must(t, json.Unmarshal([]byte(raw), &a))
	ad := unb64(t, a.Response.AuthData)
	if pub != nil {
		if hash == nil {
			h := sha256.Sum256(unb64(t, a.Response.ClientJSON))
			hash = h[:]
		}
		sum := sha256.Sum256(slices.Concat(ad, hash))
		if !ecdsa.VerifyASN1(pub, sum[:], unb64(t, a.Response.Signature)) {
			t.Fatal("the signature is wrong")
		}
	}
	if ad[32]&1 == 0 {
		t.Fatal("UP is not set")
	}
	return ad[32]&4 != 0
}

// held returns the passkeys that the app holds, by title.
func (x *desk) held() map[string]string {
	out := map[string]string{}
	for _, e := range x.app.s.entries {
		if e.plain.Passkey != nil {
			out[e.plain.Title] = credentialID(e.plain.Passkey)
		}
	}
	return out
}

func begun(t *testing.T, x *desk, r PasskeyRequest) *PasskeyCreation {
	t.Helper()
	c, err := NewPasskeys(x.app).Begin(r)
	must(t, err)
	if c == nil {
		t.Fatal("the app does not take the request")
	}
	return c
}

// TestRule_PA_1_OwnAccount: the RP ID of the account itself is neither offered nor taken, also not one that an import brought.
func TestRule_PA_1_OwnAccount(t *testing.T) {
	w := newWorld(t)
	own := w.phone.eng.RPID()
	k, _ := sitePasskey(own, "alice")
	w.phone.put(w.phone.personal(), logs.NewID(), passkeyItem("Konto", k))
	x := w.desk()
	x.pair()
	p := NewPasskeys(x.app)
	r := signIn(own, "preferred")
	if o, err := p.Find(r); o != nil || err != nil {
		t.Fatalf("offered %+v %v", o, err)
	}
	_, err := p.SignIn(t.Context(), r, itemID(x.app.s.sorted()[0].key), credentialID(k), "")
	wantCode(t, err, CodeNotFound)
	r = registration("preferred")
	r.Options = bytes.ReplaceAll(r.Options, []byte("shop.example"), []byte(own))
	r.Origin = "https://" + own
	if c, err := p.Begin(r); c != nil || err != nil {
		t.Fatalf("taken %+v %v", c, err)
	}
	r.Options, r.Origin = bytes.ReplaceAll(r.Options, []byte(own), []byte("zoo.example")), "https://zoo.example" // sorts after it
	saved, err := begun(t, x, r).Save(t.Context(), x.personalID(), "")
	must(t, err)
	if o, err := p.Find(signIn("zoo.example", "preferred")); err != nil || o == nil || o.Choices[0].ItemID != saved.ItemID {
		t.Fatalf("another site %+v %v", o, err)
	}
}

// TestPasskeyRequests: a request that is malformed, for another site or for another authenticator is not taken and gives no
// reason; the answering call refuses it as well.
func TestPasskeyRequests(t *testing.T) {
	w := newWorld(t)
	k, _ := sitePasskey("shop.example", "alice")
	w.phone.put(w.phone.personal(), logs.NewID(), passkeyItem("Shop", k))
	x := w.desk()
	x.pair()
	p := NewPasskeys(x.app)
	good, create := signIn("shop.example", "preferred"), registration("preferred")
	o, err := p.Find(good)
	must(t, err)
	change := func(r PasskeyRequest, fn func(*PasskeyRequest)) PasskeyRequest { fn(&r); return r }
	for name, fn := range map[string]func(*PasskeyRequest){
		"options":     func(r *PasskeyRequest) { r.Options = []byte("{}") },
		"origin":      func(r *PasskeyRequest) { r.Origin = "http://shop.example" },
		"other site":  func(r *PasskeyRequest) { r.Origin = "https://shop.example.evil.example" },
		"hash":        func(r *PasskeyRequest) { r.ClientDataHash = []byte("short") },
		"other place": func(r *PasskeyRequest) { r.Options = append([]byte(`{"hints":["hybrid"],`), r.Options[1:]...) },
	} {
		_, err := p.SignIn(t.Context(), change(good, fn), o.Choices[0].ItemID, o.Choices[0].CredentialID, "")
		wantCode(t, err, CodeInvalid)
		if c, err := p.Begin(change(create, fn)); c != nil || err != nil {
			t.Errorf("%s: creation %v %v", name, c, err)
		}
		if name == "hash" {
			continue // Find needs no client data
		}
		if o, err := p.Find(change(good, fn)); o != nil || err != nil {
			t.Errorf("%s: found %v %v", name, o, err)
		}
	}
	// The browser that gives the hash checked the RP ID itself (PA-8).
	hash := sha256.Sum256([]byte("client data"))
	related := change(good, func(r *PasskeyRequest) { r.Origin, r.ClientDataHash = "https://shop.test:8443", hash[:] })
	if o, err = p.Find(related); err != nil || o == nil || o.Host != "shop.test:8443" || o.RPID != "shop.example" {
		t.Fatalf("with a hash %+v %v", o, err)
	}
	x.app.Lock()
	_, err = p.Find(good)
	wantCode(t, err, CodeLocked)
	_, err = p.Begin(create)
	wantCode(t, err, CodeLocked)
	_, err = p.SignIn(t.Context(), good, o.Choices[0].ItemID, o.Choices[0].CredentialID, "")
	wantCode(t, err, CodeLocked)
}

// TestRule_PA_12_Choice: the choices are the live passkeys of the site, of the named credentials if the page names some; each
// names account, item and vault, and those that only the user can have put there come first; the others are marked (PA-11).
func TestRule_PA_12_Choice(t *testing.T) {
	f := newFamily(t)
	put := func(o *other, vault logs.ID, title, rpID string, trashed bool) string {
		k, _ := sitePasskey(rpID, strings.ToLower(title)+"\u202e")
		p := passkeyItem(title, k)
		if trashed {
			p.Trashed = f.now()
		}
		o.put(vault, logs.NewID(), p)
		return credentialID(k)
	}
	pv := f.phone.personal()
	put(f.bob, f.shared, "Aaa", "shop.example", false)
	put(f.phone, pv, "zeta", "shop.example", false)
	beta := put(f.phone, pv, "Beta", "shop.example", false)
	put(f.phone, pv, "Gone", "shop.example", true)
	put(f.phone, pv, "Other", "mail.example", false)
	put(f.phone, pv, "Zoo", "zoo.example", false)
	// Others read this one, but only the user writes.
	lent := f.phone.vault(nil, "Leihgabe", sync.Share{Account: f.bob.acct(), Role: logs.RoleRead})
	put(f.phone, lent, "Yps", "shop.example", false)
	x := f.desk()
	x.pair()
	p := NewPasskeys(x.app)
	o, err := p.Find(signIn("shop.example", "preferred"))
	must(t, err)
	got := ""
	for _, c := range o.Choices {
		got += fmt.Sprintf("%s|%s|%s|%v\n", c.Title, c.Account, c.Vault, c.Foreign)
	}
	if want := "Beta|beta\\u202e|Persönlich|false\nYps|yps\\u202e|Leihgabe|false\nzeta|zeta\\u202e|Persönlich|false\nAaa|aaa\\u202e|Familie|true\n"; got != want {
		t.Fatalf("choices\n%swant\n%s", got, want)
	}
	o, err = p.Find(signIn("shop.example", "preferred", "AAAA", beta))
	must(t, err)
	if len(o.Choices) != 1 || o.Choices[0].CredentialID != beta {
		t.Fatalf("named %+v", o.Choices)
	}
	if o, err = p.Find(signIn("shop.example", "preferred", "AAAA")); o != nil || err != nil {
		t.Fatalf("an unknown credential: %+v %v", o, err)
	}
	// A vault whose changes contradict its log gives nothing away (04 HD-11).
	f.contradicts(x, "Neu")
	_, err = x.b.SyncNow()
	must(t, err)
	if o, err = p.Find(signIn("shop.example", "preferred")); err != nil || len(o.Choices) != 3 {
		t.Fatalf("with a stopped vault %+v %v", o, err)
	}
}

// TestRule_PA_11_LostWriter: a passkey that another account put into a vault stays marked when that account loses its access,
// until the user changes the item.
func TestRule_PA_11_LostWriter(t *testing.T) {
	f := newFamily(t)
	w, bob, id := f.world, f.bob, logs.NewID()
	v := w.phone.vault(nil, "Familie2", sync.Share{Account: bob.acct(), Role: logs.RoleWrite})
	_, err := bob.eng.LoadVaultKeys(w.ctx, bob.d, v)
	must(t, err)
	k, _ := sitePasskey("shop.example", "alice")
	bob.put(v, id, passkeyItem("Shop", k))
	_, err = w.phone.eng.SyncVault(w.ctx, v)
	must(t, err)
	x := w.desk()
	x.pair()
	foreign := func(want bool) {
		t.Helper()
		_, err := x.b.SyncNow()
		must(t, err)
		o, err := NewPasskeys(x.app).Find(signIn("shop.example", "preferred"))
		must(t, err)
		if len(o.Choices) != 1 || o.Choices[0].Foreign != want {
			t.Fatalf("choices %+v", o.Choices)
		}
	}
	foreign(true)
	_, err = w.phone.eng.Revoke(w.ctx, w.phone.d, v, []logs.ID{bob.acct()})
	must(t, err)
	foreign(true)
	w.phone.put(v, id, passkeyItem("Mein Shop", k))
	foreign(false)
}

// TestPasskeySameTitle: equal titles are in the order of their ids.
func TestPasskeySameTitle(t *testing.T) {
	w := newWorld(t)
	for _, id := range []logs.ID{{3}, {1}, {2}} {
		k, _ := sitePasskey("shop.example", "alice")
		w.phone.put(w.phone.personal(), id, passkeyItem("Shop", k))
	}
	x := w.desk()
	x.pair()
	o, err := NewPasskeys(x.app).Find(signIn("shop.example", "preferred"))
	must(t, err)
	if !slices.IsSortedFunc(o.Choices, func(a, b PasskeyChoice) int { return strings.Compare(a.ItemID, b.ItemID) }) {
		t.Fatalf("order %+v", o.Choices)
	}
}

// TestPasskeySignIn: the answer is signed with the passkey of the picked item, offline as well, and writes nothing (PA-6). What
// changed since the question is refused, but not a change that leaves the passkey alone.
func TestPasskeySignIn(t *testing.T) {
	w := newWorld(t)
	pv, id := w.phone.personal(), logs.NewID()
	k, pub := sitePasskey("shop.example", "alice")
	w.phone.put(pv, id, passkeyItem("Shop", k))
	x := w.desk()
	x.pair()
	p := NewPasskeys(x.app)
	r := signIn("shop.example", "preferred")
	o, err := p.Find(r)
	must(t, err)
	c := o.Choices[0]
	calls, rev := w.net.calls, x.detail(c.ItemID).Versions
	x.app.s.recent = nil
	raw, err := p.SignIn(t.Context(), r, c.ItemID, c.CredentialID, "")
	must(t, err)
	if verifiedIn(t, raw, pub, nil) {
		t.Fatal("UV without a check")
	}
	if !slices.Equal(x.app.s.recent, []key{{vault: pv, item: id}}) {
		t.Fatal("not among the recent items")
	}
	hash := sha256.Sum256([]byte("client data of the browser"))
	hashed := r
	hashed.ClientDataHash = hash[:]
	raw, err = p.SignIn(t.Context(), hashed, c.ItemID, c.CredentialID, "")
	must(t, err)
	verifiedIn(t, raw, pub, hash[:])
	if w.net.calls != calls || x.detail(c.ItemID).Versions != rev {
		t.Fatal("a sign-in asked the server or wrote")
	}
	_, err = p.SignIn(t.Context(), r, c.ItemID, "AAAA", "")
	wantCode(t, err, CodeNotFound)
	x.locksWith(keystore.KindEnclave)
	loads := x.store.loads
	for _, id := range []string{"", "~"} {
		_, err = p.SignIn(t.Context(), r, id, c.CredentialID, "")
		wantCode(t, err, CodeNotFound)
	}
	if x.store.loads != loads {
		t.Fatal("asked the user for a passkey that is not there")
	}

	edited := passkeyItem("Shop neu", k)
	w.phone.put(pv, id, edited)
	_, err = x.b.SyncNow()
	must(t, err)
	_, err = p.SignIn(t.Context(), r, c.ItemID, c.CredentialID, "")
	must(t, err)

	x.app.Lock()
	w.net.signInErr = client.ErrUnavailable
	must(t, x.b.Unlock())
	raw, err = p.SignIn(t.Context(), r, c.ItemID, c.CredentialID, "")
	must(t, err)
	verifiedIn(t, raw, pub, nil)
	x.app.Lock()
	w.net.signInErr = nil
	must(t, x.b.Unlock())

	// Another device replaces the passkey while the user is asked.
	other, _ := sitePasskey("shop.example", "alice")
	x.app.cfg.Store = askingStore{storeOfKind{x.store, keystore.KindEnclave}, func() {
		w.phone.put(pv, id, passkeyItem("Shop", other))
		_, err := x.b.SyncNow()
		must(t, err)
	}}
	_, err = p.SignIn(t.Context(), r, c.ItemID, c.CredentialID, "")
	wantCode(t, err, CodeNotFound)

	broken := *other
	broken.PrivateKey = []byte("no key")
	w.phone.put(pv, id, passkeyItem("Shop", &broken))
	_, err = x.b.SyncNow()
	must(t, err)
	x.app.cfg.Store = storeOfKind{x.store, keystore.KindEnclave}
	_, err = p.SignIn(t.Context(), r, c.ItemID, credentialID(other), "")
	wantCode(t, err, CodeInvalid)
}

// askingStore runs during while it asks the user.
type askingStore struct {
	storeOfKind
	during func()
}

func (s askingStore) Load(ctx context.Context, id string) (crypto.Secret, error) {
	s.during()
	return s.storeOfKind.Load(ctx, id)
}

// TestRule_PA_5_Verification: UV follows what really verified the user for this request, never a setting and never the unlock:
// the Secret Service does not count, a verifying key store or a security key does, and a request that requires it gets no answer
// without one.
func TestRule_PA_5_Verification(t *testing.T) {
	w := newWorld(t)
	k, pub := sitePasskey("shop.example", "alice")
	w.phone.put(w.phone.personal(), logs.NewID(), passkeyItem("Shop", k))
	x := w.desk()
	x.pair()
	p := NewPasskeys(x.app)
	id := itemID(x.app.s.passkeys("shop.example", allowed(nil))[0].key)
	check := func(verification, by string, unverifiable bool, pin string, want Code, uv bool) {
		t.Helper()
		r := signIn("shop.example", verification)
		o, err := p.Find(r)
		must(t, err)
		if o.Verify != by || o.Unverifiable != unverifiable {
			t.Fatalf("%s: %+v", verification, o.PasskeySite)
		}
		if c := begun(t, x, registration(verification)).Offer; c.Verify != by || c.Unverifiable != unverifiable {
			t.Fatalf("%s: creation %+v", verification, c.PasskeySite)
		}
		raw, err := p.SignIn(t.Context(), r, id, credentialID(k), pin)
		if want != "" {
			wantCode(t, err, want)
			return
		}
		must(t, err)
		if verifiedIn(t, raw, pub, nil) != uv {
			t.Fatalf("%s by %q: UV is not %v", verification, by, uv)
		}
	}
	// The Secret Service alone: it is not even asked.
	loads := x.store.loads
	check("discouraged", "", false, "", "", false)
	check("preferred", "", false, "", "", false)
	check("required", "", true, "", CodeInvalid, false)
	if x.store.loads != loads {
		t.Fatal("asked a store that cannot verify")
	}
	// With a security key beside it, the same way for both.
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey("1234"))
	loads = x.store.loads
	check("preferred", "security-key", false, "1234", "", true)
	check("required", "security-key", false, "1234", "", true)
	check("required", "security-key", false, "", CodePINRequired, false)
	check("preferred", "security-key", false, "4321", CodePINInvalid, false)
	check("discouraged", "", false, "", "", false)
	if x.store.loads != loads {
		t.Fatal("asked the Secret Service")
	}
	// A key store that verifies goes before the key.
	for _, kind := range []string{keystore.KindTPM2, keystore.KindEnclave, keystore.KindAndroid} {
		if !keystore.Verifies(kind) {
			t.Errorf("%s does not verify", kind)
		}
	}
	x.locksWith(keystore.KindEnclave)
	check("preferred", keystore.KindEnclave, false, "", "", true)
	check("required", keystore.KindEnclave, false, "", "", true)
	check("discouraged", "", false, "", "", false)
	x.store.cancel = true
	check("preferred", keystore.KindEnclave, false, "", CodeCancelled, false)
	x.store.cancel = false
	// Its copy is gone: the key answers, which verifies too.
	secrets := x.store.secrets
	x.store.secrets = map[string]crypto.Secret{}
	check("required", keystore.KindEnclave, false, "1234", "", true)
	x.store.secrets = secrets
	// The phone always asks.
	x.locksWith(keystore.KindAndroid)
	check("discouraged", keystore.KindAndroid, false, "", "", true)
	check("preferred", keystore.KindAndroid, false, "", "", true)

	for _, kind := range []string{keystore.KindFile, keystore.KindSecretService, "", keyStoreKeys} {
		if keystore.Verifies(kind) {
			t.Errorf("%q verifies", kind)
		}
	}
	verified, err := x.app.present(t.Context(), "", false)
	must(t, err)
	if !verified {
		t.Fatal("the key store verified the user")
	}
	x.locksWith(keystore.KindSecretService)
	verified, err = x.app.present(t.Context(), "", false)
	must(t, err)
	if verified {
		t.Fatal("the Secret Service verified the user")
	}
	// A device that only the key opens.
	must(t, x.b.RemoveKeyStoreCopy("1234"))
	check("required", "security-key", false, "1234", "", true)
}

// TestRule_PA_11_SharedVaults: the logins of the page without a passkey come as places, and the vaults the user can write in; those
// with other members are marked (PA-11). The login with the same user name is suggested, but never in a shared vault. An item that holds another passkey of the same
// account is named.
func TestRule_PA_11_SharedVaults(t *testing.T) {
	f := newFamily(t)
	pv := f.phone.personal()
	login := func(title, name string) *items.Plain {
		p := fillLogin(title, []string{shopOrigin + "/login"}, pass("x"))
		if name != "" {
			p.Fields = append(p.Fields, user(name))
		}
		return p
	}
	f.phone.put(pv, logs.NewID(), login("Shop", "Alice@example.org"))
	f.phone.put(pv, logs.NewID(), login("Ohne Name", ""))
	f.phone.put(pv, logs.NewID(), fillLogin("Mail", []string{"https://mail.example.org"}, user("alice@example.org")))
	f.bob.put(f.shared, logs.NewID(), login("Aaa", "alice@example.org")) // the name of the page, but not for the user alone
	f.bob.put(f.teamVlt, logs.NewID(), login("Nur lesen", "bob"))
	old, _ := sitePasskey("shop.example", "alice")
	old.UserHandle = []byte("user-1")
	stranger, _ := sitePasskey("shop.example", "carol")
	f.phone.put(pv, logs.NewID(), passkeyItem("Alt", old))
	f.phone.put(pv, logs.NewID(), passkeyItem("Carol", stranger))
	x := f.desk()
	x.pair()
	c := begun(t, x, registration("preferred"))
	got := ""
	for _, i := range c.Offer.Items {
		got += fmt.Sprintf("%s|%s|%s|%v|%v\n", i.Title, i.Username, i.Vault, i.Shared, i.Suggested)
	}
	if want := "Ohne Name||Persönlich|false|false\nShop|Alice@example.org|Persönlich|false|true\nAaa|alice@example.org|Familie|true|false\n"; got != want {
		t.Fatalf("items\n%swant\n%s", got, want)
	}
	for range 20 { // the index has no order of its own
		if again := begun(t, x, registration("preferred")).Offer.Items; !slices.Equal(again, c.Offer.Items) {
			t.Fatalf("another order %+v", again)
		}
	}
	got = ""
	for _, v := range c.Offer.Vaults {
		got += fmt.Sprintf("%s|%v|%v\n", v.Vault, v.Shared, v.ID != "")
	}
	if !strings.HasPrefix(got, "Persönlich|false|true\n") || !strings.Contains(got, "Familie|true|true\n") || len(c.Offer.Vaults) != 3 {
		t.Fatalf("vaults\n%s", got)
	}
	if o := c.Offer; o.Existing == nil || o.Existing.Title != "Alt" || o.Excluded || o.Account != "alice@example.org" || o.RPID != "shop.example" ||
		o.Host != "www.shop.example" {
		t.Fatalf("offer %+v", o)
	}
	// Read-only places are refused, and so is what the offer did not name, before the user is asked.
	x.locksWith(keystore.KindEnclave)
	loads := x.store.loads
	var mail string
	for _, e := range x.app.s.sorted() {
		if e.plain.Title == "Mail" {
			mail = itemID(e.key)
		}
	}
	for target, want := range map[string]Code{f.teamVlt.String(): CodeWriteLost, logs.NewID().String(): CodeNotFound, mail: CodeNotFound,
		"x": CodeNotFound, itemID(x.app.s.passkeys("shop.example", allowed(nil))[0].key): CodeNotFound} {
		_, err := c.Save(t.Context(), target, "")
		wantCode(t, err, want)
	}
	if len(x.held()) != 2 || x.store.loads != loads {
		t.Fatalf("saved %v, asked %d times", x.held(), x.store.loads-loads)
	}
	// Without a name from the page nothing is suggested.
	r := registration("preferred")
	r.Options = bytes.ReplaceAll(r.Options, []byte("alice@example.org"), nil)
	for _, i := range begun(t, x, r).Offer.Items {
		if i.Suggested {
			t.Fatalf("suggested %+v", i)
		}
	}
}

// saved returns the answer's credential and checks that the item of r holds it.
func (x *desk) saved(r SavedPasskey) *entry {
	x.w.t.Helper()
	e, err := x.app.s.item(r.ItemID)
	must(x.w.t, err)
	var a pageAnswer
	must(x.w.t, json.Unmarshal([]byte(r.Response), &a))
	if e.plain.Passkey == nil || credentialID(e.plain.Passkey) != a.ID {
		x.w.t.Fatalf("the item holds %v, the answer has %s", e.plain.Passkey, a.ID)
	}
	return e
}

// TestPasskeyCreation: a passkey goes into a login, which keeps everything else, or into a new item; the page can use it at
// once, and the app keeps no key of its own.
func TestPasskeyCreation(t *testing.T) {
	w := newWorld(t)
	pv, id := w.phone.personal(), logs.NewID()
	shop := fillLogin("Shop", []string{shopOrigin}, user("alice@example.org"), pass("geheim"))
	shop.Notes = "Notiz"
	w.phone.put(pv, id, shop)
	x := w.desk()
	x.pair()
	x.locksWith(keystore.KindEnclave)
	p := NewPasskeys(x.app)

	c := begun(t, x, registration("required"))
	shop.Notes = "Neue Notiz" // another device changes something else meanwhile
	w.phone.put(pv, id, shop)
	r, err := c.Save(t.Context(), c.Offer.Items[0].ID, "")
	must(t, err)
	if !verifiedIn(t, r.Response, nil, nil) {
		t.Fatal("UV is missing")
	}
	e := x.saved(r)
	if firstField(e.plain, items.KindPassword) != "geheim" || e.plain.Notes != "Neue Notiz" {
		t.Fatalf("the login lost something: %+v", e.plain)
	}
	if got := e.plain.Passkey; got.RPID != "shop.example" || string(got.UserHandle) != "user-1" ||
		got.UserName != "alice@example.org" || got.DeviceBound || got.Counter != 0 {
		t.Fatalf("passkey %+v", got)
	}
	if slices.Max(c.passkey.PrivateKey) != 0 || x.app.creation != nil {
		t.Fatal("the key is not wiped")
	}
	_, err = c.Save(t.Context(), c.Offer.Items[0].ID, "")
	wantCode(t, err, CodeCancelled)

	var a pageAnswer
	must(t, json.Unmarshal([]byte(r.Response), &a))
	pub, err := x509.ParsePKIXPublicKey(unb64(t, a.Response.PublicKey))
	must(t, err)
	raw, err := p.SignIn(t.Context(), signIn("shop.example", "required", a.ID), r.ItemID, a.ID, "")
	must(t, err)
	verifiedIn(t, raw, pub.(*ecdsa.PublicKey), nil)

	first := a.ID
	// The login has a passkey now: the next one of the account gets an item of its own, and the old one stays (PA-9).
	c = begun(t, x, registration("discouraged"))
	if len(c.Offer.Items) != 0 || c.Offer.Existing.Title != "Shop" {
		t.Fatalf("offer %+v", c.Offer)
	}
	hash := sha256.Sum256([]byte("client data"))
	c.client, err = PasskeyRequest{ClientDataHash: hash[:]}.clientData(nil, c.site)
	must(t, err)
	r, err = c.Save(t.Context(), pv.String(), "")
	must(t, err)
	if e = x.saved(r); e.plain.Title != "shop.example" || e.plain.URLs[0] != shopOrigin || e.plain.Type != items.TypeLogin ||
		firstField(e.plain, items.KindUsername) != "alice@example.org" {
		t.Fatalf("new item %+v", e.plain)
	}
	if verifiedIn(t, r.Response, nil, nil) || len(x.held()) != 2 || credentialID(e.plain.Passkey) == first {
		t.Fatalf("UV without a check, or held %v", x.held())
	}
	nameless := registration("discouraged")
	nameless.Options = bytes.ReplaceAll(nameless.Options, []byte("alice@example.org"), nil)
	r, err = begun(t, x, nameless).Save(t.Context(), pv.String(), "")
	must(t, err)
	if e = x.saved(r); len(e.plain.Fields) != 0 {
		t.Fatalf("fields %+v", e.plain.Fields)
	}
}

// TestPasskeyReportAndHistory: the security report stops offering passkeys for a login that has one, and the history of the item
// says that it came, without values.
func TestPasskeyReportAndHistory(t *testing.T) {
	w := newWorld(t)
	w.phone.put(w.phone.personal(), logs.NewID(), fillLogin("Forge", []string{"https://github.com"}, user("alice")))
	x := w.desk()
	x.pair()
	capable := func() int {
		t.Helper()
		r, err := x.b.GetSecurityReport()
		must(t, err)
		return r.PasskeyCapable
	}
	if n := capable(); n != 1 {
		t.Fatalf("%d logins could have a passkey", n)
	}
	r := registration("preferred")
	r.Options, r.Origin = bytes.ReplaceAll(r.Options, []byte("shop.example"), []byte("github.com")), "https://github.com"
	c := begun(t, x, r)
	saved, err := c.Save(t.Context(), c.Offer.Items[0].ID, "")
	must(t, err)
	if n := capable(); n != 0 {
		t.Fatalf("still %d logins could have a passkey", n)
	}
	diff, err := x.b.GetDiff(saved.ItemID, 0, 1)
	must(t, err)
	if len(diff) != 1 || diff[0].Path != "passkey" || diff[0].Kind != items.Added || !diff[0].Secret || diff[0].New != nil {
		t.Fatalf("history %+v", diff)
	}
}

// TestRule_PA_10_Excluded: a credential that the page already knows is told to the user, and nothing can be saved; the page
// learns it from the caller after that. Nothing else of a request that the app cannot serve is told.
func TestRule_PA_10_Excluded(t *testing.T) {
	w := newWorld(t)
	k, _ := sitePasskey("shop.example", "alice")
	w.phone.put(w.phone.personal(), logs.NewID(), passkeyItem("Shop", k))
	x := w.desk()
	x.pair()
	c := begun(t, x, registration("preferred", []byte("other"), k.CredentialID))
	if !c.Offer.Excluded || c.Offer.Existing.CredentialID != credentialID(k) {
		t.Fatalf("not excluded: %+v", c.Offer)
	}
	_, err := c.Save(t.Context(), w.phone.personal().String(), "")
	wantCode(t, err, CodeInvalid)
	if o := begun(t, x, registration("preferred", []byte("other"))).Offer; o.Excluded || o.Existing != nil {
		t.Fatalf("excluded by an unknown credential: %+v", o)
	}
	// Without the server nothing can be saved: the page gets another authenticator, but an excluded one is still told.
	x.app.Lock()
	w.net.signInErr = client.ErrUnavailable
	must(t, x.b.Unlock())
	if c, err := NewPasskeys(x.app).Begin(registration("preferred")); c != nil || err != nil {
		t.Fatalf("taken offline: %+v %v", c, err)
	}
	if !begun(t, x, registration("preferred", k.CredentialID)).Offer.Excluded {
		t.Fatal("not excluded offline")
	}
}

// TestRule_PA_9_Order: nothing goes to the page before the server has the passkey. An attempt that failed is repeated with the
// same credential and without asking the user again; one that arrived after all is found, not written twice; and what the server
// took but did not give back counts as saved.
func TestRule_PA_9_Order(t *testing.T) {
	w := newWorld(t)
	pv := w.phone.personal()
	x := w.desk()
	x.pair()
	x.locksWith(keystore.KindEnclave)
	save := func(c *PasskeyCreation, want Code) SavedPasskey {
		t.Helper()
		r, err := c.Save(t.Context(), pv.String(), "")
		if want == "" {
			must(t, err)
			return r
		}
		wantCode(t, err, want)
		if r != (SavedPasskey{}) {
			t.Fatalf("an answer with an error: %+v", r)
		}
		return r
	}

	// Refused: nothing is saved, and the next attempt asks nobody.
	c := begun(t, x, registration("required"))
	w.net.down = client.ErrUnavailable
	save(c, CodeUnavailable)
	id, loads := credentialID(c.passkey), x.store.loads
	w.net.down = nil
	r := save(c, "")
	if x.saved(r); x.held()["shop.example"] != id || x.store.loads != loads || !verifiedIn(t, r.Response, nil, nil) {
		t.Fatalf("held %v, want %s; the store was asked %d times", x.held(), id, x.store.loads-loads)
	}

	// Arrived, but the answer was lost: the next attempt looks first, finds it and does not write it twice.
	c = begun(t, x, registration("required"))
	w.net.onPutHead = func() {
		w.net.onPutHead, w.net.down, w.net.headLost = nil, client.ErrUnavailable, client.ErrUnavailable
	}
	save(c, CodeUnavailable)
	w.net.down, w.net.headLost = nil, nil
	heads := 0
	w.net.onPutHead = func() { heads++ }
	w.net.noLogs = []logs.ID{pv}
	if _, err := c.Save(t.Context(), pv.String(), ""); err == nil { // it cannot look: no second attempt
		t.Fatal("went on without a look")
	}
	w.net.noLogs = nil
	r = save(c, "")
	w.net.onPutHead = nil
	if x.saved(r); heads != 0 || len(x.app.s.passkeys("shop.example", allowed(nil))) != 2 {
		t.Fatalf("%d more heads, %d passkeys", heads, len(x.app.s.passkeys("shop.example", allowed(nil))))
	}

	// The same with a login as the target, and a sync by itself in between: the login has a passkey now, its own.
	id2 := logs.NewID()
	w.phone.put(pv, id2, fillLogin("Shop", []string{shopOrigin}, user("alice@example.org")))
	_, err := x.b.SyncNow()
	must(t, err)
	c = begun(t, x, registration("required"))
	target := c.Offer.Items[0].ID
	w.net.onPutHead = func() {
		w.net.onPutHead, w.net.down, w.net.headLost = nil, client.ErrUnavailable, client.ErrUnavailable
	}
	_, err = c.Save(t.Context(), target, "")
	wantCode(t, err, CodeUnavailable)
	w.net.down, w.net.headLost = nil, nil
	_, err = x.b.SyncNow()
	must(t, err)
	r, err = c.Save(t.Context(), target, "")
	must(t, err)
	if x.saved(r); r.ItemID != target {
		t.Fatalf("in %s, want %s", r.ItemID, target)
	}

	// Taken, but not read back: saved.
	c = begun(t, x, registration("required"))
	after := w.net.unread(pv)
	r = save(c, "")
	after()
	_, err = x.b.SyncNow()
	must(t, err)
	x.saved(r)
	if n := len(x.app.s.passkeys("shop.example", allowed(nil))); n != 4 {
		t.Fatalf("%d passkeys", n)
	}
	// The page is gone: the item stays, without the passkey.
	must(t, x.b.RemovePasskey(r.ItemID))
	if x.detail(r.ItemID).Passkey != nil {
		t.Fatal("still there")
	}
}

// TestPasskeyTargetChanged: what another device did to the chosen login between the question and the click; the passkey is
// never put over another one (PA-9), and another place may still take it.
func TestPasskeyTargetChanged(t *testing.T) {
	other, _ := sitePasskey("shop.example", "carol")
	shop := func(change func(*items.Plain)) *items.Plain {
		p := fillLogin("Shop", []string{shopOrigin}, user("alice@example.org"), pass("geheim"))
		change(p)
		return p
	}
	for name, change := range map[string]func(*items.Plain){
		"trashed":         func(p *items.Plain) { p.Trashed = 1 },
		"another passkey": func(p *items.Plain) { p.Passkey = other },
		"from the future": func(p *items.Plain) { *p = items.Plain{Type: "holo-id"} },
		"no login":        func(p *items.Plain) { p.Type, p.Fields, p.URLs = items.TypeNote, nil, nil },
	} {
		w := newWorld(t)
		pv, id := w.phone.personal(), logs.NewID()
		w.phone.put(pv, id, shop(func(*items.Plain) {}))
		x := w.desk()
		x.pair()
		c := begun(t, x, registration("preferred"))
		target := c.Offer.Items[0].ID
		// The app has not seen it yet: the write meets it.
		w.net.onPutHead = func() { w.net.onPutHead = nil; w.phone.put(pv, id, shop(change)) }
		_, err := c.Save(t.Context(), target, "")
		wantCode(t, err, CodeNotFound)
		// Now it has.
		_, err = c.Save(t.Context(), target, "")
		wantCode(t, err, CodeNotFound)
		r, err := c.Save(t.Context(), pv.String(), "")
		must(t, err)
		x.saved(r)
		if name == "another passkey" && x.held()["Shop"] != credentialID(other) {
			t.Fatal("replaced a passkey")
		}
	}
}

// TestPasskeyUnreadable: nothing is written over a revision that does not read, neither with a new passkey nor without the old
// one.
func TestPasskeyUnreadable(t *testing.T) {
	_, x := paired(t)
	known, _ := sitePasskey("shop.example", "alice")
	for name, build := range map[string]devicelayer.Build{"add": begun(t, x, registration("preferred")).build,
		"remove": withoutPasskey(known)} {
		p, err := build(nil, &items.Revision{})
		if wantCode(t, err, CodeInvalid); p != nil {
			t.Fatalf("%s: %+v", name, p)
		}
	}
}

// TestPasskeyVaultLost: a vault that takes nothing any more is left for another one, without a look at it first.
func TestPasskeyVaultLost(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	c := begun(t, x, registration("preferred"))
	f.lowered("read")
	_, err := c.Save(t.Context(), f.shared.String(), "")
	wantCode(t, err, CodeWriteLost)
	if c.tried != nil {
		t.Fatal("looks for the passkey in a vault that did not take it")
	}
	r, err := c.Save(t.Context(), x.personalID(), "")
	must(t, err)
	x.saved(r)
}

// TestPasskeyCreationEnds: the lock, another creation and Close end a creation and wipe its key; the check of the user ends with
// it (PA-5).
func TestPasskeyCreationEnds(t *testing.T) {
	w, x := paired(t)
	x.locksWith(keystore.KindEnclave)
	pv := x.personalID()
	tried := func() *PasskeyCreation {
		c := begun(t, x, registration("required"))
		w.net.down = client.ErrUnavailable
		_, err := c.Save(t.Context(), pv, "")
		wantCode(t, err, CodeUnavailable)
		w.net.down = nil
		if slices.Max(c.passkey.PrivateKey) == 0 {
			t.Fatal("no key to end")
		}
		return c
	}
	ended := func(c *PasskeyCreation) {
		t.Helper()
		loads := x.store.loads
		if slices.Max(c.passkey.PrivateKey) != 0 {
			t.Fatal("the key is not wiped")
		}
		_, err := c.Save(t.Context(), pv, "")
		wantCode(t, err, CodeCancelled)
		if x.store.loads != loads {
			t.Fatal("asked the user for a question that has ended")
		}
	}
	c := tried()
	x.app.Lock()
	_, err := c.Save(t.Context(), pv, "")
	wantCode(t, err, CodeLocked)
	must(t, x.b.Unlock())
	ended(c)

	c = tried()
	c.Close()
	ended(c)

	c = tried()
	next := begun(t, x, registration("required"))
	if c.ended {
		t.Fatal("a question alone ended the other one")
	}
	r, err := next.Save(t.Context(), pv, "")
	must(t, err)
	x.saved(r)
	ended(c)

	// Closed before anything was made, and another one's Close.
	c, next = begun(t, x, registration("required")), tried()
	c.Close()
	asked := x.store.loads
	_, err = c.Save(t.Context(), pv, "")
	wantCode(t, err, CodeCancelled)
	if next.ended || x.store.loads != asked {
		t.Fatal("closed another creation, or asked the user")
	}
	// Closed, or locked and opened again, while the user is asked.
	store := x.app.cfg.Store
	for _, during := range []func(*PasskeyCreation){(*PasskeyCreation).Close, func(*PasskeyCreation) {
		x.app.cfg.Store = store
		x.app.Lock()
		must(t, x.b.Unlock())
	}} {
		c = begun(t, x, registration("required"))
		x.app.cfg.Store = askingStore{storeOfKind{x.store, keystore.KindEnclave}, func() { during(c) }}
		_, err = c.Save(t.Context(), pv, "")
		if err == nil || c.passkey != nil {
			t.Fatalf("went on: %v", err)
		}
		x.app.cfg.Store = store
	}
	// The chosen login changes while the user is asked: nothing was made, and the lock ends the question all the same.
	id := logs.NewID()
	w.phone.put(w.phone.personal(), id, fillLogin("Shop", []string{shopOrigin}, user("alice")))
	_, err = x.b.SyncNow()
	must(t, err)
	c = begun(t, x, registration("required"))
	x.app.cfg.Store = askingStore{storeOfKind{x.store, keystore.KindEnclave}, func() {
		other, _ := sitePasskey("shop.example", "carol")
		w.phone.put(w.phone.personal(), id, passkeyItem("Shop", other))
		_, err := x.b.SyncNow()
		must(t, err)
	}}
	_, err = c.Save(t.Context(), c.Offer.Items[0].ID, "")
	wantCode(t, err, CodeNotFound)
	x.app.cfg.Store = store
	x.app.Lock()
	if must(t, x.b.Unlock()); !c.ended {
		t.Fatal("the lock did not end it")
	}
	// Cancelled: the question stays, and the user is asked again.
	c = begun(t, x, registration("required"))
	x.store.cancel = true
	_, err = c.Save(t.Context(), pv, "")
	wantCode(t, err, CodeCancelled)
	x.store.cancel = false
	loads := x.store.loads
	r, err = c.Save(t.Context(), pv, "")
	must(t, err)
	if x.saved(r); x.store.loads != loads+1 {
		t.Fatal("the user was not asked")
	}
}

// TestRule_PA_3_KeyStaysInside: no offer, answer, item, history or error holds the private key, in any of the forms that JSON or
// a message would give it.
func TestRule_PA_3_KeyStaysInside(t *testing.T) {
	w := newWorld(t)
	k, _ := sitePasskey("shop.example", "alice")
	id := logs.NewID()
	w.phone.put(w.phone.personal(), id, passkeyItem("Shop", k))
	x := w.desk()
	x.pair()
	p := NewPasskeys(x.app)
	r := signIn("shop.example", "preferred")
	o, err := p.Find(r)
	must(t, err)
	c := o.Choices[0]
	signed, err := p.SignIn(t.Context(), r, c.ItemID, c.CredentialID, "")
	must(t, err)
	made := begun(t, x, registration("preferred"))
	w.net.down = client.ErrUnavailable
	_, failed := made.Save(t.Context(), x.personalID(), "")
	w.net.down = nil
	fresh := bytes.Clone(made.passkey.PrivateKey)
	saved, err := made.Save(t.Context(), x.personalID(), "")
	must(t, err)
	must(t, x.b.RemovePasskey(c.ItemID))
	diff, err := x.b.GetDiff(c.ItemID, 0, 1)
	must(t, err)
	_, hidden := x.b.RevealDiffValue(c.ItemID, 0, 1, diff[0].ID)
	wantCode(t, hidden, CodeInvalid)
	out, err := json.Marshal([]any{o, signed, made.Offer, saved, x.detail(saved.ItemID), diff, failed.Error()})
	must(t, err)
	for _, key := range [][]byte{k.PrivateKey, fresh} {
		pk, err := x509.ParsePKCS8PrivateKey(key)
		must(t, err)
		d, err := pk.(*ecdsa.PrivateKey).Bytes()
		must(t, err)
		for _, form := range []string{string(d), base64.RawURLEncoding.EncodeToString(d), base64.StdEncoding.EncodeToString(d),
			base64.RawURLEncoding.EncodeToString(key), base64.StdEncoding.EncodeToString(key), fmt.Sprintf("%x", d)} {
			if bytes.Contains(out, []byte(form)) {
				t.Fatal("a private key left the app")
			}
		}
	}
}

// TestPasskeyActivity: an answer that the user confirmed keeps the app open; a page that only asks does not.
func TestPasskeyActivity(t *testing.T) {
	w, x := paired(t)
	p := NewPasskeys(x.app)
	wait := func(want string) {
		t.Helper()
		w.clock.advance(DefaultIdleTimeout - time.Minute)
		if got := x.app.LockState(); got != want {
			t.Fatalf("%s, want %s", got, want)
		}
	}
	r := signIn("shop.example", "preferred")
	wait(Unlocked)
	saved, err := begun(t, x, registration("preferred")).Save(t.Context(), x.personalID(), "")
	must(t, err)
	wait(Unlocked)
	_, err = p.SignIn(t.Context(), r, saved.ItemID, x.held()["shop.example"], "")
	must(t, err)
	wait(Unlocked)
	o, err := p.Find(r)
	must(t, err)
	if len(o.Choices) != 1 || begun(t, x, registration("preferred")) == nil {
		t.Fatalf("offer %+v", o)
	}
	wait(Locked)
}

// TestRemovePasskey: the item keeps everything but the passkey, the history keeps the passkey, and a passkey that another device
// put there meanwhile is not removed unseen.
func TestRemovePasskey(t *testing.T) {
	w := newWorld(t)
	pv, id := w.phone.personal(), logs.NewID()
	k, _ := sitePasskey("shop.example", "alice")
	other, _ := sitePasskey("shop.example", "alice")
	w.phone.put(pv, id, passkeyItem("Shop", k))
	x := w.desk()
	x.pair()
	item := itemID(key{vault: pv, item: id})
	w.net.onPutHead = func() { w.net.onPutHead = nil; w.phone.put(pv, id, passkeyItem("Shop", other)) }
	wantCode(t, x.b.RemovePasskey(item), CodeNotFound)
	_, err := x.b.SyncNow()
	must(t, err)
	if x.held()["Shop"] != credentialID(other) {
		t.Fatal("removed a passkey that the user has not seen")
	}
	w.net.onPutHead = func() {
		w.net.onPutHead = nil
		p := passkeyItem("Shop", other)
		p.Passkey = nil
		w.phone.put(pv, id, p)
	}
	wantCode(t, x.b.RemovePasskey(item), CodeNotFound)
	w.phone.put(pv, id, passkeyItem("Shop", k))
	_, err = x.b.SyncNow()
	must(t, err)
	must(t, x.b.RemovePasskey(item))
	d := x.detail(item)
	if d.Passkey != nil || d.Title != "Shop" || len(d.Fields) != 1 || len(d.URLs) != 1 {
		t.Fatalf("after %+v", d)
	}
	w.phone.put(pv, id, passkeyItem("Shop", k)) // the app has not seen it
	wantCode(t, x.b.RemovePasskey(item), CodeNotFound)
	wantCode(t, x.b.RemovePasskey("x"), CodeNotFound)
	diff, err := x.b.GetDiff(item, d.Versions-2, d.Versions-1)
	must(t, err)
	if len(diff) != 1 || diff[0].Path != "passkey" || diff[0].Kind != items.Removed || diff[0].Old != nil {
		t.Fatalf("history %+v", diff)
	}
}
