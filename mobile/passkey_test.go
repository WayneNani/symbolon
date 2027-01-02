package mobile

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

const (
	shopOrigin   = "https://www.shop.example"
	shopCreation = `{"rp":{"id":"shop.example","name":"Shop"},"user":{"id":"AQI","name":"alice","displayName":"Alice"},` +
		`"challenge":"AAAA","pubKeyCredParams":[{"type":"public-key","alg":-7}]}`
	shopRequest = `{"rpId":"shop.example","challenge":"AAAA","userVerification":"discouraged"}`
)

// shopHash is the hash of client data that only the browser knows.
var shopHash = bytes.Repeat([]byte{7}, sha256.Size)

// pageAnswer is what a page reads of both responses.
type pageAnswer struct {
	ID       string `json:"id"`
	Response struct {
		AuthData  string `json:"authenticatorData"`
		Signature string `json:"signature"`
		PublicKey string `json:"publicKey"`
	} `json:"response"`
}

// answered decodes a response; the user must have been verified for it (29 PA-5).
func answered(t *testing.T, doc string, err error) (a pageAnswer, authData []byte) {
	t.Helper()
	a, err = read[pageAnswer](doc, err)
	must(t, err)
	authData = raw(t, a.Response.AuthData)
	if rp := sha256.Sum256([]byte("shop.example")); !bytes.Equal(authData[:32], rp[:]) || authData[32]&5 != 5 {
		t.Fatalf("authenticator data %x", authData)
	}
	return a, authData
}

func raw(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	must(t, err)
	return b
}

// creation is the offer of a question, and the vault it suggests.
func (p *phone) creation(options string) (c *PasskeyCreation, o vaultapp.PasskeyCreationOffer) {
	p.w.t.Helper()
	c, err := p.app.BeginPasskey(options, shopOrigin, shopHash)
	must(p.w.t, err)
	o, err = read[vaultapp.PasskeyCreationOffer](c.Offer())
	must(p.w.t, err)
	return c, o
}

// TestPasskeys: a browser has a passkey made and signs in with it. The answer covers the hash of the browser, and every one asks for
// the user, whatever the page wishes.
func TestPasskeys(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	if doc, err := p.app.FindPasskeys(shopRequest, shopOrigin, shopHash); doc != "null" || err != nil {
		t.Fatalf("nothing stored: %s %v", doc, err)
	}
	c, o := p.creation(shopCreation)
	if o.RPID != "shop.example" || o.Host != "www.shop.example" || o.Account != "alice" || o.Excluded || len(o.Vaults) != 1 {
		t.Fatalf("offer %+v", o)
	}
	loads := p.keys.loads
	p.keys.loadErr = errors.New(KeyStoreCancelled)
	doc, err := c.Save(o.Vaults[0].ID)
	if wantCode(t, err, vaultapp.CodeCancelled); doc != "" {
		t.Fatal("an answer without the user")
	}
	p.keys.loadErr = nil
	made, _ := answered(t, must1(t)(c.Save(o.Vaults[0].ID)), nil)
	if p.keys.loads != loads+2 {
		t.Fatalf("asked %d times", p.keys.loads-loads)
	}
	pub, err := x509.ParsePKIXPublicKey(raw(t, made.Response.PublicKey))
	must(t, err)

	offer, err := read[vaultapp.PasskeyOffer](p.app.FindPasskeys(shopRequest, shopOrigin, shopHash))
	must(t, err)
	if len(offer.Choices) != 1 || offer.Choices[0].CredentialID != made.ID || offer.Choices[0].Account != "alice" {
		t.Fatalf("choices %+v", offer)
	}
	pick := offer.Choices[0]
	signIn := func() (string, error) {
		return p.app.SignInWithPasskey(shopRequest, shopOrigin, shopHash, pick.ItemID, pick.CredentialID)
	}
	got, authData := answered(t, must1(t)(signIn()), nil)
	signed := sha256.Sum256(append(authData, shopHash...))
	if got.ID != made.ID || !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), signed[:], raw(t, got.Response.Signature)) {
		t.Fatal("the signature does not cover the hash of the browser")
	}
	p.keys.loadErr = errors.New(KeyStoreCancelled)
	_, err = signIn()
	wantCode(t, err, vaultapp.CodeCancelled)
	p.keys.loadErr = nil

	// The page knows it already, or the user gives up.
	known := shopCreation[:len(shopCreation)-1] + `,"excludeCredentials":[{"type":"public-key","id":"` + made.ID + `"}]}`
	if _, o := p.creation(known); !o.Excluded || o.Existing.CredentialID != made.ID {
		t.Fatalf("excluded %+v", o)
	}
	c, o = p.creation(shopCreation)
	c.Close()
	_, err = c.Save(o.Vaults[0].ID)
	wantCode(t, err, vaultapp.CodeCancelled)
}

// must1 is must for a call with a result.
func must1(t *testing.T) func(string, error) string {
	return func(s string, err error) string {
		t.Helper()
		must(t, err)
		return s
	}
}

// TestRule_PA_8_Hash: without the hash of a browser there is nothing, and a hash of another size is none. The origin has to be an
// https one; whether the RP ID belongs to it is up to the browser, which knows the related origins of a site.
func TestRule_PA_8_Hash(t *testing.T) {
	p := newWorld(t).phone()
	p.pair()
	c, o := p.creation(shopCreation)
	made, _ := answered(t, must1(t)(c.Save(o.Vaults[0].ID)), nil)
	find := func(origin string, hash []byte) (*vaultapp.PasskeyOffer, error) {
		return read[*vaultapp.PasskeyOffer](p.app.FindPasskeys(shopRequest, origin, hash))
	}
	offer, err := find("https://shop.test", shopHash)
	must(t, err)
	item, loads := offer.Choices[0].ItemID, p.keys.loads
	for _, hash := range [][]byte{nil, {}} {
		_, err := find(shopOrigin, hash)
		wantCode(t, err, vaultapp.CodeInvalid)
		c, err := p.app.BeginPasskey(shopCreation, shopOrigin, hash)
		if wantCode(t, err, vaultapp.CodeInvalid); c != nil {
			t.Fatal("a question without a hash")
		}
		_, err = p.app.SignInWithPasskey(shopRequest, shopOrigin, hash, item, made.ID)
		wantCode(t, err, vaultapp.CodeInvalid)
	}
	for _, origin := range []string{"", "http://www.shop.example", "android:apk-key-hash:AAAA", "www.shop.example"} {
		if o, err := find(origin, shopHash); o != nil || err != nil {
			t.Fatalf("%s: %+v %v", origin, o, err)
		}
		if c, err := p.app.BeginPasskey(shopCreation, origin, shopHash); c != nil || err != nil {
			t.Fatalf("%s: %v %v", origin, c, err)
		}
		_, err = p.app.SignInWithPasskey(shopRequest, origin, shopHash, item, made.ID)
		wantCode(t, err, vaultapp.CodeInvalid)
	}
	_, err = p.app.SignInWithPasskey(shopRequest, shopOrigin, shopHash[1:], item, made.ID)
	wantCode(t, err, vaultapp.CodeInvalid)
	if p.keys.loads != loads {
		t.Fatal("asked the user for a request that is refused")
	}
}

// TestPasskeysLocked: a locked app says that it may have an answer, but not for a request that is none of its business; the unlock
// does not count as the check of the user (PA-5).
func TestPasskeysLocked(t *testing.T) {
	p := newWorld(t).phone()
	p.pair()
	c, o := p.creation(shopCreation)
	made, _ := answered(t, must1(t)(c.Save(o.Vaults[0].ID)), nil)
	p.app.Lock()
	_, err := p.app.FindPasskeys(shopRequest, shopOrigin, shopHash)
	wantCode(t, err, vaultapp.CodeLocked)
	_, err = p.app.BeginPasskey(shopCreation, shopOrigin, shopHash)
	wantCode(t, err, vaultapp.CodeLocked)
	elsewhere := func(options string) string { return options[:len(options)-1] + `,"hints":["security-key"]}` }
	if doc, err := p.app.FindPasskeys(elsewhere(shopRequest), shopOrigin, shopHash); doc != "null" || err != nil {
		t.Fatalf("a security key: %s %v", doc, err)
	}
	if c, err := p.app.BeginPasskey(elsewhere(shopCreation), shopOrigin, shopHash); c != nil || err != nil {
		t.Fatalf("a security key: %v %v", c, err)
	}
	loads := p.keys.loads
	must(t, p.app.Unlock())
	offer, err := read[vaultapp.PasskeyOffer](p.app.FindPasskeys(shopRequest, shopOrigin, shopHash))
	must(t, err)
	answered(t, must1(t)(p.app.SignInWithPasskey(shopRequest, shopOrigin, shopHash, offer.Choices[0].ItemID, made.ID)), nil)
	if p.keys.loads != loads+2 {
		t.Fatalf("asked %d times", p.keys.loads-loads)
	}
	// The account of the app itself is none of its business either (PA-1).
	own, _ := json.Marshal(map[string]any{"rpId": rpid.Default, "challenge": "AAAA"})
	if doc, err := p.app.FindPasskeys(string(own), "https://"+rpid.Default, shopHash); doc != "null" || err != nil {
		t.Fatalf("own account: %s %v", doc, err)
	}
}
