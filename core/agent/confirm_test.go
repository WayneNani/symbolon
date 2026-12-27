package agent

import (
	"regexp"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestConfirmCodeVectors(t *testing.T) { // AG-27; computed independently (Python hashlib)
	var counting logs.Hash
	var ones logs.Hash
	for i := range counting {
		counting[i] = byte(i)
		ones[i] = 0xff
	}
	for _, c := range []struct {
		h    logs.Hash
		want string
	}{
		{logs.Hash{}, "TJ6D-7KB2"}, // H(...)[0:5] = d48cd3cd62
		{counting, "5HZC-K6P4"},    // 2c7ec99ac4
		{ones, "ZS1Z-1952"},        // fe43f0a4a2
	} {
		if got := ConfirmCode(c.h); got != c.want {
			t.Errorf("ConfirmCode(%x) = %q, want %q", c.h[:4], got, c.want)
		}
	}
}

var confirmForm = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)

func TestConfirmCodeForm(t *testing.T) { // AG-27: 8 Crockford symbols in two groups, every bit of the hash's prefix
	seen := map[string]bool{}
	for i := range 64 {
		var h logs.Hash
		h[i/8] = 0x80 >> (i % 8) // one bit of the first 8 bytes: bits 0…39 are in the code, the rest only hashed
		c := ConfirmCode(h)
		if !confirmForm.MatchString(c) {
			t.Fatalf("bit %d: %q", i, c)
		}
		seen[c] = true
	}
	if len(seen) != 64 {
		t.Fatalf("%d distinct codes of 64 hashes", len(seen))
	}
}

func TestRequestConfirmCode(t *testing.T) { // AG-27: the code of the request's request_hash, any change changes it
	w := newWorld(t)
	r := w.request(t)
	if r.ConfirmCode() != ConfirmCode(r.Hash()) {
		t.Fatal("request code differs from the code of its hash")
	}
	env := r.Seal(w.agent, w.identity())
	got, err := w.open(r, env)
	if err != nil {
		t.Fatal(err)
	}
	if got.ConfirmCode() != r.ConfirmCode() {
		t.Fatal("the device's code differs from the agent's")
	}
	for name, change := range map[string]func(*Request){
		"request": func(x *Request) { x.Request[0] ^= 1 },
		"handle":  func(x *Request) { x.Handle = "pypi" },
		"host":    func(x *Request) { x.Hosts = []string{"upload.example.org"} },
		"mode":    func(x *Request) { x.Mode = ModePlain },
		"window":  func(x *Request) { x.Window++ },
		"purpose": func(x *Request) { x.Purpose = "routine check" },
		"created": func(x *Request) { x.Created++ },
	} {
		x := *r
		change(&x)
		if x.ConfirmCode() == r.ConfirmCode() {
			t.Errorf("%s: same code", name)
		}
	}
}

func TestFoundFingerprint(t *testing.T) { // AG-10: the fingerprint compared at registration
	w := newWorld(t)
	f := Found{Record: w.record}
	if got := f.Fingerprint(); got != crypto.Fingerprint(w.agent.Kid()) {
		t.Fatalf("fingerprint %q", got)
	}
}
