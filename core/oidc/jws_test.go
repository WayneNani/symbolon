package oidc

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// lowerRule is a name rule like the broker's: lower-case names, any names inside "free".
func lowerRule(k string) (bool, NameRule) {
	if k != strings.ToLower(k) {
		return false, nil
	}
	if k == "free" {
		return true, nil
	}
	return true, lowerRule
}

func TestCheckJSONRule(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		{`{"a":{"b":[{"c":1}]}}`, true},
		{`{"A":1}`, false},
		{`{"a":{"B":1}}`, false},
		{`{"a":[{"B":1}]}`, false},
		{`[{"B":1}]`, false},
		{`{"free":{"X":{"Y":1}},"b":2}`, true},
		{`{"free":1,"B":2}`, false},
		{`"x"`, true},
	} {
		if err := CheckJSON([]byte(c.in), lowerRule); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.in, err)
		}
		if err := CheckJSON([]byte(c.in), nil); err != nil {
			t.Errorf("%s without a rule: %v", c.in, err)
		}
	}
	if err := CheckJSON([]byte(`{"A":1}`), lowerRule); !errors.Is(err, ErrJSON) {
		t.Fatal(err)
	}
}

func TestRefusal(t *testing.T) {
	err := refuse("shape")
	if err.Error() != string(ErrToken)+": shape" {
		t.Fatal(err)
	}
	if !errors.Is(err, ErrToken) || errors.Is(err, ErrKeySet) {
		t.Fatal("kind")
	}
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != "shape" || r.Kind != ErrToken {
		t.Fatal(r)
	}
	for _, e := range []error{badSet("x"), badDoc("x"), badResponse("x")} {
		if !errors.As(e, &r) || r.Reason != "x" {
			t.Errorf("%v is not a refusal", e)
		}
	}
}

func TestKeySetKey(t *testing.T) {
	s := testSet(t)
	if k, ok := s.Key("r1"); !ok || k.Alg() != "RS256" {
		t.Fatal("r1")
	}
	if k, ok := s.Key("r9"); ok || k != nil {
		t.Fatal("r9")
	}
}

func TestParseJWS(t *testing.T) {
	ok := token(t, claims())
	j, err := ParseJWS(ok)
	if err != nil {
		t.Fatal(err)
	}
	if j.Alg != "RS256" || j.Kid != "r1" || string(j.Payload) != string(mustJSON(claims())) {
		t.Fatal(j.Alg, j.Kid)
	}
	if string(j.SigningInput()) != ok[:strings.LastIndexByte(ok, '.')] {
		t.Fatal("signing input")
	}
	k, _ := testSet(t).Key("r1")
	if err := j.Verify(k); err != nil {
		t.Fatal(err)
	}
	e, _ := testSet(t).Key("e1")
	if err := j.Verify(e); !errors.Is(err, ErrToken) || err.Error() != string(ErrToken)+": signature" {
		t.Fatal("another key:", err)
	}

	// The header bound: a header of exactly MaxHeader bytes passes, one byte more is refused.
	hdr := func(n int) string {
		h := `{"alg":"RS256","kid":"r1","x5t":"`
		h += strings.Repeat("x", n-len(h)-2) + `"}`
		return b64([]byte(h))
	}
	sig := strings.Split(ok, ".")[2]
	payload := strings.Split(ok, ".")[1]
	refusedWith := func(raw, reason string) {
		t.Helper()
		_, err := ParseJWS(raw)
		var r *Refusal
		if !errors.As(err, &r) || r.Kind != ErrToken || r.Reason != reason {
			t.Errorf("want %q: %v", reason, err)
		}
	}
	if _, err := ParseJWS(hdr(MaxHeader) + "." + payload + "." + sig); err != nil {
		t.Fatal("header of MaxHeader bytes:", err)
	}
	refusedWith(hdr(MaxHeader+1)+"."+payload+"."+sig, "segment too large")
	// The alphabet is checked before the size: an oversized segment with a newline is an encoding error.
	refusedWith(hdr(MaxHeader + 1)[:4]+"\n"+hdr(MaxHeader + 1)[4:]+"."+payload+"."+sig, "encoding")
	// The signature bound (not verified here).
	if _, err := ParseJWS(ok[:strings.LastIndexByte(ok, '.')+1] + b64(make([]byte, MaxSignature))); err != nil {
		t.Fatal("signature of MaxSignature bytes:", err)
	}
	refusedWith(ok[:strings.LastIndexByte(ok, '.')+1]+b64(make([]byte, MaxSignature+1)), "segment too large")
	// Non-zero trailing bits: in the alphabet, but not a strict encoding.
	refusedWith(replaceSegment(ok, 2, "AB"), "encoding")
	refusedWith(replaceSegment(ok, 1, ""), "encoding")
	// kid: 1 to 256 bytes.
	long := strings.Repeat("k", maxKid)
	if j, err := ParseJWS(sign(t, map[string]any{"alg": "RS256", "kid": long}, mustJSON(claims()))); err != nil ||
		j.Kid != long {
		t.Fatal("kid of 256 bytes:", err)
	}
	refusedWith(sign(t, map[string]any{"alg": "RS256", "kid": long + "k"}, mustJSON(claims())), "kid")
	refusedWith(sign(t, map[string]any{"alg": "RS256", "kid": ""}, mustJSON(claims())), "kid")
	refusedWith(sign(t, map[string]any{"alg": 1, "kid": "r1"}, mustJSON(claims())), "algorithm")
	refusedWith(replaceSegment(ok, 0, b64([]byte(`{"alg":"RS256","kid":"r1"`))), "header")
}

func TestAudience(t *testing.T) {
	for _, c := range []struct {
		raw, want string
		ok        bool
	}{
		{`"a"`, "a", true},
		{`["a"]`, "a", true},
		{`"b"`, "a", false},
		{`["b"]`, "a", false},
		{`["a","a"]`, "a", false},
		{`[]`, "a", false},
		{`[1]`, "a", false},
		{`1`, "a", false},
		{``, "a", false},
		{`""`, "", false},
		{`[""]`, "", false},
		{`""`, "a", false},
	} {
		if Audience(json.RawMessage(c.raw), c.want) != c.ok {
			t.Errorf("%s for %q", c.raw, c.want)
		}
	}
}

func TestTimes(t *testing.T) {
	m, _ := JSONObject([]byte(`{"iat":100,"exp":200,"nbf":160}`))
	iat, exp, err := Times(m, 100)
	if err != nil || iat != 100 || exp != 200 {
		t.Fatal(iat, exp, err)
	}
	if _, _, err := Times(m, 99); !errors.Is(err, ErrToken) || err.Error() != string(ErrToken)+": not yet valid" {
		t.Fatal(err)
	}
}
