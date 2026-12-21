package auth

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

func challengeKey(id uint64) ChallengeKey {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return ChallengeKey{ID: id, Key: k}
}

// TestChallengeRoundTrip (spec/05 SV-2a): a sealed token opens with its kind and key within its lifetime and
// returns what was sealed.
func TestChallengeRoundTrip(t *testing.T) {
	key, old := challengeKey(7), challengeKey(6)
	now := time.Unix(1_800_000_000, 500)
	session := bytes.Repeat([]byte{9}, 32)
	for _, c := range []Challenge{
		{Kind: KindAuthority, Account: [16]byte{1}, Subject: [16]byte{2}, Issued: now},
		{Kind: KindMachine, Account: [16]byte{3}, Subject: [16]byte{4}, Issued: now},
		{Kind: KindWebAuthnLogin, Account: [16]byte{5}, SessionKey: session, Issued: now},
	} {
		token, sealed, err := SealChallenge(key, c)
		if err != nil || len(sealed.Tag) != crypto.MACSize || !sealed.Issued.Equal(time.Unix(now.Unix(), 0)) {
			t.Fatalf("%s: seal %+v %v", c.Kind, sealed, err)
		}
		if !sealed.Expires().Equal(sealed.Issued.Add(ChallengeTTL)) {
			t.Errorf("%s: expires %v", c.Kind, sealed.Expires())
		}
		got, err := OpenChallenge([]ChallengeKey{old, key}, c.Kind, token, now.Add(ChallengeTTL-time.Second))
		if err != nil || got.Account != c.Account || got.Subject != c.Subject || !bytes.Equal(got.SessionKey, c.SessionKey) ||
			!bytes.Equal(got.Tag, sealed.Tag) || !got.Issued.Equal(sealed.Issued) || got.Kind != c.Kind {
			t.Fatalf("%s: open %+v %v", c.Kind, got, err)
		}
		again, _, _ := SealChallenge(key, c)
		if bytes.Equal(again, token) {
			t.Errorf("%s: two tokens are equal (no nonce)", c.Kind)
		}
	}
}

// TestChallengeRefusals: every malformed, forged, foreign, early or late token is ErrChallenge.
func TestChallengeRefusals(t *testing.T) {
	key := challengeKey(7)
	now := time.Unix(1_800_000_000, 0)
	token, _, err := SealChallenge(key, Challenge{Kind: KindAuthority, Account: [16]byte{1}, Subject: [16]byte{2}, Issued: now})
	if err != nil {
		t.Fatal(err)
	}
	login, _, err := SealChallenge(key, Challenge{Kind: KindWebAuthnLogin, Account: [16]byte{1}, SessionKey: make([]byte, 32), Issued: now})
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 1
		return c
	}
	sameID := challengeKey(7)
	cases := map[string]struct {
		keys  []ChallengeKey
		kind  string
		token []byte
		now   time.Time
	}{
		"empty":                        {[]ChallengeKey{key}, KindAuthority, nil, now},
		"short":                        {[]ChallengeKey{key}, KindAuthority, token[:len(token)-1], now},
		"long":                         {[]ChallengeKey{key}, KindAuthority, append(bytes.Clone(token), 0), now},
		"other version":                {[]ChallengeKey{key}, KindAuthority, flip(token, 0), now},
		"other key id":                 {[]ChallengeKey{key}, KindAuthority, flip(token, 8), now},
		"changed time":                 {[]ChallengeKey{key}, KindAuthority, flip(token, 16), now},
		"changed account":              {[]ChallengeKey{key}, KindAuthority, flip(token, 34), now},
		"changed tag":                  {[]ChallengeKey{key}, KindAuthority, flip(token, len(token)-1), now},
		"unknown key":                  {[]ChallengeKey{challengeKey(8)}, KindAuthority, token, now},
		"no keys":                      {nil, KindAuthority, token, now},
		"same id, other key":           {[]ChallengeKey{sameID}, KindAuthority, token, now},
		"other kind":                   {[]ChallengeKey{key}, KindMachine, token, now},
		"login as authority":           {[]ChallengeKey{key}, KindAuthority, login, now},
		"authority as login":           {[]ChallengeKey{key}, KindWebAuthnLogin, token, now},
		"unknown kind":                 {[]ChallengeKey{key}, "registration", token, now},
		"expired":                      {[]ChallengeKey{key}, KindAuthority, token, now.Add(ChallengeTTL)},
		"issued too far in the future": {[]ChallengeKey{key}, KindAuthority, token, now.Add(-challengeSkew - time.Second)},
	}
	for name, c := range cases {
		if _, err := OpenChallenge(c.keys, c.kind, c.token, c.now); !errors.Is(err, ErrChallenge) {
			t.Errorf("%s: %v, want ErrChallenge", name, err)
		}
	}
	if _, err := OpenChallenge([]ChallengeKey{key}, KindAuthority, token, now.Add(-challengeSkew)); err != nil {
		t.Errorf("issued within the skew: %v", err)
	}
	for name, c := range map[string]Challenge{
		"authority with a session key": {Kind: KindAuthority, SessionKey: make([]byte, 32)},
		"login without a session key":  {Kind: KindWebAuthnLogin},
		"login with a short key":       {Kind: KindWebAuthnLogin, SessionKey: make([]byte, 31)},
		"unknown kind":                 {Kind: "registration"},
	} {
		if _, _, err := SealChallenge(key, c); !errors.Is(err, ErrChallenge) {
			t.Errorf("seal %s: %v", name, err)
		}
	}
	if _, _, err := SealChallenge(ChallengeKey{ID: 1, Key: make([]byte, 16)}, Challenge{Kind: KindMachine}); err == nil {
		t.Error("seal with a short key")
	}
}
