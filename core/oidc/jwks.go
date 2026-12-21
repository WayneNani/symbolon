package oidc

import (
	"encoding/base64"
	"encoding/json"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits of documents and key sets.
const (
	// MaxDocument bounds a discovery document, a token response and a JWK set (IP-5, IP-7, IP-13).
	MaxDocument = 64 << 10
	// maxKeys bounds the keys of a set; maxKid the length of a key id.
	maxKeys = 32
	maxKid  = 256
)

// badSet wraps ErrKeySet with a fixed reason.
func badSet(reason string) error { return &Refusal{Kind: ErrKeySet, Reason: reason} }

// algorithms are the only JWS algorithms (IP-10, core/crypto jose.go).
var algorithms = []string{crypto.JWSAlgRS256, crypto.JWSAlgES256}

// KeySet is a validated JWK set: the usable keys by kid.
type KeySet struct {
	keys map[string]*crypto.JWKKey
}

// Len returns the number of usable keys.
func (s *KeySet) Len() int { return len(s.keys) }

// Key returns the key with kid; ok is false for a kid outside the set.
func (s *KeySet) Key(kid string) (*crypto.JWKKey, bool) {
	k, ok := s.keys[kid]
	return k, ok
}

// ParseKeySet parses a JWK set (RFC 7517 §5) with the rules of IP-10 and 22 BR-20, for core/oidc and
// internal/broker alike: a strict JSON object of at most 64 KiB with only "keys", at most 32 keys. Keys without kid, of other types or curves, for another use or with another alg are skipped; a malformed RSA
// or EC key (core/crypto bounds), an alg that contradicts the key type, a duplicate kid or a set without a usable key
// is a *Refusal of ErrKeySet with a fixed reason; so is an RSA or EC key with members of a private key (the issuer
// published its signing key).
func ParseKeySet(b []byte) (*KeySet, error) {
	if len(b) > MaxDocument {
		return nil, badSet("too large")
	}
	top, err := JSONObject(b)
	if err != nil {
		return nil, badSet("not a JSON object")
	}
	if len(top) != 1 {
		return nil, badSet("members other than keys")
	}
	var list []json.RawMessage
	if json.Unmarshal(top["keys"], &list) != nil {
		return nil, badSet("keys")
	}
	if len(list) > maxKeys {
		return nil, badSet("too many keys")
	}
	s := &KeySet{keys: map[string]*crypto.JWKKey{}}
	kids := map[string]bool{}
	for _, raw := range list {
		if err := s.add(raw, kids); err != nil {
			return nil, err
		}
	}
	if len(s.keys) == 0 {
		return nil, badSet("no usable key")
	}
	return s, nil
}

// add parses one key into the set; a key that is skipped returns nil.
func (s *KeySet) add(raw json.RawMessage, kids map[string]bool) error {
	m, err := JSONObject(raw)
	if err != nil {
		return badSet("key not an object")
	}
	kid, ok := JSONString(m["kid"])
	if !ok {
		return nil
	}
	if kids[kid] {
		return badSet("duplicate kid")
	}
	kids[kid] = true
	if !usable(kid, m) {
		return nil
	}
	k, err := parseJWK(m)
	if err != nil {
		return err
	}
	if k == nil {
		return nil
	}
	s.keys[kid] = k
	return nil
}

// usable reports whether a key has a kid of 1 to 256 bytes and is meant for signatures: use absent or "sig", alg
// absent or one of the allowed algorithms.
func usable(kid string, m map[string]json.RawMessage) bool {
	if kid == "" {
		return false
	}
	if len(kid) > maxKid {
		return false
	}
	if use, present := m["use"]; present {
		if u, _ := JSONString(use); u != "sig" {
			return false
		}
	}
	if a, present := m["alg"]; present {
		alg, _ := JSONString(a)
		return slices.Contains(algorithms, alg)
	}
	return true
}

// parseJWK builds the key of a usable JWK; nil, nil for a type or curve that is skipped.
func parseJWK(m map[string]json.RawMessage) (*crypto.JWKKey, error) {
	kty, _ := JSONString(m["kty"])
	var k *crypto.JWKKey
	var err error
	switch kty {
	case "RSA":
		k, err = rsaJWK(m)
	case "EC":
		if crv, _ := JSONString(m["crv"]); crv != "P-256" {
			return nil, nil
		}
		k, err = ecJWK(m)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if private(kty, m) {
		return nil, badSet("private key")
	}
	if a, present := m["alg"]; present {
		if alg, _ := JSONString(a); alg != k.Alg() {
			return nil, badSet("alg contradicts the key type")
		}
	}
	return k, nil
}

// privateMembers are the members of a private RSA or EC key (RFC 7518 §6.3.2, §6.2.2.1). A set that publishes one
// has given its signing key away: anyone can sign tokens with it (BR-20).
var privateMembers = map[string][]string{"RSA": {"d", "p", "q", "dp", "dq", "qi", "oth"}, "EC": {"d"}}

// private reports whether the JWK m of type kty has a member of a private key.
func private(kty string, m map[string]json.RawMessage) bool {
	return slices.ContainsFunc(privateMembers[kty], func(name string) bool {
		_, present := m[name]
		return present
	})
}

func rsaJWK(m map[string]json.RawMessage) (*crypto.JWKKey, error) {
	n, err := member(m, "n")
	if err != nil {
		return nil, err
	}
	e, err := member(m, "e")
	if err != nil {
		return nil, err
	}
	k, err := crypto.ParseJWKRSA(n, e)
	if err != nil {
		return nil, badSet("RSA key")
	}
	return k, nil
}

func ecJWK(m map[string]json.RawMessage) (*crypto.JWKKey, error) {
	x, err := member(m, "x")
	if err != nil {
		return nil, err
	}
	y, err := member(m, "y")
	if err != nil {
		return nil, err
	}
	k, err := crypto.ParseJWKP256(x, y)
	if err != nil {
		return nil, badSet("EC key")
	}
	return k, nil
}

// member decodes a base64url member of a JWK strictly.
func member(m map[string]json.RawMessage, name string) ([]byte, error) {
	s, _ := JSONString(m[name]) // absent or not a string: "", which is not in the alphabet
	b, err := decodeSegment(s)
	if err != nil {
		return nil, badSet("member " + name)
	}
	return b, nil
}

// decodeSegment decodes a non-empty unpadded base64url string strictly (only the alphabet, no padding, no
// non-zero trailing bits).
func decodeSegment(s string) ([]byte, error) {
	if !inAlphabet(s, b64url) {
		return nil, ErrJSON
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrJSON
	}
	return b, nil
}
