package ctap_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

const ownRPID = "passkey.example.org"

func ownRP(t *testing.T) ctap.RP {
	t.Helper()
	rp, err := ctap.NewRP(ownRPID)
	if err != nil {
		t.Fatal(err)
	}
	return rp
}

// TestNewRP: only valid RP IDs make a relying party (RI-1); its origin is https://<RP ID> (SK-1).
func TestNewRP(t *testing.T) {
	rp := ownRP(t)
	if rp.ID() != ownRPID || rp.Origin() != "https://"+ownRPID {
		t.Fatalf("%q %q", rp.ID(), rp.Origin())
	}
	if ctap.DefaultRP.ID() != rpid.Default || ctap.DefaultRP.Origin() != "https://symbolon.space" {
		t.Fatal("default RP")
	}
	for _, bad := range []string{"", "localhost", "https://example.org", "Example.org"} {
		if _, err := ctap.NewRP(bad); !errors.Is(err, rpid.ErrInvalid) {
			t.Errorf("NewRP(%q) = %v", bad, err)
		}
	}
}

// TestOwnRPCeremonies: with a per-deployment RP ID the key is asked for that RP ID, the client data carries its
// origin, and a credential of one RP ID is not found under another (the authenticator scopes credentials, SK-3).
func TestOwnRPCeremonies(t *testing.T) {
	ctx := context.Background()
	rp := ownRP(t)
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	auths := open(t, key)
	b := bytes.Replace(creationJSON(seq(1)), []byte(`"symbolon.space"`), []byte(`"`+ownRPID+`"`), 1)
	o, err := ctap.ParseCreationOptions(b, rp)
	if err != nil {
		t.Fatal(err)
	}
	salt := crypto.PRFSalt([]byte("own"))
	r, as, err := ctap.Enroll(ctx, auths[0], rp, o, [][]byte{salt[:]}, &prompt{pins: []string{"1234"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range key.Calls() {
		if c.RPID != "" && c.RPID != ownRPID {
			t.Fatalf("the key was asked for %q", c.RPID)
		}
	}
	if !strings.Contains(clientDataOf(t, r.Response), `"origin":"https://`+ownRPID+`"`) {
		t.Fatal("client data origin")
	}
	salts := map[string][]byte{string(r.CredentialID): salt[:]}
	a, err := ctap.SignIn(ctx, auths, rp, seq(7), salts, &prompt{pins: []string{"1234"}})
	if err != nil || !bytes.Equal(a.PRF, as.PRF) {
		t.Fatalf("sign-in: %v", err)
	}
	if _, err := ctap.SignIn(ctx, auths, ctap.DefaultRP, seq(7), salts, &prompt{}); !errors.Is(err,
		ctap.ErrNoCredential) {
		t.Fatalf("credential found under another RP ID: %v", err)
	}
	// A response for another RP ID than the session's is refused (SK-3).
	s := ctap.NewSession(auths[0], ctap.DefaultRP, &prompt{pins: []string{"1234"}})
	defer s.Close()
	if _, err := s.Assert(ctx, seq(7), r.CredentialID, nil); err == nil {
		t.Fatal("assertion of another RP ID accepted")
	}
}

// TestOwnRPOptions: options of a server configured for another RP ID are refused before the key is touched (SK-1);
// the error names both RP IDs when the server's is a valid one.
func TestOwnRPOptions(t *testing.T) {
	rp := ownRP(t)
	_, err := ctap.ParseCreationOptions(creationJSON(seq(1)), rp)
	if !errors.Is(err, ctap.ErrRPID) || !strings.Contains(err.Error(), "symbolon.space") ||
		!strings.Contains(err.Error(), ownRPID) {
		t.Fatalf("creation: %v", err)
	}
	req := func(id string) []byte {
		b, _ := json.Marshal(map[string]any{"publicKey": map[string]any{"challenge": b64(seq(1)), "rpId": id,
			"allowCredentials": []map[string]string{{"type": "public-key", "id": b64([]byte("c"))}}}})
		return b
	}
	if _, err := ctap.ParseRequestOptions(req(ownRPID), rp); err != nil {
		t.Fatal(err)
	}
	_, err = ctap.ParseRequestOptions(req(rpid.Default), rp)
	if !errors.Is(err, ctap.ErrRPID) || !strings.Contains(err.Error(), ownRPID) {
		t.Fatalf("request: %v", err)
	}
	// A server value that is no RP ID is not echoed.
	if _, err = ctap.ParseRequestOptions(req("EVIL\n.org"), rp); err != ctap.ErrRPID {
		t.Fatalf("invalid server RP ID: %v", err)
	}
}

func clientDataOf(t *testing.T, response []byte) string {
	t.Helper()
	var j struct {
		Response struct {
			ClientData string `json:"clientDataJSON"`
		} `json:"response"`
	}
	if err := json.Unmarshal(response, &j); err != nil {
		t.Fatal(err)
	}
	return string(unb64(t, j.Response.ClientData))
}
