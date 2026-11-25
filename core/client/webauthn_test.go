package client_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

const (
	beginLogin    = "/symbolon.v1.AuthService/BeginWebAuthnLogin"
	finishLogin   = "/symbolon.v1.AuthService/FinishWebAuthnLogin"
	beginRegister = "/symbolon.v1.AuthService/BeginWebAuthnRegistration"
	finishRegistr = "/symbolon.v1.AuthService/FinishWebAuthnRegistration"
)

func requestOptions(challenge []byte) []byte {
	b, _ := json.Marshal(map[string]any{"publicKey": map[string]any{
		"challenge": base64.RawURLEncoding.EncodeToString(challenge), "rpId": "symbolon.tools"}})
	return b
}

// webauthnServer answers the login RPCs as server/ does (SV-3): the challenge binds the session key named at begin;
// finish opens a session for that key. change rewrites the begin response (a lying server).
func webauthnServer(t *testing.T, f *fake, acct logs.ID, refs []*symbolonv1.WebAuthnCredentialRef,
	change func(*symbolonv1.BeginWebAuthnLoginResponse)) {
	t.Helper()
	var key []byte
	f.hook(beginLogin, func(r connect.AnyRequest) (connect.AnyResponse, error) {
		req := r.Any().(*symbolonv1.BeginWebAuthnLoginRequest)
		key = req.GetSessionKey()
		nonce := random(32)
		ch := crypto.Hash(crypto.Label("webauthn-login"), nonce, key)
		res := &symbolonv1.BeginWebAuthnLoginResponse{ChallengeId: random(16), OptionsJson: requestOptions(ch[:]),
			Credentials: refs, Nonce: nonce}
		if change != nil {
			change(res)
		}
		return connect.NewResponse(res), nil
	})
	f.hook(finishLogin, func(r connect.AnyRequest) (connect.AnyResponse, error) {
		if !bytes.Equal(r.Any().(*symbolonv1.FinishWebAuthnLoginRequest).GetAssertionJson(), []byte("assertion")) {
			return nil, connect.NewError(connect.CodeUnauthenticated, nil)
		}
		f.mu.Lock()
		token, err := f.newSession(acct, logs.ID{}, key)
		f.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&symbolonv1.FinishWebAuthnLoginResponse{SessionToken: token,
			CredentialId: []byte("cred")}), nil
	})
}

// TestWebAuthnLogin (SV-3, SK-7): the challenge must bind the client's session key; the session of a verified
// assertion is bound to that key and makes authenticated calls.
func TestWebAuthnLogin(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	auth := logs.NewID()
	webauthnServer(t, f, a.id, []*symbolonv1.WebAuthnCredentialRef{{CredentialId: []byte("cred"),
		AuthorityId: auth[:]}, {CredentialId: []byte("login-only")}}, nil)
	l, err := c.BeginWebAuthnLogin(ctx, a.id)
	ok(t, err)
	if l.Account() != a.id || len(l.Credentials) != 2 || *l.Credentials[0].Authority != auth ||
		l.Credentials[1].Authority != nil || !strings.Contains(string(l.Options), "symbolon.tools") {
		t.Fatalf("login %+v", l)
	}
	if _, _, err := l.Finish(ctx, []byte("forged")); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("forged assertion: %v", err)
	}
	s, used, err := l.Finish(ctx, []byte("assertion"))
	ok(t, err)
	if !bytes.Equal(used, []byte("cred")) || s.Account() != a.id {
		t.Fatal("session")
	}
	got, err := s.GetLog(ctx, accountLog(a.id), 0)
	ok(t, err)
	if len(got) != 1 {
		t.Fatalf("log of %d entries", len(got))
	}
	ok(t, s.SignOut(ctx))
}

// TestWebAuthnLoginLies: a challenge that does not bind the session key (a relay, SK-9), malformed options and
// credential references are refused before any assertion is made.
func TestWebAuthnLoginLies(t *testing.T) {
	f := newFake(t)
	c := f.client()
	acct := logs.NewID()
	many := make([]*symbolonv1.WebAuthnCredentialRef, 65)
	for i := range many {
		many[i] = &symbolonv1.WebAuthnCredentialRef{CredentialId: []byte{1}}
	}
	for _, tc := range []struct {
		name   string
		change func(*symbolonv1.BeginWebAuthnLoginResponse)
		want   error
	}{
		{"challenge of another session key", func(r *symbolonv1.BeginWebAuthnLoginResponse) {
			ch := crypto.Hash(crypto.Label("webauthn-login"), r.Nonce, random(32))
			r.OptionsJson = requestOptions(ch[:])
		}, client.ErrChallenge},
		{"no nonce", func(r *symbolonv1.BeginWebAuthnLoginResponse) { r.Nonce = nil }, client.ErrChallenge},
		{"options not json", func(r *symbolonv1.BeginWebAuthnLoginResponse) { r.OptionsJson = []byte("{") },
			client.ErrProtocol},
		{"options too large", func(r *symbolonv1.BeginWebAuthnLoginResponse) {
			r.OptionsJson = append(r.OptionsJson, bytes.Repeat([]byte(" "), 64<<10)...)
		}, client.ErrProtocol},
		{"challenge not base64url", func(r *symbolonv1.BeginWebAuthnLoginResponse) {
			r.OptionsJson = []byte(`{"publicKey":{"challenge":"*"}}`)
		}, client.ErrProtocol},
		{"too many credentials", func(r *symbolonv1.BeginWebAuthnLoginResponse) { r.Credentials = many },
			client.ErrProtocol},
		{"empty credential id", func(r *symbolonv1.BeginWebAuthnLoginResponse) {
			r.Credentials = []*symbolonv1.WebAuthnCredentialRef{{}}
		}, client.ErrProtocol},
		{"credential id too long", func(r *symbolonv1.BeginWebAuthnLoginResponse) {
			r.Credentials = []*symbolonv1.WebAuthnCredentialRef{{CredentialId: make([]byte, 1024)}}
		}, client.ErrProtocol},
		{"authority id of 15 bytes", func(r *symbolonv1.BeginWebAuthnLoginResponse) {
			r.Credentials = []*symbolonv1.WebAuthnCredentialRef{{CredentialId: []byte{1}, AuthorityId: make([]byte, 15)}}
		}, client.ErrProtocol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			webauthnServer(t, f, acct, nil, tc.change)
			_, err := c.BeginWebAuthnLogin(ctx, acct)
			is(t, tc.name, err, tc.want)
		})
	}
	// A padded challenge is accepted.
	webauthnServer(t, f, acct, nil, func(r *symbolonv1.BeginWebAuthnLoginResponse) {
		var o map[string]map[string]string
		_ = json.Unmarshal(r.OptionsJson, &o)
		o["publicKey"]["challenge"] += "="
		r.OptionsJson, _ = json.Marshal(o)
	})
	_, err := c.BeginWebAuthnLogin(ctx, acct)
	ok(t, err)
	// Refusals of the server and a malformed session token.
	f.hook(beginLogin, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeNotFound, nil)
	})
	_, err = c.BeginWebAuthnLogin(ctx, acct)
	is(t, "no credentials", err, sync.ErrNotFound)
	webauthnServer(t, f, acct, nil, nil)
	l, err := c.BeginWebAuthnLogin(ctx, acct)
	ok(t, err)
	f.hook(finishLogin, func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.FinishWebAuthnLoginResponse{SessionToken: "AA"}), nil
	})
	_, _, err = l.Finish(ctx, []byte("assertion"))
	is(t, "short token", err, client.ErrProtocol)
}

// TestWebAuthnRegistration (SK-4): the ceremony carries the chosen authority id and returns the stored credential.
func TestWebAuthnRegistration(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	auth := logs.NewID()
	f.hook(beginRegister, func(r connect.AnyRequest) (connect.AnyResponse, error) {
		if !bytes.Equal(r.Any().(*symbolonv1.BeginWebAuthnRegistrationRequest).GetAuthorityId(), auth[:]) {
			return nil, connect.NewError(connect.CodeInvalidArgument, nil)
		}
		return connect.NewResponse(&symbolonv1.BeginWebAuthnRegistrationResponse{ChallengeId: []byte("ceremony"),
			OptionsJson: []byte(`{"publicKey":{}}`)}), nil
	})
	f.hook(finishRegistr, func(r connect.AnyRequest) (connect.AnyResponse, error) {
		req := r.Any().(*symbolonv1.FinishWebAuthnRegistrationRequest)
		if string(req.GetChallengeId()) != "ceremony" || string(req.GetAttestationJson()) != "attestation" {
			return nil, connect.NewError(connect.CodeInvalidArgument, nil)
		}
		return connect.NewResponse(&symbolonv1.FinishWebAuthnRegistrationResponse{CredentialId: []byte("cred")}), nil
	})
	id, opts, err := a.s.BeginWebAuthnRegistration(ctx, auth)
	ok(t, err)
	if string(id) != "ceremony" || string(opts) != `{"publicKey":{}}` {
		t.Fatal("begin")
	}
	cred, err := a.s.FinishWebAuthnRegistration(ctx, id, []byte("attestation"))
	ok(t, err)
	if string(cred) != "cred" {
		t.Fatal("finish")
	}
	_, _, err = a.s.BeginWebAuthnRegistration(ctx, logs.NewID())
	is(t, "other authority", err, sync.ErrInvalid)
	_, err = a.s.FinishWebAuthnRegistration(ctx, id, []byte("other"))
	is(t, "other attestation", err, sync.ErrInvalid)
}
