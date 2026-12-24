package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

const (
	testIssuer = "https://idp.example.org/realms/team"
	testClient = "symbolon"
)

// idpKey signs the ID tokens of the tests (ES256, kid "k1").
var idpKey = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// testJWKS is the key set of the test issuer.
func testJWKS() []byte {
	pub := must(idpKey.PublicKey.Bytes())
	return must(json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1",
		"x": b64u(pub[1:33]), "y": b64u(pub[33:])}}}))
}

func testIdPIssuers() api.IdPIssuers {
	return api.IdPIssuers{testIssuer: must(oidc.ParseKeySet(testJWKS()))}
}

// idToken returns an ES256 token over claims with the header kid.
func idToken(kid string, claims map[string]any) string {
	input := b64u(must(json.Marshal(map[string]any{"alg": "ES256", "kid": kid}))) + "." + b64u(must(json.Marshal(claims)))
	d := sha256.Sum256([]byte(input))
	r, s := must2(ecdsa.Sign(rand.Reader, idpKey, d[:]))
	return input + "." + b64u(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

// tokenFor returns a valid token for the client's session, with changes (nil deletes a claim).
func (c *client) tokenFor(sub string, change map[string]any) string {
	claims := map[string]any{"iss": testIssuer, "aud": testClient, "exp": c.e.now().Unix() + 300,
		"iat": c.e.now().Unix() - 5, "nonce": oidc.Nonce(c.session.Public().Bytes()), "sub": sub,
		"groups": []string{"team"}}
	for k, v := range change {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	return idToken("k1", claims)
}

func (c *client) present(org store.ID, token string) (*connect.Response[symbolonv1.PresentIdPAssertionResponse], error) {
	return c.idp.PresentIdPAssertion(context.Background(), req(&symbolonv1.PresentIdPAssertionRequest{OrgId: org[:],
		IdToken: token}))
}

var testOrgIdP = &symbolonv1.OrgIdP{Issuer: testIssuer, ClientId: testClient, MaxAge: 3600, Group: "team"}

// idpDetail returns the org of the IdPLoginRequired detail of a refused request.
func idpDetail(t *testing.T, err error) store.ID {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodePermissionDenied {
		t.Fatalf("not refused by the gate: %v", err)
	}
	for _, d := range ce.Details() {
		v, err := d.Value()
		if err != nil {
			continue
		}
		if m, ok := v.(*symbolonv1.IdPLoginRequired); ok {
			var id store.ID
			copy(id[:], m.GetOrgId())
			return id
		}
	}
	t.Fatalf("no IdPLoginRequired detail: %v", err)
	return store.ID{}
}

// TestIdPService covers IdPService and the gate (spec/24 IP-9…IP-15) through the handlers.
func TestIdPService(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner, reader, stranger := e.signUp("owner"), e.signUp("reader"), e.signUp("stranger")
	org := randID()
	must(owner.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: org[:]})))
	g, _ := appendEntry(0, nil)
	must(owner.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: g})))
	if _, err := e.db.Admin.Exec(ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')",
		org, reader.account); err != nil {
		t.Fatal(err)
	}
	vault := randID()
	must(owner.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: vault[:]})))
	vg, _ := appendEntry(0, nil)
	must(owner.vault.AppendVaultLogEntry(ctx, req(&symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: vg})))
	must(owner.share.SetVaultMember(ctx, req(&symbolonv1.SetVaultMemberRequest{VaultId: vault[:], LogSeq: new(uint64(0)), AccountId: reader.account[:], Role: "read"})))
	must(owner.idp.LinkVaultOrg(ctx, req(&symbolonv1.LinkVaultOrgRequest{VaultId: vault[:], OrgId: org[:]})))
	_, err := reader.idp.LinkVaultOrg(ctx, req(&symbolonv1.LinkVaultOrgRequest{VaultId: vault[:], OrgId: org[:]}))
	expect(t, "reader links", err, connect.CodePermissionDenied)
	other := randID()
	_, err = owner.idp.LinkVaultOrg(ctx, req(&symbolonv1.LinkVaultOrgRequest{VaultId: vault[:], OrgId: other[:]}))
	expect(t, "link to another org", err, connect.CodePermissionDenied)

	// Without a mirror: presenting is NotFound, the view empty.
	_, err = owner.present(org, owner.tokenFor("o", nil))
	expect(t, "present without mirror", err, connect.CodeNotFound)
	view := must(reader.idp.GetOrgIdP(ctx, req(&symbolonv1.GetOrgIdPRequest{OrgId: org[:]})))
	if view.Msg.GetIdp() != nil || view.Msg.GetValidUntil() != nil {
		t.Fatalf("view %v", view.Msg)
	}
	_, err = stranger.idp.GetOrgIdP(ctx, req(&symbolonv1.GetOrgIdPRequest{OrgId: org[:]}))
	expect(t, "stranger views", err, connect.CodePermissionDenied)

	// Setting the mirror: owners and admins, a valid value, a configured issuer.
	set := func(c *client, m *symbolonv1.OrgIdP) error {
		_, err := c.idp.SetOrgIdP(ctx, req(&symbolonv1.SetOrgIdPRequest{OrgId: org[:], Idp: m, PolicySeq: 3}))
		return err
	}
	expect(t, "reader sets", set(reader, testOrgIdP), connect.CodePermissionDenied)
	expect(t, "unconfigured issuer", set(owner, &symbolonv1.OrgIdP{Issuer: "https://other.example.org", ClientId: testClient, MaxAge: 3600}),
		connect.CodeFailedPrecondition)
	expect(t, "http issuer", set(owner, &symbolonv1.OrgIdP{Issuer: "http://idp.example.org", ClientId: testClient, MaxAge: 3600}),
		connect.CodeInvalidArgument)
	expect(t, "set", set(owner, testOrgIdP), 0)

	// The gate: explicit error with the org for org- and vault-scoped requests; exemptions pass.
	_, err = owner.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))
	if idpDetail(t, err) != org {
		t.Fatal("detail names another org")
	}
	_, err = owner.share.GetOrgLog(ctx, req(&symbolonv1.GetOrgLogRequest{OrgId: org[:]}))
	expect(t, "org-log read while gated", err, 0) // org-log reads are not gated
	_, err = reader.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))
	if idpDetail(t, err) != org {
		t.Fatal("detail names another org")
	}
	_, err = owner.idp.SetOrgIdP(ctx, req(&symbolonv1.SetOrgIdPRequest{OrgId: org[:], Idp: testOrgIdP}))
	idpDetail(t, err)
	must(owner.share.ListOrgs(ctx, req(&symbolonv1.ListOrgsRequest{})))
	_, err = stranger.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))
	expect(t, "stranger reads the vault log", err, connect.CodePermissionDenied) // no role, not the gate's detail

	// Presenting: refusals.
	refused := map[string]string{
		"nonce of another session": reader.tokenFor("o", nil),
		"other audience":           owner.tokenFor("o", map[string]any{"aud": "other"}),
		"missing group":            owner.tokenFor("o", map[string]any{"groups": nil}),
		"expired":                  owner.tokenFor("o", map[string]any{"exp": e.now().Unix() - 120, "iat": e.now().Unix() - 300}),
		"garbage":                  "a.b.c",
	}
	for name, tok := range refused {
		_, err := owner.present(org, tok)
		expect(t, name, err, connect.CodePermissionDenied)
	}
	_, err = owner.present(org, idToken("k9", map[string]any{"iss": testIssuer}))
	expect(t, "unknown kid", err, connect.CodeFailedPrecondition)
	_, err = stranger.present(org, stranger.tokenFor("s", nil))
	expect(t, "stranger presents", err, connect.CodePermissionDenied)
	webauthn := owner.withMethod("webauthn")
	_, err = webauthn.present(org, webauthn.tokenFor("o", nil))
	expect(t, "WebAuthn session presents", err, connect.CodePermissionDenied)

	// A valid login opens the org and its vault for this device's sessions.
	res, err := owner.present(org, owner.tokenFor("o", nil))
	if err != nil || res.Msg.GetValidUntil().AsTime().Before(time.Now().Add(59*time.Minute)) {
		t.Fatalf("present: %v %v", res, err)
	}
	must(owner.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]})))
	again := owner.withPrivileges(store.AllPrivileges...)
	must(again.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]})))
	_, err = reader.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))
	idpDetail(t, err)
	must(reader.present(org, reader.tokenFor("r", nil)))
	l := must(reader.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]})))
	if len(l.Msg.GetEntries()) != 1 {
		t.Fatal("logged-in reader does not read the vault")
	}
	_, err = reader.present(org, reader.tokenFor("other-user", nil))
	expect(t, "another subject", err, connect.CodePermissionDenied)

	// The view of an owner lists the members' logins.
	view = must(owner.idp.GetOrgIdP(ctx, req(&symbolonv1.GetOrgIdPRequest{OrgId: org[:]})))
	if view.Msg.GetIdp().GetIssuer() != testIssuer || view.Msg.GetPolicySeq() != 3 || view.Msg.GetValidUntil() == nil ||
		!view.Msg.GetSubjectBound() || len(view.Msg.GetMembers()) != 2 || len(view.Msg.GetLinkedVaultIds()) != 1 {
		t.Fatalf("owner view %v", view.Msg)
	}

	// Reset, a mirror whose issuer the operator removed, clear.
	must(owner.idp.ResetIdPSubject(ctx, req(&symbolonv1.ResetIdPSubjectRequest{OrgId: org[:], AccountId: reader.account[:]})))
	must(reader.present(org, reader.tokenFor("other-user", nil)))
	if _, err := e.db.Admin.Exec(ctx, "update app.org_idp set issuer = 'https://gone.example.org' where org_id = $1", org); err != nil {
		t.Fatal(err)
	}
	_, err = reader.present(org, reader.tokenFor("other-user", nil))
	expect(t, "issuer no longer configured", err, connect.CodeFailedPrecondition)
	must(owner.idp.ClearOrgIdP(ctx, req(&symbolonv1.ClearOrgIdPRequest{OrgId: org[:]})))
	_, err = owner.idp.ClearOrgIdP(ctx, req(&symbolonv1.ClearOrgIdPRequest{OrgId: org[:]}))
	expect(t, "clear again", err, connect.CodeNotFound)
	_, err = owner.idp.ResetIdPSubject(ctx, req(&symbolonv1.ResetIdPSubjectRequest{OrgId: org[:], AccountId: reader.account[:]}))
	expect(t, "reset without binding", err, connect.CodeNotFound)

	// Machines are not gated and cannot present.
	mid, mkeys := owner.registerMachine()
	m := must(owner.machineSignIn(mid, mkeys))
	_, err = m.present(org, "a.b.c")
	expect(t, "machine presents", err, connect.CodePermissionDenied)
}

// withMethod returns a client of the same account and session key whose new session has the given sign-in
// method and no authority (a WebAuthn session cannot present, IP-9).
func (c *client) withMethod(method string) *client {
	c.e.t.Helper()
	token, hash := auth.NewToken()
	if _, err := c.e.st.CreateSession(context.Background(), c.account, store.NewSession{TokenHash: hash, Method: method,
		SessionKey: c.session.Public().Bytes(), Privileges: store.AllPrivileges, TTL: time.Hour}); err != nil {
		c.e.t.Fatal(err)
	}
	n := *c
	n.token = token
	n.connect()
	return &n
}

// TestIdPGroupRace (spec/24 IP-10, IP-14, IP-19): PresentIdPAssertion verifies the token against
// the mirror it read and records the login in a second transaction. An owner who restricts the policy to a group in
// between (the offboarding step of IP-19) makes the record fail: a token without the group is never recorded under a
// mirror that requires it. The hook runs the owner's SetOrgIdP exactly in that window (s.now() is called between the
// two transactions).
func TestIdPGroupRace(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner, reader := e.signUp("owner"), e.signUp("reader")
	org := randID()
	must(owner.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: org[:]})))
	g, _ := appendEntry(0, nil)
	must(owner.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: g})))
	if _, err := e.db.Admin.Exec(ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')",
		org, reader.account); err != nil {
		t.Fatal(err)
	}
	vault := randID()
	must(owner.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: vault[:]})))
	vg, _ := appendEntry(0, nil)
	must(owner.vault.AppendVaultLogEntry(ctx, req(&symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: vg})))
	must(owner.share.SetVaultMember(ctx, req(&symbolonv1.SetVaultMemberRequest{VaultId: vault[:], LogSeq: new(uint64(0)),
		AccountId: reader.account[:], Role: "read"})))
	must(owner.idp.LinkVaultOrg(ctx, req(&symbolonv1.LinkVaultOrgRequest{VaultId: vault[:], OrgId: org[:]})))
	noGroup := &symbolonv1.OrgIdP{Issuer: testIssuer, ClientId: testClient, MaxAge: 3600}
	must(owner.idp.SetOrgIdP(ctx, req(&symbolonv1.SetOrgIdPRequest{OrgId: org[:], Idp: noGroup, PolicySeq: 3})))
	must(owner.present(org, owner.tokenFor("o", nil)))

	// The member was removed from the IdP group: its token carries none. The owner restricts the policy to the
	// group while the member's presentation is between its two transactions.
	tok := reader.tokenFor("r", map[string]any{"groups": nil})
	withGroup := &symbolonv1.OrgIdP{Issuer: testIssuer, ClientId: testClient, MaxAge: 3600, Group: "team"}
	real := e.now
	fired, calls := false, 0
	e.now = func() time.Time {
		calls++ // 1: the client signs the proof, 2: the auth middleware, 3: PresentIdPAssertion after reading the mirror
		if calls == 3 && !fired {
			fired = true
			must(owner.idp.SetOrgIdP(ctx, req(&symbolonv1.SetOrgIdPRequest{OrgId: org[:], Idp: withGroup, PolicySeq: 4})))
		}
		return real()
	}
	_, err := reader.present(org, tok)
	e.now = real
	if !fired {
		t.Fatal("hook did not run")
	}
	expect(t, "token verified against the mirror without the group", err, connect.CodeNotFound)
	view := must(reader.idp.GetOrgIdP(ctx, req(&symbolonv1.GetOrgIdPRequest{OrgId: org[:]})))
	if view.Msg.GetIdp().GetGroup() != "team" || view.Msg.GetValidUntil() != nil {
		t.Fatalf("login recorded under the new mirror: %v", view.Msg)
	}
	_, err = reader.vault.GetVaultLog(ctx, req(&symbolonv1.GetVaultLogRequest{VaultId: vault[:]}))
	expect(t, "vault log without a login", err, connect.CodePermissionDenied)
	// The same token presented now (the mirror with the group) is refused by the verification.
	_, err = reader.present(org, reader.tokenFor("r", map[string]any{"groups": nil}))
	expect(t, "token without the group", err, connect.CodePermissionDenied)
}

// TestIdPGateErrors: a database failure in the gate refuses the request (fail closed), it never passes it.
func TestIdPGateErrors(t *testing.T) {
	e := newEnv(t)
	owner := e.signUp("owner")
	org := randID()
	must(owner.share.CreateOrg(context.Background(), req(&symbolonv1.CreateOrgRequest{OrgId: org[:]})))
	if _, err := e.db.Admin.Exec(context.Background(), "revoke execute on function app.idp_gated(uuid) from app_rw"); err != nil {
		t.Fatal(err)
	}
	_, err := owner.share.ListOrgInvites(context.Background(), req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))
	expect(t, "gate without its function", err, connect.CodePermissionDenied)
}

func TestParseIdPIssuers(t *testing.T) {
	jwks := string(testJWKS())
	files := map[string][]byte{"/k.json": testJWKS(), "/bad.json": []byte(`{"keys":[]}`)}
	read := func(p string) ([]byte, error) {
		b, ok := files[p]
		if !ok {
			return nil, errors.New("no such file")
		}
		return b, nil
	}
	ok := []string{
		`{"issuers":[]}`,
		`{"issuers":[{"issuer":"` + testIssuer + `","jwks":` + jwks + `},{"issuer":"https://b.example.org","jwks_file":"/k.json"}]}`,
	}
	for _, in := range ok {
		if _, err := api.ParseIdPIssuers([]byte(in), read); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	many := make([]string, api.MaxIdPIssuers+1)
	for i := range many {
		many[i] = `{"issuer":"https://i` + string(rune('a'+i)) + `.example.org","jwks_file":"/k.json"}`
	}
	bad := map[string]string{
		"too large":      `{"issuers":[]}` + strings.Repeat(" ", 9*(oidc.MaxDocument+1024)),
		"unknown field":  `{"issuers":[],"x":1}`,
		"trailing data":  `{"issuers":[]} {}`,
		"not json":       `[`,
		"too many":       `{"issuers":[` + strings.Join(many, ",") + `]}`,
		"bad issuer":     `{"issuers":[{"issuer":"http://a.example.org","jwks_file":"/k.json"}]}`,
		"duplicate":      `{"issuers":[{"issuer":"https://a.example.org","jwks_file":"/k.json"},{"issuer":"https://a.example.org","jwks_file":"/k.json"}]}`,
		"both sources":   `{"issuers":[{"issuer":"https://a.example.org","jwks_file":"/k.json","jwks":` + jwks + `}]}`,
		"no source":      `{"issuers":[{"issuer":"https://a.example.org"}]}`,
		"missing file":   `{"issuers":[{"issuer":"https://a.example.org","jwks_file":"/none.json"}]}`,
		"empty key set":  `{"issuers":[{"issuer":"https://a.example.org","jwks_file":"/bad.json"}]}`,
		"inline invalid": `{"issuers":[{"issuer":"https://a.example.org","jwks":{"keys":1}}]}`,
	}
	for name, in := range bad {
		if _, err := api.ParseIdPIssuers([]byte(in), read); !errors.Is(err, api.ErrIdPConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
