package vaultapp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// The website of the end-to-end test of the extension: https://login.localhost:<port>, with go-webauthn as an independent
// relying party. Its page asks for a passkey on a click and shows what came of it.

// e2eSiteHost has the two labels an RP ID needs (02 RI-1); browsers resolve every name below localhost to this machine.
const e2eSiteHost = "login.localhost"

const e2ePage = `<!doctype html><title>Passkeys</title>
<button id="create">Anlegen</button><button id="get">Anmelden</button><button id="abort">Abbrechen</button><output id="out"></output>
<script>
const out = document.getElementById('out');
let stop;
async function run(op) {
  out.textContent = '';
  stop = new AbortController();
  try {
    const { publicKey: o } = await (await fetch('/begin?op=' + op, { method: 'POST' })).json();
    const publicKey = op === 'create' ? PublicKeyCredential.parseCreationOptionsFromJSON(o) : PublicKeyCredential.parseRequestOptionsFromJSON(o);
    const credential = await navigator.credentials[op]({ publicKey, signal: stop.signal });
    out.textContent = await (await fetch('/finish?op=' + op, { method: 'POST', body: JSON.stringify(credential) })).text();
  } catch (e) {
    out.textContent = e.name;
  }
}
for (const op of ['create', 'get']) document.getElementById(op).onclick = () => run(op);
document.getElementById('abort').onclick = () => stop.abort();
</script>`

// e2eUser is the one account of the site.
type e2eUser struct{ creds []webauthn.Credential }

func (*e2eUser) WebAuthnID() []byte                           { return []byte("user-1") }
func (*e2eUser) WebAuthnName() string                         { return "kim@example.org" }
func (*e2eUser) WebAuthnDisplayName() string                  { return "Kim" }
func (u *e2eUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// serveSite starts the website and returns its origin and the hash of its key for Chromium's
// --ignore-certificate-errors-spki-list.
func serveSite(t *testing.T) (origin, spki string) {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	origin = fmt.Sprintf("https://%s%s", e2eSiteHost, srv.URL[strings.LastIndex(srv.URL, ":"):])
	rp, err := webauthn.New(&webauthn.Config{RPID: e2eSiteHost, RPDisplayName: "E2E", RPOrigins: []string{origin}})
	must(t, err)

	var mu stdsync.Mutex
	u, session := &e2eUser{}, &webauthn.SessionData{}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(e2ePage))
	})
	mux.HandleFunc("GET /framed", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><title>Rahmen</title><iframe src="/"></iframe>`))
	})
	mux.HandleFunc("POST /begin", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var options any
		var err error
		if r.URL.Query().Get("op") == "create" {
			options, session, err = rp.BeginRegistration(u, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
		} else {
			options, session, err = rp.BeginDiscoverableLogin()
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(options)
	})
	mux.HandleFunc("POST /finish", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var c *webauthn.Credential
		var err error
		if r.URL.Query().Get("op") == "create" {
			if c, err = rp.FinishRegistration(u, *session, r); err == nil {
				u.creds = append(u.creds, *c)
			}
		} else {
			c, err = rp.FinishDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
				if string(handle) != string(u.WebAuthnID()) {
					return nil, CodeNotFound
				}
				return u, nil
			}, *session, r)
		}
		if err != nil {
			_, _ = fmt.Fprintf(w, "refused: %v", err)
			return
		}
		_, _ = fmt.Fprintf(w, "verified %s", c.Authenticator.Attachment)
	})
	sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	return origin, base64.StdEncoding.EncodeToString(sum[:])
}

// answerPasskey waits until the app shows a prompt of a kind ("" for none) and answers it: "confirm", a result of
// DismissPasskey, or "" to leave it open.
func answerPasskey(x *desk, kind, answer string) error {
	var q *PasskeyPrompt
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var err error
		if q, err = x.b.GetPasskeyPrompt(); err != nil {
			return err
		}
		if q == nil && kind == "" || q != nil && q.Kind == kind {
			break
		}
		if time.Now().After(end) {
			return fmt.Errorf("prompt %+v, want %q", q, kind)
		}
	}
	x.w.clock.advance(passkeyWindow.D) // the test asks more often than a user does (BX-46)
	switch {
	case answer == "" || q == nil:
		return nil
	case answer != "confirm":
		return x.b.DismissPasskey(q.ID, answer)
	case kind == passkeyCreate:
		return x.b.SavePasskey(q.ID, q.Creation.Vaults[0].ID, "")
	default:
		c := q.SignIn.Choices[0]
		return x.b.ConfirmPasskey(q.ID, c.ItemID, c.CredentialID, "")
	}
}
