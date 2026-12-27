package agentproxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/sshagent"
)

// SSHHost is the reserved name of the proxy's SSH endpoint (PX-14): requests to it never leave the proxy, and no
// secret may name it as a host. .invalid never resolves (RFC 6761).
const SSHHost = "ssh.symbolon.invalid"

// SSHPath is the path of the SSH endpoint: POST http://ssh.symbolon.invalid/v1/ssh?handle=H&host=X (PX-15).
const SSHPath = "/v1/ssh"

// SSHSecret is one --ssh of the proxy: the handle of a secret of an SSH broker role and the hosts the proxy asks
// for at all (PX-14).
type SSHSecret struct {
	Handle string
	Hosts  []string
}

// sshGrant is the key and the certificate of an approved SSH secret and the host keys the broker named (PX-16).
type sshGrant struct {
	key     *crypto.SSHKey
	cert    []byte
	hosts   []items.SSHHostRule
	comment string
}

// newSSHKey generates the Ed25519 key of one SSH request (PX-15); the private key exists only in the proxy's memory.
func newSSHKey() *crypto.SSHKey {
	k, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519) // Ed25519 generation never fails
	return k
}

// sshAnswer is the answer of the SSH endpoint: the end of the window (RFC 3339), the agent socket (PX-15) and the
// confirmation code of the request whose approval it rests on (PX-19).
type sshAnswer struct {
	Expires string `json:"expires"`
	Socket  string `json:"socket"`
	Confirm string `json:"confirm"`
}

// sshRefusal is the answer of the SSH endpoint to a request the human denied or did not decide in time (403, 504):
// the reason and the confirmation code of the request (PX-19).
type sshRefusal struct {
	Error   string `json:"error"`
	Confirm string `json:"confirm"`
}

// addSSH checks the SSH secrets: valid handles and hosts (not SSHHost), every handle once among all secrets.
func (p *Proxy) addSSH(secrets []SSHSecret) error {
	for _, s := range secrets {
		if err := checkSSH(s); err != nil {
			return err
		}
		if _, dup := p.secrets[s.Handle]; dup {
			return ErrConfig
		}
		if _, dup := p.sshSecrets[s.Handle]; dup {
			return ErrConfig
		}
		p.sshSecrets[s.Handle] = s
	}
	return nil
}

// checkSSH checks one SSH secret: a valid handle and 1… valid hosts, none of them SSHHost.
func checkSSH(s SSHSecret) error {
	if !items.ValidAgentHandle(s.Handle) {
		return ErrConfig
	}
	if len(s.Hosts) == 0 {
		return ErrConfig
	}
	if !validHosts(s.Hosts) {
		return ErrConfig
	}
	return nil
}

// newAgent returns the SSH agent of the certificates (PX-16): no confirmation, no forwarding, every key restricted
// to the host keys of its broker answer; expired keys are dropped before every signature. The agent's clock is the
// wall clock of its connection deadlines; the windows follow the proxy's clock.
func (p *Proxy) newAgent() *sshagent.Agent {
	return sshagent.New(sshagent.Config{Now: time.Now, Refresh: func(_ context.Context) { p.expire() },
		Log: func(ev sshagent.Event) {
			p.cfg.Logger.Info("ssh sign", "key", ev.Fingerprint, "user", ev.User, "destination", ev.Destination,
				"allowed", ev.Allowed, "reason", ev.Reason)
		}})
}

// SSHAgent returns the SSH agent of the certificates; nil without SSH secrets.
func (p *Proxy) SSHAgent() *sshagent.Agent { return p.agent }

// expire drops and wipes the grants whose window is over (PX-7, PX-17) and reloads the agent with the rest.
func (p *Proxy) expire() {
	p.mu.Lock()
	now := p.cfg.Now()
	for k, g := range p.grants {
		if !g.open(now) {
			wipe(g.value)
			delete(p.grants, k)
		}
	}
	p.mu.Unlock()
	if p.agent != nil {
		p.reload()
	}
}

// reload loads the keys of the open SSH grants into the agent (PX-16).
func (p *Proxy) reload() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.cfg.Now()
	var keys []sshagent.Key
	for _, g := range p.grants {
		if g.ssh == nil {
			continue
		}
		if !g.open(now) {
			continue
		}
		keys = append(keys, sshagent.Key{Blob: g.ssh.cert, Comment: g.ssh.comment, Signer: g.ssh.key,
			Policy: sshagent.Policy{Restricted: true, Hosts: g.ssh.hosts}})
	}
	slices.SortFunc(keys, func(a, b sshagent.Key) int { return strings.Compare(a.Comment, b.Comment) })
	p.agent.Load(keys)
}

// serveSSH answers a request to the SSH endpoint (PX-15): POST SSHPath with exactly the parameters handle and host of
// a configured SSH secret. It answers 200 with the end of the window and the agent socket once the certificate is in
// the agent; within an open window without a new question.
func (p *Proxy) serveSSH(w http.ResponseWriter, r *http.Request) outcome {
	if r.URL.Path != SSHPath {
		return refuse(w, http.StatusNotFound, "refused", "not found", nil)
	}
	if r.Method != http.MethodPost {
		return refuse(w, http.StatusMethodNotAllowed, "refused", "use POST", nil)
	}
	handle, host, ok := sshParams(r.URL.RawQuery)
	if !ok {
		return refuse(w, http.StatusBadRequest, "refused", "exactly the parameters handle and host", nil)
	}
	s, ok := p.sshSecrets[handle]
	if !ok {
		return refuse(w, http.StatusForbidden, "denied", "handle not allowed", nil)
	}
	if !slices.Contains(s.Hosts, host) {
		return refuse(w, http.StatusForbidden, "denied", "host not allowed", []string{handle})
	}
	g, err := p.value(r.Context(), grantKey{handle, host}, []string{host}, purposeOf(r, p.cfg.Purpose))
	if err != nil {
		return p.sshFailed(w, err, handle, g.confirm)
	}
	addConfirm(w, handle, g.confirm)
	writeJSON(w, http.StatusOK, sshAnswer{Expires: g.until.UTC().Format(time.RFC3339), Socket: p.cfg.SSHSocket,
		Confirm: g.confirm})
	return outcome{status: http.StatusOK, result: "ssh", handles: []string{handle}}
}

// sshFailed answers a failed approval of the SSH endpoint: a denial or no decision in time as JSON with the reason
// and the request's confirmation code (PX-19), anything else as the proxied requests (approvalFailed).
func (p *Proxy) sshFailed(w http.ResponseWriter, err error, handle, code string) outcome {
	status, result, text, decided := failure(err)
	if !decided || code == "" {
		return p.approvalFailed(w, err, []string{handle}, handle, code)
	}
	addConfirm(w, handle, code)
	writeJSON(w, status, sshRefusal{Error: text, Confirm: code})
	return outcome{status: status, result: result, handles: []string{handle}}
}

// writeJSON writes an answer of the SSH endpoint (strings only: encoding never fails), not to be cached.
func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// sshParams parses the query of the SSH endpoint: exactly handle and host, once each; the host is lowercased.
func sshParams(raw string) (handle, host string, ok bool) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return "", "", false
	}
	if len(q["handle"]) != 1 {
		return "", "", false
	}
	if len(q["host"]) != 1 {
		return "", "", false
	}
	if len(q) > 2 {
		return "", "", false
	}
	return q["handle"][0], strings.ToLower(q["host"][0]), true
}
