package broker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	gosync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
)

// auditClaims are the claims an audit record carries (BR-33), each at most maxAuditValue bytes.
var auditClaims = []string{"sub", "repository", "repository_id", "ref", "environment", "workflow_ref",
	"job_workflow_ref", "event_name", "run_id", "run_attempt", "actor", "sha"}

const maxAuditValue = 256

// Record is one line of the audit log (BR-33). It never holds a token, a value, a password or a key.
type Record struct {
	Time string `json:"time"`
	// Kind is KindAgent for a request to /v1/agent (BR-44) and empty for an exchange (BR-33).
	Kind    string            `json:"kind,omitempty"`
	Outcome string            `json:"outcome"` // "issued" or "refused"
	Status  int               `json:"status"`
	Reason  string            `json:"reason,omitempty"`
	Issuer  string            `json:"issuer,omitempty"`
	Role    string            `json:"role,omitempty"`
	Token   string            `json:"token,omitempty"` // hex of the replay key
	Claims  map[string]string `json:"claims,omitempty"`
	ID      string            `json:"id,omitempty"`
	Policy  string            `json:"policy,omitempty"` // hex prefix of the policy hash
	Secrets []string          `json:"secrets,omitempty"`
	PGRole  string            `json:"pg_role,omitempty"`
	PGUntil string            `json:"pg_until,omitempty"`
	SSH     *SSHAudit         `json:"ssh,omitempty"`
	// The members of an agent request (BR-44): the posted agent machine id and request id, the grant's role (Role),
	// handle, hosts, mode and approving device, and for an issuance the token's non-secret reference and its end.
	Agent    string   `json:"agent,omitempty"`
	Request  string   `json:"request,omitempty"`
	Handle   string   `json:"handle,omitempty"`
	Hosts    []string `json:"hosts,omitempty"`
	Mode     string   `json:"mode,omitempty"`
	Approver string   `json:"approver,omitempty"`
	TokenRef string   `json:"token_ref,omitempty"`
	Expires  string   `json:"expires,omitempty"`
	// Rotated marks an OAuth 2.0 refresh token grant whose answer carried another refresh token, which the broker
	// dropped (BR-42, OI-225).
	Rotated bool   `json:"rotated,omitempty"`
	Prev    string `json:"prev"`
}

// SSHAudit describes an issued certificate.
type SSHAudit struct {
	Serial      uint64   `json:"serial"`
	Principals  []string `json:"principals"`
	Key         string   `json:"key"` // fingerprint of the certified key
	ValidBefore string   `json:"valid_before"`
}

// setClaims copies the audited claims of a verified token, bounded and with control characters replaced.
func (r *Record) setClaims(t *Token) {
	r.Issuer = t.Issuer.Name
	r.Token = hex.EncodeToString(t.Replay[:])
	r.Claims = map[string]string{}
	for _, name := range auditClaims {
		if v, ok := ClaimText(t.Claims[name]); ok {
			r.Claims[name] = clean(v)
		}
	}
}

// setGrant copies the audited members of an opened grant (BR-44). OpenGrant checked their grammars (role and
// handle [a-z0-9-], the hosts of AG-3, the mode), so they are short printable ASCII.
func (r *Record) setGrant(g *agent.Grant) {
	r.Role, r.Handle, r.Hosts, r.Mode, r.Approver = g.Role, g.Handle, g.Hosts, g.Mode, g.Approver.String()
}

// clean bounds v to maxAuditValue bytes and replaces control characters and non-ASCII bytes with '?'.
func clean(v string) string {
	if len(v) > maxAuditValue {
		v = v[:maxAuditValue]
	}
	b := []byte(v)
	for i, c := range b {
		if strings.IndexByte(printableAlphabet, c) < 0 {
			b[i] = '?'
		}
	}
	return string(b)
}

// Audit writes the hash-chained audit log (BR-33): every line carries the SHA-256 of the previous line. It is safe
// for concurrent use.
type Audit struct {
	mu   gosync.Mutex
	out  []io.Writer
	prev [32]byte
	now  func() time.Time
}

// NewAudit returns an audit log writing to every writer; last is the last line of an existing log file (without
// the newline; empty for a new file), whose hash starts the chain.
func NewAudit(now func() time.Time, last []byte, out ...io.Writer) *Audit {
	a := &Audit{out: out, now: now}
	if len(last) != 0 {
		a.prev = sha256.Sum256(last)
	}
	return a
}

// Write appends one record. Write errors are returned after every writer was tried.
func (a *Audit) Write(r *Record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.Time = a.now().UTC().Format(time.RFC3339)
	r.Prev = hex.EncodeToString(a.prev[:])
	line, _ := json.Marshal(r) // a Record always marshals
	a.prev = sha256.Sum256(line)
	var first error
	for _, w := range a.out {
		_, err := w.Write(append(line, '\n'))
		first = cmpErr(first, err)
	}
	return first
}

func cmpErr(first, err error) error {
	if first != nil {
		return first
	}
	return err
}

// LastLine returns the last non-empty line of a log (for NewAudit).
func LastLine(b []byte) []byte {
	b = bytes.TrimRight(b, "\n")
	return b[bytes.LastIndexByte(b, '\n')+1:] // no newline: -1, the whole text
}

// VerifyChain checks the hash chain of an audit log and returns the number of records. The first record's prev is
// not checked (it names the last line of a rotated predecessor). Used by tests and by operators
// (symbolon-broker audit-verify).
func VerifyChain(log []byte) (int, error) {
	var prev [32]byte
	n := 0
	for _, line := range bytes.Split(bytes.TrimRight(log, "\n"), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var r struct {
			Prev string `json:"prev"`
		}
		if json.Unmarshal(line, &r) != nil {
			return n, errChain
		}
		if n > 0 {
			if r.Prev != hex.EncodeToString(prev[:]) {
				return n, errChain
			}
		}
		prev = sha256.Sum256(line)
		n++
	}
	return n, nil
}

// errChain reports a broken audit chain.
var errChain = Error("broker: audit chain broken")
