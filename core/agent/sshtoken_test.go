package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// sshWorld is a broker world whose secret is an SSH certificate (AG-20) and an agent-side key.
type sshWorld struct {
	*brokerWorld
	key *crypto.SSHKey // the agent side's key of the request
	ca  *crypto.SSHKey // the broker's CA
}

func newSSHWorld(t *testing.T) *sshWorld {
	t.Helper()
	b := newBrokerWorld(t)
	b.secret.Allow, b.secret.Hosts, b.secret.Broker.SSH = nil, []string{"web-01.example.org"}, true
	b.secret.Broker.Role = "deploy-ssh"
	b.record.Secrets = append([]items.AgentSecret{}, b.record.Secrets...)
	s := b.secret
	s.Handle = "web"
	b.record.Secrets = append(b.record.Secrets, s) // forgejo, pypi, web (sorted)
	b.secret = s
	return &sshWorld{brokerWorld: b, key: must(crypto.GenerateSSHKey(crypto.SSHKindEd25519)),
		ca: must(crypto.GenerateSSHKey(crypto.SSHKindEd25519))}
}

func (s *sshWorld) params() Params {
	p := s.world.params()
	p.Handle, p.Hosts, p.SSHKey = "web", []string{"web-01.example.org"}, s.key.PublicBlob()
	return p
}

func (s *sshWorld) request(t *testing.T) *Request {
	t.Helper()
	r, err := NewRequest(s.params(), t0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// cert signs a certificate of type typ for key and returns its blob.
func (s *sshWorld) cert(t *testing.T, key []byte, typ string) []byte {
	t.Helper()
	spec := crypto.SSHCertSpec{Type: typ, KeyID: "k", Serial: 7, Principals: []string{"deploy"}, ValidAfter: t0,
		ValidBefore: t0 + 300}
	line, err := s.ca.SignSSHCertificate(key, spec)
	if err != nil {
		t.Fatal(err)
	}
	return must(crypto.ParseSSHCertificate(line)).Blob
}

// hostKeys returns n host rules of fresh Ed25519 keys.
func hostKeys(n int) []items.SSHHostRule {
	out := make([]items.SSHHostRule, n)
	for i := range out {
		out[i] = items.SSHHostRule{Key: must(crypto.GenerateSSHKey(crypto.SSHKindEd25519)).PublicBlob()}
	}
	return out
}

func TestSSHRequest(t *testing.T) { // AG-20
	s := newSSHWorld(t)
	r := s.request(t)
	if r.SSHFingerprint() != s.key.Fingerprint() || s.world.request(t).SSHFingerprint() != "" {
		t.Fatal("fingerprint")
	}
	got, err := s.open(r, r.Seal(s.agent, s.identity()))
	if err != nil || string(got.SSHKey) != string(r.SSHKey) {
		t.Fatalf("round trip: %v", err)
	}
	ecdsa := must(crypto.GenerateSSHKey(crypto.SSHKindECDSA)).PublicBlob()
	for name, k := range map[string][]byte{"ecdsa": ecdsa, "garbage": {1}, "empty": {}, "certificate": s.cert(t,
		s.key.PublicBlob(), crypto.SSHCertUser)} {
		p := s.params()
		p.SSHKey = k
		if _, err := NewRequest(p, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A certificate is for one host.
	two := s.params()
	two.Hosts = []string{"a.example.org", "b.example.org"}
	if _, err := NewRequest(two, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("two hosts: %v", err)
	}
	// The largest request with an SSH key still fits the padded payload (the key adds 60 bytes).
	label := strings.Repeat("a", 63)
	largest := &Request{V: Version, Account: logs.ID{1}, Agent: logs.ID{2}, Request: logs.ID{3},
		Handle: strings.Repeat("h", 63), Hosts: []string{strings.Join([]string{label, label, label, strings.Repeat("b", 61)}, ".") +
			":65535"}, Mode: ModeProxy, Window: items.MaxAgentWindow, Purpose: strings.Repeat("p", MaxPurpose),
		Created: ^uint64(0), SSHKey: s.key.PublicBlob()}
	if !largest.valid() || len(largest.Encode()) >= RequestPayload {
		t.Fatalf("the largest request does not fit: %d bytes", len(largest.Encode()))
	}
}

func TestCheckSSH(t *testing.T) { // AG-9, AG-20
	s := newSSHWorld(t)
	r := s.request(t)
	if sec, err := Check(s.record, r, t0); err != nil || !sec.SSH() {
		t.Fatalf("ssh: %v", err)
	}
	noKey := *r
	noKey.SSHKey = nil
	if _, err := Check(s.record, &noKey, t0); !errors.Is(err, ErrSSHKey) {
		t.Fatalf("no key: %v", err)
	}
	withKey := s.world.request(t)
	withKey.SSHKey = s.key.PublicBlob()
	if _, err := Check(s.record, withKey, t0); !errors.Is(err, ErrSSHKey) {
		t.Fatalf("key for a token secret: %v", err)
	}
	// Plain mode needs +plain for an SSH secret as for any other; the key check comes after it.
	plain := *r
	plain.Mode = ModePlain
	if _, err := Check(s.record, &plain, t0); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("plain: %v", err)
	}
	s.record.Secrets[2].Plain = true
	if _, err := Check(s.record, &plain, t0); err != nil {
		t.Fatalf("plain allowed: %v", err)
	}
	plain.SSHKey = nil
	if _, err := Check(s.record, &plain, t0); !errors.Is(err, ErrSSHKey) {
		t.Fatalf("plain without key: %v", err)
	}
}

func TestSSHGrant(t *testing.T) { // AG-18, AG-20, AG-21, BR-40
	s := newSSHWorld(t)
	r := s.request(t)
	d := s.approve(t, r, t0)
	// An approval of the request that releases a value instead of a grant is refused on the agent side.
	value := &Decision{V: Version, HintKey: testHintKey, Decision: Approve, Value: []byte(testValue), Window: 60, Approver: d.Approver,
		At: d.At}
	if _, err := OpenDecision(s.agent, s.owner, r, s.sealDecision(r, must(cbor.Marshal(value)))); !errors.Is(err,
		ErrSSHKey) {
		t.Fatalf("value for an ssh request: %v", err)
	}
	g, _, err := OpenGrant(s.broker, s.brokerID, s.owner, r.Agent, r.Request, d.Grant, t0)
	if err != nil || string(g.SSHKey) != string(s.key.PublicBlob()) || len(g.Allow) != 0 {
		t.Fatalf("grant: %v", err)
	}
	// A grant with a key that is no Ed25519 key is malformed.
	bad := *g
	bad.SSHKey = must(crypto.GenerateSSHKey(crypto.SSHKindECDSA)).PublicBlob()
	if _, _, err := OpenGrant(s.broker, s.brokerID, s.owner, r.Agent, r.Request,
		s.sealGrant(r, must(cbor.Marshal(&bad))), t0); !errors.Is(err, ErrMalformed) {
		t.Fatalf("ecdsa key: %v", err)
	}
}

func TestOpenSSHToken(t *testing.T) { // AG-21
	s := newSSHWorld(t)
	r := s.request(t)
	ok := SSHToken{V: Version, Cert: s.cert(t, r.SSHKey, crypto.SSHCertUser), Hosts: hostKeys(1)}
	tok, info, err := OpenSSHToken(r, ok.Encode())
	if err != nil || info.Serial != 7 || len(tok.Hosts) != 1 {
		t.Fatalf("valid: %v", err)
	}
	if fmt.Sprint(*tok) != crypto.Redacted || fmt.Sprintf("%#v", *tok) != crypto.Redacted {
		t.Fatal("token prints its certificate")
	}
	max := ok
	max.Hosts = hostKeys(MaxSSHHostKeys)
	max.Hosts[0].CA = true
	if _, _, err := OpenSSHToken(r, max.Encode()); err != nil {
		t.Fatalf("eight host keys: %v", err)
	}
	other := must(crypto.GenerateSSHKey(crypto.SSHKindEd25519)).PublicBlob()
	ecdsa := must(crypto.GenerateSSHKey(crypto.SSHKindECDSA)).PublicBlob()
	mod := func(f func(*SSHToken)) []byte {
		x := ok
		f(&x)
		return x.Encode()
	}
	reasons := map[string]string{"not cbor": ": ssh token encoding", "format": ": certificate format",
		"host certificate": ": not a user certificate", "other key": ": the certificate is for another key",
		"no hosts": ": ssh host keys", "too many hosts": ": ssh host keys", "bad host key": ": ssh host keys"}
	for name, v := range map[string][]byte{
		"not cbor":         {0xff},
		"version":          mod(func(x *SSHToken) { x.V = 2 }),
		"cert garbage":     mod(func(x *SSHToken) { x.Cert = []byte{1} }),
		"format":           mod(func(x *SSHToken) { x.Cert = s.cert(t, ecdsa, crypto.SSHCertUser) }),
		"host certificate": mod(func(x *SSHToken) { x.Cert = s.cert(t, r.SSHKey, crypto.SSHCertHost) }),
		"other key":        mod(func(x *SSHToken) { x.Cert = s.cert(t, other, crypto.SSHCertUser) }),
		"no hosts":         mod(func(x *SSHToken) { x.Hosts = nil }),
		"too many hosts":   mod(func(x *SSHToken) { x.Hosts = hostKeys(MaxSSHHostKeys + 1) }),
		"bad host key":     mod(func(x *SSHToken) { x.Hosts = []items.SSHHostRule{{Key: []byte{1}}} }),
	} {
		_, _, err := OpenSSHToken(r, v)
		if !errors.Is(err, ErrGrant) || !strings.HasSuffix(err.Error(), reasons[name]) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := OpenSSHToken(r, mod(func(x *SSHToken) { x.Cert = []byte{1} })); !errors.Is(err, crypto.ErrSSHCert) {
		t.Errorf("cert reason: %v", err)
	}
}

func TestOpenTokenSSH(t *testing.T) { // AG-19, AG-21
	s := newSSHWorld(t)
	r := s.request(t)
	d := s.approve(t, r, t0)
	g, ab, err := OpenGrant(s.broker, s.brokerID, s.owner, r.Agent, r.Request, d.Grant, t0)
	if err != nil {
		t.Fatal(err)
	}
	value := (&SSHToken{V: Version, Cert: s.cert(t, r.SSHKey, crypto.SSHCertUser), Hosts: hostKeys(2)}).Encode()
	tok, err := OpenToken(s.agent, s.broker.Bundle(), s.brokerID, r, d, must(SealToken(s.broker, ab, g, value, t0+60)))
	if err != nil || string(tok.Value) != string(value) {
		t.Fatalf("ssh token: %v", err)
	}
	// A value that is no SSH token (a broker of another kind answered) is refused for a request with a key.
	env := must(SealToken(s.broker, ab, g, []byte(testValue), t0+60))
	if _, err := OpenToken(s.agent, s.broker.Bundle(), s.brokerID, r, d, env); !errors.Is(err, ErrGrant) {
		t.Fatalf("http token for an ssh request: %v", err)
	}
}
