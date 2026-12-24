package broker

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	gosync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/machinehost"
)

// Defaults of the policy refresh (BR-6) and of certificates (BR-28).
const (
	DefaultPolicyMaxAge = time.Hour
	certBackdate        = 60 * time.Second
	minCARSABits        = 3072
	idBytes             = 16
)

// Request is the body of POST /v1/exchange (BR-30).
type Request struct {
	Role         string `json:"role"`
	SSHPublicKey string `json:"ssh_public_key,omitempty"`
}

// Response is the success body (BR-31). Only the parts of the role are present.
type Response struct {
	V        int           `json:"v"`
	ID       string        `json:"id"`
	Role     string        `json:"role"`
	Secrets  []EnvSecret   `json:"secrets,omitempty"`
	Postgres *PGCredential `json:"postgres,omitempty"`
	SSH      *SSHCert      `json:"ssh,omitempty"`
}

// EnvSecret is a static secret with its environment name.
type EnvSecret struct {
	Env   string `json:"env"`
	Value string `json:"value"`
}

// String hides the value.
func (EnvSecret) String() string { return crypto.Redacted }

// PGCredential is a dynamic Postgres user.
type PGCredential struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Database  string `json:"database"`
	User      string `json:"user"`
	Password  string `json:"password"`
	SSLMode   string `json:"sslmode"`
	ExpiresAt int64  `json:"expires_at"`
}

// String hides the password.
func (PGCredential) String() string { return crypto.Redacted }

// SSHCert is a signed SSH certificate.
type SSHCert struct {
	Certificate string   `json:"certificate"`
	Serial      uint64   `json:"serial"`
	Principals  []string `json:"principals"`
	ValidBefore int64    `json:"valid_before"`
}

// Broker holds the current policy and issues credentials (BR-5…BR-7, BR-23…BR-29) and tokens for AI agents
// (BR-38…BR-44). It is safe for concurrent use.
type Broker struct {
	Source       machinehost.Source
	PolicyRef    machine.Ref
	PolicyMaxAge time.Duration
	Keys         KeyLookup
	DB           DynamicDB // nil: no Postgres support
	Now          func() time.Time
	Start        time.Time
	Replay       *ReplayCache
	Rates        *RoleRates
	// Self is the broker's machine for agent grants (BR-40); nil: /v1/agent is unavailable.
	Self Self
	// HTTPClient returns the HTTP client of the token adapters for a CA pool (nil pool: the system roots); nil
	// means tokens.NewClient (tests replace it).
	HTTPClient func(roots *x509.CertPool) *http.Client

	mu        gosync.RWMutex
	pol       *Policy
	polErr    error
	liveAt    time.Time
	templates map[string]bool // target name + policy hash whose templates passed BR-27

	proxmoxReaps reapSchedule // when the reaper of a Proxmox agent role runs (BR-43)
}

// errNoPolicy is the reason of a broker without a valid policy.
var errNoPolicy = errors.New("no policy loaded yet")

// RefreshPolicy fetches and applies the policy (BR-5…BR-7). A fetch error keeps the current policy without
// renewing its age; a missing, ambiguous or invalid item (or an issuer CA that does not resolve) replaces it with
// nothing (fail closed). It returns the error that applies, for the log.
func (b *Broker) RefreshPolicy(ctx context.Context) error {
	v, err := b.Source.Vault(ctx, b.PolicyRef.Vault)
	if err != nil {
		return fmt.Errorf("policy fetch: %w", err)
	}
	p, err := b.parse(ctx, v)
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil {
		b.pol, b.polErr = nil, err
		return err
	}
	if !v.Offline {
		b.liveAt = b.Now()
	}
	if b.templates == nil {
		b.templates = map[string]bool{}
	}
	if b.pol != nil {
		if b.pol.Hash != p.Hash {
			b.templates = map[string]bool{} // entries of older revisions are of no use (the key has the hash)
		}
	}
	b.pol, b.polErr = p, nil
	return nil
}

// parse resolves, parses and completes the policy of a fetched vault.
func (b *Broker) parse(ctx context.Context, v machinehost.Vault) (*Policy, error) {
	r, err := resolve(v.Secrets, b.PolicyRef)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	p, err := ParsePolicy([]byte(r.Value))
	if err != nil {
		return nil, err
	}
	for _, i := range p.Issuers {
		if i.CA == nil {
			continue
		}
		ca, err := b.value(ctx, *i.CA)
		if err != nil {
			return nil, fmt.Errorf("%w: issuer %s: ca: %w", ErrPolicy, i.Name, err)
		}
		i.CAPEM = []byte(ca.Value)
	}
	return p, nil
}

// Policy returns the current policy if it is valid and fresh (BR-6), else ErrUnavailable with the reason.
func (b *Broker) Policy() (*Policy, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.pol == nil {
		reason := b.polErr
		if reason == nil {
			reason = errNoPolicy
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, reason)
	}
	if b.Now().Sub(b.liveAt) > b.maxAge() {
		return nil, fmt.Errorf("%w: the policy was not fetched live for %s", ErrUnavailable, b.maxAge())
	}
	return b.pol, nil
}

func (b *Broker) maxAge() time.Duration {
	if b.PolicyMaxAge == 0 {
		return DefaultPolicyMaxAge
	}
	return b.PolicyMaxAge
}

// Exchange verifies a token and issues the credentials of the requested role (BR-15…BR-29). rec receives what the
// audit log needs, also on failure.
func (b *Broker) Exchange(ctx context.Context, raw string, req Request, rec *Record) (*Response, error) {
	rec.Role = req.Role
	p, err := b.Policy()
	if err != nil {
		return nil, err
	}
	rec.Policy = hex.EncodeToString(p.Hash[:8])
	v := &Verifier{Audience: p.Audience, Issuers: p.Issuers, Keys: b.Keys, Now: b.Now, Start: b.Start}
	tok, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	rec.setClaims(tok)
	role, err := b.role(p, tok, req.Role)
	if err != nil {
		return nil, err
	}
	pub, err := sshKey(role, req.SSHPublicKey)
	if err != nil {
		return nil, err
	}
	now := b.Now()
	if err := b.Replay.Insert(tok.Replay, tok.Exp.Add(Skew), now); err != nil {
		return nil, err
	}
	if !b.Rates.Allow(role.Name, role.MaxPerHour, now) {
		return nil, ErrRateLimited
	}
	rec.ID = newID()
	return b.issue(ctx, p, role, pub, rec, now)
}

// role returns the requested role if it exists, names the token's issuer and matches its claims (BR-23).
func (b *Broker) role(p *Policy, tok *Token, name string) (*Role, error) {
	role := p.Roles[name]
	if role == nil {
		return nil, fmt.Errorf("%w: unknown role", ErrForbidden)
	}
	if role.Issuer != tok.Issuer {
		return nil, fmt.Errorf("%w: another issuer", ErrForbidden)
	}
	if !role.Match(tok.Claims) {
		return nil, fmt.Errorf("%w: claims do not match", ErrForbidden)
	}
	return role, nil
}

// sshKey checks the request's public key against the role: required with ssh, refused without (BR-28).
func sshKey(role *Role, line string) ([]byte, error) {
	if role.SSH == nil {
		if line != "" {
			return nil, fmt.Errorf("%w: the role issues no certificate", ErrRequest)
		}
		return nil, nil
	}
	if line == "" {
		return nil, fmt.Errorf("%w: the role needs ssh_public_key", ErrRequest)
	}
	pub, _, err := crypto.ParseSSHAuthorizedKey(line)
	if err != nil {
		return nil, fmt.Errorf("%w: ssh_public_key", ErrRequest)
	}
	return pub, nil
}

func newID() string {
	b := make([]byte, idBytes)
	_, _ = rand.Read(b) // crypto/rand never fails (Go >= 1.24)
	return hex.EncodeToString(b)
}

// issue creates the role's credentials (BR-23): static secrets, then the Postgres user, then the certificate.
func (b *Broker) issue(ctx context.Context, p *Policy, role *Role, pub []byte, rec *Record,
	now time.Time) (*Response, error) {
	resp := &Response{V: 1, ID: rec.ID, Role: role.Name}
	var own map[logs.ID]bool
	if len(role.Secrets) > 0 {
		var err error
		if own, err = b.ownItems(ctx, p); err != nil {
			return nil, err
		}
	}
	for _, s := range role.Secrets {
		r, err := b.secret(ctx, own, s.Ref)
		if err != nil {
			return nil, err
		}
		resp.Secrets = append(resp.Secrets, EnvSecret{Env: s.Env, Value: r.Value})
		rec.Secrets = append(rec.Secrets, s.Ref.String())
	}
	if role.Postgres != nil {
		pg, err := b.postgres(ctx, p, role.Postgres, rec, now)
		if err != nil {
			return nil, err
		}
		resp.Postgres = pg
	}
	if role.SSH != nil {
		c, err := b.certificate(ctx, role, pub, rec, now)
		if err != nil {
			return nil, err
		}
		resp.SSH = c
	}
	return resp, nil
}

// value resolves a reference through the source (BR-2, BR-3).
func (b *Broker) value(ctx context.Context, r machine.Ref) (Resolved, error) {
	v, err := b.Source.Vault(ctx, r.Vault)
	if err != nil {
		return Resolved{}, sourceError(err)
	}
	return resolve(v.Secrets, r)
}

// sourceError maps a source failure: unreachable without cache is ErrUnavailable, everything else ErrUpstream.
func sourceError(err error) error {
	for _, e := range []error{machine.ErrNoCache, machine.ErrExpired, machine.ErrUnreachable} {
		if errors.Is(err, e) {
			return fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
	}
	return fmt.Errorf("%w: %w", ErrUpstream, err)
}

// secret resolves a static secret and refuses the broker's own keys (BR-13), whose items are own (ownItems).
func (b *Broker) secret(ctx context.Context, own map[logs.ID]bool, ref machine.Ref) (Resolved, error) {
	r, err := b.value(ctx, ref)
	if err != nil {
		return Resolved{}, err
	}
	if r.Kind == items.KindSSHPrivateKey {
		return Resolved{}, errUpstream("secret %s is a private key", ref)
	}
	if own[r.Item.Item] {
		return Resolved{}, errUpstream("secret %s is a key of the broker", ref)
	}
	return r, nil
}

// ownItems resolves the broker's own keys to their items. A key that does not resolve is an error, and no static secret
// is issued: the broker could not tell whether one of them is that key (BR-13), for example when the key's item was
// renamed and the role names it by its id.
func (b *Broker) ownItems(ctx context.Context, p *Policy) (map[logs.ID]bool, error) {
	own := map[logs.ID]bool{}
	for _, ref := range p.ownRefs() {
		r, err := b.value(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("no static secret is issued while the broker's own key %s of the policy does not "+
				"resolve (BR-13): %w", ref, err)
		}
		own[r.Item.Item] = true
	}
	return own, nil
}

// ownRefs returns the references of the broker's own keys: SSH CA keys, Postgres admin credentials and the adapter
// credentials of the agent roles (BR-13, BR-38).
func (p *Policy) ownRefs() []machine.Ref {
	var out []machine.Ref
	for _, ca := range p.CAs {
		out = append(out, ca.Key)
	}
	for _, t := range p.Targets {
		out = append(out, t.Admin)
	}
	for _, r := range p.AgentRoles {
		out = append(out, r.credentials()...)
	}
	return out
}

// conn resolves the admin credential and the CA bundle of a target.
func (b *Broker) conn(ctx context.Context, t *PGTarget) (PGConn, error) {
	admin, err := b.value(ctx, t.Admin)
	if err != nil {
		return PGConn{}, err
	}
	user, ok := admin.Item.Field(items.KindUsername)
	if !ok {
		return PGConn{}, errUpstream("postgres %s: the admin item has no username", t.Name)
	}
	c := PGConn{Target: t, User: user.Value, Password: admin.Value}
	if t.CA != nil {
		ca, err := b.value(ctx, *t.CA)
		if err != nil {
			return PGConn{}, err
		}
		c.CAPEM = []byte(ca.Value)
	}
	return c, nil
}

// postgres creates the dynamic user of a role (BR-24, BR-25, BR-27).
func (b *Broker) postgres(ctx context.Context, p *Policy, spec *PGSpec, rec *Record,
	now time.Time) (*PGCredential, error) {
	if b.DB == nil {
		return nil, fmt.Errorf("%w: postgres is not configured", ErrUnavailable)
	}
	c, err := b.conn(ctx, spec.Target)
	if err != nil {
		return nil, err
	}
	if err := b.checkTemplates(ctx, p, c, spec); err != nil {
		return nil, err
	}
	n, err := b.DB.Live(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	if n >= spec.Target.MaxRoles {
		return nil, fmt.Errorf("%w: postgres %s has %d live users", ErrUnavailable, spec.Target.Name, n)
	}
	u, password := newPGUser(spec, rec.ID, now)
	if err := b.DB.Create(ctx, c, u); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	rec.PGRole, rec.PGUntil = u.Name, u.Expires.Format(time.RFC3339)
	t := spec.Target
	return &PGCredential{Host: t.Host, Port: t.Port, Database: t.Database, User: u.Name, Password: password,
		SSLMode: t.TLS, ExpiresAt: u.Expires.Unix()}, nil
}

// checkTemplates runs BR-27 once per target, template set and policy revision.
func (b *Broker) checkTemplates(ctx context.Context, p *Policy, c PGConn, spec *PGSpec) error {
	key := spec.Target.Name + "\x00" + strings.Join(spec.Roles, ",") + "\x00" + string(p.Hash[:])
	b.mu.RLock()
	done := b.templates[key]
	b.mu.RUnlock()
	if done {
		return nil
	}
	if err := b.DB.CheckTemplates(ctx, c, spec.Roles); err != nil {
		return fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	b.mu.Lock()
	b.templates[key] = true
	b.mu.Unlock()
	return nil
}

// Reap runs the reaper of every target of the current policy (BR-26); it returns the dropped names per target and
// the errors.
func (b *Broker) Reap(ctx context.Context) (map[string][]string, error) {
	if b.DB == nil {
		return nil, nil
	}
	b.mu.RLock()
	p := b.pol
	b.mu.RUnlock()
	if p == nil {
		return nil, nil
	}
	out := map[string][]string{}
	var errs []error
	for _, t := range p.Targets {
		c, err := b.conn(ctx, t)
		if err != nil {
			errs = append(errs, fmt.Errorf("postgres %s: %w", t.Name, err))
			continue
		}
		names, err := b.DB.Reap(ctx, c)
		out[t.Name] = names
		if err != nil {
			errs = append(errs, fmt.Errorf("postgres %s: %w", t.Name, err))
		}
	}
	return out, errors.Join(errs...)
}

// certificate signs the role's SSH certificate for the job's key (BR-28).
func (b *Broker) certificate(ctx context.Context, role *Role, pub []byte, rec *Record,
	now time.Time) (*SSHCert, error) {
	s := role.SSH
	line, spec, err := b.signCert(ctx, s, pub, "symbolon-broker:"+rec.ID+":"+role.Name, s.TTL, now, rec)
	if err != nil {
		return nil, err
	}
	return &SSHCert{Certificate: line, Serial: spec.Serial, Principals: s.Principals,
		ValidBefore: int64(spec.ValidBefore)}, nil //nolint:gosec // G115: clock seconds
}

// signCert signs a certificate of the spec for pub with a random 64-bit serial and the key id, valid from now − 60 s
// to now + ttl, with the spec's options and extensions (BR-28, BR-42), and records it for the audit log (BR-33,
// BR-44). It returns the authorized_keys line and the signed content.
func (b *Broker) signCert(ctx context.Context, s *SSHSpec, pub []byte, keyID string, ttl time.Duration,
	now time.Time, rec *Record) (string, crypto.SSHCertSpec, error) {
	ca, err := b.caKey(ctx, s.CA)
	if err != nil {
		return "", crypto.SSHCertSpec{}, err
	}
	var serial [8]byte
	_, _ = rand.Read(serial[:]) // crypto/rand never fails (Go >= 1.24)
	spec := crypto.SSHCertSpec{Type: s.Type, KeyID: keyID, Serial: binary.BigEndian.Uint64(serial[:]),
		Principals: s.Principals, ValidAfter: uint64(now.Add(-certBackdate).Unix()), ValidBefore: uint64(now.Add(ttl).Unix()), //nolint:gosec // G115: clock seconds
		CriticalOptions: map[string]string{}, Extensions: map[string]string{}}
	if len(s.SourceAddresses) != 0 {
		spec.CriticalOptions["source-address"] = strings.Join(s.SourceAddresses, ",")
	}
	if s.ForceCommand != "" {
		spec.CriticalOptions["force-command"] = s.ForceCommand
	}
	for _, e := range s.Extensions {
		spec.Extensions[e] = ""
	}
	line, err := ca.SignSSHCertificate(pub, spec)
	if err != nil {
		return "", crypto.SSHCertSpec{}, fmt.Errorf("%w: %w", ErrRequest, err) // the job's key (checked before) or the spec
	}
	fp, _ := crypto.SSHFingerprint(pub) // pub was parsed as an allowed key
	rec.SSH = &SSHAudit{Serial: spec.Serial, Principals: s.Principals, Key: fp,
		ValidBefore: time.Unix(int64(spec.ValidBefore), 0).UTC().Format(time.RFC3339)} //nolint:gosec // G115
	return line, spec, nil
}

// caKey resolves and parses the CA key (BR-12): the ssh-private-key field and the item's passphrase, if any.
func (b *Broker) caKey(ctx context.Context, ca *SSHCA) (*crypto.SSHKey, error) {
	ref := ca.Key
	if ref.Field == "" {
		ref.Field = items.KindSSHPrivateKey
	}
	r, err := b.value(ctx, ref)
	if err != nil {
		return nil, err
	}
	var pass []byte
	if f, ok := r.Item.Field(items.KindPassphrase); ok {
		pass = []byte(f.Value)
	}
	k, err := crypto.ParseSSHPrivateKey([]byte(r.Value), pass)
	if err != nil {
		return nil, errUpstream("ssh CA %s: %v", ca.Name, err)
	}
	if k.Type() == crypto.SSHTypeRSA {
		if k.RSABits() < minCARSABits {
			return nil, errUpstream("ssh CA %s: RSA below %d bits", ca.Name, minCARSABits)
		}
	}
	return k, nil
}
