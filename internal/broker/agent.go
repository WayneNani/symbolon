package broker

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/broker/tokens"
)

// Tokens for AI agents (spec/22 §5a, BR-38…BR-44): the agent side posts a grant that a device of the owner
// signcrypted to the broker's machine bundle; the broker opens it against the owner's account log, mints one token
// with the role's adapter (internal/broker/tokens) and signcrypts it to the agent bundle the grant names.

// KindAgent is the audit kind of a request to /v1/agent (BR-44).
const KindAgent = "agent"

// grantReplay is the prefix of a grant's replay key (BR-41).
const grantReplay = "agent-grant"

// Self is the broker's own machine as the grant check needs it (BR-40): its keys and machine id, and the owner's
// account log, synced live and validated against the machine's trust anchor. MachineSource implements it.
type Self interface {
	// Keys returns the machine's keys and its machine id.
	Keys() (*crypto.AuthorityKeys, logs.ID)
	// Owner syncs the owner's account log live. An unreachable server matches machine.ErrUnreachable.
	Owner(ctx context.Context) (*logs.AccountLog, error)
}

// Keys implements Self.
func (s *MachineSource) Keys() (*crypto.AuthorityKeys, logs.ID) {
	id := s.m.Identity()
	return id.Keys(), id.ID()
}

// Owner implements Self: a live sync of the owner's account log, serialised with the vault fetches (the machine's
// store is shared). There is no cache fallback: an unreachable server is an error.
func (s *MachineSource) Owner(ctx context.Context) (*logs.AccountLog, error) {
	select {
	case s.lock <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.lock }()
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	t, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	return s.m.Owner(ctx, t)
}

// minter is a token adapter (tokens.Forgejo, tokens.GitHubApp, tokens.OAuth2).
type minter interface {
	Issue(ctx context.Context, ttl time.Duration, now time.Time) (tokens.Issued, error)
}

// Agent redeems a grant (BR-39…BR-42): the owner's account log is synced (BR-40; unreachable is ErrUnavailable),
// the grant opened and checked (ErrGrant), its role looked up in the fresh policy (ErrForbidden), the role's rate
// limit applied (ErrRateLimited) and the grant's replay key inserted (ErrToken on a replay) before the adapter mints
// the token (ErrUpstream). rec receives what the audit log needs (BR-44), also on failure.
func (b *Broker) Agent(ctx context.Context, red *agent.Redemption, rec *Record) (*agent.Redeemed, error) {
	rec.Agent, rec.Request = red.Agent.String(), red.Request.String()
	if b.Self == nil {
		return nil, fmt.Errorf("%w: agent tokens are not configured", ErrUnavailable)
	}
	owner, err := b.Self.Owner(ctx)
	if err != nil {
		return nil, sourceError(err)
	}
	keys, id := b.Self.Keys()
	now := b.Now()
	g, bundle, err := agent.OpenGrant(keys, id, owner, red.Agent, red.Request, red.Grant, unixTime(now))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGrant, err)
	}
	rec.setGrant(g)
	p, err := b.Policy()
	if err != nil {
		return nil, err
	}
	rec.Policy = hex.EncodeToString(p.Hash[:8])
	role := p.AgentRoles[g.Role]
	if role == nil {
		return nil, fmt.Errorf("%w: unknown agent role", ErrForbidden)
	}
	if err := grantFits(role, g); err != nil {
		return nil, err
	}
	if !b.Rates.Allow(agentRateKey(role.Name), role.MaxPerHour, now) {
		return nil, ErrRateLimited
	}
	until := time.Unix(int64(g.Until), 0) //nolint:gosec // G115: OpenGrant bounded it by the clock
	if err := b.Replay.Insert(GrantReplayKey(red.Request), until.Add(Skew), now); err != nil {
		return nil, err
	}
	ttl := min(role.TTL, until.Sub(now))
	issued, err := b.mint(ctx, role, g, ttl, now, rec)
	if err != nil {
		return nil, err
	}
	end := min(issued.Expires.Unix(), now.Add(ttl).Unix())
	rec.TokenRef, rec.Expires = issued.Ref, time.Unix(end, 0).UTC().Format(time.RFC3339)
	// SealToken refuses only a value outside 1…MaxToken bytes, which every adapter rules out (Forgejo 40, GitHub at
	// most 255, OAuth 2.0 and ssh at most 8192 bytes).
	env, _ := agent.SealToken(keys, bundle, g, issued.Value, uint64(end)) //nolint:gosec // G115: end lies after now
	return &agent.Redeemed{V: agent.Version, Bundle: keys.Bundle().Bytes(), Token: env}, nil
}

// GrantReplayKey is the replay key of a grant: SHA-256("agent-grant" ‖ request id) (BR-41).
func GrantReplayKey(request logs.ID) [32]byte {
	return sha256.Sum256(append([]byte(grantReplay), request[:]...))
}

// agentRateKey is the key of an agent role in RoleRates; the slash keeps it apart from every CI role name.
func agentRateKey(name string) string { return "agent/" + name }

// unixTime returns the Unix seconds of t (the broker's clock lies after 1970).
func unixTime(t time.Time) uint64 { return uint64(t.Unix()) } //nolint:gosec // G115: clock seconds

// grantFits checks that a grant fits the kind of its agent role (BR-42): an SSH key exactly for a role of kind ssh
// (ErrRequest otherwise: the human approved a certificate for a role that mints tokens, or the reverse, after the
// policy changed), and for ssh the grant's host among the role's hosts (ErrForbidden).
func grantFits(role *AgentRole, g *agent.Grant) error {
	if role.SSH == nil {
		if len(g.SSHKey) != 0 {
			return fmt.Errorf("%w: the grant carries an ssh key, the agent role issues no certificate", ErrRequest)
		}
		return nil
	}
	if len(g.SSHKey) == 0 {
		return fmt.Errorf("%w: the agent role issues a certificate, the grant carries no ssh key", ErrRequest)
	}
	if role.SSH.Hosts[g.Host] == nil {
		return fmt.Errorf("%w: the host is not one of the agent role", ErrForbidden)
	}
	return nil
}

// mint resolves the role's credentials, builds its adapter and mints one token (BR-42); for a role of kind ssh it
// certifies the grant's key (sshToken). An adapter failure is ErrUpstream with the adapter's reason, which never holds
// a credential, a token or a response body.
func (b *Broker) mint(ctx context.Context, role *AgentRole, g *agent.Grant, ttl time.Duration, now time.Time,
	rec *Record) (tokens.Issued, error) {
	if role.SSH != nil {
		return b.sshToken(ctx, role, g, ttl, now, rec)
	}
	m, c, err := b.adapter(ctx, role)
	if err != nil {
		return tokens.Issued{}, err
	}
	defer c.CloseIdleConnections()
	issued, err := m.Issue(ctx, ttl, now)
	if err != nil {
		return tokens.Issued{}, fmt.Errorf("%w: agent role %s: %w", ErrUpstream, role.Name, err)
	}
	return issued, nil
}

// sshToken certifies the grant's key for a role of kind ssh (BR-42): a user certificate with the key id
// symbolon-broker:agent:<request id in hex>:<role>, the role's principals and options, valid until now + ttl, and the
// host keys of the grant's host; the value is the canonical CBOR of an agent.SSHToken of at most agent.MaxToken bytes
// (larger is ErrUpstream: the role's principals, options and host keys are too many for one token).
func (b *Broker) sshToken(ctx context.Context, role *AgentRole, g *agent.Grant, ttl time.Duration, now time.Time,
	rec *Record) (tokens.Issued, error) {
	keyID := "symbolon-broker:agent:" + hex.EncodeToString(g.Request[:]) + ":" + role.Name
	line, spec, err := b.signCert(ctx, &role.SSH.SSHSpec, g.SSHKey, keyID, ttl, now, rec)
	if err != nil {
		return tokens.Issued{}, err
	}
	info, _ := crypto.ParseSSHCertificate(line) // a certificate the broker signed with an allowed CA parses
	value := (&agent.SSHToken{V: agent.Version, Cert: info.Blob, Hosts: role.SSH.Hosts[g.Host]}).Encode()
	if len(value) > agent.MaxToken {
		return tokens.Issued{}, errUpstream("agent role %s: the certificate and the host keys exceed %d bytes",
			role.Name, agent.MaxToken)
	}
	return tokens.Issued{Value: value, Expires: time.Unix(int64(spec.ValidBefore), 0), Ref: keyID}, nil //nolint:gosec // G115: clock seconds
}

// adapter builds the adapter of a role with its credentials and HTTP client.
func (b *Broker) adapter(ctx context.Context, role *AgentRole) (minter, *http.Client, error) {
	if role.Forgejo != nil {
		f, err := b.forgejo(ctx, role.Name, role.Forgejo)
		if err != nil {
			return nil, nil, err
		}
		return f, f.Client, nil
	}
	if role.GitHub != nil {
		g := role.GitHub
		k, err := b.value(ctx, g.Key)
		if err != nil {
			return nil, nil, err
		}
		key, err := crypto.ParseRS256Key([]byte(k.Value))
		if err != nil {
			return nil, nil, errUpstream("agent role %s: the key is not an RSA private key of 2048…8192 bits", role.Name)
		}
		c := b.client(nil)
		return &tokens.GitHubApp{API: g.API, AppID: g.AppID, InstallationID: g.InstallationID, Key: key,
			Repositories: g.Repositories, Permissions: g.Permissions, Client: c}, c, nil
	}
	o := role.OAuth2
	secret, err := b.value(ctx, o.ClientSecret)
	if err != nil {
		return nil, nil, err
	}
	roots, err := b.roots(ctx, role.Name, o.CA)
	if err != nil {
		return nil, nil, err
	}
	c := b.client(roots)
	return &tokens.OAuth2{TokenURL: o.TokenURL, ClientID: o.ClientID, ClientSecret: secret.Value, Scopes: o.Scopes,
		Audience: o.Audience, Client: c}, c, nil
}

// forgejo builds the Forgejo adapter of a role (also for the reaper).
func (b *Broker) forgejo(ctx context.Context, name string, f *ForgejoSpec) (*tokens.Forgejo, error) {
	pw, err := b.value(ctx, f.Password)
	if err != nil {
		return nil, err
	}
	roots, err := b.roots(ctx, name, f.CA)
	if err != nil {
		return nil, err
	}
	return &tokens.Forgejo{URL: f.URL, User: f.User, Password: pw.Value, Scopes: f.Scopes,
		Client: b.client(roots)}, nil
}

// roots resolves an adapter's optional CA bundle (nil: the system roots).
func (b *Broker) roots(ctx context.Context, role string, ref *Ref) (*x509.CertPool, error) {
	if ref == nil {
		return nil, nil
	}
	v, err := b.value(ctx, *ref)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(v.Value)) {
		return nil, errUpstream("agent role %s: the ca holds no PEM certificate", role)
	}
	return pool, nil
}

// client returns the adapters' HTTP client (tokens.NewClient unless the broker has its own, for tests).
func (b *Broker) client(roots *x509.CertPool) *http.Client {
	if b.HTTPClient != nil {
		return b.HTTPClient(roots)
	}
	return tokens.NewClient(roots)
}

// ReapTokens deletes the expired broker tokens of every Forgejo agent role of the current policy (BR-43) and
// returns the number deleted per role and the errors.
func (b *Broker) ReapTokens(ctx context.Context) (map[string]int, error) {
	b.mu.RLock()
	p := b.pol
	b.mu.RUnlock()
	if p == nil {
		return nil, nil
	}
	out := map[string]int{}
	var errs []error
	for _, r := range p.AgentRoles {
		if r.Forgejo == nil {
			continue
		}
		n, err := b.reapForgejo(ctx, r)
		out[r.Name] = n
		if err != nil {
			errs = append(errs, fmt.Errorf("agent role %s: %w", r.Name, err))
		}
	}
	return out, errors.Join(errs...)
}

// reapForgejo runs the reaper of one Forgejo role.
func (b *Broker) reapForgejo(ctx context.Context, r *AgentRole) (int, error) {
	f, err := b.forgejo(ctx, r.Name, r.Forgejo)
	if err != nil {
		return 0, err
	}
	defer f.Client.CloseIdleConnections()
	return f.Reap(ctx, b.Now())
}
