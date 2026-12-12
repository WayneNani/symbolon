package harness_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
)

// sshBrokerFunc is a broker stand-in for the agent side: it opens the grant with the broker machine's keys and
// answers with the token value cert(grant) returns.
type sshBrokerFunc struct {
	w    *agentworld.World
	br   *agentworld.Agent
	cert func(g *agent.Grant) []byte
	seen []*agent.Redemption
}

func (b *sshBrokerFunc) Redeem(_ context.Context, red *agent.Redemption) (*agent.Redeemed, error) {
	b.seen = append(b.seen, red)
	keys := b.br.Machine.Identity().Keys()
	g, ab, err := agent.OpenGrant(keys, b.br.ID(), b.w.Device.Log(), red.Agent, red.Request, red.Grant, b.w.Clock)
	if err != nil {
		return nil, err
	}
	tok, err := agent.SealToken(keys, ab, g, b.cert(g), g.Until)
	if err != nil {
		return nil, err
	}
	return &agent.Redeemed{V: agent.Version, Bundle: keys.Bundle().Bytes(), Token: tok}, nil
}

// TestRule_AG_SSHKeySubstitution (23 AG-20, AG-21; 22 BR-42; M18b K1, S6): the key the broker certifies is the one
// in the request the human approved (its fingerprint is in the dialog): the grant carries it sealed to the broker,
// the redemption has no place for another key (a body with one does not decode), and the agent side refuses a
// certificate for any other key, so the network between agent and broker, or a broker that certifies the wrong key,
// gets no certificate used.
func TestRule_AG_SSHKeySubstitution(t *testing.T) {
	w := agentworld.New(t)
	ag, br := w.NewAgent(), w.NewAgent()
	kid := br.Machine.Identity().Keys().Kid()
	ag.Register("claude-ci", items.AgentSecret{Handle: "web", Hosts: []string{"web-01.example.org"}, Window: 120,
		Broker: &items.AgentBroker{Machine: items.ID(br.ID()), Kid: kid[:], Role: "deploy-ssh", SSH: true}})
	ca, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	host, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	certFor := func(key []byte) []byte {
		line, err := ca.SignSSHCertificate(key, crypto.SSHCertSpec{Type: crypto.SSHCertUser, KeyID: "k", Serial: 1,
			Principals: []string{"deploy"}, ValidAfter: w.Clock - 60, ValidBefore: w.Clock + 120})
		if err != nil {
			t.Fatal(err)
		}
		info, _ := crypto.ParseSSHCertificate(line)
		return (&agent.SSHToken{V: 1, Cert: info.Blob, Hosts: []items.SSHHostRule{{Key: host.PublicBlob()}}}).Encode()
	}
	attacker, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	key, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	ask := func(b *sshBrokerFunc) (*agent.Request, *agent.Decision, error) {
		now := func() time.Time { return time.Unix(int64(w.Clock), 0) } //nolint:gosec // G115: clock seconds
		asker := agentclient.New(ag.Machine, now, func(context.Context, time.Duration) error {
			w.Clock += 2
			w.DecideAll(true)
			return nil
		}, 0).WithBroker(b)
		return asker.Ask(w.Ctx, ag.Session(), agent.Params{Handle: "web", Host: "web-01.example.org",
			Mode: agent.ModeProxy, Window: 120, SSHKey: key.PublicBlob()}, time.Minute)
	}

	// Honest: the grant carries the request's key, the certificate is for it.
	honest := &sshBrokerFunc{w: w, br: br, cert: func(g *agent.Grant) []byte {
		if !bytes.Equal(g.SSHKey, key.PublicBlob()) {
			t.Fatal("the grant does not carry the request's key")
		}
		return certFor(g.SSHKey)
	}}
	r, d, err := ask(honest)
	if err != nil {
		t.Fatalf("honest: %v", err)
	}
	if _, info, err := agent.OpenSSHToken(r, d.Value); err != nil || !bytes.Equal(info.Key, key.PublicBlob()) {
		t.Fatalf("honest certificate: %v", err)
	}
	// A redemption body with a key of the attacker does not decode at the broker.
	body, _ := cbor.Marshal(map[string]any{"v": 1, "agent": honest.seen[0].Agent, "request": honest.seen[0].Request,
		"grant": honest.seen[0].Grant, "ssh_key": attacker.PublicBlob()})
	if _, err := agent.DecodeRedemption(body); !errors.Is(err, agent.ErrMalformed) {
		t.Fatalf("redemption with a key: %v", err)
	}
	// A broker (or whoever answers in its place with its keys) certifies the attacker's key: refused.
	wrong := &sshBrokerFunc{w: w, br: br, cert: func(*agent.Grant) []byte { return certFor(attacker.PublicBlob()) }}
	if _, _, err := ask(wrong); !errors.Is(err, agent.ErrGrant) {
		t.Fatalf("certificate for another key: %v", err)
	}
	// A plain value instead of an SSH token: refused as well.
	value := &sshBrokerFunc{w: w, br: br, cert: func(*agent.Grant) []byte { return []byte("tok-123-not-a-secret") }}
	if _, _, err := ask(value); !errors.Is(err, agent.ErrGrant) {
		t.Fatalf("value instead of a certificate: %v", err)
	}
}
