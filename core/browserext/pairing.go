package browserext

import (
	"github.com/WayneNani/symbolon/core/crypto"
)

// Pairing is the app's side of a pairing between pair-commit and the user's code (BX-10, BX-11).
type Pairing struct {
	caller string
	commit []byte
	key    *crypto.ExtKey
	nonce  []byte
}

// StartPairing answers a pair-commit of caller: it returns the pairing and the pair-keys message with a fresh key
// and nonce.
func StartPairing(caller string, commit Outer) (*Pairing, Outer) {
	p := &Pairing{caller: caller, commit: commit.Commit, key: crypto.GenerateExtKey(), nonce: nonce()}
	return p, Outer{T: TPairKeys, PK: p.key.Public(), Nonce: p.nonce}
}

// Pending is a pairing whose transcript is fixed and whose code the user has to type into the app.
type Pending struct {
	Caller       string
	th           []byte
	key          crypto.Secret
	codeE, codeA string
}

// Reveal checks the extension's pair-reveal against the commitment (ErrCommit) and derives transcript, codes and
// key. A key of small order is ErrCommit as well (the pairing is denied without a dialog, BX-11).
func (p *Pairing) Reveal(m Outer) (*Pending, error) {
	if m.T != TPairReveal {
		return nil, ErrMessage
	}
	commit, err := crypto.ExtCommit(m.PK, m.Nonce)
	if err != nil {
		return nil, ErrMessage
	}
	if crypto.EqualMAC(commit, p.commit) != nil {
		return nil, ErrCommit
	}
	return pending(p.caller, p.commit, p.key, m.PK, p.key.Public(), p.nonce, m.PK, m.Nonce)
}

// pending derives what both sides share from the transcript: own is the local key, peer the other side's public
// key.
func pending(caller string, commit []byte, own *crypto.ExtKey, peer, aPub, aNonce, ePub, eNonce []byte) (*Pending, error) {
	th, err := crypto.ExtTranscript(caller, commit, aPub, aNonce, ePub, eNonce)
	if err != nil {
		return nil, ErrMessage
	}
	shared, err := own.Shared(peer)
	if err != nil {
		return nil, ErrCommit
	}
	key, _ := crypto.ExtPairKey(shared, th) // 32-byte shared secret and transcript
	codeE, codeA, _ := crypto.ExtCodes(th)
	return &Pending{Caller: caller, th: th, key: key, codeE: codeE, codeA: codeA}, nil
}

// Check compares the code the user typed into the app with code_e in constant time (BX-11).
func (p *Pending) Check(typed string) bool { return crypto.EqualCode(typed, p.codeE) }

// CodeA is the code the app shows after a match, for the user to type into the extension (BX-12).
func (p *Pending) CodeA() string { return p.codeA }

// Key is the pairing key K_pair.
func (p *Pending) Key() crypto.Secret { return p.key }

// Done returns the pair-done message for the pairing id.
func (p *Pending) Done(id []byte) (Outer, error) {
	mac, err := crypto.ExtPairConfirm(p.key, id, p.th)
	if err != nil {
		return Outer{}, ErrMessage
	}
	return Outer{T: TPairDone, ID: id, MAC: mac}, nil
}

// ClientPairing is the extension's side of a pairing (tests and harness; the extension's own code is TypeScript).
type ClientPairing struct {
	caller  string
	key     *crypto.ExtKey
	nonce   []byte
	commit  []byte
	pending *Pending
}

// NewClientPairing starts a pairing and returns the pair-commit message.
func NewClientPairing(caller string) (*ClientPairing, Outer) {
	k := crypto.GenerateExtKey()
	n := nonce()
	commit, _ := crypto.ExtCommit(k.Public(), n) // fresh key and nonce of the right size
	return &ClientPairing{caller: caller, key: k, nonce: n, commit: commit}, Outer{T: TPairCommit, Commit: commit}
}

// Keys takes the app's pair-keys and returns the pair-reveal message and code_e, which the extension shows.
func (c *ClientPairing) Keys(m Outer) (Outer, string, error) {
	if m.T != TPairKeys {
		return Outer{}, "", ErrMessage
	}
	p, err := pending(c.caller, c.commit, c.key, m.PK, m.PK, m.Nonce, c.key.Public(), c.nonce)
	if err != nil {
		return Outer{}, "", err
	}
	c.pending = p
	return Outer{T: TPairReveal, PK: c.key.Public(), Nonce: c.nonce}, p.codeE, nil
}

// Done checks the app's pair-done and the code_a the user typed into the extension (BX-12) and returns the
// pairing id and key.
func (c *ClientPairing) Done(m Outer, typedCodeA string) ([]byte, crypto.Secret, error) {
	if m.T != TPairDone {
		return nil, nil, ErrMessage
	}
	if c.pending == nil {
		return nil, nil, ErrPairing
	}
	if err := crypto.VerifyExtPairConfirm(c.pending.key, m.ID, c.pending.th, m.MAC); err != nil {
		return nil, nil, ErrPairing
	}
	if !crypto.EqualCode(typedCodeA, c.pending.codeA) {
		return nil, nil, ErrPairing
	}
	return m.ID, c.pending.key, nil
}
