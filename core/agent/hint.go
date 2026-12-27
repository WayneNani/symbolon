package agent

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Request hints (23 AG-28…AG-30): a second, symmetric encryption of the request that a locked device can open, so
// that its notification can say which agent asks for what. The key K_hint is known to the account's devices, which
// derive it from the account identity, and to the agent, which gets it inside every decision. A hint decides nothing:
// the device decides only on the signcrypted request it checked while unlocked (AG-9, AG-10).
const (
	hintKeyLabel = "agent-hint-key"
	hintLabel    = "agent-hint"

	// HintSize is the size of every hint: the padded request payload in a CAEAD.
	HintSize = RequestPayload + crypto.Overhead
	// HintSlot is the size of the part of a push ping that carries a hint: the agent's machine id ‖ hint (17 NT-4).
	HintSlot = logs.IDSize + HintSize
)

// ErrNoHint reports a slot that names no known agent or does not open to a fresh request of it (AG-30).
const ErrNoHint Error = "agent: no readable hint"

// hintAD is the associated data of a hint.
type hintAD struct {
	Account logs.ID `cbor:"account"`
	Agent   logs.ID `cbor:"agent"`
}

// HintKey derives K_hint of an agent from the account identity of the current epoch (AG-28).
func HintKey(identity *crypto.AuthorityKeys, agent logs.ID) crypto.Secret {
	label := must(crypto.LabelOf(identity.Generation(), hintKeyLabel))
	return must(crypto.HKDF(identity.Seed(), agent[:], label, crypto.KeySize))
}

// SealHint encrypts the request under K_hint (AG-29); nil without a key, as before the agent's first decision.
func (r *Request) SealHint(key crypto.Secret) []byte {
	if key == nil {
		return nil
	}
	ad := must(cbor.Marshal(hintAD{Account: r.Account, Agent: r.Agent}))
	return must(crypto.CAEADSeal(key, hintLabel, ad, pad(r.Encode(), RequestPayload)))
}

// HintTable is what a device keeps to open hints while it is locked (AG-30): for each agent of the account the name
// the owner gave it and K_hint. It holds no handles, titles or values.
type HintTable struct {
	V       uint64      `cbor:"v"`
	Account logs.ID     `cbor:"account"`
	Agents  []HintAgent `cbor:"agents"`
}

// HintAgent is one agent of a HintTable.
type HintAgent struct {
	Agent logs.ID       `cbor:"agent"`
	Name  string        `cbor:"name"`
	Key   crypto.Secret `cbor:"key"`
}

// String returns crypto.Redacted: the table holds keys.
func (HintTable) String() string { return crypto.Redacted }

// GoString returns crypto.Redacted.
func (HintTable) GoString() string { return crypto.Redacted }

// NewHintTable builds the table of the live agent records of the own account among the items a device read (AG-6).
func NewHintTable(identity *crypto.AuthorityKeys, own logs.ID, list []Candidate) *HintTable {
	t := &HintTable{V: Version, Account: own, Agents: []HintAgent{}}
	for _, c := range list {
		if c.Author != own {
			continue
		}
		if !live(c.Plain) {
			continue
		}
		if r := c.Plain.Agent; r != nil {
			id := logs.ID(r.ID)
			t.Agents = append(t.Agents, HintAgent{Agent: id, Name: c.Plain.Title, Key: HintKey(identity, id)})
		}
	}
	return t
}

// Encode returns the canonical encoding of the table.
func (t *HintTable) Encode() []byte { return must(cbor.Marshal(t)) }

// OpenHint opens the slot of a ping with an encoded table at the device's clock now (AG-30): the agent's name and
// the request. Everything that is not a fresh request of an agent in the table is ErrNoHint.
func OpenHint(table, slot []byte, now uint64) (string, *Request, error) {
	var t HintTable
	if err := cbor.Unmarshal(table, &t); err != nil || t.V != Version {
		return "", nil, ErrNoHint
	}
	if len(slot) != HintSlot {
		return "", nil, ErrNoHint
	}
	id := logs.ID(slot[:logs.IDSize])
	for _, a := range t.Agents {
		if a.Agent != id {
			continue
		}
		r, err := openHint(t.Account, a, slot[logs.IDSize:])
		if err != nil {
			return "", nil, ErrNoHint
		}
		if !r.fresh(now) {
			return "", nil, ErrNoHint
		}
		return a.Name, r, nil
	}
	return "", nil, ErrNoHint
}

// openHint opens one hint of an agent and decodes its request strictly (AG-7).
func openHint(account logs.ID, a HintAgent, hint []byte) (*Request, error) {
	ad := must(cbor.Marshal(hintAD{Account: account, Agent: a.Agent}))
	raw, err := crypto.CAEADOpen(a.Key, hintLabel, ad, hint)
	if err != nil {
		return nil, err
	}
	return decodeRequest(raw)
}
