package testvectors

import (
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// vaultLogWorld is the fixed account and vault of vault-log.json: a shared vault whose only admin is the account.
type vaultLogWorld struct {
	acct  *logs.AccountLog
	ident *crypto.AuthorityKeys
	vault logs.ID
	gen   *logs.Entry // vault genesis
}

// Account implements logs.Resolver.
func (w *vaultLogWorld) Account(id logs.ID) (*logs.AccountLog, error) {
	if id != w.acct.Account() {
		return nil, errVecUnauthorised
	}
	return w.acct, nil
}

// Org implements logs.Resolver: the vault has no org.
func (w *vaultLogWorld) Org(logs.OrgRef) (*logs.OrgLog, error) { return nil, errVecUnauthorised }

func newVaultLogWorld() (*vaultLogWorld, error) {
	d, _, err := account.Create(account.Options{Platform: seq(0x40, 32), Storage: logs.StorageHardware, Name: "vector"})
	if err != nil {
		return nil, err
	}
	w := &vaultLogWorld{acct: d.Log(), ident: d.Identity(), vault: logs.ID(vaultID)}
	w.gen = w.entry(nil, 0, logs.TypeGenesis, logs.VaultGenesisBody{Vault: w.vault,
		Owner: logs.Owner{Account: &logs.AccountRef{Account: w.acct.Account(), Genesis: w.acct.GenesisKid()}},
		Kind:  logs.VaultShared, TKCommit: logs.TKCommit(w.vault, 0, seq(0x30, 32))})
	return w, nil
}

// entry signs the vault-log entry after prev, in format version v (0: the lowest one, EV-1).
func (w *vaultLogWorld) entry(prev *logs.Entry, v uint64, typ string, body any) *logs.Entry {
	d := logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: w.vault}, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: w.acct.Account(), Ref: w.acct.Head()}}}
	if prev != nil {
		p := prev.Hash()
		d.Seq, d.Prev = prev.Seq+1, &p
	}
	e, err := logs.NewEntry(d)
	if err != nil {
		panic(err) // the bodies are fixed
	}
	if v != 0 {
		e.V = v
	}
	return e.Sign(w.ident)
}

// rotate is a rotate to epoch that names head.
func (w *vaultLogWorld) rotate(prev *logs.Entry, v, epoch uint64, head logs.HeadBinding) *logs.Entry {
	return w.entry(prev, v, logs.TypeRotate, logs.VaultRotateBody{Epoch: epoch,
		TKCommit: logs.TKCommit(w.vault, epoch, seq(0x30, 32)), Envelopes: []logs.EnvelopeRef{}, Head: head})
}

// head signs a head without items (04 HD-8) after the steps for the position of at.
func (w *vaultLogWorld) head(at *logs.Entry, steps ...items.Step) (items.Step, error) {
	st := items.NewVaultState(items.ID(w.vault))
	a := sync.NewAuthority(w)
	log, err := logs.ReplayVault(w.vault, w, []*logs.Entry{w.gen})
	if err != nil {
		return items.Step{}, err
	}
	a.AddVault(log)
	if _, err := st.AcceptChain(&items.Reader{Authority: a}, steps, items.BlobMap{}); err != nil {
		return items.Step{}, err
	}
	h, err := st.NextHead(w.ident, items.LogRef{Seq: at.Seq, Hash: items.Hash(at.Hash())}, w.author(), nil)
	if err != nil {
		return items.Step{}, err
	}
	return *h, nil
}

func (w *vaultLogWorld) author() items.Author {
	r := w.acct.Head()
	return items.Author{Account: items.ID(w.acct.Account()), Ref: items.LogRef{Seq: r.Seq, Hash: items.Hash(r.Hash)}}
}

// check replays the log and accepts the chain of heads under it.
func (w *vaultLogWorld) check(log []*logs.Entry, chain []items.Step) error {
	l, err := logs.ReplayVault(w.vault, w, log)
	if err != nil {
		return err
	}
	a := sync.NewAuthority(w)
	a.AddVault(l)
	_, err = items.NewVaultState(items.ID(w.vault)).AcceptChain(&items.Reader{Authority: a}, chain, items.BlobMap{})
	return err
}

// bindingOf names the head of a step.
func bindingOf(s items.Step) logs.HeadBinding {
	sh, err := items.DecodeSignedHead(s.Head)
	if err != nil {
		panic(err) // built here
	}
	return logs.BindHead(logs.HeadRef{Seq: sh.Head.Seq, Hash: logs.Hash(sh.HeadHash)})
}

func vaultLogErrorClass(err error) (string, error) {
	switch {
	case errors.Is(err, logs.ErrMalformed):
		return "malformed", nil
	case errors.Is(err, items.ErrFork):
		return "fork", nil
	case errors.Is(err, items.ErrMissing):
		return "missing", nil
	}
	return "", fmt.Errorf("unexpected error %w", err)
}

func encodeAll(entries []*logs.Entry) string {
	out := make([][]byte, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Encode())
	}
	return h(mustCBOR(out))
}

func genVaultLog() (*File, error) {
	w, err := newVaultLogWorld()
	if err != nil {
		return nil, err
	}
	f := &File{Construction: "vault-log", Spec: "03 §5.1 (VL-11, VL-12), 03 §9 (EV-2), 04 §2 (HD-11)",
		Notes: "Entries that name the last head which counts. common.account_log is the account log of the vault's only " +
			"admin (a CBOR array of encoded entries as byte strings), common.signer_seed the 160-byte A9 seed of its " +
			"identity, common.vault the vault id, common.genesis the encoded first entry of the vault log. Vectors with an input entry: decode the entry strictly, verify its " +
			"signature under log/vault; the output has its version, type, entry hash and the encoded field head (f6 " +
			"for null). They stand alone and follow no log. Vectors with an input vault_log: replay the log (genesis, " +
			"then these entries, encoded as account_log), then accept the chain heads (a CBOR array of signed heads as byte strings, no " +
			"items) from an empty state. error: malformed (logs.ErrMalformed, by the log), fork (items.ErrFork) and " +
			"missing (items.ErrMissing), by the chain. Signatures are hedged (fixed test randomness here).",
		Common: map[string]string{"account_log": encodeAll(w.acct.Entries()), "signer_seed": h(w.ident.Seed()),
			"vault": h(w.vault[:]), "genesis": h(w.gen.Encode())}}
	f.Vectors = w.entryVectors()
	chains, err := w.chainVectors()
	f.Vectors = append(f.Vectors, chains...)
	return f, err
}

// entryVectors has each kind of entry that carries head, with a head and with null.
func (w *vaultLogWorld) entryVectors() []Vector {
	var out []Vector
	other := logs.ID(seq(0x70, 16))
	for _, b := range []struct {
		name string
		head logs.HeadBinding
	}{{"a head", logs.BindHead(logs.HeadRef{Seq: 300, Hash: logs.Hash(seq(0x80, 32))})}, {"null", logs.NoHead()}} {
		for _, k := range []struct {
			typ  string
			body any
		}{
			{logs.TypeRevoke, logs.RevokeBody{Principal: other, Head: b.head}},
			{logs.TypeRotate, logs.VaultRotateBody{Epoch: 1, TKCommit: logs.Hash(seq(0x90, 32)),
				Envelopes: []logs.EnvelopeRef{}, Head: b.head}},
			{logs.TypeSetRole, logs.VaultSetRoleBody{Principal: other, Role: logs.RoleRead, Head: b.head}},
			{logs.TypeResolveFork, logs.VaultResolveForkBody{
				Abandoned: logs.LogRef{Seq: 1, Hash: logs.Hash(seq(0xa0, 32))}, Head: b.head}},
			{logs.TypeAnchor, logs.VaultAnchorBody{Release: []logs.ID{other}, Head: b.head}},
		} {
			e := w.entry(w.gen, 0, k.typ, k.body)
			hash := e.Hash()
			out = append(out, Vector{Name: k.typ + " with " + b.name, Input: map[string]string{"entry": h(e.Encode())},
				Output: map[string]string{"v": strconv.FormatUint(e.V, 10), "type": e.Type, "hash": h(hash[:]),
					"head": h(mustCBOR(b.head))}, Valid: true})
		}
	}
	return out
}

// chainCase is a log and a chain of heads; rule and class are empty if both are accepted.
type chainCase struct {
	name, rule, class string
	log               []*logs.Entry
	heads             []items.Step
}

// chainVectors has pairs of a log and a chain with their verdict.
func (w *vaultLogWorld) chainVectors() ([]Vector, error) {
	cases, err := w.chainCases()
	if err != nil {
		return nil, err
	}
	var out []Vector
	for _, c := range cases {
		class := ""
		if err := w.check(c.log, c.heads); err != nil {
			if class, err = vaultLogErrorClass(err); err != nil {
				return nil, fmt.Errorf("case %q: %w", c.name, err)
			}
		}
		if class != c.class {
			return nil, fmt.Errorf("case %q: got %q, want %q", c.name, class, c.class)
		}
		heads := make([][]byte, 0, len(c.heads))
		for _, s := range c.heads {
			heads = append(heads, s.Head)
		}
		out = append(out, Vector{Name: c.name, Input: map[string]string{"vault_log": encodeAll(c.log[1:]),
			"heads": h(mustCBOR(heads))}, Valid: class == "", Error: class, Rule: c.rule})
	}
	return out, nil
}

func (w *vaultLogWorld) chainCases() ([]chainCase, error) {
	first, err := w.head(w.gen)
	if err != nil {
		return nil, err
	}
	second, err := w.head(w.gen, first)
	if err != nil {
		return nil, err
	}
	bound := w.rotate(w.gen, 0, 1, bindingOf(first))
	empty := w.rotate(w.gen, 0, 1, logs.NoHead())
	after, err := w.head(bound, first)
	if err != nil {
		return nil, err
	}
	afterEmpty, err := w.head(empty)
	if err != nil {
		return nil, err
	}
	absent, otherHash := logs.HeadBinding{}, logs.BindHead(logs.HeadRef{Seq: 0, Hash: logs.Hash(seq(0x80, 32))})
	higher := w.rotate(w.gen, 0, 1, bindingOf(second))
	log := func(es ...*logs.Entry) []*logs.Entry { return slices.Concat([]*logs.Entry{w.gen}, es) }
	chain := func(s ...items.Step) []items.Step { return s }
	return []chainCase{
		{"the chain ends at the named head", "", "", log(bound), chain(first)},
		{"the chain goes on after the named head", "", "", log(bound), chain(first, after)},
		{"null, and the first head follows the entry", "", "", log(empty), chain(afterEmpty)},
		{"null, and no head", "", "", log(empty), nil},
		{"a second entry names the same head", "", "", log(bound, w.rotate(bound, 0, 2, bindingOf(first))), chain(first)},
		{"an entry without head before the first one with it", "", "",
			log(w.rotate(w.gen, 0, 1, absent)), chain(first, second)},
		{"a later head for a position before the entry", "HD-11", "fork", log(bound), chain(first, second)},
		{"another head at the named seq", "HD-11", "fork", log(w.rotate(w.gen, 0, 1, otherHash)), chain(first)},
		{"null, and a head for a position before the entry", "HD-11", "fork", log(empty), chain(first)},
		{"the chain ends before the named head", "HD-11", "missing", log(higher), chain(first)},
		{"no head although the entry names head 0", "HD-11", "missing", log(bound), nil},
		{"version 3 without head", "VL-11", "malformed", log(w.rotate(w.gen, 3, 1, absent)), nil},
		{"head in version 2", "EV-2", "malformed", log(w.rotate(w.gen, 2, 1, bindingOf(first))), chain(first)},
		{"head in an anchor without release", "VL-11", "malformed",
			log(w.entry(w.gen, 0, logs.TypeAnchor, logs.VaultAnchorBody{Head: bindingOf(first)})), chain(first)},
		{"head.seq falls", "VL-11", "malformed", log(higher, w.rotate(higher, 0, 2, bindingOf(first))), chain(first, second)},
		{"the same seq with another hash", "VL-11", "malformed", log(bound, w.rotate(bound, 0, 2, otherHash)), chain(first)},
		{"null after a head", "VL-11", "malformed", log(bound, w.rotate(bound, 0, 2, logs.NoHead())), chain(first)},
		{"no head after an entry with head", "VL-12", "malformed", log(bound, w.rotate(bound, 0, 2, absent)), chain(first)},
	}, nil
}
