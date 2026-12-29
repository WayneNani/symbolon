package testvectors

import (
	"errors"
	"fmt"
	"strconv"

	fx "github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// errVecUnauthorised is what the vector reader's log authority answers for an author without write right.
var errVecUnauthorised = errors.New("testvectors: author has no write right")

// vecAuthority answers the log questions of items.Reader from the inputs of one vector: the epoch at the vault-log
// position, the author's identity and whether the author may write.
type vecAuthority struct {
	epoch      uint64
	bundle     *crypto.Bundle
	authorised bool
}

func (a vecAuthority) VaultEpoch(items.ID, items.LogRef) (uint64, error) { return a.epoch, nil }

func (a vecAuthority) Writer(items.ID, items.LogRef, items.Author) (items.Identity, error) {
	if !a.authorised {
		return items.Identity{}, errVecUnauthorised
	}
	return items.Identity{Bundle: a.bundle}, nil
}

func (a vecAuthority) Barriers(items.ID) ([]items.Barrier, error) { return nil, nil }

type vecKeys struct{ tk crypto.Secret }

func (k vecKeys) TK(items.ID, uint64) (crypto.Secret, error) { return k.tk, nil }

// itemCase is one item vector: the reader's view and the blob.
type itemCase struct {
	vault      []byte
	tk         []byte
	author     *crypto.AuthorityKeys
	epoch      uint64
	authorised bool
	blob       []byte
}

func (c itemCase) input() map[string]string {
	return map[string]string{"vault": h(c.vault), "tk": h(c.tk), "author_seed": h(c.author.Seed()),
		"epoch": strconv.FormatUint(c.epoch, 10), "authorised": strconv.FormatBool(c.authorised), "blob": h(c.blob)}
}

func (c itemCase) open() (*items.Revision, error) {
	r := items.Reader{Authority: vecAuthority{c.epoch, c.author.Bundle(), c.authorised}, Keys: vecKeys{c.tk}}
	b, err := items.DecodeBlob(c.blob)
	if err != nil {
		return nil, err
	}
	return r.Open(items.ID(c.vault), items.Triple{Item: b.Header.Item, Rev: b.Header.Rev, Blob: b.Hash}, c.blob)
}

// itemErrorClass maps an error of items.Reader.Open to the class of the vectors.
func itemErrorClass(err error) (string, error) {
	switch {
	case errors.Is(err, items.ErrIntegrity):
		return "integrity", nil
	case errors.Is(err, items.ErrEpoch):
		return "epoch", nil
	case errors.Is(err, errVecUnauthorised):
		return "unauthorised", nil
	}
	return "", fmt.Errorf("unexpected error %w", err)
}

// editBlob decodes a blob, lets edit change its header and re-encodes it canonically (the signature then no longer
// covers the header).
func editBlob(blob []byte, edit func(h map[string]any)) []byte {
	var w struct {
		Header    map[string]any `cbor:"header"`
		WrappedIK []byte         `cbor:"wrapped_ik"`
		Body      []byte         `cbor:"body"`
		Sig       fx.RawMessage  `cbor:"sig"`
	}
	if err := fx.Unmarshal(blob, &w); err != nil {
		panic(err)
	}
	edit(w.Header)
	return mustCBOR(w)
}

// editBody flips the first byte of the body ciphertext inside a blob.
func editBody(blob []byte) []byte {
	var w struct {
		Header    fx.RawMessage `cbor:"header"`
		WrappedIK []byte        `cbor:"wrapped_ik"`
		Body      []byte        `cbor:"body"`
		Sig       fx.RawMessage `cbor:"sig"`
	}
	if err := fx.Unmarshal(blob, &w); err != nil {
		panic(err)
	}
	w.Body = flip(w.Body, 0)
	return mustCBOR(w)
}

func genItem() (*File, error) {
	f := &File{Construction: "item", Spec: "04 §1 (IT-1…IT-6), 02 §11 (wrap/ik)",
		Notes: "blob is an item revision as the server stores it: CBOR {header, wrapped_ik, body, sig}. A reader " +
			"opens it for vault with the vault key tk, believes that the vault log at header.vault_log has epoch " +
			"epoch and that author_seed (the 176-byte A9 seed of the author's identity) is the identity of " +
			"header.author, and that this author holds a write right (authorised). Output plain is the canonical " +
			"CBOR of the item plaintext (padding removed), hash the blob hash H(blob). Sealing is randomised (fresh " +
			"IK, ik_kid, nonces, hedged signatures; fixed test randomness here), so blobs are only opened. error: " +
			"integrity (items.ErrIntegrity), epoch (items.ErrEpoch), unauthorised (the log authority refuses the " +
			"author). Bad padding (IT-2) is covered by core/items TestPadNegative and TestOpenRules, not here: a " +
			"blob with bad padding needs a writer that skips the padding."}
	tk := seq(0x30, crypto.KeySize)
	author, other := authority("item-author"), authority("item-other")
	vault, item := items.ID(vaultID), items.ID(itemID)
	var accountRef items.Author
	copy(accountRef.Account[:], accountID)
	accountRef.Ref = items.LogRef{Seq: 3, Hash: items.Hash(seq(0x50, 32))}
	params := items.SealParams{Epoch: 2, VaultLog: items.LogRef{Seq: 7, Hash: items.Hash(seq(0x60, 32))},
		Author: accountRef}
	login := &items.Plain{Type: "login", Title: "Example", URLs: []string{"https://example.org"},
		Fields: []items.Field{{Kind: "username", Value: "alice"}, {Kind: "password", Value: "correct horse"}}}
	rev0, err := items.Seal(items.NewRevisionKey(vault, item, 0, nil), tk, author, params, login)
	if err != nil {
		return nil, err
	}
	changed := &items.Plain{Type: "login", Title: "Example (Grüße)", URLs: []string{"https://example.org"},
		Fields:    []items.Field{{Kind: "username", Value: "alice"}, {Kind: "password", Value: "battery staple"}},
		PwChanged: 1_800_000_000,
		SignIn:    []items.SignIn{{Kind: items.SignInSecurityKey, Where: "Schlüssel A"}, {Kind: items.SignInCodes}}}
	prev := rev0.Hash
	rev1, err := items.Seal(items.NewRevisionKey(vault, item, 1, &prev), tk, author, params, changed)
	if err != nil {
		return nil, err
	}
	note := &items.Plain{Type: "note", Title: "Notiz", Notes: "zweite Zeile\nund mehr"}
	other0, err := items.Seal(items.NewRevisionKey(vault, items.ID(seq(0x70, 16)), 0, nil), tk, author, params, note)
	if err != nil {
		return nil, err
	}
	base := itemCase{vault: vaultID, tk: tk, author: author, epoch: 2, authorised: true, blob: rev0.Bytes}
	pos := []struct {
		name string
		c    itemCase
	}{
		{"login, revision 0", base},
		{"login, revision 1 (prev = hash of revision 0)", itemCase{vaultID, tk, author, 2, true, rev1.Bytes}},
		{"note, revision 0", itemCase{vaultID, tk, author, 2, true, other0.Bytes}},
	}
	for _, p := range pos {
		r, err := p.c.open()
		if err != nil {
			return nil, fmt.Errorf("positive case %q: %w", p.name, err)
		}
		pl, err := r.Plain()
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, Vector{Name: p.name, Input: p.c.input(),
			Output: map[string]string{"plain": h(mustCBOR(pl)), "hash": h(r.Hash[:])}, Valid: true})
	}
	with := func(edit func(c *itemCase)) itemCase {
		c := base
		edit(&c)
		return c
	}
	neg := []struct {
		name, rule string
		c          itemCase
	}{
		{"opened as a revision of another vault", "IT-1", with(func(c *itemCase) { c.vault = seq(0xc1, 16) })},
		{"header vault rewritten to the reader's vault", "IT-1", with(func(c *itemCase) {
			c.vault = seq(0xc1, 16)
			c.blob = editBlob(c.blob, func(h map[string]any) { h["vault"] = seq(0xc1, 16) })
		})},
		{"header item rewritten (moved to another item)", "IT-1", with(func(c *itemCase) {
			c.blob = editBlob(c.blob, func(h map[string]any) { h["item"] = seq(0x70, 16) })
		})},
		{"header epoch rewritten", "IT-1", with(func(c *itemCase) {
			c.epoch = 3
			c.blob = editBlob(c.blob, func(h map[string]any) { h["epoch"] = uint64(3) })
		})},
		{"body modified", "IT-1", with(func(c *itemCase) { c.blob = editBody(c.blob) })},
		{"signed by another identity than the author's", "IT-3", with(func(c *itemCase) { c.author = other })},
		{"author without write right", "IT-3", with(func(c *itemCase) { c.authorised = false })},
		{"epoch other than the vault log's at vault_log", "IT-6", with(func(c *itemCase) { c.epoch = 3 })},
		{"wrong vault key", "", with(func(c *itemCase) { c.tk = seq(0x31, crypto.KeySize) })},
	}
	for _, n := range neg {
		_, err := n.c.open()
		if err == nil {
			return nil, fmt.Errorf("negative case %q was accepted", n.name)
		}
		class, err := itemErrorClass(err)
		if err != nil {
			return nil, fmt.Errorf("negative case %q: %w", n.name, err)
		}
		f.Vectors = append(f.Vectors, Vector{Name: n.name, Input: n.c.input(), Valid: false, Error: class,
			Rule: n.rule})
	}
	return f, nil
}
