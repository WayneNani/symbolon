package main

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
)

// What a write does when another device changed the item since the user saw it (04 SY-3a): 'item edit' applies its
// changes to the new revision if they do not touch the same parts; every command that replaces or deletes the whole
// content writes only on the revision it showed.

// itemPart is a part of an item's content that 'item edit' replaces as a whole.
type itemPart struct {
	name string
	same func(a, b *items.Plain) bool
	set  func(dst, src *items.Plain)
}

// fieldsPart is a part made of the fields of some kinds; set replaces the first field of each kind that src has.
func fieldsPart(name string, kinds ...string) itemPart {
	of := func(p *items.Plain) []items.Field {
		var out []items.Field
		for _, f := range p.Fields {
			if slices.Contains(kinds, f.Kind) {
				out = append(out, f)
			}
		}
		return out
	}
	return itemPart{name, func(a, b *items.Plain) bool { return slices.Equal(of(a), of(b)) },
		func(dst, src *items.Plain) {
			for _, k := range kinds {
				i := slices.IndexFunc(src.Fields, func(f items.Field) bool { return f.Kind == k })
				if i >= 0 {
					setField(dst, k, src.Fields[i].Value)
				}
			}
		}}
}

// parts returns the parts of the content that the flags set. A key pair with its passphrase is one part: halves of two
// devices do not fit together.
func (f *itemFlags) parts() []itemPart {
	all := []struct {
		on   bool
		part itemPart
	}{
		{f.title != "", itemPart{"title", func(a, b *items.Plain) bool { return a.Title == b.Title },
			func(dst, src *items.Plain) { dst.Title = src.Title }}},
		{len(f.urls) > 0, itemPart{"URLs", func(a, b *items.Plain) bool { return slices.Equal(a.URLs, b.URLs) },
			func(dst, src *items.Plain) { dst.URLs = src.URLs }}},
		{len(f.tags) > 0, itemPart{"tags", func(a, b *items.Plain) bool { return slices.Equal(a.Tags, b.Tags) },
			func(dst, src *items.Plain) { dst.Tags = src.Tags }}},
		{len(f.signIn) > 0, itemPart{"ways to sign in", func(a, b *items.Plain) bool { return slices.Equal(a.SignIn, b.SignIn) },
			func(dst, src *items.Plain) { dst.SignIn = src.SignIn }}},
		{f.username != "", fieldsPart("user name", items.KindUsername)},
		{f.password || f.generate > 0, fieldsPart("password", items.KindPassword)},
		{f.key, fieldsPart("API key", items.KindAPIKey)},
		{f.secret, fieldsPart("API secret", items.KindAPISecret)},
		{f.passphrase || f.privateKey != "" || f.publicKey != "",
			fieldsPart("SSH key", items.KindSSHPrivateKey, items.KindSSHPublicKey, items.KindPassphrase)},
		{f.totp, itemPart{"TOTP configuration", func(a, b *items.Plain) bool { return sameTOTP(a.TOTP, b.TOTP) },
			func(dst, src *items.Plain) { dst.TOTP = src.TOTP }}},
		{f.notes, itemPart{"notes", func(a, b *items.Plain) bool { return a.Notes == b.Notes },
			func(dst, src *items.Plain) { dst.Notes = src.Notes }}},
	}
	var out []itemPart
	for _, p := range all {
		if p.on {
			out = append(out, p.part)
		}
	}
	return out
}

// sameTOTP compares two TOTP configurations (nil: none) by their encoding.
func sameTOTP(a, b *items.TOTP) bool {
	x, _ := cbor.Marshal(a) // plain structs always encode
	y, _ := cbor.Marshal(b)
	return bytes.Equal(x, y)
}

// mergeEdit applies an edit to the accepted content cur of an item: base is the content the user saw and mine what the
// edit made of it. A part that another device changed to something else meanwhile is a conflict, which the error names
// without values; then nothing is written.
func mergeEdit(base, mine, cur *items.Plain, parts []itemPart) (*items.Plain, error) {
	if cur.Type != base.Type { // a tombstone, too
		return nil, cliError("another device deleted or replaced this item meanwhile; nothing was written")
	}
	if cur.InTrash() {
		return nil, cliError("another device moved this item to the trash meanwhile; nothing was written")
	}
	out := *cur
	out.Fields = slices.Clone(cur.Fields)
	var lost []string
	for _, p := range parts {
		if !p.same(cur, base) && !p.same(cur, mine) {
			lost = append(lost, p.name)
			continue
		}
		p.set(&out, mine)
	}
	if len(lost) > 0 {
		return nil, cliError(fmt.Sprintf("another device changed this item meanwhile (%s); nothing was written. Look at "+
			"it ('symbolon item get') and repeat the edit", strings.Join(lost, ", ")))
	}
	return &out, nil
}

// errChanged refuses a write that would replace a revision the user has not seen.
const errChanged = cliError("another device changed this item meanwhile; nothing was written. Look at it and repeat " +
	"the command")

// seenOnly returns the plaintext of the accepted revision cur if it is still the one with the triple seen.
func seenOnly(cur *items.Revision, seen items.Triple) (*items.Plain, error) {
	p, err := currentPlain(cur)
	if err != nil {
		return nil, err
	}
	if cur.Triple() != seen {
		return nil, errChanged
	}
	return p, nil
}
