package devicelayer

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// titled returns the live items with a title.
func titled(x *transferDesk, v logs.ID, title string) (out []logs.ID) {
	for _, o := range x.Eng.OpenAll(v, x.Eng.VaultState(v).Triples()) {
		if p := plainOf(o.Rev); p.Title == title && !p.InTrash() {
			out = append(out, logs.ID(o.Rev.Header.Item))
		}
	}
	return out
}

// TestRule_IT18_Writes (23 AG-9): what another member wrote counts as checked only after the user saved it in the editor, on the
// revision that the editor showed. Trash and restore, other changes, a move and a copy are no check, and they undo none.
func TestRule_IT18_Writes(t *testing.T) {
	w, x := sharedDesk(t)
	x.sync(w.secrets)
	token := func(title string) *items.Plain {
		return &items.Plain{Type: items.TypeAPIKey, Title: title, Fields: []items.Field{{Kind: items.KindAPIKey, Value: "tok-123-not-a-secret"}}}
	}
	checked := func(step string, v, item logs.ID, want bool) {
		t.Helper()
		_, err := x.CheckAgentSecret(v, items.AgentSecret{Item: items.ID(item)})
		if want && err != nil || !want && !errors.Is(err, ErrSecretAuthor) {
			t.Errorf("%s: %v", step, err)
		}
	}
	copied := func(from, to, item logs.ID, move bool) logs.ID {
		t.Helper()
		out, err := x.Transfer(w.ctx, x.step(from, to, move, item))
		must(t, err)
		return out[0].Copy
	}
	seen := func(item logs.ID) items.Triple {
		s, _ := x.Eng.VaultState(w.shared).Lookup(items.ID(item))
		return s
	}
	restored := func(p *items.Plain) { must(t, Restore(p)) }

	w.bobReads(w.shared)
	w.putPlain(w.bobEng, w.bobD, w.shared, token("bobs"))
	x.sync(w.shared)
	item := titled(x, w.shared, "bobs")[0]
	checked("written by bob", w.shared, item, false)
	first := copied(w.shared, w.secrets, item, false)
	checked("copied", w.secrets, first, false)
	must(t, x.Trash(w.ctx, w.shared, []logs.ID{item}, w.now))
	x.revise(w.shared, item, restored)
	checked("restored", w.shared, item, false)

	// The move brings the item back on its own, because the copy went to the trash meanwhile (04 MV-2).
	y := w.desk(sync.NewMemStore(), true, w.secrets)
	must(t, y.Trash(w.ctx, w.secrets, []logs.ID{first}, w.now))
	heads := 0
	x.link.hook = func(op string) error {
		switch {
		case op == "PutHead":
			heads++
		case heads == 2: // the copy and the trash of the source
			heads++
			y.sync(w.secrets)
			must(t, y.Trash(w.ctx, w.secrets, titled(y, w.secrets, "bobs"), w.now))
		}
		return nil
	}
	x.want(x.step(w.shared, w.secrets, true, item), "source", ErrReplan)
	x.link.hook = nil
	checked("brought back by the move", w.shared, item, false)

	first = copied(w.shared, w.secrets, item, false)
	before := seen(item)
	w.bobTurns(w.shared, "bobs", func(p *items.Plain) { *p = *token("bobs") })
	x.sync(w.shared)
	if again := copied(w.shared, w.secrets, item, false); again != first {
		t.Error("a second copy of the same content (04 MV-4)")
	}
	save := func(seen items.Triple) {
		t.Helper()
		must(t, x.WriteChecked(w.ctx, w.shared, item, seen, func(_ *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
			p, err := cur.Plain()
			p.Unchecked = false
			return p, err
		}))
	}
	save(before)
	checked("saved on another revision", w.shared, item, false)
	save(seen(item))
	checked("saved", w.shared, item, true)
	must(t, x.Trash(w.ctx, w.shared, []logs.ID{item}, w.now))
	x.revise(w.shared, item, restored)
	checked("own restored", w.shared, item, true)
	x.revise(w.shared, item, corrected)
	checked("moved", w.secrets, copied(w.shared, w.secrets, item, true), true)
}
