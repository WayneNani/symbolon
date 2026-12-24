package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
)

// What the CLI says about a vault that another member keeps from an operation (05 RV-9), and about one whose item changes
// contradict its log (04 HD-11). It discards nothing: such a vault is left out of the commands until it is replaced.

// stops reports whether the failed sync err of a vault is a contradiction, and explains it on every run.
func (x *device) stops(ctx context.Context, name string, vault logs.ID, err error) bool {
	c, ok := x.eng.Contradicted(ctx, vault, err)
	if !ok {
		return false
	}
	lines := []string{fmt.Sprintf("%s: %s", name, describe(err)),
		fmt.Sprintf("  entry %d of the vault log, signed by %s, names as the last change of the items: %s", c.Entry,
			x.personNames(c.By), headLabel(c.Named)),
		"  this device accepted before: " + headLabel(c.Own)}
	switch {
	case c.Short:
	case !c.Known:
		lines = append(lines, "  which items this concerns is not known: the server does not prove the content of the named change")
	case len(c.Items) == 0:
		lines = append(lines, "  no item that this device accepted is in doubt")
	default:
		x.eng.FetchAccepted(ctx, vault)
		lines = append(lines, "  in doubt, because the named change does not contain them like this: "+
			strings.Join(x.titles(vault, c.Items), ", "))
	}
	fmtNotice(x.e, strings.Join(lines, "\n"))
	return true
}

// titles names items by their title as far as this device holds their contents, otherwise by their short id.
func (x *device) titles(vault logs.ID, ids []logs.ID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, x.titleOf(vault, id))
	}
	return out
}

func (x *device) titleOf(vault, item logs.ID) string {
	r, err := x.eng.Open(vault, item)
	if err != nil {
		return "item " + shortID(item)
	}
	p, err := r.Plain()
	if err != nil {
		return "item " + shortID(item)
	}
	return fmt.Sprintf("%q (%s)", text.Display(p.Title), shortID(item))
}

// headLabel names a head by its number and the start of its hash.
func headLabel(h logs.HeadBinding) string {
	r, some := h.Head()
	if !some {
		return "none"
	}
	return fmt.Sprintf("change %d (%s)", r.Seq, r.Hash.String()[:8])
}

// explain is describe with the names of the accounts that kept an operation from its end.
func (x *device) explain(err error) string { return explainWith(err, x.personNames) }

func explainWith(err error, names func([]logs.ID) string) string {
	msg := describe(err)
	var r *sync.RaceError
	if !errors.As(err, &r) {
		return msg
	}
	return msg + "; changing it all the time: " + names(r.Writers)
}

// describeBarrier explains a contradiction of a vault's items and its log (04 HD-11); "" for any other error.
func describeBarrier(err error) string {
	var b *items.BarrierError
	if !errors.As(err, &b) {
		return ""
	}
	if errors.Is(b, items.ErrMissing) {
		return "the server withholds item changes of this vault that an entry of its log names. Nothing older is in doubt; if " +
			"this stays, do not trust the server"
	}
	return "SECURITY: the item changes of this vault contradict an entry of its log that fixes them (somebody was removed or " +
		"demoted, or the key was changed): the server, or a former member with it, inserted, replaced or withheld changes. " +
		"This device writes nothing there and discards nothing; the apps still show what they accepted before. The way out " +
		"is a new vault: copy into it what you have checked, and share that one"
}
