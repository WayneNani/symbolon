package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
)

// A vault whose item changes do not validate (04 HD-12, OI-308), and what an admin sees before a removal. A removal names
// the last change of the vault. If the chain that the server serves is damaged, the core asks within the operation, after
// the right to write was taken from whoever is removed, and signs exactly the end that it asked about. The CLI only shows
// the question. There is no option that answers it in advance.

// confirmBroken is sync.Config.ConfirmBroken: it shows what is damaged and what the confirmation means. A command that the
// user did not start for a removal or a key change is never asked (env.asks), nor is one without an answer on stdin. The
// data directory stays locked during the question: another command of this device would give whoever is being removed
// the right to write back (05 SH-9).
func (x *device) confirmBroken(b *sync.BrokenHeadsError) bool {
	if x.e.asks == nil {
		return false
	}
	name, known := x.e.asks[b.Vault]
	if !known {
		name = b.Vault.String()
	}
	fmt.Fprintf(x.e.stderr, "\nSECURITY: the item changes that the server serves for the vault %s do not pass the check:\n"+
		"  %v\n"+
		"The removal or key change has to name the last change of the vault. According to the server that is %s.\n"+
		"If you confirm, it names exactly this change. That is final and cannot be taken back:\n"+
		"  - Everybody who gets the damaged changes stops at this vault for good. The way out is a new vault.\n"+
		"  - The server may show the damage only to you, while the changes are intact for the other members. Then they\n"+
		"    stop at the vault from now on. Ask one of them first whether the vault still works there.\n"+
		"If you do not confirm, nothing is signed: the vault keeps its key, and whoever you wanted to remove from it\n"+
		"stays a member.\n",
		name, b.Err, fullHead(b.End))
	return agreed(x.e.heldLine(fmt.Sprintf("Name %s as the last change of the vault, for good? [y/N] ", headLabel(b.End))))
}

// ask lets the rest of the command, or of the step that resets env.asks, ask about a damaged chain. It reads the names of
// the vaults now, because the engine must not be used during the question.
func (x *device) ask() {
	x.e.asks = map[logs.ID]string{}
	vaults, _ := x.reanchorVaults() // without the directory a vault is named by its id
	for _, v := range vaults {
		x.e.asks[v.ID] = oneLine(v.Name)
	}
}

// fullHead names a head with its whole hash, so that two people can compare it.
func fullHead(h logs.HeadBinding) string {
	r, _ := h.Head() // nothing else is offered for a confirmation
	return fmt.Sprintf("change %d, %s", r.Seq, r.Hash)
}

// removalTarget resolves the vault of a removal: by name as every command does, else by an id prefix of at least 8
// digits among the vaults the server lists for the account. A shared vault that does not validate is neither among the
// usable shared vaults nor known by its name.
func (x *device) removalTarget(ctx context.Context, name string) (logs.ID, error) {
	v, err := x.shareableVault(name)
	if !errors.Is(err, sync.ErrNotFound) {
		return v, err
	}
	return x.releaseTarget(ctx, name)
}

// showWaiting shows, before accounts are removed from a vault, the changes signed for them that wait for an anchor (03
// AN-1): the removal makes them usable (05 RV-9). It asks only if there are any.
func (x *device) showWaiting(ctx context.Context, vault logs.ID, accounts []logs.ID) error {
	heads, err := x.eng.HeadsOf(ctx, vault, accounts)
	if err != nil {
		fmtNotice(x.e, "whether changes of the removed account wait in this vault cannot be shown: "+describe(err))
		return nil // the removal checks everything itself
	}
	if len(heads) == 0 {
		return nil
	}
	fmt.Fprintf(x.e.stdout, "These changes to %s were signed with an identity their author has replaced since. They wait "+
		"until that account confirms them; the removal accepts them:\n", x.vaultName(vault))
	var authors []logs.ID
	for _, h := range heads {
		fmt.Fprintf(x.e.stdout, "  change %-4d by %s\n", h.Seq, x.personName(h.Account))
		if !slices.Contains(authors, h.Account) {
			authors = append(authors, h.Account)
		}
	}
	if !yes(x.e, fmt.Sprintf("Go on (ask %s whether they made these changes)? [y/N] ", x.personNames(authors))) {
		return sync.ErrDeclined
	}
	return nil
}

// revoke removes accounts from a vault for a command that the user started: it shows the waiting changes first and lets
// the user decide about a damaged chain.
func (x *device) revoke(ctx context.Context, vault logs.ID, accounts []logs.ID) ([]items.ID, error) {
	if err := x.showWaiting(ctx, vault, accounts); err != nil {
		return nil, err
	}
	x.ask()
	defer func() { x.e.asks = nil }()
	return x.layer().RevokeFrom(ctx, vault, accounts)
}

// vaultRekey completes the key change that an earlier removal, or a rotation of the own account, still owes a vault (05
// RV-7, 03 AN-2), as every sync tries, but with the question about a damaged chain.
func (x *device) vaultRekey(ctx context.Context, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.removalTarget(ctx, name)
	if err != nil {
		return err
	}
	x.ask()
	defer func() { x.e.asks = nil }()
	done, err := x.layer().FinishRotation(ctx, v)
	if err != nil {
		return err
	}
	if !done {
		fmt.Fprintf(x.e.stdout, "Nothing is left to do in %s: its key is up to date.\n", name)
		return nil
	}
	fmt.Fprintf(x.e.stdout, "Changed the key of %s.\n", name)
	return nil
}

// heldLine is line without giving up the locks of the data directories.
func (e *env) heldLine(prompt string) (string, error) {
	fmt.Fprint(e.stderr, text.Display(prompt))
	return readLine(e.reader())
}

// agreed reports whether an answer is "y" or "yes"; no answer is none of them.
func agreed(answer string, err error) bool {
	return err == nil && slices.Contains([]string{"y", "yes"}, strings.ToLower(strings.TrimSpace(answer)))
}
