package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// maxOffers is how many waiting vaults one command describes; 'vault list --after' goes on from there.
const maxOffers = 20

const (
	vaultAcceptUsage  = "vault accept <vault id> [--name <contact>]"
	vaultDeclineUsage = "vault decline <vault id>"
)

// cmdVaultConsent handles 'vault accept' and 'vault decline' (05 SH-11).
func cmdVaultConsent(ctx context.Context, e *env, sub string, args []string) error {
	fs := flags(e, "vault "+sub, "<vault id>")
	name := ""
	usage := vaultDeclineUsage
	if sub == "accept" {
		usage = vaultAcceptUsage
		fs = flags(e, "vault accept", "<vault id> [--name <contact>]")
		fs.StringVar(&name, "name", "", "your name for the account that owns the vault")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("%s", usage)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if sub == "decline" {
		return x.vaultDecline(ctx, pos[0])
	}
	return x.vaultAccept(ctx, pos[0], name)
}

// waitingVault returns the waiting vault that an id prefix of at least 8 digits names.
func (x *device) waitingVault(name string) (logs.ID, bool) {
	if len(name) < 8 {
		return logs.ID{}, false
	}
	for _, v := range x.pending {
		if strings.HasPrefix(v.String(), name) {
			return v, true
		}
	}
	return logs.ID{}, false
}

// vaultAccept shows the owner of a vault that waits, or that is in use from before this client asked, and makes the
// owner a contact after a question (05 SH-11, 02 PN-1).
func (x *device) vaultAccept(ctx context.Context, arg, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	v, ok := x.waitingVault(arg)
	if !ok {
		var err error
		if v, err = x.resolveVault(arg); err != nil {
			return err
		}
		if x.eng.OwnerAccepted(v) {
			fmt.Fprintf(x.e.stdout, "Vault %s is in use; its owner is accepted.\n", x.vaultName(v))
			return nil
		}
	}
	o, err := x.eng.VaultOffer(ctx, v)
	if err != nil {
		return err
	}
	if o.Owner.Org != nil {
		return cliError(fmt.Sprintf("vault %s belongs to the org %s, which this device did not join: ask for an "+
			"invitation and run 'symbolon org join <invitation>'", shortID(v), o.Owner.Org.Org))
	}
	owner := *o.Owner.Account
	if name, err = x.ownerName(owner.Account, name); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Vault %s (you: %s) belongs to %s\n  account:       %s\n  safety number: %s\n"+
		"Any server can make up an account and share a vault with you. Ask %s whether the vault is theirs, and compare "+
		"the safety number in person or by a call.\nWith your acceptance the account becomes a contact: this device then "+
		"uses every vault it shares with you.\n", shortID(v), o.Role, name, owner.Account, o.SafetyNumber, name)
	x.hold.reopen = true
	if !yes(x.e, fmt.Sprintf("Accept %s? [y/N] ", oneLine(name))) {
		return sync.ErrDeclined
	}
	if _, err := x.eng.AcceptOwner(ctx, owner); err != nil {
		return x.keyChange(ctx, owner.Account, err)
	}
	if err := x.rememberContact(ctx, name, owner.Account); err != nil {
		return err
	}
	if err := x.refreshShared(ctx); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Accepted %s. After comparing the safety number, record it with:\n  symbolon contact verify "+
		"%s <safety number>\n", name, name)
	return nil
}

// ownerName returns the contact name of an account, which the user must give for a new contact. The name of another
// contact is refused: it would make one account pass for the other.
func (x *device) ownerName(id logs.ID, name string) (string, error) {
	if stored, known := x.contactOf(id); known {
		return stored, nil
	}
	if name == "" {
		return "", usageErr("say who owns the vault: %s", vaultAcceptUsage)
	}
	if err := checkLocalName(name); err != nil {
		return "", err
	}
	rs, err := x.records(devicelayer.TagContact)
	if err != nil {
		return "", err
	}
	for _, r := range rs {
		if r.Name == name {
			return "", usageErr("%q is already the name of another contact", name)
		}
	}
	return name, nil
}

// vaultDecline stops using a vault that is in use from before this client asked (05 SH-11).
func (x *device) vaultDecline(ctx context.Context, arg string) error {
	if v, ok := x.waitingVault(arg); ok {
		fmt.Fprintf(x.e.stdout, "Vault %s is not used on this device; it stays that way until you accept its owner.\n",
			shortID(v))
		return nil
	}
	v, err := x.resolveVault(arg)
	if err != nil {
		return err
	}
	if x.eng.OwnerAccepted(v) {
		return cliError("the owner of this vault is accepted; ask an admin of the vault to end the sharing")
	}
	name := x.vaultName(v)
	if err := x.eng.DeclineVault(ctx, v); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Vault %s (%s) is no longer used on this device.\n", name, shortID(v))
	return nil
}

// waitingSince returns the vault that 'vault list --after' names; the empty name starts at the first.
func waitingSince(arg string) (logs.ID, error) {
	if arg == "" {
		return logs.ID{}, nil
	}
	v, err := parseID(arg)
	if err != nil {
		return logs.ID{}, usageErr("--after needs the full vault id that the last list named")
	}
	return v, nil
}

// listWaiting prints the vaults after the vault after that wait for the acceptance of their owner. Their names and
// contents stay unread.
func (x *device) listWaiting(ctx context.Context, after logs.ID) {
	page := x.layer().Offers(ctx, x.pending, after, maxOffers)
	if len(page.Offers) > 0 {
		fmt.Fprintln(x.e.stdout, "Waiting for your acceptance, not used on this device (symbolon vault accept <vault id>):")
	}
	for _, o := range page.Offers {
		fmt.Fprintf(x.e.stdout, "  %s  %s\n", o.Vault, x.offerLine(o))
	}
	if page.Next != nil {
		fmt.Fprintf(x.e.stdout, "More vaults may wait: symbolon vault list --after %s\n", page.Next)
	}
}

// waitingLine says in 'status' how many vaults wait, "" for none.
func (x *device) waitingLine(ctx context.Context) string {
	page := x.layer().Offers(ctx, x.pending, logs.ID{}, maxOffers)
	n := strconv.Itoa(len(page.Offers))
	if page.Next != nil {
		n = "at least " + n
	} else if len(page.Offers) == 0 {
		return ""
	}
	return "Vaults waiting:      " + n + " not used until you accept their owner (symbolon vault list)"
}

func (x *device) offerLine(o devicelayer.Offer) string {
	switch {
	case o.Err != nil:
		return "cannot be checked: " + describe(o.Err)
	case o.Owner.Org != nil:
		return "said to belong to the org " + o.Owner.Org.Org.String() + ", which this device did not join " +
			"(symbolon org join <invitation>)"
	}
	id := o.Owner.Account.Account
	return fmt.Sprintf("you: %s, owner %s (account %s)\n    safety number: %s", o.Role, x.accountName(id), id,
		o.SafetyNumber)
}

// notAccepted explains an error of naming a vault that waits.
func (x *device) notAccepted(name string) error {
	if _, ok := x.waitingVault(name); ok {
		return sync.ErrNotAccepted
	}
	if len(x.pending) > 0 {
		return fmt.Errorf("%w: no vault named %q; vaults that wait for your acceptance have no name yet (symbolon vault "+
			"list)", sync.ErrNotFound, name)
	}
	return fmt.Errorf("%w: no vault named %q (symbolon vault list)", sync.ErrNotFound, name)
}

// ownerNote marks a shared vault that is in use only because it was before this client asked.
func (x *device) ownerNote(v logs.ID) string {
	if x.eng.OwnerAccepted(v) {
		return ""
	}
	return fmt.Sprintf("; owner not accepted: symbolon vault accept|decline %s", shortID(v))
}

// waits reports whether a shared vault is left out because its owner is not accepted.
func waits(err error) bool { return errors.Is(err, sync.ErrNotAccepted) }
