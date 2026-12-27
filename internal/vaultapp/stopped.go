package vaultapp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// A vault whose item changes contradict its log (04 HD-11) stops, but stays readable: the app shows what it accepted
// before, writes nothing there and explains in the notification area what contradicts what (OI-308). It discards nothing
// by itself. The way out is a new vault (OI-335). A vault of which the server shows another version, or lost something
// (misses), stays readable in the same way until the user decides (fork.go, logfork.go).

const alertContradiction = "vault-contradiction"

// The details of alertContradiction: which items are in doubt.
const (
	doubtSome    = "some"    // Entries names them
	doubtNone    = "none"    // everything that was accepted stands
	doubtUnknown = "unknown" // the server does not prove what the log names
	doubtShort   = "short"   // the server withholds newer changes that the log names
)

// stops reports whether a vault stops with the failed sync err, and if so makes it readable as far as this device holds or
// gets its contents: from the server, else from the offline copy (07 CS-18).
func (s *session) stops(ctx context.Context, vault logs.ID, err error) bool {
	c, ok := s.eng.Contradicted(ctx, vault, err)
	if !ok {
		s.noteFault(ctx, vault, err)
		if !misses(err) || !s.eng.MayUse(vault) {
			return false // if it stopped before, it still does until it leaves the index (rebuild)
		}
	}
	if s.eng.FetchAccepted(ctx, vault) > 0 {
		if r, _ := devicelayer.LoadOffline(s.app.syncStore(), s.sk, s.rec.Authority); r != nil {
			s.eng.FetchAccepted(ctx, vault, r)
		}
	}
	s.stopped[vault] = c
	return true
}

// contradictionAlerts explain the stopped vaults.
func (s *session) contradictionAlerts() []SecurityAlert {
	var out []SecurityAlert
	for _, v := range s.vaults {
		c, stopped := s.stopped[v.id]
		if !stopped || c.Entry == 0 { // 0: the alert names the fault (noteFault)
			continue
		}
		a := SecurityAlert{ID: fmt.Sprintf("contradiction:%s:%d", v.id, c.Entry), Kind: alertContradiction,
			Severity: severityAlarm, Name: s.personNames(c.By), Vault: ptr(text.Display(v.name)), Detail: doubt(c),
			Own: ptr(headLabel(c.Own)), Named: ptr(headLabel(c.Named))}
		for _, item := range c.Items {
			a.Entries = append(a.Entries, s.titleOf(key{vault: v.id, item: item}))
		}
		out = append(out, a)
	}
	return out
}

func doubt(c sync.Contradiction) string {
	switch {
	case c.Short:
		return doubtShort
	case !c.Known:
		return doubtUnknown
	case len(c.Items) == 0:
		return doubtNone
	}
	return doubtSome
}

// titleOf returns the title of an item safe to show, or its short id when this device cannot show the item.
func (s *session) titleOf(k key) string {
	e, held := s.entries[k]
	if !held {
		return shortID(k.item)
	}
	if e.plain.Title == "" {
		return shortID(k.item)
	}
	return text.Display(e.plain.Title)
}

// headLabel names a head by its number and the start of its hash, "" for the vault without changes.
func headLabel(h logs.HeadBinding) string {
	r, some := h.Head()
	if !some {
		return ""
	}
	return refLabel(r.Seq, r.Hash)
}

// refLabel names a position by its number and the start of its hash.
func refLabel(seq uint64, hash fmt.Stringer) string {
	return fmt.Sprintf("%d (%s)", seq, hash.String()[:8])
}

// notCompared marks an account in a name that is shown. It is the only text of the user interface in this package: the
// names go into sentences and lists of both apps as a whole, so the mark cannot be left out there.
const notCompared = "nicht verglichen"

// personName names an account in a question about security, in the list of what a release accepts and in a statement about
// what somebody did, as the CLI does. A contact name says who it is only if the user compared the safety number (pin
// "verified"); any other account carries its short id and the mark.
func (s *session) personName(id logs.ID) string {
	name := text.Display(s.accountName(id))
	if id == s.d.Log().Account() {
		return name
	}
	if p, _ := s.eng.Pin(id); p.State == sync.PinVerified {
		return name
	}
	if name == shortID(id) {
		return fmt.Sprintf("%s (%s)", name, notCompared)
	}
	return fmt.Sprintf("%s (%s, %s)", name, notCompared, shortID(id))
}

func (s *session) personNames(ids []logs.ID) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, s.personName(id))
	}
	return strings.Join(names, ", ")
}

// racers returns the accounts that kept an operation of this device from its end (05 RV-9), or nil.
func racers(err error) []logs.ID {
	var r *sync.RaceError
	if !errors.As(err, &r) {
		return nil
	}
	return r.Writers
}

// usable returns the vaults of this session that do not stop.
func (s *session) usable() []*vaultInfo {
	return slices.DeleteFunc(slices.Clone(s.vaults), func(v *vaultInfo) bool { return s.halted(v.id) })
}

// halted reports whether a vault is stopped (stops).
func (s *session) halted(vault logs.ID) bool {
	_, stopped := s.stopped[vault]
	return stopped
}

// Nothing leaves a stopped vault but what the user reads or copies in the app itself (04 HD-11): not only its items in
// doubt, since the server that let the vault contradict its log may have chosen any of them. Every path that offers or
// hands an item to something outside the app (autofill, the browser extension, the SSH agent, Auto-Type, share links, icons)
// takes its items from the functions below, agent requests take their vaults from usable, and the breach check leaves
// them out (noBreachCheck). TestReleasePaths fails for a file that reads the index in another way.

// releasable returns the indexed items that may leave the app.
func (s *session) releasable() []*entry {
	out := make([]*entry, 0, len(s.entries))
	for _, e := range s.entries {
		if !s.halted(e.vault) {
			out = append(out, e)
		}
	}
	return out
}

// releasableItem returns a live item (session.item) that may leave the app; one of a stopped vault is CodeVaultStopped.
func (s *session) releasableItem(id string) (*entry, error) {
	e, err := s.item(id)
	if err != nil {
		return nil, err
	}
	if s.halted(e.vault) {
		return nil, CodeVaultStopped
	}
	return e, nil
}

// releasableKey returns the item of k, live or trashed, if it may leave the app.
func (s *session) releasableKey(k key) (*entry, bool) {
	if s.halted(k.vault) {
		return nil, false
	}
	e, held := s.entries[k]
	return e, held
}
