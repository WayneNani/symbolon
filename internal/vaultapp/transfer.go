package vaultapp

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Moving and copying items to another vault, and to the trash, several at once (04 §5.1). A plan is made of what this device
// holds and shown to the user; the UI then runs its steps one after the other (devicelayer.Session.Transfer).

// TransferPlan is planTransfer.
type TransferPlan struct {
	// ReadOnly: no item is in a vault that the account may change, so they can only be copied, which the plan is then for.
	ReadOnly bool `json:"readOnly"`
	// Targets are the other vaults, also those that cannot take anything.
	Targets []TransferTarget `json:"targets"`
}

// TransferTarget is what a transfer to one vault would do.
type TransferTarget struct {
	VaultID string `json:"vaultId"`
	Name    string `json:"name"`
	// Owner names the other account or the org (OfOrg) that owns the vault; empty: the own account.
	Owner string `json:"owner"`
	OfOrg bool   `json:"ofOrg"`
	// Blocked is why nothing can go there, a StayingItem.Reason; empty if something can.
	Blocked string `json:"blocked"`
	// Steps are the calls of transferItems, each with its items.
	Steps [][]string `json:"steps"`
	// Shown goes back with every step: the ids of the accounts and machines that read the vault, and of the stopped vaults
	// that the items come from. If more of them turn up, nothing is written (CodeChanged).
	Shown []string `json:"shown"`
	// Readers are the accounts that read the vault besides the own one, Machines counts the machines.
	Readers  []VaultReader `json:"readers"`
	Machines int           `json:"machines"`
	// Emergency names who else can let themselves in, after a waiting time (15 BG-1).
	Emergency []string `json:"emergency"`
	// Until is the end of the own access, null for none. NoReturn: the org lets nothing out of the vault (13 PO-6).
	Until    *string `json:"until"`
	NoReturn bool    `json:"noReturn"`
	// Setup is what a move breaks and the user has to set up again.
	Setup []SetupAgain `json:"setup"`
	Leaving
}

// Leaving is what a move or the trash takes away.
type Leaving struct {
	Stays []StayingItem `json:"stays"`
	// Sources are the vaults that the items leave, with their number.
	Sources []SourceVault `json:"sources"`
	// Losers names the accounts that do not have the items afterwards.
	Losers []string `json:"losers"`
}

// VaultReader is an account that reads a vault.
type VaultReader struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// StayingItem is a selected item that stays where it is.
type StayingItem struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Reason is "there" (it is in the target), "read-only", "no-copies" (13 PO-6), "stopped" (04 HD-11) or "unsupported".
	Reason string `json:"reason"`
}

// SourceVault is a vault with the number of items that leave it.
type SourceVault struct {
	VaultID string `json:"vaultId"`
	Name    string `json:"name"`
	Count   int    `json:"count"`
}

// SetupAgain names an agent that may ask for a moved item, an SSH key, an item with an own Auto-Type sequence or a source
// that machines read (Kind "agent", "ssh-key", "auto-type" or "machines").
type SetupAgain struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// TransferResult is transferItems.
type TransferResult struct {
	// Items has every item of the step.
	Items []TransferredItem `json:"items"`
	// Code is what broke the step off, or empty. Retry: the same step again can help.
	Code  string `json:"code"`
	Retry bool   `json:"retry"`
}

// TransferredItem is where an item is after a step.
type TransferredItem struct {
	ID string `json:"id"`
	// Place is "source", "target" (done), "both", "newer" (in both, the newer one in the source), "unknown" (in the source and
	// probably in the target) or "gone" (not in the source any more; devicelayer.Place).
	Place string `json:"place"`
	// Open: the same transfer again brings the item to its end, without a second copy.
	Open bool `json:"open"`
}

// TrashPlan is planTrash.
type TrashPlan struct {
	Items []string `json:"items"`
	Leaving
}

// TrashResult is trashItems.
type TrashResult struct {
	Kept []KeptItem `json:"kept"`
}

// KeptItem is an item that could not go to the trash, with the error code.
type KeptItem struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Code  string `json:"code"`
}

const (
	staysThere       = "there"
	staysReadOnly    = "read-only"
	staysNoCopies    = "no-copies"
	staysStopped     = "stopped"
	staysUnsupported = "unsupported"
)

var placeNames = map[devicelayer.Place]string{devicelayer.PlaceSource: "source", devicelayer.PlaceTarget: "target",
	devicelayer.PlaceBoth: "both", devicelayer.PlaceNewer: "newer", devicelayer.PlaceUnknown: "unknown", devicelayer.PlaceGone: "gone"}

// planTransfer describes every vault that the items could go to.
func (s *session) planTransfer(itemIDs []string, move bool) (TransferPlan, error) {
	if err := s.writable(); err != nil {
		return TransferPlan{}, err
	}
	list, err := s.chosen(itemIDs)
	if err != nil {
		return TransferPlan{}, err
	}
	out := TransferPlan{Targets: []TransferTarget{},
		ReadOnly: !slices.ContainsFunc(list, func(e *entry) bool { return s.vaultOf(e).writable })}
	for _, v := range s.vaults {
		if slices.ContainsFunc(list, func(e *entry) bool { return e.vault != v.id }) {
			out.Targets = append(out.Targets, s.transferTarget(v, list, move && !out.ReadOnly))
		}
	}
	return out, nil
}

func (s *session) transferTarget(to *vaultInfo, list []*entry, move bool) TransferTarget {
	own, vl := s.d.Log().Account(), s.eng.VaultLog(to.id)
	t := TransferTarget{VaultID: to.id.String(), Name: to.name, Steps: [][]string{}, Shown: []string{}, Readers: []VaultReader{},
		Emergency: []string{}, Setup: []SetupAgain{}}
	t.Owner, t.OfOrg = s.foreignOwner(to.id)
	t.NoReturn = devicelayer.MayExport(s.eng, to.id) != nil
	accounts := vl.Accounts()
	for _, id := range s.layer().Audience(to.id) {
		t.Shown = append(t.Shown, id.String())
		if slices.Contains(accounts, id) {
			t.Readers = append(t.Readers, VaultReader{ID: id.String(), Name: s.personName(id)})
		} else {
			t.Machines++
		}
	}
	for _, r := range s.responders(to.id) {
		if !slices.Contains(append(t.Shown, own.String()), r.AccountID) { // else a running access lets them in already
			id, _ := parseID(r.AccountID)
			t.Emergency = append(t.Emergency, s.personName(id))
		}
	}
	for _, p := range vl.Active() {
		if p.ID == own && p.Until != 0 {
			t.Until = ptr(iso(time.Unix(int64(p.Until), 0))) //nolint:gosec // G115: clock seconds
		}
	}
	var going []*entry
	going, t.Leaving = s.leaving(list, func(e *entry) string { return s.staysAt(e, to, move) })
	for _, es := range byVault(going) {
		if from := es[0].vault; s.halted(from) {
			t.Shown = append(t.Shown, from.String())
		}
		for _, step := range devicelayer.Heads(es, func(e *entry) bool { return len(e.plain.Attachments) > 0 }) {
			t.Steps = append(t.Steps, idsOf(step))
		}
	}
	if len(going) == 0 {
		for _, i := range t.Stays {
			if t.Blocked = i.Reason; t.Blocked != staysThere {
				break // an item that is there already explains nothing about the others
			}
		}
	}
	if !move {
		t.Losers = []string{}
		return t
	}
	t.Losers = s.losers(going, s.accountsOf(to.id))
	t.Setup = s.setupAgain(going)
	return t
}

// foreignOwner names who owns a vault, empty for the own account.
func (s *session) foreignOwner(v logs.ID) (name string, ofOrg bool) {
	owner := s.eng.VaultLog(v).Owner()
	if owner.Org != nil {
		return s.orgName(owner.Org.Org), true
	}
	if owner.Account.Account == s.d.Log().Account() {
		return "", false
	}
	return s.personName(owner.Account.Account), false
}

// staysAt returns why an item cannot go to a vault, or "". devicelayer checks all of it again in every attempt.
func (s *session) staysAt(e *entry, to *vaultInfo, move bool) string {
	if e.vault == to.id {
		return staysThere
	}
	if !to.writable {
		return s.closed(to.id)
	}
	if !devicelayer.Movable(e.plain) {
		return staysUnsupported
	}
	err := s.layer().MayTransfer(e.vault, to.id, move, s.halted(e.vault))
	switch {
	case errors.Is(err, devicelayer.ErrSourceStopped):
		return staysStopped
	case err != nil:
		return staysNoCopies
	case move && !s.vaultOf(e).writable:
		return staysReadOnly
	}
	return ""
}

// closed is why a vault that is not writable takes no changes.
func (s *session) closed(v logs.ID) string {
	if s.halted(v) {
		return staysStopped
	}
	return staysReadOnly
}

// leaving splits items into those that can go and those with a reason to stay.
func (s *session) leaving(list []*entry, stays func(e *entry) string) (going []*entry, l Leaving) {
	l = Leaving{Stays: []StayingItem{}, Sources: []SourceVault{}, Losers: []string{}}
	for _, e := range list {
		if why := stays(e); why != "" {
			l.Stays = append(l.Stays, StayingItem{ID: itemID(e.key), Title: s.titleOf(e.key), Reason: why})
			continue
		}
		going = append(going, e)
	}
	for _, es := range byVault(going) {
		v := s.vaultOf(es[0])
		l.Sources = append(l.Sources, SourceVault{VaultID: v.id.String(), Name: v.name, Count: len(es)})
	}
	return going, l
}

// accountsOf returns the accounts that hold a vault.
func (s *session) accountsOf(v logs.ID) []logs.ID {
	var out []logs.ID
	for _, p := range s.eng.VaultLog(v).Active() {
		if p.Principal.Account != nil {
			out = append(out, p.ID)
		}
	}
	return out
}

// losers names who reads one of the items in its vault now and is not among those who keep them; the own account knows.
func (s *session) losers(going []*entry, keep []logs.ID) []string {
	out, keep := []string{}, append(slices.Clone(keep), s.d.Log().Account())
	for _, es := range byVault(going) {
		for _, id := range s.accountsOf(es[0].vault) {
			if !slices.Contains(keep, id) {
				out, keep = append(out, s.personName(id)), append(keep, id)
			}
		}
	}
	return out
}

// setupAgain lists what refers to items at their old place.
func (s *session) setupAgain(going []*entry) []SetupAgain {
	out := []SetupAgain{}
	for _, a := range s.sorted() {
		if isAgent(a) && !inTrash(a) && slices.ContainsFunc(going, func(e *entry) bool { return releases(a, e) }) {
			out = append(out, SetupAgain{Kind: "agent", Name: s.titleOf(a.key)})
		}
	}
	for _, e := range going {
		if e.plain.Type == items.TypeSSHKey {
			out = append(out, SetupAgain{Kind: "ssh-key", Name: s.titleOf(e.key)})
		}
		if s.autoType.seqs[e.key] != "" {
			out = append(out, SetupAgain{Kind: "auto-type", Name: s.titleOf(e.key)})
		}
	}
	for _, es := range byVault(going) {
		if v := s.vaultOf(es[0]); len(devicelayer.Readers(s.eng.VaultLog(v.id))) > 0 {
			out = append(out, SetupAgain{Kind: "machines", Name: v.name})
		}
	}
	return out
}

// releases reports whether the agent of a record may ask for an item, which is in the vault of the record (23 AG-6).
func releases(a, e *entry) bool {
	return a.vault == e.vault && slices.ContainsFunc(a.plain.Agent.Secrets, func(sec items.AgentSecret) bool {
		return sec.Broker == nil && logs.ID(sec.Item) == e.item
	})
}

func idsOf(list []*entry) []string {
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, itemID(e.key))
	}
	return out
}

// transfer runs one step. The results stand also with an error; without them nothing was tried. A favourite moves with its
// item (04 IT-17).
func (s *session) transfer(ctx context.Context, itemIDs []string, vaultID string, move bool, shown []string) (TransferResult, error) {
	list, _ := s.chosen(itemIDs)
	out := TransferResult{Items: make([]TransferredItem, 0, len(itemIDs)), Retry: true}
	here := idsOf(list)
	for _, id := range itemIDs {
		if !slices.Contains(here, id) {
			out.Items = append(out.Items, TransferredItem{ID: id, Place: placeNames[devicelayer.PlaceGone]})
		}
	}
	if len(list) == 0 {
		return out, nil
	}
	target, _ := parseID(vaultID)
	to, ok := s.vault(target)
	if !ok {
		return TransferResult{}, CodeChanged // the user chooses another one
	}
	from := s.vaultOf(list[0])
	if len(byVault(list)) > 1 || from == to {
		return TransferResult{}, CodeInvalid
	}
	t := devicelayer.Transfer{From: from.id, To: to.id, Move: move, Shown: ids(shown), Stopped: slices.Contains(shown, from.id.String()),
		Stops:  func(ctx context.Context, err error) bool { return s.stops(ctx, from.id, err) },
		Chunks: s.conn, Active: s.app.touch, Now: s.app.now()}
	for _, e := range list {
		t.Items = append(t.Items, e.item)
	}
	places, err := s.layer().Transfer(ctx, t)
	out.Retry = repeatable(err)
	var was, is []key
	for i, p := range places {
		e := list[i]
		out.Items = append(out.Items, TransferredItem{ID: here[i], Place: placeNames[p.Place],
			Open: open(p.Place, len(e.plain.Attachments) > 0)})
		if move && p.Place == devicelayer.PlaceTarget && s.favorites[e.key] {
			was, is = append(was, e.key), append(is, key{vault: to.id, item: p.Copy})
		}
	}
	for _, v := range []*vaultInfo{from, to} { // the step synced their logs
		now := s.info(v.id, v.name, v.section)
		v.members, v.writable = now.members, now.writable
	}
	s.rebuild(s.vaults)
	if len(was) > 0 {
		_ = s.changeFavorites(ctx, is, was) // without it the star stays with the item in the trash
	}
	return out, err
}

// open reports whether an item is not where it should be and the same step again brings it there. A copy with attachments is
// not recognised (04 MV-4): once there may be one, another step would make a second.
func open(p devicelayer.Place, attachments bool) bool {
	return p == devicelayer.PlaceSource || !attachments && (p == devicelayer.PlaceBoth || p == devicelayer.PlaceUnknown)
}

// repeatable reports whether the same step can succeed after err without a change of anything else.
func repeatable(err error) bool {
	return err == nil || !slices.Contains([]Code{CodeStorageFull, CodeNoCopies, CodeVaultStopped, CodeWriteLost, CodeInvalid, CodeChanged},
		codeOf(err))
}

// planTrash describes what the trash takes away.
func (s *session) planTrash(itemIDs []string) (TrashPlan, error) {
	if err := s.writable(); err != nil {
		return TrashPlan{}, err
	}
	list, err := s.chosen(itemIDs)
	if err != nil {
		return TrashPlan{}, err
	}
	going, l := s.leaving(list, func(e *entry) string {
		if !s.vaultOf(e).writable {
			return s.closed(e.vault)
		}
		if !e.plain.Supported() {
			return staysUnsupported
		}
		return ""
	})
	l.Losers = s.losers(going, nil)
	return TrashPlan{Items: idsOf(going), Leaving: l}, nil
}
