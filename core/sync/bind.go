package sync

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// The head that an own vault-log entry names (04 HD-12, 03 VL-11): the end of the chain that the server serves at that
// moment, checked against every barrier of the valid log. The server stores the entry only while the chain ends there
// (04 SY-10), so an operation can lose a race against a writer (ErrConflict): it starts over with the new end (repeat).

const (
	// ErrOldServer: the server does not state that it compares entries with the head chain (04 SY-10). Removals,
	// rotations and releases of shared vaults are refused, and nothing was changed: an entry with a head would divide
	// the members' devices there, and one without would be a downgrade that any server could cause.
	ErrOldServer Error = "sync: the server is too old for removals and key changes in shared vaults: it must be updated first"
	// ErrBrokenHeads: the changes that the server serves for a vault do not validate, so no own entry can name their end
	// by itself (BrokenHeadsError).
	ErrBrokenHeads Error = "sync: the item changes that the server serves for the vault do not validate"
)

// BrokenHeadsError is a head chain that does not validate, met while an own entry had to name its end (HD-12). Nobody can
// go on from such a chain: members stop at it, or the server takes no head that follows it. A removal, a rotation or a
// fork resolution names End only if the user confirms it (Config.ConfirmBroken); a release never does. It matches
// ErrBrokenHeads and what is wrong with the chain.
type BrokenHeadsError struct {
	Vault ID
	End   logs.HeadBinding // the end as the server states it
	Err   error
}

// Error implements the error interface.
func (b *BrokenHeadsError) Error() string { return fmt.Sprintf("%v: %v", ErrBrokenHeads, b.Err) }

// Unwrap returns ErrBrokenHeads and the violation.
func (b *BrokenHeadsError) Unwrap() []error { return []error{ErrBrokenHeads, b.Err} }

// chainEnd is the end of a served head chain: what an entry names, and the author of the last head (zero without one).
type chainEnd struct {
	bound  logs.HeadBinding
	author ID
}

// servedEnd fetches the heads after the accepted state st and returns the end that an entry after the valid log l names
// (HD-12). Waiting entries of l count like the others, and heads that wait for an anchor are named like the others:
// naming accepts nothing. A log that moved on since it was fetched is ErrConflict. It also returns the heads it checked.
func (e *Engine) servedEnd(ctx context.Context, w *ClientState, st *items.VaultState, l *logs.VaultLog) (
	chainEnd, HeadPage, error) {
	cur, _ := st.Head() // from the first head without an accepted one
	page, err := e.cfg.Transport.GetHeads(ctx, l.Vault(), cur.Seq)
	if err != nil {
		return chainEnd{}, page, err
	}
	if err := page.binds(); err != nil {
		return chainEnd{}, page, err
	}
	end, invalid, err := e.checkPage(ctx, w, st, l, page)
	if err != nil {
		return chainEnd{}, page, err
	}
	if invalid != nil {
		return chainEnd{}, page, brokenEnd(st, l, page, invalid)
	}
	return end, page, nil
}

// checkPage checks the heads that the server serves after the accepted state st against the whole valid log l. It returns
// the end of the chain, or why it does not validate (invalid); err means that this could not be decided.
func (e *Engine) checkPage(ctx context.Context, w *ClientState, st *items.VaultState, l *logs.VaultLog, page HeadPage) (
	end chainEnd, invalid, err error) {
	vault := l.Vault()
	auth := NewAuthority(resolver{e})
	auth.AddVault(l.Whole())
	if err := e.recheck(ctx, w, func() error { // the heads were fetched after the logs they name (SY-8)
		end, invalid = checkedEnd(st, auth, page)
		var b *logs.BeyondError
		if !errors.As(invalid, &b) {
			return nil
		}
		if b.Log != vaultLog(vault) {
			return invalid
		}
		return e.unmoved(ctx, l)
	}); err != nil && !beyond(err) { // beyond: fetched again, and the position is still missing (invalid)
		return chainEnd{}, nil, err
	}
	return end, classify(invalid), nil
}

func beyond(err error) bool {
	var b *logs.BeyondError
	return errors.As(err, &b)
}

// CheckServer returns nil if the server states that it compares entries with the head chain (04 SY-10), else ErrOldServer.
// Whoever is about to rotate the account asks first: the rotation of its vaults, which names heads, comes after it.
func (e *Engine) CheckServer(ctx context.Context) error {
	pv := e.personalVault()
	cur, _ := e.vault(pv).state.Head()
	page, err := e.cfg.Transport.GetHeads(ctx, pv, cur.Seq)
	if err != nil {
		return err
	}
	return page.binds()
}

// unmoved returns ErrConflict if the server holds entries after the last one of l.
func (e *Engine) unmoved(ctx context.Context, l *logs.VaultLog) error {
	more, err := e.cfg.Transport.GetLog(ctx, vaultLog(l.Vault()), l.Len())
	if err != nil {
		return err
	}
	if len(more) > 0 {
		return fmt.Errorf("%w: the vault log moved on", ErrConflict)
	}
	return nil
}

// checkedEnd checks the heads of a page after the accepted state st and returns the end of the chain. The server must
// state the same end: it compares an entry with what it states, not with the bytes.
func checkedEnd(st *items.VaultState, a items.WriteAuthority, page HeadPage) (chainEnd, error) {
	heads, err := headsAfter(st, page)
	if err != nil {
		return chainEnd{}, err
	}
	end, some, err := st.CheckEnd(a, heads)
	if err != nil {
		return chainEnd{}, err
	}
	out := chainEnd{bound: logs.NoHead(), author: ID(end.Author)}
	if some {
		out.bound = logs.BindHead(logs.HeadRef{Seq: end.Seq, Hash: logs.Hash(end.Hash)})
	}
	if out.bound != page.end() {
		return chainEnd{}, errStated
	}
	return out, nil
}

// headsAfter returns the encoded heads of a page after the accepted one.
func headsAfter(st *items.VaultState, page HeadPage) ([][]byte, error) {
	recs, err := decodeRecords(page.Records)
	if err != nil {
		return nil, err
	}
	if cur, has := st.Head(); has {
		if recs, err = dropAccepted(recs, cur); err != nil {
			return nil, err
		}
	}
	heads := make([][]byte, 0, len(recs))
	for _, r := range recs {
		heads = append(heads, r.Head)
	}
	return heads, nil
}

// errStated: a writer stored a head under another number or hash than its own, or the server states one.
var errStated = fmt.Errorf("%w: the server states another end of the head chain than it serves", ErrFork)

// confirmed returns the end that the entries of an operation name: end if err is nil. A chain that does not validate is
// judged by the user (Config.ConfirmBroken, HD-12), who is asked once for each end that the operation meets. Whoever
// calls it has taken the right to write from the accounts that the entries remove or demote (disarm) and keeps the
// operation open, so that they cannot move the end while the user decides.
func (e *Engine) confirmed(end chainEnd, err error, c *contest) (chainEnd, error) {
	var b *BrokenHeadsError
	if !errors.As(err, &b) || e.cfg.ConfirmBroken == nil {
		return end, err
	}
	if c.broken != b.End && !e.cfg.ConfirmBroken(b) {
		return chainEnd{}, fmt.Errorf("%w: %w", ErrDeclined, err)
	}
	c.broken = b.End
	return chainEnd{bound: b.End}, nil
}

// brokenEnd returns the error for a page of heads after the accepted state st that does not validate: a BrokenHeadsError
// with the stated end if the user may confirm it, else what is wrong. The user may confirm only an end that the server
// can have: its number is the one of the last record served. It must lie after the accepted head, on a chain that holds
// that head (a server that shows this device a shorter or another chain gets no entry that cuts off what the device
// accepted), and an entry after the log l must be able to name it (VL-11).
func brokenEnd(st *items.VaultState, l *logs.VaultLog, page HeadPage, invalid error) error {
	end, some := page.end().Head()
	cur, has := st.Head()
	if !some || end.Seq+1 != cur.Seq+uint64(len(page.Records)) {
		return invalid
	}
	if has && (end.Seq == cur.Seq || !isHead(page.Records[0], cur)) {
		return invalid
	}
	if !l.CanName(page.End) {
		return invalid
	}
	return &BrokenHeadsError{Vault: l.Vault(), End: page.End, Err: invalid}
}

// isHead reports whether a served record is the accepted head cur.
func isHead(record []byte, cur items.HeadRef) bool {
	sh, err := decodeHead(record)
	return err == nil && sh.HeadHash == cur.Hash
}

// vaultEnd is servedEnd for a vault whose log l was served in this operation (servedVault). The personal vault has none
// (03 VL-11). As in a sync, a chain that contradicts a barrier must not make the device forget the barrier (07 CS-10); a
// log that waits for an anchor gets no mark.
func (e *Engine) vaultEnd(ctx context.Context, w *ClientState, l *logs.VaultLog) (chainEnd, error) {
	if l.Kind() == logs.VaultPersonal {
		return chainEnd{}, nil
	}
	end, _, err := e.servedEnd(ctx, w, e.vault(l.Vault()).state, l)
	if !violates(err) {
		return end, err
	}
	if l.Pending() != nil {
		return chainEnd{}, err
	}
	return chainEnd{}, errors.Join(err, e.keepLog(l.Vault(), l))
}

// maxLostRaces is how often an operation starts over after a lost race (05 RV-9).
const maxLostRaces = 5

// RaceError is an operation that lost every race for the end of the head chain although it started over: the accounts
// that wrote heads meanwhile. It matches ErrConflict.
type RaceError struct {
	Writers []ID
	Err     error
}

// Error implements the error interface.
func (r *RaceError) Error() string {
	who := make([]string, 0, len(r.Writers))
	for _, id := range r.Writers {
		who = append(who, id.String()[:8])
	}
	return fmt.Sprintf("%v: devices of these accounts keep changing the vault: %s", r.Err, strings.Join(who, ", "))
}

// Unwrap returns the last lost race.
func (r *RaceError) Unwrap() error { return r.Err }

// contest is what an operation that starts over knows of the races it lost.
type contest struct {
	lost    int
	last    chainEnd
	writers []ID
	broken  logs.HeadBinding // the end of a chain that does not validate that the user confirmed last
}

// saw records the end that the current attempt names. A new one was written by an account that got ahead of it,
// which is not known for a chain that does not validate.
func (c *contest) saw(end chainEnd) {
	if c.lost > 0 && end.bound != c.last.bound && end.author != (ID{}) && !slices.Contains(c.writers, end.author) {
		c.writers = append(c.writers, end.author)
	}
	c.last = end
}

// repeat runs attempt, and again after each lost race for a position of the vault log or for the end of the head chain
// (ErrConflict), at most maxLostRaces times. Each attempt is an operation of its own (run): it starts from the state
// that the one before left and prepares its entries anew. ErrMirror is no lost race: the entries are stored.
func repeat(attempt func(c *contest) error) error {
	c := &contest{}
	for {
		err := attempt(c)
		if !errors.Is(err, ErrConflict) {
			return err
		}
		if c.lost == maxLostRaces {
			if len(c.writers) == 0 {
				return err
			}
			return &RaceError{Writers: c.writers, Err: err}
		}
		c.lost++
	}
}
