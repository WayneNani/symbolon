package sync

import (
	"errors"

	"github.com/WayneNani/symbolon/core/logs"
)

// MaxAccountCopy bounds the copy of the own account log in the client state (07 CS-13): the encoded entries
// together. An acknowledged log beyond it is not copied, so that the state stays below MaxStateFile; a fork is then
// a hard stop without the local comparison (FR-4), as for a state written before the copy existed.
const MaxAccountCopy = 8 << 20

// copyLimit is MaxAccountCopy; tests lower it to reach the bound without megabytes of entries.
var copyLimit = MaxAccountCopy

// accountCopy returns the encoded acknowledged entries of r for ClientState.AccountLog (07 CS-13), or nil when they
// exceed copyLimit together. It is set together with the high-water mark (ackHead), so the copy ends exactly at it.
func accountCopy(r AccountReplica) [][]byte {
	es := r.Log().Entries()[:acknowledged(r)]
	out := make([][]byte, 0, len(es))
	size := 0
	for _, e := range es {
		b := e.Encode()
		size += len(b)
		if size > copyLimit {
			return nil
		}
		out = append(out, b)
	}
	return out
}

// copySize reports whether encoded entries stay within copyLimit together.
func copySize(entries [][]byte) bool {
	size := 0
	for _, b := range entries {
		size += len(b)
	}
	return size <= copyLimit
}

// AccountCopy returns the own account log as this holder acknowledged it (07 CS-13), replayed from genesis (LV,
// AL): this is the holder's own branch, against which a served branch is compared after a restart (03 FR-5). It is
// nil for a state without a copy (written before the copy existed, or a log beyond MaxAccountCopy). The copy must
// replay for the state's account and end exactly at the high-water mark; anything else is ErrState.
func (s *ClientState) AccountCopy() (*logs.AccountLog, error) {
	if len(s.AccountLog) == 0 {
		return nil, nil
	}
	entries, err := logs.DecodeEntries(s.AccountLog)
	if err != nil {
		return nil, errors.Join(ErrState, err)
	}
	l, err := logs.ReplayAccount(s.Account.Account, entries)
	if err != nil {
		return nil, errors.Join(ErrState, err)
	}
	if entries[len(entries)-1].Ref() != s.Logs.Account {
		return nil, ErrState
	}
	return l, nil
}
