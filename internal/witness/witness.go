// Package witness is the logic of symbolon-witness (spec/20 §4, WI-1…WI-6): a poller without database, accounts or
// listening socket that watches the transparency log of one Symbolon server and co-signs every tree head that
// extends the newest one it co-signed before. Its whole state is a key seed and one state file (WI-1).
package witness

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
)

// File names in the witness directory.
const (
	KeyFile   = "witness.key"   // the 160-byte authority seed (0600)
	StateFile = "witness.state" // CBOR WitnessState {v, origin, size, root}
)

// Errors.
var (
	ErrExists = errors.New("witness: the directory holds a witness already")
	ErrFiles  = errors.New("witness: the key or state file is missing or invalid")
)

// Server is the server's public transparency API (TL-12); *client.Session implements it.
type Server interface {
	GetTreeHead(ctx context.Context) (tlog.Served, error)
	GetConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error)
	AddCosignature(ctx context.Context, c tlog.ServedCosig) (bool, error)
}

// Init creates a witness for a server origin in dir (WI-1, WI-6): a fresh key seed and an empty state. It refuses
// a directory that holds a key already and returns the witness's kid.
func Init(dir, origin string) (crypto.Kid, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return crypto.Kid{}, err
	}
	keyPath := filepath.Join(dir, KeyFile)
	if _, err := os.Stat(keyPath); !errors.Is(err, fs.ErrNotExist) {
		return crypto.Kid{}, ErrExists
	}
	k := crypto.GenerateAuthorityKeys()
	seed := k.Seed()
	defer seed.Wipe()
	if err := writeAtomic(keyPath, seed); err != nil {
		return crypto.Kid{}, err
	}
	if err := writeAtomic(filepath.Join(dir, StateFile), tlog.NewWitnessState(origin).Encode()); err != nil {
		return crypto.Kid{}, err
	}
	return k.Kid(), nil
}

// Load reads the key and the state of the witness in dir (ErrFiles if either is missing or invalid).
func Load(dir string) (*crypto.AuthorityKeys, tlog.WitnessState, error) {
	seed, err := os.ReadFile(filepath.Join(dir, KeyFile)) //nolint:gosec // G304: the operator's witness directory
	if err != nil {
		return nil, tlog.WitnessState{}, ErrFiles
	}
	defer crypto.Secret(seed).Wipe()
	k, err := crypto.AuthorityKeysFromSeed(seed)
	if err != nil {
		return nil, tlog.WitnessState{}, ErrFiles
	}
	raw, err := os.ReadFile(filepath.Join(dir, StateFile)) //nolint:gosec // G304: the operator's witness directory
	if err != nil {
		return nil, tlog.WitnessState{}, ErrFiles
	}
	st, err := tlog.DecodeWitnessState(raw)
	if err != nil {
		return nil, tlog.WitnessState{}, ErrFiles
	}
	return k, st, nil
}

// writeAtomic writes a file with mode 0600 through a temporary file, sync and rename.
func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // G304: the witness directory
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Witness polls one server.
type Witness struct {
	Dir    string
	Keys   *crypto.AuthorityKeys
	State  tlog.WitnessState
	Server Server
	Now    func() time.Time
	Log    *slog.Logger
}

// Poll is one round (WI-2, WI-3): fetch the head, verify that it extends the state (a consistency proof for a
// larger head), store the new state, then co-sign the head with the current time and upload the co-signature. A
// head that does not extend the state is refused (tlog.ErrRollback, tlog.ErrSplit, tlog.ErrOrigin) and the state is
// kept. It reports whether the server stored the co-signature.
func (w *Witness) Poll(ctx context.Context) (bool, error) {
	served, err := w.Server.GetTreeHead(ctx)
	if err != nil {
		return false, err
	}
	head := tlog.NewHead(w.State.Origin, served.Size, served.Root)
	var proof []tlog.Hash
	if w.needsProof(head) {
		if proof, err = w.Server.GetConsistencyProof(ctx, w.State.Size, head.Size); err != nil {
			return false, err
		}
	}
	next, err := w.State.Advance(head, proof)
	if err != nil {
		return false, err
	}
	if err := writeAtomic(filepath.Join(w.Dir, StateFile), next.Encode()); err != nil {
		return false, err
	}
	w.State = next
	c := tlog.Cosign(w.Keys, head, uint64(w.Now().Unix())) //nolint:gosec // G115: a clock after 1970
	return w.Server.AddCosignature(ctx, tlog.ServedCosig{Size: head.Size, Root: head.Root, Cosig: c.Encode()})
}

// needsProof reports whether a head is larger than a non-empty state (the empty state needs no proof).
func (w *Witness) needsProof(h tlog.Head) bool {
	if w.State.Size == 0 {
		return false
	}
	return h.Size > w.State.Size
}

// Run polls every interval until ctx ends. Failures are logged and the next round tries again; a head that does
// not extend the state is logged as an equivocation (the server showed two diverging trees or rolled back) and
// never co-signed.
func (w *Witness) Run(ctx context.Context, tick <-chan time.Time) {
	for {
		w.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
	}
}

func (w *Witness) round(ctx context.Context) {
	stored, err := w.Poll(ctx)
	if alarm(err) {
		w.Log.ErrorContext(ctx, "ALARM: the server's tree does not extend the co-signed one", "err", err,
			"size", w.State.Size, "root", fmt.Sprintf("%x", w.State.Root))
		return
	}
	if err != nil {
		w.Log.WarnContext(ctx, "poll failed", "err", err)
		return
	}
	w.Log.InfoContext(ctx, "co-signed", "size", w.State.Size, "stored", stored)
}

// alarm reports whether a poll failed because the server's head does not extend the state.
func alarm(err error) bool {
	for _, a := range []error{tlog.ErrRollback, tlog.ErrSplit, tlog.ErrOrigin} {
		if errors.Is(err, a) {
			return true
		}
	}
	return false
}
