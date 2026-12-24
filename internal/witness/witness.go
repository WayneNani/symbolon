// Package witness is the logic of symbolon-witness (spec/20 §4, WI-1…WI-6): a poller without database, accounts or
// listening socket that watches the transparency log of one Symbolon server and co-signs every checkpoint of its log key
// that extends the newest one it co-signed before. Its whole state is a key seed and one state file (WI-1).
package witness

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/atomicfile"
)

// File names in the witness directory.
const (
	KeyFile   = "witness.key"   // the 32-byte seed (0600)
	StateFile = "witness.state" // CBOR state
)

// Errors.
var (
	ErrExists = errors.New("witness: the directory holds a witness already")
	ErrFiles  = errors.New("witness: the key or state file is missing or invalid, or they do not belong together")
	ErrLogKey = errors.New("witness: not the verifier key of a log (an Ed25519 key of type 0x01)")
	// ErrUnsigned: the server offers no checkpoint of its log key.
	ErrUnsigned = errors.New("witness: the server offers no signed checkpoint")
)

// Server is the server's public transparency API (TL-12); *client.Session implements it.
type Server interface {
	GetTreeHead(ctx context.Context, origin string) (tlog.Served, error)
	GetConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error)
	AddRecord(ctx context.Context, r tlog.Record) (bool, error)
}

// state is the state file (WI-1). Keys, the witness's verifier keys, bind it to the seed.
type state struct {
	V      uint64    `cbor:"v"`
	Server string    `cbor:"server"`
	Log    string    `cbor:"log"` // the log's verifier key; its name is the origin (CP-1, LK-1)
	Keys   []string  `cbor:"keys"`
	Size   uint64    `cbor:"size"`
	Root   tlog.Hash `cbor:"root"`
}

// Witness polls one server. The caller of Load sets Server, Now and Log before Poll and Run.
type Witness struct {
	Server Server
	Now    func() time.Time
	Log    *slog.Logger

	dir   string
	state state
	name  string
	keys  []*crypto.NoteSigner // Ed25519 and ML-DSA-44 (CO-3)
	log   tlog.VerifierKey
}

// Init creates a witness called name for the log with the verifier key logKey at the server URL (WI-1, WI-6): a fresh seed
// and an empty state in dir. It refuses a directory that holds a seed already.
func Init(dir, server, name, logKey string) (*Witness, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, KeyFile)
	if _, err := os.Stat(keyPath); !errors.Is(err, fs.ErrNotExist) {
		return nil, ErrExists
	}
	seed := make(crypto.Secret, crypto.NoteSeedSize)
	defer seed.Wipe()
	_, _ = rand.Read(seed) // never fails
	w := &Witness{dir: dir, name: name, state: state{V: tlog.Version, Server: server, Log: logKey, Root: tlog.EmptyRoot()}}
	if err := w.open(seed); err != nil {
		return nil, err
	}
	w.state.Keys = w.VerifierKeys()
	if err := writeFile(keyPath, seed); err != nil {
		return nil, err
	}
	return w, w.store(w.state)
}

// Load reads the witness in dir. ErrFiles if the seed or the state is missing or invalid, or if the state is of another
// seed: with an older state it could co-sign a tree that contradicts its last co-signature.
func Load(dir string) (*Witness, error) {
	seed, err := os.ReadFile(filepath.Join(dir, KeyFile)) //nolint:gosec // G304: the operator's witness directory
	if err != nil {
		return nil, ErrFiles
	}
	defer crypto.Secret(seed).Wipe()
	raw, err := os.ReadFile(filepath.Join(dir, StateFile)) //nolint:gosec // G304: the operator's witness directory
	if err != nil {
		return nil, ErrFiles
	}
	w := &Witness{dir: dir}
	if err := cbor.Unmarshal(raw, &w.state); err != nil || w.state.V != tlog.Version || len(w.state.Keys) == 0 {
		return nil, ErrFiles
	}
	w.name, _, _ = strings.Cut(w.state.Keys[0], "+")
	if w.open(seed) != nil || !slices.Equal(w.VerifierKeys(), w.state.Keys) {
		return nil, ErrFiles
	}
	return w, nil
}

// open derives the keys from the seed (WI-1) and parses the log's verifier key.
func (w *Witness) open(seed crypto.Secret) error {
	for _, k := range []struct {
		typ   crypto.NoteKeyType
		label string
	}{{crypto.NoteCosignEd25519, "tlog-witness-ed25519"}, {crypto.NoteCosignMLDSA44, "tlog-witness-ml-dsa-44"}} {
		s, err := crypto.HKDF(seed, nil, crypto.Label(k.label), crypto.NoteSeedSize)
		if err != nil {
			return err
		}
		signer, err := crypto.NewNoteSigner(w.name, k.typ, s)
		s.Wipe()
		if err != nil {
			return err
		}
		w.keys = append(w.keys, signer)
	}
	var err error
	if w.log, err = tlog.ParseVerifierKey(w.state.Log); err != nil {
		return ErrLogKey
	}
	if _, err := (tlog.Note{Checkpoint: tlog.Checkpoint{Origin: w.origin()}}).CheckLog(w.log); err != nil {
		return ErrLogKey
	}
	return nil
}

func (w *Witness) origin() string {
	origin, _, _ := strings.Cut(w.state.Log, "+")
	return origin
}

// ServerURL returns the server the witness was set up for.
func (w *Witness) ServerURL() string { return w.state.Server }

// Checkpoint returns the newest checkpoint the witness co-signed or is about to.
func (w *Witness) Checkpoint() tlog.Checkpoint {
	return tlog.Checkpoint{Origin: w.origin(), Size: w.state.Size, Root: w.state.Root}
}

// VerifierKeys returns the witness's verifier keys, for the operator and the users (WI-6).
func (w *Witness) VerifierKeys() []string {
	var out []string
	for _, k := range w.keys {
		out = append(out, tlog.NewVerifierKey(k.Key()).String())
	}
	return out
}

// writeFile replaces a file (0600) and returns once it survives a power failure (WI-2). Tests replace it.
var writeFile = func(path string, b []byte) error { return atomicfile.Write(path, b, 0o600) }

// store writes a state and makes it the witness's.
func (w *Witness) store(s state) error {
	b, err := cbor.Marshal(s)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(w.dir, StateFile), b); err != nil {
		return err
	}
	w.state = s
	return nil
}

// Poll is one round (WI-2, WI-3): fetch the newest checkpoint of the log key, verify that it extends the state (a
// consistency proof for a larger one), store the new state so that it survives a power failure (with an older state the
// witness could co-sign a tree that contradicts its last co-signature), then co-sign the checkpoint with both keys and
// upload the record. A checkpoint that does not extend the state is refused (tlog.ErrRollback, tlog.ErrSplit) and the
// state is kept. It reports whether the server stored the record.
func (w *Witness) Poll(ctx context.Context) (bool, error) {
	served, err := w.Server.GetTreeHead(ctx, w.origin())
	if err != nil {
		return false, err
	}
	if len(served.Checkpoint) == 0 {
		return false, ErrUnsigned
	}
	n, err := tlog.ParseNote(served.Checkpoint, w.origin())
	if err != nil {
		return false, err
	}
	var proof []tlog.Hash
	if w.state.Size > 0 && n.Size > w.state.Size { // the empty tree needs no proof
		if proof, err = w.Server.GetConsistencyProof(ctx, w.state.Size, n.Size); err != nil {
			return false, err
		}
	}
	c, err := tlog.Advance(w.Checkpoint(), n, w.log, proof)
	if err != nil {
		return false, fmt.Errorf("%w (served: size %d, root %x)", err, n.Size, n.Root)
	}
	next := w.state
	next.Size, next.Root = c.Size, c.Root
	if err := w.store(next); err != nil {
		return false, err
	}
	n = n.Record(w.log, tlog.Cosigner{}) // only the line of the log key
	for _, k := range w.keys {
		l, err := tlog.Sign(k, c, uint64(w.Now().Unix())) //nolint:gosec // G115: a clock after 1970
		if err != nil {
			return false, err
		}
		n.Lines = append(n.Lines, l)
	}
	return w.Server.AddRecord(ctx, tlog.Record{Name: w.name, Note: n.Encode()})
}

// Run polls every interval until ctx ends. Failures are logged and the next round tries again; a checkpoint that does
// not extend the state is logged as an equivocation (the log key signed two diverging trees or an older one) and never
// co-signed.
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
	if errors.Is(err, tlog.ErrRollback) || errors.Is(err, tlog.ErrSplit) {
		w.Log.ErrorContext(ctx, "ALARM: the server's tree does not extend the co-signed one", "err", err,
			"size", w.state.Size, "root", fmt.Sprintf("%x", w.state.Root))
		return
	}
	if err != nil {
		w.Log.WarnContext(ctx, "poll failed", "err", err)
		return
	}
	w.Log.InfoContext(ctx, "co-signed", "size", w.state.Size, "stored", stored)
}
