package items

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// check is the verification of a head or a blob in three stages. decode and verify are pure, so that runChecks runs them
// for many objects at a time: the signatures are the time a first sync takes. authorize asks the logs and the keys, which
// may fetch a log, one object after the other. A stage does nothing after an error; whoever needs the object reads it.
type check interface {
	decode()
	authorize(r *Reader)
	verify()
}

// runChecks runs the stages of all checks. Errors stay in the checks: they count when the caller gets to the object.
func runChecks[C check](r *Reader, checks []C) {
	parallel(len(checks), func(i int) { checks[i].decode() })
	for _, c := range checks {
		c.authorize(r)
	}
	parallel(len(checks), func(i int) { checks[i].verify() })
}

// parallel calls f(0) … f(n-1) on all cores and returns when every call has returned.
func parallel(n int, f func(int)) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(n, runtime.GOMAXPROCS(0)) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				f(i)
			}
		})
	}
	wg.Wait()
}

// blobCheck opens the blob raw of vault (Reader.Open).
type blobCheck struct {
	vault ID
	raw   []byte
	want  Hash // the hash that raw must have
	known bool // want names a revision whose signature was verified before

	blob     *Blob
	identity Identity
	tk       crypto.Secret
	keyErr   error // counts only after the signature
	rev      *Revision
	err      error
}

func (c *blobCheck) decode() {
	if hash(c.raw) != c.want {
		c.err = ErrIntegrity
		return
	}
	c.blob, c.err = DecodeBlob(c.raw)
	if c.err == nil && c.blob.Header.Vault != c.vault {
		c.err = ErrIntegrity
	}
}

func (c *blobCheck) authorize(r *Reader) {
	if c.err != nil {
		return
	}
	h := &c.blob.Header
	identity, err := r.Authority.Writer(c.vault, h.VaultLog, h.Author)
	if err != nil {
		c.err = fmt.Errorf("items: author: %w", err)
		return
	}
	c.identity = identity
	c.tk, c.keyErr = r.key(h)
}

func (c *blobCheck) verify() {
	if c.err == nil {
		c.rev, c.err = c.open()
	}
}

func (c *blobCheck) open() (*Revision, error) {
	b, h := c.blob, &c.blob.Header
	if !c.known {
		if err := crypto.Verify(c.identity.Bundle, labelItem, b.signedMessage(), b.sig); err != nil {
			return nil, integrity(err)
		}
	}
	if c.keyErr != nil {
		return nil, c.keyErr
	}
	ik, err := crypto.Unwrap(c.tk, labelIK, h.ikAD(), b.wrappedIK)
	if err != nil {
		return nil, integrity(err)
	}
	padded, err := crypto.CAEADOpen(ik, labelItem, must(cbor.Marshal(h)), b.body)
	if err != nil {
		return nil, integrity(err)
	}
	plain, err := Unpad(padded)
	if err != nil {
		return nil, err
	}
	return &Revision{Header: *h, Hash: b.Hash, plain: plain, ik: ik}, nil
}

// headCheck checks the encoded head raw: its form, the author's write right and identity (HD-3) and the signature.
type headCheck struct {
	raw []byte

	head     *SignedHead
	formErr  error // counts before the position in the chain, err after it
	identity Identity
	err      error
}

func (c *headCheck) decode() { c.head, c.formErr = DecodeSignedHead(c.raw) }

func (c *headCheck) authorize(r *Reader) {
	if c.formErr == nil {
		c.identity, c.err = c.head.author(r.Authority)
	}
}

func (c *headCheck) verify() {
	if c.formErr != nil || c.err != nil {
		return
	}
	c.err = c.head.CheckSignature(c.identity)
}

// chainChecks are the checks of the heads of a chain, in order, and of the blobs of its changes that are present.
type chainChecks struct {
	heads []*headCheck
	blobs map[Hash]*blobCheck
}

// checkChain runs the checks of a chain, each head's before those of its changes.
func checkChain(r *Reader, vault ID, steps []Step, blobs BlobSource) chainChecks {
	out := chainChecks{blobs: map[Hash]*blobCheck{}}
	var all []check
	for _, st := range steps {
		h := &headCheck{raw: st.Head}
		out.heads = append(out.heads, h)
		all = append(all, h)
		for _, t := range st.Changes {
			raw, ok := blobs.Blob(t.Blob)
			if _, dup := out.blobs[t.Blob]; dup || !ok {
				continue
			}
			c := &blobCheck{vault: vault, raw: raw, want: t.Blob}
			out.blobs[t.Blob] = c
			all = append(all, c)
		}
	}
	runChecks(r, all)
	return out
}

// revision returns the opened blob with hash h.
func (c chainChecks) revision(h Hash) (*Revision, error) {
	b, ok := c.blobs[h]
	if !ok {
		return nil, ErrMissing
	}
	return b.rev, b.err
}
