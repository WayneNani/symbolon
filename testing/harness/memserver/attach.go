package memserver

import (
	"bytes"
	"context"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Attachments and purge as server/ enforces them (spec/04 AT-7, AT-8, TR-5; migration 00008).

// Default attachment quotas of server/ (AT-8).
const (
	DefaultVaultQuota   = 2 << 30
	DefaultAccountQuota = 8 << 30
	maxChunks           = 4096
	fullChunk           = 1<<20 + crypto.Overhead
)

// Quota bounds the stored chunk bytes per vault and per uploading account.
type Quota struct {
	Vault, Account int64
}

type attachment struct {
	item      logs.ID
	author    logs.ID
	chunks    [][]byte
	w         int
	committed bool
}

var _ sync.AttachmentTransport = (*Session)(nil)

// SetQuota replaces the attachment quotas.
func (s *Server) SetQuota(q Quota) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota = q
}

// chunkSize reports whether n is 2^k + overhead for 12 <= k <= 20 (AT-7).
func chunkSize(n int) bool {
	for c := 4 << 10; c <= 1<<20; c <<= 1 {
		if n == c+crypto.Overhead {
			return true
		}
	}
	return false
}

// used returns the chunk bytes stored in vault v (all accounts) and by account a (all vaults).
func (s *Server) used(v, a logs.ID) (vault, account int64) {
	for id, vd := range s.vaults {
		for _, at := range vd.attachments {
			n := int64(0)
			for _, c := range at.chunks {
				n += int64(len(c))
			}
			if id == v {
				vault += n
			}
			if at.author == a {
				account += n
			}
		}
	}
	return vault, account
}

// PutChunk implements sync.AttachmentTransport.
func (c *Session) PutChunk(_ context.Context, v, item, att logs.ID, index uint64, chunk []byte) error {
	defer c.lock()()
	if err := c.member(v, true); err != nil {
		return err
	}
	if index >= maxChunks || !chunkSize(len(chunk)) {
		return sync.ErrInvalid
	}
	vd := c.s.vaults[v]
	if vd.attachments == nil {
		vd.attachments = map[logs.ID]*attachment{}
	}
	at, ok := vd.attachments[att]
	switch {
	case index == 0 && ok:
		return sync.ErrConflict
	case index == 0:
		at = &attachment{item: item, author: c.account}
	case !ok:
		return sync.ErrSequence
	case at.author != c.account:
		return sync.ErrForbidden
	case at.committed || at.item != item:
		return sync.ErrInvalid
	case index < uint64(len(at.chunks)):
		return sync.ErrConflict
	case index > uint64(len(at.chunks)):
		return sync.ErrSequence
	}
	inVault, byAccount := c.s.used(v, c.account)
	n := int64(len(chunk))
	if inVault+n > c.s.quota.Vault || byAccount+n > c.s.quota.Account {
		return sync.ErrRateLimited
	}
	at.chunks = append(at.chunks, bytes.Clone(chunk))
	vd.attachments[att] = at
	c.s.write()
	return nil
}

// CommitAttachment implements sync.AttachmentTransport.
func (c *Session) CommitAttachment(_ context.Context, v, att logs.ID, chunks uint64) error {
	defer c.lock()()
	if err := c.member(v, true); err != nil {
		return err
	}
	at, ok := c.s.vaults[v].attachments[att]
	if !ok || at.author != c.account {
		return sync.ErrNotFound
	}
	n := uint64(len(at.chunks))
	switch {
	case at.committed && n == chunks:
		return nil
	case at.committed:
		return sync.ErrConflict
	case n != chunks:
		return sync.ErrSequence
	}
	for _, ch := range at.chunks[:n-1] {
		if len(ch) != fullChunk {
			return sync.ErrInvalid
		}
	}
	at.committed, at.w = true, c.s.write()
	return nil
}

// GetChunk implements sync.AttachmentTransport.
func (c *Session) GetChunk(_ context.Context, v, att logs.ID, index uint64) ([]byte, error) {
	defer c.lock()()
	vd, ok := c.s.vaults[v]
	if !ok {
		return nil, sync.ErrForbidden
	}
	if err := c.member(v, false); err != nil {
		return nil, err
	}
	at, ok := vd.attachments[att]
	if !ok || !at.committed || !c.visible(at.w) || index >= uint64(len(at.chunks)) {
		return nil, sync.ErrNotFound
	}
	c.record(v, "attachment-chunk", att, index)
	return bytes.Clone(at.chunks[index]), nil
}

// PurgeItem implements sync.AttachmentTransport.
func (c *Session) PurgeItem(_ context.Context, v, item logs.ID, rev uint64) error {
	defer c.lock()()
	if err := c.member(v, true); err != nil {
		return err
	}
	vd := c.s.vaults[v]
	newest, found := uint64(0), false
	for ref := range vd.blobs {
		if ref.Item == item && (!found || ref.Rev > newest) {
			newest, found = ref.Rev, true
		}
	}
	if !found {
		return sync.ErrNotFound
	}
	if rev < 1 || rev != newest {
		return sync.ErrSequence
	}
	for ref := range vd.blobs {
		if ref.Item == item && ref.Rev < rev {
			delete(vd.blobs, ref)
		}
	}
	for id, at := range vd.attachments {
		if at.item == item {
			delete(vd.attachments, id)
		}
	}
	c.s.write()
	return nil
}
