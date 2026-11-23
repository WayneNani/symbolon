package items

import (
	"fmt"
	"io"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Attachments (spec 04 §4, AT-1…AT-3, AT-K1).
const (
	// ChunkSize is the data size of every attachment chunk except the last.
	ChunkSize = 1 << 20
	// MaxChunks bounds the number of chunks of one attachment (4 GiB).
	MaxChunks = 4096
	// MaxChunkCiphertext is the largest chunk ciphertext.
	MaxChunkCiphertext = ChunkSize + crypto.Overhead
	labelAttachment    = "attachment-chunk"
	labelAtt           = "att"
)

// AttachmentRef describes one attachment inside the item plaintext (AT-3). Key is K_att wrapped under the IK of the
// revision that carries the reference (AT-K1); Hashes are H(chunk ciphertext) in chunk order. The chunks are bound
// to the attachment id, not to a revision, so later revisions carry the reference over without re-encrypting
// (CarryAttachment, OI-23).
type AttachmentRef struct {
	ID        ID     `cbor:"id"`
	Name      string `cbor:"name"`
	MediaType string `cbor:"media_type"`
	Length    uint64 `cbor:"length"`
	Chunks    uint64 `cbor:"chunks"`
	Hashes    []Hash `cbor:"hashes"`
	Key       []byte `cbor:"key"`
}

// chunkCount returns ⌊length / ChunkSize⌋ + 1 (AT-2).
func chunkCount(length uint64) uint64 { return length/ChunkSize + 1 }

// ok checks the attachment reference against AT-2 and AT-3.
func (a *AttachmentRef) ok() bool {
	if !nonEmptyText(a.Name, MaxName) {
		return false
	}
	if !nonEmptyText(a.MediaType, MaxName) {
		return false
	}
	if a.Chunks > MaxChunks {
		return false
	}
	if a.Chunks != chunkCount(a.Length) {
		return false
	}
	if uint64(len(a.Hashes)) != a.Chunks {
		return false
	}
	return len(a.Key) == wrappedKeySize
}

// attKeyAD is the associated data of the K_att wrap (spec 02 §11, wrap/att). It has no revision: the wrap is bound
// to its revision through that revision's fresh IK.
type attKeyAD struct {
	Vault      ID `cbor:"vault"`
	Item       ID `cbor:"item"`
	Attachment ID `cbor:"attachment"`
}

// chunkAD is the associated data of an attachment chunk (spec 04 §4).
type chunkAD struct {
	Vault      ID     `cbor:"vault"`
	Item       ID     `cbor:"item"`
	Attachment ID     `cbor:"attachment"`
	Index      uint64 `cbor:"index"`
	Last       bool   `cbor:"last"`
}

// attachmentContext is the vault and item an attachment belongs to and the IK of the revision that carries it.
type attachmentContext struct {
	vault, item ID
	ik          crypto.Secret
}

func (k *RevisionKey) context() attachmentContext {
	return attachmentContext{vault: k.vault, item: k.item, ik: k.ik}
}

func (r *Revision) context() attachmentContext {
	return attachmentContext{vault: r.Header.Vault, item: r.Header.Item, ik: r.ik}
}

func (c attachmentContext) keyAD(att ID) []byte {
	return must(cbor.Marshal(attKeyAD{Vault: c.vault, Item: c.item, Attachment: att}))
}

func (c attachmentContext) chunkAD(att ID, index uint64, last bool) []byte {
	return must(cbor.Marshal(chunkAD{Vault: c.vault, Item: c.item, Attachment: att, Index: index, Last: last}))
}

// attachmentKey unwraps K_att of ref under the revision key.
func (k *RevisionKey) attachmentKey(ref *AttachmentRef) (crypto.Secret, error) {
	c := k.context()
	return crypto.Unwrap(c.ik, labelAtt, c.keyAD(ref.ID), ref.Key)
}

// SealAttachment encrypts an attachment of length bytes, read from r, as a new attachment with a fresh id and a
// fresh K_att, wrapped under this revision's IK (AT-1, AT-2, AT-K1). It reads one chunk at a time and passes the
// attachment id and each chunk ciphertext to emit (for example an upload, AT-6) in order; an error from emit is
// returned unchanged. It returns the reference for the item plaintext. Invalid names, lengths above
// MaxChunks·ChunkSize − 1, a short reader and a used key are ErrInvalid.
func (k *RevisionKey) SealAttachment(name, mediaType string, length uint64, r io.Reader,
	emit func(att ID, index uint64, chunk []byte) error) (*AttachmentRef, error) {
	if k.used {
		return nil, ErrInvalid
	}
	if !nonEmptyText(name, MaxName) {
		return nil, ErrInvalid
	}
	if !nonEmptyText(mediaType, MaxName) {
		return nil, ErrInvalid
	}
	n := chunkCount(length)
	if n > MaxChunks {
		return nil, ErrInvalid
	}
	c := k.context()
	katt := randomKey()
	ref := &AttachmentRef{ID: randomID(), Name: name, MediaType: mediaType, Length: length, Chunks: n,
		Hashes: make([]Hash, 0, n)}
	ref.Key = must(crypto.Wrap(c.ik, labelAtt, c.keyAD(ref.ID), katt))
	for i := uint64(0); i < n; i++ {
		ct, err := sealChunk(c, katt, ref, i, r)
		if err != nil {
			return nil, err
		}
		ref.Hashes = append(ref.Hashes, hash(ct))
		if err := emit(ref.ID, i, ct); err != nil {
			return nil, err
		}
	}
	return ref, nil
}

// sealChunk reads and encrypts chunk i of ref; the last chunk is padded (AT-2).
func sealChunk(c attachmentContext, katt crypto.Secret, ref *AttachmentRef, i uint64, r io.Reader) ([]byte, error) {
	last := i == ref.Chunks-1
	size := uint64(ChunkSize)
	if last {
		size = ref.Length % ChunkSize
	}
	pt := make([]byte, size)
	if _, err := io.ReadFull(r, pt); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if last {
		pt = padTo(pt, attachmentClass(len(pt)+1))
	}
	return must(crypto.CAEADSeal(katt, labelAttachment, c.chunkAD(ref.ID, i, last), pt)), nil
}

// CarryAttachment carries an attachment of an earlier revision prev over to this revision: it unwraps K_att under
// prev's IK and wraps it under this revision's IK (AT-4, OI-23). The chunk ciphertexts, hashes and the attachment
// id stay the same, so nothing is re-encrypted or re-uploaded. ref must come from prev's plaintext and prev must be a
// revision of the same vault and item; otherwise the unwrap fails and the result is ErrInvalid. A used key is
// ErrInvalid.
func (k *RevisionKey) CarryAttachment(prev *Revision, ref *AttachmentRef) (*AttachmentRef, error) {
	if k.used {
		return nil, ErrInvalid
	}
	pc := prev.context()
	katt, err := crypto.Unwrap(pc.ik, labelAtt, pc.keyAD(ref.ID), ref.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	c := k.context()
	out := *ref
	out.Hashes = slices.Clone(ref.Hashes)
	out.Key = must(crypto.Wrap(c.ik, labelAtt, c.keyAD(ref.ID), katt))
	return &out, nil
}

// OpenChunk verifies and decrypts chunk index of the attachment ref of this revision (AT-1…AT-3). ref must come
// from this revision's plaintext. It checks the size limit, the chunk hash from ref, the K_att wrap, the CAEAD with
// the index and last flag, the chunk size and the padding of the last chunk. It returns the chunk data.
func (r *Revision) OpenChunk(ref *AttachmentRef, index uint64, ct []byte) ([]byte, error) {
	if index >= uint64(len(ref.Hashes)) {
		return nil, ErrInvalid
	}
	if len(ct) > MaxChunkCiphertext {
		return nil, ErrIntegrity
	}
	if hash(ct) != ref.Hashes[index] {
		return nil, ErrIntegrity
	}
	return openChunk(r.context(), ref, index, ct)
}

// openChunk decrypts a chunk whose hash has been checked.
func openChunk(c attachmentContext, ref *AttachmentRef, index uint64, ct []byte) ([]byte, error) {
	katt, err := crypto.Unwrap(c.ik, labelAtt, c.keyAD(ref.ID), ref.Key)
	if err != nil {
		return nil, integrity(err)
	}
	last := index == uint64(len(ref.Hashes))-1
	pt, err := crypto.CAEADOpen(katt, labelAttachment, c.chunkAD(ref.ID, index, last), ct)
	if err != nil {
		return nil, integrity(err)
	}
	if !last {
		return checkFullChunk(pt)
	}
	return checkLastChunk(pt, ref.Length%ChunkSize)
}

// checkFullChunk requires exactly ChunkSize bytes of unpadded data (AT-2).
func checkFullChunk(pt []byte) ([]byte, error) {
	if len(pt) != ChunkSize {
		return nil, ErrIntegrity
	}
	return pt, nil
}

// checkLastChunk requires a padded size class, valid padding and the expected data length (AT-2).
func checkLastChunk(pt []byte, want uint64) ([]byte, error) {
	if !isAttachmentClass(len(pt)) {
		return nil, ErrIntegrity
	}
	data, err := unpad(pt)
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) != want {
		return nil, ErrIntegrity
	}
	return data, nil
}

// CarryAttachments carries every attachment in refs from the earlier revision prev over to this revision
// (CarryAttachment, AT-4). Any failure is ErrInvalid; nothing is returned then.
func (k *RevisionKey) CarryAttachments(prev *Revision, refs []AttachmentRef) ([]AttachmentRef, error) {
	out := make([]AttachmentRef, 0, len(refs))
	for i := range refs {
		c, err := k.CarryAttachment(prev, &refs[i])
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, nil
}

// OpenAttachment verifies and decrypts the chunks of the attachment ref of this revision in order and writes their
// data to w (AT-10). fetch returns the ciphertext of chunk index; its errors (for example a chunk the server does not
// serve) and those of w are returned unchanged, chunk failures as by OpenChunk. Every byte written to w is
// authentic, but only a nil result means the whole file arrived: callers write to a temporary file and keep it only
// then, so that a truncated download never yields a shorter file.
func (r *Revision) OpenAttachment(ref *AttachmentRef, fetch func(index uint64) ([]byte, error), w io.Writer) error {
	for i := range uint64(len(ref.Hashes)) {
		ct, err := fetch(i)
		if err != nil {
			return err
		}
		data, err := r.OpenChunk(ref, i, ct)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return nil
}
