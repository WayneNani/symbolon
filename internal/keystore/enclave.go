package keystore

import (
	"context"
	"crypto/subtle"
	"errors"
	"os"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// EnclaveAPI is the part of Apple's Secure Enclave that Enclave uses (07 KS-26, KS-27). Implementations map a refused
// or cancelled prompt to ErrCancelled, a key or peer the Secure Enclave does not accept to ErrCorrupt and a missing
// Secure Enclave to ErrUnavailable; they never fall back to a key in software.
type EnclaveAPI interface {
	// Create generates a P-256 key in the Secure Enclave that every use asks the user for, and an ephemeral peer in
	// software. It returns the key as only this Secure Enclave opens it, the peer's public key and their ECDH
	// secret; the peer's private key is gone afterwards. No prompt.
	Create() (key, peer []byte, secret crypto.Secret, err error)
	// Agree returns the ECDH secret of a key and a peer of Create, after the system's own prompt.
	Agree(ctx context.Context, key, peer []byte) (crypto.Secret, error)
}

// Enclave keeps platform secrets as the ECDH secret between a Secure Enclave key and a stored public key (02 §7, 07
// KS-26…KS-30). The file "enclave-<id>" in Dir holds both; neither is secret.
type Enclave struct {
	Dir string
	API EnclaveAPI
}

var _ Store = Enclave{}

// enclaveFile is the stored form (KS-28), strict canonical CBOR.
type enclaveFile struct {
	V    uint64 `cbor:"v"`
	Key  []byte `cbor:"key"`
	Peer []byte `cbor:"peer"`
	// Sum is H(peer ‖ key): CryptoKit ends the process on some damaged keys, so damage is found before it sees them.
	Sum []byte `cbor:"sum"`
}

const (
	enclaveFileV = 1
	// maxEnclaveFile bounds the stored file before it is decoded.
	maxEnclaveFile = 4096
)

// Kind returns KindEnclave.
func (Enclave) Kind() string { return KindEnclave }

func (e Enclave) name(id string) string { return "enclave-" + id }

// Create generates a key, asks the user once to check that it opens (KS-27) and only then writes the file.
func (e Enclave) Create(ctx context.Context, id string) (crypto.Secret, error) {
	if err := CheckID(id); err != nil {
		return nil, err
	}
	key, peer, sec, err := e.API.Create()
	if err != nil {
		return nil, err
	}
	if err := e.store(ctx, id, key, peer, sec); err != nil {
		sec.Wipe()
		return nil, err
	}
	return sec, nil
}

// store checks that the key yields sec through the prompt and writes the file.
func (e Enclave) store(ctx context.Context, id string, key, peer []byte, sec crypto.Secret) error {
	got, err := e.agree(ctx, key, peer)
	if err != nil {
		return err
	}
	defer got.Wipe()
	if subtle.ConstantTimeCompare(got, sec) != 1 {
		return ErrCorrupt
	}
	if err := os.MkdirAll(e.Dir, 0o700); err != nil {
		return err
	}
	sum := crypto.Hash(peer, key)
	b, _ := cbor.Marshal(enclaveFile{V: enclaveFileV, Key: key, Peer: peer, Sum: sum[:]}) // fixed types always encode
	return (sync.FileStore{Dir: e.Dir}).Save(e.name(id), b)
}

// agree is API.Agree with the size of a platform secret checked.
func (e Enclave) agree(ctx context.Context, key, peer []byte) (crypto.Secret, error) {
	sec, err := e.API.Agree(ctx, key, peer)
	if err != nil {
		return nil, err
	}
	if len(sec) != SecretSize {
		sec.Wipe()
		return nil, ErrCorrupt
	}
	return sec, nil
}

// Load reads the file of id and derives the secret after the system's prompt (KS-29).
func (e Enclave) Load(ctx context.Context, id string) (crypto.Secret, error) {
	if err := CheckID(id); err != nil {
		return nil, err
	}
	b, err := (sync.FileStore{Dir: e.Dir}).Load(e.name(id))
	if errors.Is(err, sync.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	f, err := decodeEnclaveFile(b)
	if err != nil {
		return nil, err
	}
	return e.agree(ctx, f.Key, f.Peer)
}

// decodeEnclaveFile decodes a stored file and checks its sum (KS-28).
func decodeEnclaveFile(b []byte) (*enclaveFile, error) {
	if len(b) > maxEnclaveFile {
		return nil, ErrCorrupt
	}
	var f enclaveFile
	if cbor.Unmarshal(b, &f) != nil || f.V != enclaveFileV {
		return nil, ErrCorrupt
	}
	if sum := crypto.Hash(f.Peer, f.Key); subtle.ConstantTimeCompare(sum[:], f.Sum) != 1 {
		return nil, ErrCorrupt
	}
	return &f, nil
}

// Delete removes the file of id; without it the key is lost, since the Secure Enclave keeps nothing.
func (e Enclave) Delete(_ context.Context, id string) error {
	return remove(e.Dir, id, e.name(id))
}
