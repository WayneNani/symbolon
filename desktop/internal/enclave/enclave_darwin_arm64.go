// Package enclave implements keystore.EnclaveAPI with CryptoKit (spec/07 KS-26…KS-30). Its Swift part is built first:
//
//	go generate ./internal/enclave
package enclave

//go:generate swiftc -O -parse-as-library -module-name symbolonenclave -target arm64-apple-macosx13.0 -emit-library -static -o libsymbolonenclave.a enclave.swift

/*
#cgo LDFLAGS: -L${SRCDIR} -lsymbolonenclave -L/usr/lib/swift -framework CryptoKit -framework CryptoTokenKit
#cgo LDFLAGS: -framework Foundation -framework LocalAuthentication -framework Security
#include <stddef.h>
#include <stdint.h>
int32_t symbolon_enclave_create(void *key, ptrdiff_t cap, void *peer, void *secret);
void *symbolon_enclave_prompt(void);
void symbolon_enclave_cancel(void *prompt);
void symbolon_enclave_free(void *prompt);
int32_t symbolon_enclave_agree(void *prompt, const void *key, ptrdiff_t key_len, const void *peer, ptrdiff_t peer_len,
                               void *secret);
*/
import "C"

import (
	"context"
	"unsafe"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Sizes of the Swift interface: maxKey bounds the sealed key (427 bytes on macOS 27), peerSize is an uncompressed
// P-256 point.
const (
	maxKey   = 2048
	peerSize = 65
)

// API is the Secure Enclave of this Mac.
type API struct{}

var _ keystore.EnclaveAPI = API{}

// result maps the results of enclave.swift.
func result(r C.int32_t) error {
	switch r {
	case -1:
		return keystore.ErrCancelled
	case -2:
		return keystore.ErrCorrupt
	}
	return keystore.ErrUnavailable
}

// Create implements keystore.EnclaveAPI.
func (API) Create() (key, peer []byte, secret crypto.Secret, err error) {
	key, peer, secret = make([]byte, maxKey), make([]byte, peerSize), make(crypto.Secret, keystore.SecretSize)
	n := C.symbolon_enclave_create(unsafe.Pointer(&key[0]), maxKey, unsafe.Pointer(&peer[0]), unsafe.Pointer(&secret[0]))
	if n <= 0 {
		secret.Wipe()
		return nil, nil, nil, result(n)
	}
	return key[:n], peer, secret, nil
}

// Agree implements keystore.EnclaveAPI. The end of ctx closes the prompt (07 KS-5a).
func (API) Agree(ctx context.Context, key, peer []byte) (crypto.Secret, error) {
	if len(key) == 0 || len(peer) == 0 {
		return nil, keystore.ErrCorrupt
	}
	prompt := C.symbolon_enclave_prompt()
	defer C.symbolon_enclave_free(prompt)
	cancelled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		C.symbolon_enclave_cancel(prompt)
		close(cancelled)
	})
	secret := make(crypto.Secret, keystore.SecretSize)
	r := C.symbolon_enclave_agree(prompt, unsafe.Pointer(&key[0]), C.ptrdiff_t(len(key)), unsafe.Pointer(&peer[0]),
		C.ptrdiff_t(len(peer)), unsafe.Pointer(&secret[0]))
	if !stop() {
		<-cancelled // the prompt is freed only after the cancel
	}
	if r != 0 {
		secret.Wipe()
		if ctx.Err() != nil {
			return nil, keystore.ErrCancelled // CryptoKit's error for a closed prompt depends on the moment
		}
		return nil, result(r)
	}
	return secret, nil
}
