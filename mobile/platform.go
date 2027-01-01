package mobile

import (
	"context"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// KeyStore keeps the platform secret of the device (spec 02 §7, 07 §2.5). The Android app implements it with an
// HMAC key in the Android Keystore (StrongBox if available) that requires user authentication for every use: the
// platform secret is the HMAC of a fixed label and the store id, computed after a BiometricPrompt. Create and Load
// may block until the user answered the prompt.
//
// A method that fails returns an error whose message is, or ends with, one of KeyStoreCancelled,
// KeyStoreNotFound and KeyStoreUnavailable; any other error counts as an invalid stored key.
type KeyStore interface {
	// Kind names the key store; it is recorded with the device ("android-keystore").
	Kind() string
	// Hardware reports whether the key store keeps its keys in secure hardware with user authentication (DV-2:
	// storage "hardware").
	Hardware() bool
	// Create creates the key of id (replacing an existing one) and returns the platform secret, 32 bytes.
	Create(id string) ([]byte, error)
	// Load returns the platform secret of id, 32 bytes, after the user authenticated.
	Load(id string) ([]byte, error)
	// Delete removes the key of id; a missing key is no error.
	Delete(id string) error
}

// Messages of KeyStore errors.
const (
	KeyStoreCancelled   = "keystore-cancelled"
	KeyStoreNotFound    = "keystore-not-found"
	KeyStoreUnavailable = "keystore-unavailable"
)

// Clipboard is the system clipboard. SetSensitiveText marks the value as sensitive (no preview);
// SetSensitiveText("") clears the clipboard. GetText returns the current text, or the text this app set last if
// the platform does not let the app read the clipboard while it is in the background (it then clears its own
// value without checking, docs/android.md).
type Clipboard interface {
	SetSensitiveText(text string) error
	GetText() (string, error)
}

// URLOpener opens an http or https URL of an item in the browser (the app checks the scheme first, IT-8).
type URLOpener interface {
	OpenURL(url string) error
}

// LockListener is told about every change of the lock state ("locked", "unlocked"), including the idle lock. It
// must not call back into the App synchronously.
type LockListener interface {
	LockChanged(state string)
	// Synced is told how the first sync of an unlock ended, whose items the app showed from the device's own copy until then:
	// "" when the app stays open, else the error code for which it locked again.
	Synced(code string)
}

// keyStore adapts a KeyStore to keystore.Store.
type keyStore struct{ ks KeyStore }

func (k keyStore) Kind() string { return k.ks.Kind() }

func (k keyStore) Create(_ context.Context, id string) (crypto.Secret, error) {
	b, err := k.ks.Create(id)
	return secret(b, err)
}

// Load waits for the user's prompt, but not after a lock (07 KS-5a): the lock may run on Android's main thread, which
// the prompt needs to end. A secret that arrives after ctx ended is wiped.
func (k keyStore) Load(ctx context.Context, id string) (crypto.Secret, error) {
	type loaded struct {
		s   crypto.Secret
		err error
	}
	done := make(chan loaded, 1)
	go func() {
		s, err := secret(k.ks.Load(id))
		done <- loaded{s, err}
	}()
	select {
	case l := <-done:
		return l.s, l.err
	case <-ctx.Done():
		go func() { (<-done).s.Wipe() }()
		return nil, keystore.ErrCancelled
	}
}

func (k keyStore) Delete(_ context.Context, id string) error {
	return keyStoreError(k.ks.Delete(id))
}

// secret checks the size of a platform secret: core/account needs 32 bytes (MinPlatformSecret).
func secret(b []byte, err error) (crypto.Secret, error) {
	if err != nil {
		return nil, keyStoreError(err)
	}
	if len(b) != keystore.SecretSize {
		crypto.Secret(b).Wipe()
		return nil, keystore.ErrCorrupt
	}
	return crypto.Secret(b), nil
}

// keyStoreError maps an error of the app's KeyStore to the errors of internal/keystore. gobind may prefix the
// message of a Java exception with its class name, so the code is matched as the whole message or its end.
func keyStoreError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, m := range keyStoreErrors {
		if hasCode(msg, m.code) {
			return m.err
		}
	}
	return keystore.ErrCorrupt
}

var keyStoreErrors = []struct {
	code string
	err  error
}{
	{KeyStoreCancelled, keystore.ErrCancelled},
	{KeyStoreNotFound, keystore.ErrNotFound},
	{KeyStoreUnavailable, keystore.ErrUnavailable},
}

func hasCode(msg, code string) bool {
	if msg == code {
		return true
	}
	return strings.HasSuffix(msg, ": "+code)
}

// clipboard adapts a Clipboard to vaultapp.Clipboard.
type clipboard struct{ cb Clipboard }

func (c clipboard) SetText(text string) error { return c.cb.SetSensitiveText(text) }
func (c clipboard) GetText() (string, error)  { return c.cb.GetText() }
