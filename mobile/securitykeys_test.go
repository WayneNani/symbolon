package mobile

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// fidoDescriptor declares the FIDO usage page and the CTAPHID usage.
var fidoDescriptor = []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0xc0}

// usbKey is a software security key behind the app's interface. The first quiet reads bring nothing.
type usbKey struct {
	ctap.Conn
	desc    []byte
	descErr error
	quiet   int
	closed  *int
}

func (k *usbKey) Descriptor() ([]byte, error) { return k.desc, k.descErr }
func (k *usbKey) Write(p []byte) error        { return k.WriteReport(p) }
func (k *usbKey) Close() error                { *k.closed++; return k.Conn.Close() }

func (k *usbKey) Read(millis int) ([]byte, error) {
	if k.quiet > 0 {
		k.quiet--
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(millis)*time.Millisecond)
	defer cancel()
	p, err := k.ReadReport(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, nil
	}
	return p, err
}

// brokenKey was pulled out.
type brokenKey struct{}

var errGone = errors.New("gone")

func (brokenKey) Descriptor() ([]byte, error) { return nil, errGone }
func (brokenKey) Write([]byte) error          { return errGone }
func (brokenKey) Read(int) ([]byte, error)    { return nil, errGone }
func (brokenKey) Close() error                { return errGone }

// usbKeys are the interfaces of a phone; a nil one cannot be opened.
type usbKeys []*usbKey

func (u usbKeys) Count() int { return len(u) }

func (u usbKeys) Open(i int) (SecurityKey, error) {
	if u[i] == nil {
		return nil, errors.New("no permission")
	}
	return u[i], nil
}

// TestSecurityKeys (05 SK-2): only an interface that opens and declares the FIDO usage gets a report; the others are closed. A
// key answers through the app's reports, and a cancelled ceremony ends a read that brings nothing.
func TestSecurityKeys(t *testing.T) {
	closed := 0
	iface := func(desc []byte, err error) *usbKey {
		return &usbKey{Conn: ctaptest.New(ctaptest.Config{PIN: "1234"}).Conn(), desc: desc, descErr: err, quiet: 2, closed: &closed}
	}
	open := keyOpener(usbKeys{nil, iface([]byte{0x05, 0x01, 0x09, 0x06}, nil), iface(fidoDescriptor, errors.New("gone")),
		iface(fidoDescriptor, nil)})
	auths, err := ctap.OpenAll(t.Context(), open)
	must(t, err)
	if len(auths) != 1 || closed != 2 {
		t.Fatalf("%d keys, %d interfaces closed", len(auths), closed)
	}
	if info := auths[0].Info(); !info.HMACSecret() || !info.PINSet() {
		t.Fatalf("info %+v", info)
	}
	ctx, cancel := context.WithCancel(t.Context())
	silent := iface(fidoDescriptor, nil)
	silent.quiet = 1 << 30
	time.AfterFunc(10*time.Millisecond, cancel)
	if _, err := (keyConn{silent}).ReadReport(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	gone := keyConn{brokenKey{}}
	if _, err := gone.ReadReport(t.Context()); !errors.Is(err, errGone) || !errors.Is(gone.WriteReport(nil), errGone) ||
		!errors.Is(gone.Close(), errGone) {
		t.Fatalf("pulled out: %v", err)
	}
	ctap.CloseAll(auths)
	if closed != 3 {
		t.Fatalf("%d interfaces closed", closed)
	}
}

// TestSecurityKeyCalls: the phone's calls reach the core, which refuses what does not fit the state.
func TestSecurityKeyCalls(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	wantCode(t, p.app.AddSecurityKey("", "k", false), vaultapp.CodeLocked)
	p.app.CancelSecurityKey() // nothing runs
	wantCode(t, p.app.FinishKeySignIn(""), vaultapp.CodeNotFound)
	wantCode(t, p.app.StartKeySignIn(origin, "alice", "phone", ""), vaultapp.CodeUnavailable) // no USB
	p.pair()
	wantCode(t, p.app.AddSecurityKey("", "k", false), vaultapp.CodeUnavailable)
	q := w.phone()
	app, err := open(q.dir, q.keys, q.clip, q.urls, q.lock, usbKeys{}, q.net, w.clock)
	must(t, err)
	q.app = app
	q.pair()
	wantCode(t, q.app.AddSecurityKey("", "k", false), vaultapp.CodeSecurityKey)
}
