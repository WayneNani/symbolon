package vaultapp

import (
	"context"
	"time"
)

// Clock is the time source of the app. Tests inject a fake that fires timers on demand, so that idle lock and
// clipboard clearing are tested without sleeping.
type Clock interface {
	Now() time.Time
	// AfterFunc calls f in its own goroutine after d, unless the returned timer is stopped first.
	AfterFunc(d time.Duration, f func()) Timer
	// Sleep waits for d or until ctx ends (polling of the pairing rendezvous).
	Sleep(ctx context.Context, d time.Duration) error
}

// Timer is a timer of a Clock.
type Timer interface {
	// Stop prevents the timer from firing; it reports whether it was still pending.
	Stop() bool
}

// SystemClock is the wall clock.
type SystemClock struct{}

// Now returns time.Now.
func (SystemClock) Now() time.Time { return time.Now() }

// AfterFunc wraps time.AfterFunc.
func (SystemClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// Sleep waits for d or until ctx ends.
func (SystemClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Clipboard is the system clipboard (the Wails runtime in the desktop app).
type Clipboard interface {
	SetText(text string) error
	GetText() (string, error)
}

// Desktop is what the app asks of the desktop environment besides the clipboard.
type Desktop interface {
	// OpenURL opens an http or https URL in the system browser (the app checks the scheme first, IT-8).
	OpenURL(url string) error
}
