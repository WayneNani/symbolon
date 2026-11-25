package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	stdsync "sync"

	"github.com/godbus/dbus/v5"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/WayneNani/symbolon/core/autotype"
	"github.com/WayneNani/symbolon/desktop/internal/portal"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// autoTyper is vaultapp.AutoTyper on Linux (spec/25): the RemoteDesktop portal on a session-bus connection of its
// own (TY-21) and the app's window through the Wails runtime and the GTK focus flag of guard_linux.c (TY-13, TY-14).
// The session and the portal are checked on first use, so that a start without a session bus costs nothing.
type autoTyper struct {
	rt *runtimeShell

	once   stdsync.Once
	client *portal.Client
	reason string
}

var _ vaultapp.AutoTyper = (*autoTyper)(nil)

func newAutoTyper(rt *runtimeShell) *autoTyper { return &autoTyper{rt: rt} }

// check decides once whether this session offers typing (TY-20).
func (a *autoTyper) check() {
	a.once.Do(func() {
		a.reason = portal.SessionReason(os.Getenv)
		if a.reason != "" {
			return
		}
		conn, err := dbus.ConnectSessionBus()
		if err != nil {
			a.reason = portal.ReasonNoPortal
			return
		}
		c := portal.New(conn, rand.Reader)
		if err := c.Available(); err != nil {
			_ = conn.Close()
			fmt.Fprintln(os.Stderr, "symbolon-desktop: no RemoteDesktop portal with a keyboard; Auto-Type is unavailable")
			a.reason = portal.ReasonNoPortal
			return
		}
		a.client = c
	})
}

func (a *autoTyper) Unavailable() string {
	a.check()
	return a.reason
}

func (a *autoTyper) Open(ctx context.Context) error {
	a.check()
	if a.client == nil {
		return fmt.Errorf("%w: %s", autotype.ErrUnavailable, a.reason)
	}
	return a.client.Open(ctx)
}

func (a *autoTyper) Key(ctx context.Context, keysym uint32, pressed bool) error {
	return a.client.Key(ctx, keysym, pressed)
}

func (a *autoTyper) Close() {
	if a.client != nil {
		a.client.Close()
	}
}

// Hide minimises the window; the compositor gives the focus to the previous window (TY-13).
func (a *autoTyper) Hide() {
	if ctx := a.rt.context(); ctx != nil {
		runtime.WindowMinimise(ctx)
	}
}

func (a *autoTyper) Focused() bool { return windowFocused() }
