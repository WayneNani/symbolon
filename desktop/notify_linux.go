package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/desktop/internal/portal"
)

// notifier shows notifications through the desktop portal, on a session-bus connection of its own.
type notifier struct{ client atomic.Pointer[portal.Client] }

// start connects and calls open for every click, until ctx ends. Without a session bus there are no notifications.
func (n *notifier) start(ctx context.Context, open func()) {
	conn, err := dbus.ConnectSessionBus()
	if err == nil {
		defer func() { _ = conn.Close() }()
		c := portal.New(conn, rand.Reader)
		n.client.Store(c)
		err = c.OnClick(ctx, open)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: notifications:", err)
	}
}

func (n *notifier) show(id, text string) {
	if c := n.client.Load(); c != nil {
		c.Notify(id, "Symbolon", text)
	}
}

func (n *notifier) withdraw(id string) {
	if c := n.client.Load(); c != nil {
		c.Withdraw(id)
	}
}
