package portal

import (
	"context"

	"github.com/godbus/dbus/v5"
)

const (
	ifNotification = "org.freedesktop.portal.Notification"
	openAction     = "open"
)

// Notify shows a notification of the desktop, in place of an earlier one with the same id; the Flatpak needs no permission
// for it. It does not wait for the portal.
func (c *Client) Notify(id, title, body string) {
	c.portal().Go(ifNotification+".AddNotification", dbus.FlagNoReplyExpected, nil, id, map[string]dbus.Variant{
		"title": dbus.MakeVariant(title), "body": dbus.MakeVariant(body),
		"default-action": dbus.MakeVariant(openAction)})
}

// Withdraw removes the notification id, if it is still there.
func (c *Client) Withdraw(id string) {
	c.portal().Go(ifNotification+".RemoveNotification", dbus.FlagNoReplyExpected, nil, id)
}

// OnClick calls open whenever the user clicks a notification, until ctx ends. The sender is not checked: a forged click only
// shows the window.
func (c *Client) OnClick(ctx context.Context, open func()) error {
	ch := make(chan *dbus.Signal, 16)
	c.conn.Signal(ch)
	defer c.conn.RemoveSignal(ch)
	match := []dbus.MatchOption{dbus.WithMatchObjectPath(objPath), dbus.WithMatchInterface(ifNotification),
		dbus.WithMatchMember("ActionInvoked")}
	if err := c.conn.AddMatchSignalContext(ctx, match...); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case sig, ok := <-ch:
			if !ok {
				return nil // the connection closed
			}
			if sig.Name == ifNotification+".ActionInvoked" {
				open()
			}
		}
	}
}
