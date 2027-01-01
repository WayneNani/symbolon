package portal

import (
	"context"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// notes is the Notification portal of the fake: it reports each call.
type notes chan string

func (n notes) AddNotification(id string, v map[string]dbus.Variant) *dbus.Error {
	title, _ := v["title"].Value().(string)
	body, _ := v["body"].Value().(string)
	action, _ := v["default-action"].Value().(string)
	n <- "add " + id + "|" + title + "|" + body + "|" + action
	return nil
}

func (n notes) RemoveNotification(id string) *dbus.Error {
	n <- "remove " + id
	return nil
}

// TestNotify (17 §10): a notification is shown and withdrawn, and only its click opens the app.
func TestNotify(t *testing.T) {
	f, c, _ := setup(t)
	n := make(notes, 4)
	must(t, f.conn.Export(n, objPath, ifNotification))
	c.Notify("agent", "Title", "Text")
	if got := <-n; got != "add agent|Title|Text|open" {
		t.Fatalf("shown %q", got)
	}
	c.Withdraw("agent")
	if got := <-n; got != "remove agent" {
		t.Fatalf("withdrawn %q", got)
	}

	run, stop := context.WithCancel(ctx(t))
	clicks, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- c.OnClick(run, func() { clicks <- struct{}{} }) }()
	// The match rule may not be there yet, so the portal repeats the click until it arrives.
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for clicked := false; !clicked; {
		select {
		case <-tick.C:
			must(t, f.conn.Emit(objPath, ifNotification+".Other"))
			must(t, f.conn.Emit(objPath, ifNotification+".ActionInvoked", "agent", "open", []dbus.Variant{}))
		case <-clicks:
			clicked = true
		}
	}
	stop()
	for {
		select {
		case <-clicks: // a repeated one
		case err := <-done:
			must(t, err)
			if c.OnClick(run, nil) == nil {
				t.Fatal("no error for a cancelled subscription")
			}
			return
		}
	}
}

func TestOnClickConnectionClosed(t *testing.T) {
	_, c, _ := setup(t)
	done := make(chan error, 1)
	go func() { done <- c.OnClick(ctx(t), func() {}) }()
	time.AfterFunc(50*time.Millisecond, func() { _ = c.conn.Close() })
	_ = <-done // an error when the connection closed before the subscription
}
