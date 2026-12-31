package main

import (
	"context"
	"crypto/rand"
	"os"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/desktop/internal/portal"
)

// sandboxDialog asks for a file to open, or to save with a proposed name, in the dialog of the desktop portal. ok is false
// outside the Flatpak; inside it the dialogs of Wails are of no use: they are GTK's own and show only the sandbox (OI-161).
func sandboxDialog(ctx context.Context, title string, save bool, name string) (path string, ok bool, err error) {
	if os.Getenv("FLATPAK_ID") == "" {
		return "", false, nil
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return "", true, err
	}
	defer func() { _ = conn.Close() }()
	c := portal.New(conn, rand.Reader)
	if save {
		path, err = c.SaveFile(ctx, title, name)
	} else {
		path, err = c.OpenFile(ctx, title)
	}
	return path, true, err
}
