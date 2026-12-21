// Command symbolon-hid is the FIDO device broker of the desktop Flatpak (spec/27): D-Bus activates it on demand, it
// passes the file descriptors of FIDO security keys to the app over the session bus and exits 60 seconds after the
// last call. It runs only as the Flatpak space.symbolon.Desktop.Hid (27 HB-9); refusals go to stderr (the journal).
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/version"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		_, _ = os.Stdout.WriteString("symbolon-hid " + version.Version + "\n") // nothing to do on failure
		return
	}
	agentsock.HardenOrWarn(os.Stderr, "symbolon-hid") // 09 SA-21: costs nothing, though only descriptors pass
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := serve(context.Background(), log); err != nil {
		log.Error("broker stopped", "error", err)
		os.Exit(1)
	}
}
