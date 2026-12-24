// Command symbolon-desktop is the Symbolon desktop app (AP 2.2): the Go core with the shared React UI (ui/) in the
// system webview through Wails v2. The webview gets exactly one bound object, vaultapp.Bindings, and loads only the
// embedded UI bundle. Build: make desktop (docs/desktop.md).
package main

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	goruntime "runtime"

	"github.com/godbus/dbus/v5"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/logger"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"

	"github.com/WayneNani/symbolon/desktop/internal/dbusapi"
	"github.com/WayneNani/symbolon/desktop/internal/shell"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/hidbroker"
	"github.com/WayneNani/symbolon/internal/importworker"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus"
	"github.com/WayneNani/symbolon/internal/pwned"
	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/internal/version"
)

// assets is the UI bundle, copied from ui/dist-desktop by make desktop (frontend/dist holds only a placeholder in
// the repository).
//
//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// The import worker (spec/11 IE-1, IE-24) is this binary started as "<binary> import-worker" with the marker of
	// IE-1; it confines itself and parses one file before anything else of the app (no UI toolkit, no data
	// directory, no key store).
	if importworker.Requested(os.Args[1:], os.Getenv) {
		os.Exit(importworker.Main(os.Stdin, os.Stdout, os.Getenv))
	}
	os.Exit(run())
}

func run() int {
	// The self-test of the updater (spec/16 UP-13) runs "<binary> --version" before GTK starts.
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("symbolon-desktop " + version.Version)
		return 0
	}
	dist, err := fs.Sub(assets, "frontend/dist")
	if err == nil {
		err = shell.CheckBundle(dist)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop:", err)
		return 1
	}
	dir, err := dataDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop:", err)
		return 1
	}
	// Not dumpable and no core files (spec/09 SA-21): the app holds the vault and the agent's keys while unlocked.
	if err := agentsock.Harden(); err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: process hardening failed:", err)
	}
	rt := &runtimeShell{}
	app := vaultapp.New(vaultapp.Config{Dir: dir, Store: keyStore(dir), Net: vaultapp.NewClientConnector(nil),
		Clipboard: rt, Desktop: rt, Dialogs: rt, OnLock: rt.emitLock, Platform: "linux",
		AgentSocket: agentSocket(), OnSSH: rt.emitSSH, OnBrokenChain: rt.emitBroken, Breach: pwned.New(nil, nil),
		SecurityKeys: hidbroker.Desktop(os.Getenv), AutoType: newAutoTyper(rt), ImportWorker: importWorker(),
		Ready: guardReady})
	serveBrowser(app, rt)
	err = wails.Run(&options.App{
		Title:     "Symbolon",
		Width:     1100,
		Height:    720,
		MinWidth:  720,
		MinHeight: 480,
		AssetServer: &assetserver.Options{
			Assets:     dist,
			Middleware: shell.Headers,
		},
		Bind:                     []any{vaultapp.NewBindings(app)},
		EnableDefaultContextMenu: false,
		DragAndDrop:              &options.DragAndDrop{DisableWebViewDrop: true},
		SingleInstanceLock:       &options.SingleInstanceLock{UniqueId: "space.symbolon.desktop"},
		LogLevel:                 logger.ERROR,
		LogLevelProduction:       logger.ERROR,
		Linux:                    &linux.Options{ProgramName: "symbolon-desktop"},
		OnStartup: func(ctx context.Context) {
			rt.start(ctx)
			installGuard()
			watchLock(ctx, app)
			go checkUpdates(ctx, dir)
		},
		OnDomReady: func(context.Context) { installGuard() },
		OnShutdown: func(context.Context) { app.Shutdown() },
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop:", err)
		return 1
	}
	return 0
}

// importWorker is the binary that runs the import worker: this executable (spec/11 IE-24); "" (no import) when it
// cannot be named.
func importWorker() string {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no import:", err)
		return ""
	}
	return exe
}

// dataDir is $SYMBOLON_DESKTOP_HOME, else $XDG_DATA_HOME/symbolon-desktop, else ~/.local/share/symbolon-desktop
// (never the CLI's directory: the app is a device of its own, spec/07 §2.4).
func dataDir() (string, error) {
	if d := os.Getenv("SYMBOLON_DESKTOP_HOME"); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "symbolon-desktop"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".local", "share", "symbolon-desktop"), nil
}

// agentSocket is the socket of the SSH agent (spec/09 SA-10): $XDG_RUNTIME_DIR/symbolon/ssh-agent.sock, the same
// path as the CLI's agent (only one of them serves it, plan 2.12). Without XDG_RUNTIME_DIR the app runs no agent.
func agentSocket() string {
	p, err := agentsock.Path(os.Getenv, goruntime.GOOS)
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no SSH agent:", err)
		return ""
	}
	return p
}

// serveBrowser opens the socket of the browser extension (spec/14 BX-4): $XDG_RUNTIME_DIR/symbolon/browser.sock.
// Without XDG_RUNTIME_DIR, or with the socket held by another app, the extension cannot reach this app.
func serveBrowser(app *vaultapp.App, rt *runtimeShell) {
	p, err := agentsock.BrowserPath(os.Getenv, goruntime.GOOS)
	if err == nil {
		err = app.ServeBrowser(p, rt.emitBrowser)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no browser extension channel:", err)
	}
}

// keyStore returns the key store (07 KS-1, KS-6): the Secret Service, or the file only with the explicit setting
// SYMBOLON_KEY_STORE=file. Without a Secret Service there is none and setup is refused.
func keyStore(dir string) keystore.Store {
	if os.Getenv("SYMBOLON_KEY_STORE") == keystore.KindFile {
		return keystore.File{Dir: dir}
	}
	api, err := secretbus.NewSecretService()
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no Secret Service on the session bus; setup is refused "+
			"(SYMBOLON_KEY_STORE=file stores the key in a file without user presence)")
		return nil
	}
	return keystore.SecretService{API: api}
}

// watchLock locks the app on screen lock and before suspend (logind, 07 KS-5). Without a system bus or logind the
// idle timer remains.
func watchLock(ctx context.Context, app *vaultapp.App) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no system bus; locking on idle only")
		return
	}
	if err := dbusapi.WatchLock(ctx, conn, func(dbusapi.Reason) { app.Lock() }); err != nil {
		_ = conn.Close()
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no logind session; locking on idle only")
	}
}
