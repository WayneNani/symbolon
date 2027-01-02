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

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/logger"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"

	"github.com/WayneNani/symbolon/desktop/internal/shell"
	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/hidbroker"
	"github.com/WayneNani/symbolon/internal/importworker"
	"github.com/WayneNani/symbolon/internal/nminstall"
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
	store, storage := keyStore(dir)
	cfg := vaultapp.Config{Dir: dir, Store: store, Storage: storage, TPM: tpmStore(), Net: vaultapp.NewClientConnector(nil),
		Clipboard: rt, Desktop: rt, Dialogs: rt, OnLock: rt.emitLock, OnSynced: rt.emitSynced, Platform: platform, OnSSH: rt.emitSSH,
		OnAgentRequest: rt.emitAgent, OnBrokenChain: rt.emitBroken, OnTouch: rt.emitTouch, Breach: pwned.New(nil, nil), SecurityKeys: hidbroker.Desktop(os.Getenv),
		AutoType: newAutoTyper(rt), AgentSocket: agentSocket(), BrowserSetup: browserSetup(), ImportWorker: importWorker(),
		Ready: guardReady}
	app := vaultapp.New(cfg)
	rt.quiet = app.Quiet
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
		Menu:                     appMenu,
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
			go rt.notes.start(ctx, rt.raise)
			if platform == "linux" { // the updates on macOS need signed releases (docs/desktop.md)
				go checkUpdates(ctx, dir)
			}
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

// dataDir is $SYMBOLON_DESKTOP_HOME, else the platform's directory for the app (never the CLI's directory: the app is
// a device of its own, spec/07 §2.4).
func dataDir() (string, error) {
	if d := os.Getenv("SYMBOLON_DESKTOP_HOME"); d != "" {
		return d, nil
	}
	return defaultDataDir()
}

// agentSocket is the socket of the SSH agent (spec/09 SA-10), the same path as the CLI's agent (only one of them
// serves it, plan 2.12). Without XDG_RUNTIME_DIR on Linux the app runs no agent.
func agentSocket() string {
	p, err := agentsock.Path(os.Getenv, goruntime.GOOS)
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no SSH agent:", err)
		return ""
	}
	return p
}

// browserSetup is the command that connects the browsers of this computer to the app (spec/14 BX-32): the host beside this
// program, for the Flatpak at the path where the computer sees it.
func browserSetup() string {
	exe, err := executable()
	if err != nil {
		return ""
	}
	host := filepath.Join(filepath.Dir(exe), "symbolon-nm")
	if _, err := os.Stat(host); err != nil {
		return ""
	}
	if os.Getenv("FLATPAK_ID") != "" {
		info, _ := os.ReadFile("/.flatpak-info")
		if host = nminstall.InFlatpak(string(info)); host == "" {
			return ""
		}
	}
	return nminstall.Command(host)
}

// serveBrowser opens the socket of the browser extension (spec/14 BX-4, agentsock.BrowserPath). Without
// XDG_RUNTIME_DIR on Linux, or with the socket held by another app, the extension cannot reach this app.
func serveBrowser(app *vaultapp.App, rt *runtimeShell) {
	p, err := agentsock.BrowserPath(os.Getenv, goruntime.GOOS)
	if err == nil {
		err = app.ServeBrowser(p, rt.emitBrowser, rt.emitPasskey)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no browser extension channel:", err)
	}
}
