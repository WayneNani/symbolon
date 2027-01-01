package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/godbus/dbus/v5"
	"github.com/wailsapp/wails/v2/pkg/menu"

	"github.com/WayneNani/symbolon/desktop/internal/dbusapi"
	"github.com/WayneNani/symbolon/internal/hidbroker"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus"
	"github.com/WayneNani/symbolon/internal/keystore/tpmstore"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

const platform = "linux"

// appMenu: the app has no menu on Linux.
var appMenu *menu.Menu

// defaultDataDir is $XDG_DATA_HOME/symbolon-desktop, else ~/.local/share/symbolon-desktop.
func defaultDataDir() (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "symbolon-desktop"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".local", "share", "symbolon-desktop"), nil
}

// keyStore returns the key store (07 KS-1, KS-6): the Secret Service, or the file only with the explicit setting
// SYMBOLON_KEY_STORE=file. Without a Secret Service there is none and setup is refused.
func keyStore(dir string) (store keystore.Store, storage string) {
	if os.Getenv("SYMBOLON_KEY_STORE") == keystore.KindFile {
		return keystore.File{Dir: dir}, ""
	}
	api, err := secretbus.NewSecretService()
	if err != nil {
		fmt.Fprintln(os.Stderr, "symbolon-desktop: no Secret Service on the session bus; setup is refused "+
			"(SYMBOLON_KEY_STORE=file stores the key in a file without user presence)")
		return nil, ""
	}
	return keystore.SecretService{API: api}, ""
}

// tpmStore returns the key store that opens with a PIN (07 KS-25): the TPM, in the Flatpak through the device broker.
func tpmStore() keystore.PINStore { return tpmstore.App{Open: hidbroker.TPM(os.Getenv)} }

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
