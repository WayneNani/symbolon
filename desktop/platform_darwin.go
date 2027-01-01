package main

/*
void symbolon_watch_lock(void);
void symbolon_probe_lock(int event);
*/
import "C"

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/wailsapp/wails/v2/pkg/menu"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/desktop/internal/enclave"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

const platform = "mac"

// appMenu: macOS sends Cmd+C, Cmd+V and Cmd+Q through the menu bar only.
var appMenu = menu.NewMenuFromItems(menu.AppMenu(), menu.EditMenu(), menu.WindowMenu())

// defaultDataDir is ~/Library/Application Support/symbolon-desktop.
func defaultDataDir() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "symbolon-desktop"), err
}

// keyStore returns the key store and its storage class: the Secure Enclave (07 KS-26), or the file only with the
// explicit setting SYMBOLON_KEY_STORE=file (KS-6). Without a Secure Enclave the setup fails; there is no fallback.
func keyStore(dir string) (store keystore.Store, storage string) {
	if os.Getenv("SYMBOLON_KEY_STORE") == keystore.KindFile {
		return keystore.File{Dir: dir}, ""
	}
	return keystore.Enclave{Dir: dir, API: enclave.API{}}, logs.StorageHardware
}

// tpmStore: a Mac has no TPM; its key store is the Secure Enclave.
func tpmStore() keystore.PINStore { return nil }

// newAutoTyper: macOS has no Auto-Type yet (OI-262).
func newAutoTyper(*runtimeShell) vaultapp.AutoTyper { return nil }

// lockWait bounds how long a lock holds up the main thread, and with it the sleep of the system (07 KS-5b).
const lockWait = 2 * time.Second

// lockApp locks the app; set by watchLock before the first notification can arrive.
var lockApp func()

// watchLock locks the app on screen lock, before sleep and when another user takes over the screen (07 KS-5).
func watchLock(_ context.Context, app *vaultapp.App) {
	lockApp = app.Lock
	C.symbolon_watch_lock()
}

// probeLock watches and sends event 0…2 to the app itself (platform_darwin_test.go).
func probeLock(lock func(), event int) {
	lockApp = lock
	C.symbolon_probe_lock(C.int(event))
}

//export symbolonLock
func symbolonLock() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		lockApp()
	}()
	select {
	case <-done:
	case <-time.After(lockWait):
	}
}
