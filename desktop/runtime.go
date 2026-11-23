package main

import (
	"context"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// lockEvent is the event the UI's WailsBackend listens to (onLockChange).
const lockEvent = "symbolon:lock"

// runtimeShell implements the platform interfaces of vaultapp with the Wails runtime. The runtime needs the
// context Wails passes to OnStartup; bindings are only called after it.
type runtimeShell struct {
	mu  sync.Mutex
	ctx context.Context
}

func (r *runtimeShell) start(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ctx = ctx
}

func (r *runtimeShell) context() context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ctx
}

func (r *runtimeShell) SetText(text string) error { return runtime.ClipboardSetText(r.context(), text) }

func (r *runtimeShell) GetText() (string, error) { return runtime.ClipboardGetText(r.context()) }

// OpenURL opens an http(s) URL that vaultapp checked (IT-8) in the system browser (xdg-open).
func (r *runtimeShell) OpenURL(url string) error {
	runtime.BrowserOpenURL(r.context(), url)
	return nil
}

func (r *runtimeShell) OpenFile(title string) (string, error) {
	return runtime.OpenFileDialog(r.context(), runtime.OpenDialogOptions{Title: title})
}

func (r *runtimeShell) SaveFile(title, name string) (string, error) {
	return runtime.SaveFileDialog(r.context(), runtime.SaveDialogOptions{Title: title, DefaultFilename: name})
}

// emitLock tells the UI about a lock change (also the idle lock and the screen lock).
func (r *runtimeShell) emitLock(state string) {
	if ctx := r.context(); ctx != nil {
		runtime.EventsEmit(ctx, lockEvent, state)
	}
}
