package main

import (
	"context"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/WayneNani/symbolon/desktop/internal/shell"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Events the UI's WailsBackend listens to: lock changes (onLockChange), the end of an unlock's first sync (onSynced) and the SSH agent (onSshRequest: a
// confirmation dialog opened or closed, or a sign request waits for the unlock).
const (
	lockEvent    = "symbolon:lock"
	syncedEvent  = "symbolon:synced"
	sshEvent     = "symbolon:ssh"
	browserEvent = "symbolon:browser"
	passkeyEvent = "symbolon:passkey"
	touchEvent   = "symbolon:touch"
	brokenEvent  = "symbolon:broken-chain"
)

// runtimeShell implements the platform interfaces of vaultapp with the Wails runtime. The runtime needs the
// context Wails passes to OnStartup; bindings are only called after it.
type runtimeShell struct {
	mu    sync.Mutex
	ctx   context.Context
	notes notifier
	quiet func() bool // the user switched the notifications off (vaultapp.App.Quiet)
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

// SetText marks the value as a secret for clipboard managers and leaves the PRIMARY selection of Linux alone
// (clipboard_<os>.go, spec/07 KS-5); Wails's ClipboardSetText would write both without a hint.
func (r *runtimeShell) SetText(text string) error {
	setSecretText(text)
	return nil
}

func (r *runtimeShell) GetText() (string, error) { return clipboardText(r.context()) }

// OpenURL opens an http(s) URL that vaultapp checked (IT-8) in the system browser, after the shell's own
// check (spec/26 WV-4, shell.CheckURL).
func (r *runtimeShell) OpenURL(url string) error {
	if err := shell.CheckURL(url); err != nil {
		return err
	}
	runtime.BrowserOpenURL(r.context(), url)
	return nil
}

func (r *runtimeShell) OpenFile(title string) (string, error) {
	if path, ok, err := sandboxDialog(r.context(), title, false, ""); ok {
		return path, err
	}
	return runtime.OpenFileDialog(r.context(), runtime.OpenDialogOptions{Title: title})
}

func (r *runtimeShell) SaveFile(title, name string) (string, error) {
	if path, ok, err := sandboxDialog(r.context(), title, true, name); ok {
		return path, err
	}
	return runtime.SaveFileDialog(r.context(), runtime.SaveDialogOptions{Title: title, DefaultFilename: name})
}

// emitLock tells the UI about a lock change (also the idle lock and the screen lock).
func (r *runtimeShell) emitLock(state string) {
	r.notify("ssh", false) // it may have waited for the unlock
	if ctx := r.context(); ctx != nil {
		runtime.EventsEmit(ctx, lockEvent, state)
	}
}

// emitSynced tells the UI that a sync it did not ask for ended (vaultapp.Config.OnSynced).
func (r *runtimeShell) emitSynced(code string) {
	if ctx := r.context(); ctx != nil {
		runtime.EventsEmit(ctx, syncedEvent, code)
	}
}

// emitSSH tells the UI that the SSH agent's dialog changed. When the agent needs the user the window comes to the
// front, so that the confirmation dialog (or the lock screen during an unlock on demand) is seen before it runs out.
func (r *runtimeShell) emitSSH(attention bool) {
	r.notify("ssh", attention)
	r.emitAttention(sshEvent, attention)
}

// emitAgent shows that a request of an AI agent waits. The window stays where it is: the user asked for nothing just now.
func (r *runtimeShell) emitAgent(open bool) { r.notify("agent", open) }

// emitBroken tells the UI that a question about damaged changes of a vault opened or closed (spec/04 HD-12).
func (r *runtimeShell) emitBroken(attention bool) { r.emitAttention(brokenEvent, attention) }

// emitTouch tells the UI that the security key waits for touch number n of its ceremony; 0: it is done.
func (r *runtimeShell) emitTouch(n int) {
	if ctx := r.context(); ctx != nil {
		runtime.EventsEmit(ctx, touchEvent, n)
	}
}

// emitBrowser tells the UI that a browser extension's pairing dialog opened or closed (spec/14 BX-11); the window
// comes to the front so that the user sees where to type the code.
func (r *runtimeShell) emitBrowser(attention bool) {
	r.notify("browser", attention)
	r.emitAttention(browserEvent, attention)
}

// emitPasskey tells the UI about the passkey prompt of a browser (spec/14 BX-46). The window comes to the front for it. After the
// user's answer, and only then, it steps back: the browser's own dialog opens only while its window has the focus.
func (r *runtimeShell) emitPasskey(e vaultapp.PromptEvent) {
	if e != vaultapp.PromptChanged {
		r.notify("passkey", e == vaultapp.PromptOpened)
	}
	r.emitAttention(passkeyEvent, e == vaultapp.PromptOpened)
	if ctx := r.context(); ctx != nil && e == vaultapp.PromptAnswered {
		stepBack(ctx)
	}
}

func (r *runtimeShell) emitAttention(event string, attention bool) {
	ctx := r.context()
	if ctx == nil {
		return
	}
	if attention {
		r.raise()
	}
	runtime.EventsEmit(ctx, event)
}
