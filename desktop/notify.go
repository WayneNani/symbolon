package main

import "github.com/wailsapp/wails/v2/pkg/runtime"

// notes are the notifications of the desktop (spec/17 §10) by their id: what waits for the user, never by whom or for what,
// because the lock screen may show them.
var notes = map[string]string{
	"agent":   "Ein KI-Agent bittet um eine Freigabe.",
	"ssh":     "Ein Programm möchte einen SSH-Schlüssel benutzen.",
	"browser": "Ein Browser möchte sich mit Symbolon verbinden.",
	"passkey": "Dein Browser fragt nach einem Passkey.",
}

// notify shows the notification id when the user is in another window, or withdraws it.
func (r *runtimeShell) notify(id string, show bool) {
	if !show {
		r.notes.withdraw(id)
		return
	}
	if r.quiet() || windowFocused() {
		return
	}
	r.notes.show(id, notes[id])
}

// raise brings the window to the front.
func (r *runtimeShell) raise() {
	ctx := r.context()
	runtime.WindowUnminimise(ctx)
	runtime.Show(ctx) // on macOS after stepBack
	runtime.WindowShow(ctx)
}
