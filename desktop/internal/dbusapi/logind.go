// Package dbusapi connects the desktop app to logind over D-Bus (godbus/dbus/v5, which Wails v2 already brings in)
// for the lock triggers (screen lock, suspend, 07 KS-5). The Secret Service client is internal/keystore/secretbus.
package dbusapi

import (
	"context"
	"fmt"
	"syscall"

	"github.com/godbus/dbus/v5"
)

// Names of logind (org.freedesktop.login1).
const (
	logindName    = "org.freedesktop.login1"
	logindPath    = dbus.ObjectPath("/org/freedesktop/login1")
	ifManager     = "org.freedesktop.login1.Manager"
	ifLoginSess   = "org.freedesktop.login1.Session"
	ifProperties  = "org.freedesktop.DBus.Properties"
	autoSession   = dbus.ObjectPath("/org/freedesktop/login1/session/auto")
	propLockedHnt = "LockedHint"
)

// Reason says why the app must lock.
type Reason string

// Lock reasons.
const (
	ReasonLock    Reason = "lock"    // loginctl lock-session or the desktop's screen lock (Session.Lock)
	ReasonLocked  Reason = "locked"  // the session's LockedHint became true (the screen locker is active)
	ReasonSuspend Reason = "suspend" // the system prepares to sleep (Manager.PrepareForSleep(true))
)

// WatchLock subscribes on the system bus to the signals after which the app locks (07 KS-5) and calls onLock for
// each until ctx ends. It resolves the caller's own session; signals of other sessions are ignored. While it runs it
// holds a delay inhibitor for sleep (07 KS-5b), so that the system sleeps only after onLock returned.
func WatchLock(ctx context.Context, conn *dbus.Conn, onLock func(Reason)) error {
	session, err := ownSession(ctx, conn)
	if err != nil {
		return err
	}
	matches := [][]dbus.MatchOption{
		{dbus.WithMatchObjectPath(session), dbus.WithMatchInterface(ifLoginSess), dbus.WithMatchMember("Lock")},
		{dbus.WithMatchObjectPath(session), dbus.WithMatchInterface(ifProperties), dbus.WithMatchMember("PropertiesChanged")},
		{dbus.WithMatchObjectPath(logindPath), dbus.WithMatchInterface(ifManager), dbus.WithMatchMember("PrepareForSleep")},
	}
	for _, m := range matches {
		if err := conn.AddMatchSignalContext(ctx, m...); err != nil {
			return err
		}
	}
	ch := make(chan *dbus.Signal, 16)
	conn.Signal(ch)
	go func() {
		defer conn.RemoveSignal(ch)
		in := inhibitor{manager: conn.Object(logindName, logindPath), fd: noFD}
		in.take()
		defer in.end()
		for {
			select {
			case <-ctx.Done():
				return
			case call := <-in.asked:
				in.answered(call)
			case sig, ok := <-ch:
				if !ok {
					return // the connection closed (godbus closes the channels it delivers to)
				}
				if r, lock := classifySignal(sig, session); lock {
					onLock(r)
				}
				if on, ok := sleepSignal(sig); ok {
					in.sleep(on)
				}
			}
		}
	}()
	return nil
}

// noFD is the descriptor of an inhibitor that is not held.
const noFD = dbus.UnixFD(-1)

// inhibitor is the app's delay inhibitor for sleep at logind (07 KS-5b): logind waits with the sleep until the
// descriptor is closed, at most InhibitDelayMaxSec (5 s). It is best effort: a refusal leaves the app without one.
// Asking never waits, so that no lock signal waits for logind.
type inhibitor struct {
	manager dbus.BusObject
	fd      dbus.UnixFD
	asked   chan *dbus.Call // the answer of a pending Inhibit; nil without one
	asleep  bool            // between PrepareForSleep(true) and (false)
}

// take asks for the inhibitor unless it is held or asked for.
func (in *inhibitor) take() {
	if in.fd != noFD || in.asked != nil {
		return
	}
	in.asked = make(chan *dbus.Call, 1)
	in.manager.Go(ifManager+".Inhibit", 0, in.asked, "sleep", "Symbolon", "Lock the vault before sleep", "delay")
}

// answered keeps the descriptor of a granted request, unless the system prepares to sleep: the app is locked then.
func (in *inhibitor) answered(call *dbus.Call) {
	in.asked = nil
	var fd dbus.UnixFD
	if err := call.Store(&fd); err != nil {
		return
	}
	in.fd = fd
	if in.asleep {
		in.release()
	}
}

// sleep follows PrepareForSleep: released once the app is locked, taken again after the system woke up.
func (in *inhibitor) sleep(on bool) {
	in.asleep = on
	if on {
		in.release()
		return
	}
	in.take()
}

// end gives the inhibitor up, also one that logind grants later (a connection that closes answers the pending call).
func (in *inhibitor) end() {
	in.asleep = true
	in.release()
	if in.asked != nil {
		in.answered(<-in.asked)
	}
}

// release closes the descriptor, which ends the inhibitor.
func (in *inhibitor) release() {
	if in.fd != noFD {
		_ = syscall.Close(int(in.fd))
		in.fd = noFD
	}
}

// ownSession returns the object path of the caller's logind session (session "auto" names it only in calls, the
// signals carry the real path).
func ownSession(ctx context.Context, conn *dbus.Conn) (dbus.ObjectPath, error) {
	v, err := conn.Object(logindName, autoSession).GetProperty(ifLoginSess + ".Id")
	if err != nil {
		return "", fmt.Errorf("dbusapi: no logind session: %w", err)
	}
	id, ok := v.Value().(string)
	if !ok {
		return "", fmt.Errorf("dbusapi: unexpected session id %s", v.Signature())
	}
	var path dbus.ObjectPath
	if err := conn.Object(logindName, logindPath).CallWithContext(ctx, ifManager+".GetSession", 0, id).Store(&path); err != nil {
		return "", err
	}
	return path, nil
}

// classifySignal reports whether a signal asks the app to lock.
func classifySignal(sig *dbus.Signal, session dbus.ObjectPath) (Reason, bool) {
	switch sig.Name {
	case ifLoginSess + ".Lock":
		return ReasonLock, sig.Path == session
	case ifManager + ".PrepareForSleep":
		return ReasonSuspend, sleeping(sig)
	case ifProperties + ".PropertiesChanged":
		return ReasonLocked, lockedHint(sig, session)
	}
	return "", false
}

// sleeping reports PrepareForSleep(true) from logind's manager object.
func sleeping(sig *dbus.Signal) bool {
	on, ok := sleepSignal(sig)
	return ok && on
}

// sleepSignal returns the argument of a PrepareForSleep of logind's manager object: true before the system sleeps,
// false after it woke up.
func sleepSignal(sig *dbus.Signal) (on, ok bool) {
	if sig.Name != ifManager+".PrepareForSleep" || sig.Path != logindPath || len(sig.Body) != 1 {
		return false, false
	}
	on, ok = sig.Body[0].(bool)
	return on, ok
}

// lockedHint reports a PropertiesChanged of the own session that sets LockedHint to true.
func lockedHint(sig *dbus.Signal, session dbus.ObjectPath) bool {
	if sig.Path != session {
		return false
	}
	if len(sig.Body) < 2 {
		return false
	}
	if iface, _ := sig.Body[0].(string); iface != ifLoginSess {
		return false
	}
	changed, _ := sig.Body[1].(map[string]dbus.Variant)
	v, ok := changed[propLockedHnt]
	if !ok {
		return false
	}
	b, _ := v.Value().(bool)
	return b
}
