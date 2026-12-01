// Package dbusapi connects the desktop app to logind over D-Bus (godbus/dbus/v5, which Wails v2 already brings in)
// for the lock triggers (screen lock, suspend, 07 KS-5). The Secret Service client is internal/keystore/secretbus.
package dbusapi

import (
	"context"
	"fmt"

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
// each until ctx ends. It resolves the caller's own session; signals of other sessions are ignored.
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
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-ch:
				if r, lock := classifySignal(sig, session); lock {
					onLock(r)
				}
			}
		}
	}()
	return nil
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
	if sig.Path != logindPath {
		return false
	}
	if len(sig.Body) != 1 {
		return false
	}
	b, _ := sig.Body[0].(bool)
	return b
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
