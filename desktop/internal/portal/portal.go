// Package portal is the client of the XDG desktop portals: the file dialogs of the Flatpak (filechooser.go) and, for
// Auto-Type, the RemoteDesktop portal (spec/25): a keyboard-only session
// that the user grants in the portal's own dialog (TY-10), key events through NotifyKeyboardKeysym, and the end of
// the session (TY-11). It accepts answers only from the portal's owner and only on the request paths it predicted
// (TY-21). No restore token is requested or kept; no EIS connection, no uinput, no X11 (TY-22).
package portal

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	stdsync "sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/core/autotype"
)

// Names of the portal (xdg-desktop-portal, RemoteDesktop version 1 and 2).
const (
	busName        = "org.freedesktop.portal.Desktop"
	objPath        = dbus.ObjectPath("/org/freedesktop/portal/desktop")
	ifRemote       = "org.freedesktop.portal.RemoteDesktop"
	ifRequest      = "org.freedesktop.portal.Request"
	ifSession      = "org.freedesktop.portal.Session"
	ifDBus         = "org.freedesktop.DBus"
	requestPrefix  = "/org/freedesktop/portal/desktop/request/"
	sessionPrefix  = "/org/freedesktop/portal/desktop/session/"
	deviceKeyboard = uint32(1)
	keyPressed     = uint32(1)
	keyReleased    = uint32(0)
	tokenBytes     = 16
	closeTimeout   = 2 * time.Second
	persistVersion = 2 // persist_mode exists from RemoteDesktop version 2 on
)

// Errors of the client besides the autotype errors.
var (
	errAnswer  = errors.New("portal: unexpected answer of the portal")
	errSession = errors.New("portal: the portal created an unexpected session")
)

// Reasons why the session offers no typing (TY-20).
const (
	ReasonX11        = "x11"
	ReasonNotWayland = "not-wayland"
	ReasonNoPortal   = "no-portal"
)

// SessionReason checks the desktop session (TY-20): "" for a Wayland session, else the reason.
func SessionReason(getenv func(string) string) string {
	typ := getenv("XDG_SESSION_TYPE")
	if typ == "x11" {
		return ReasonX11
	}
	if typ != "wayland" {
		return ReasonNotWayland
	}
	if getenv("WAYLAND_DISPLAY") == "" {
		return ReasonNotWayland
	}
	return ""
}

// Client is a RemoteDesktop client on a session-bus connection of its own (TY-21).
type Client struct {
	conn *dbus.Conn
	rand io.Reader

	mu      stdsync.Mutex
	session dbus.ObjectPath // "" when no session is open
	owner   string          // the portal's unique name when the session was created
	gen     uint64          // counts Close calls: a session that Open completes after a Close is closed again
	stop    context.CancelFunc
	dropped func()                     // tests: called after a Closed signal dropped the session
	stage   func(stage, method string) // tests: called before a request's call ("call") and its wait ("wait")
}

// New returns a client on conn; rand supplies the handle tokens.
func New(conn *dbus.Conn, rand io.Reader) *Client {
	return &Client{conn: conn, rand: rand, dropped: func() {}}
}

func (c *Client) portal() dbus.BusObject { return c.conn.Object(busName, objPath) }

// Available reports whether the portal offers keyboard input (TY-20).
func (c *Client) Available() error {
	v, err := c.portal().GetProperty(ifRemote + ".AvailableDeviceTypes")
	if err != nil {
		return fmt.Errorf("%w: %w", autotype.ErrUnavailable, err)
	}
	types, _ := v.Value().(uint32)
	if types&deviceKeyboard == 0 {
		return autotype.ErrUnavailable
	}
	return nil
}

// Open opens a session with keyboard access unless one is open (TY-10): CreateSession, SelectDevices with the
// keyboard only and persist_mode 0, Start. The user answers the portal's dialog; a refusal is autotype.ErrDenied.
func (c *Client) Open(ctx context.Context) error {
	c.mu.Lock()
	open, gen := c.session != "", c.gen
	c.mu.Unlock()
	if open {
		return nil
	}
	owner, err := c.ownerOf(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", autotype.ErrUnavailable, err)
	}
	session, err := c.start(ctx, owner)
	if err != nil {
		return err
	}
	if !c.adopt(session, owner, gen) {
		c.closeSession(session) // closed (locked) while the dialog was open
		return autotype.ErrClosed
	}
	return nil
}

// adopt makes the session the open one unless Close was called since gen.
func (c *Client) adopt(session dbus.ObjectPath, owner string, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return false
	}
	watch, stop := context.WithCancel(context.Background())
	c.session, c.owner, c.stop = session, owner, stop
	go c.watch(watch, session, owner)
	return true
}

// start runs the three requests; on any failure after CreateSession the session is closed again.
func (c *Client) start(ctx context.Context, owner string) (dbus.ObjectPath, error) {
	sessionToken := c.token()
	res, err := c.request(ctx, owner, ifRemote, "CreateSession", map[string]dbus.Variant{
		"session_handle_token": dbus.MakeVariant(sessionToken)})
	if err != nil {
		return "", err
	}
	session, err := c.sessionHandle(res, sessionToken)
	if err != nil {
		return "", err
	}
	if err := c.grant(ctx, owner, session); err != nil {
		c.closeSession(session)
		return "", err
	}
	return session, nil
}

// grant selects the keyboard and starts the session; the result must include the keyboard.
func (c *Client) grant(ctx context.Context, owner string, session dbus.ObjectPath) error {
	opts := map[string]dbus.Variant{"types": dbus.MakeVariant(deviceKeyboard)}
	if c.version() >= persistVersion {
		opts["persist_mode"] = dbus.MakeVariant(uint32(0))
	}
	if _, err := c.request(ctx, owner, ifRemote, "SelectDevices", opts, session); err != nil {
		return err
	}
	res, err := c.request(ctx, owner, ifRemote, "Start", map[string]dbus.Variant{}, session, "")
	if err != nil {
		return err
	}
	devices, _ := res["devices"].Value().(uint32)
	if devices&deviceKeyboard == 0 {
		return autotype.ErrUnavailable
	}
	return nil
}

// version is the portal's RemoteDesktop version; 0 when it does not say.
func (c *Client) version() uint32 {
	v, err := c.portal().GetProperty(ifRemote + ".version")
	if err != nil {
		return 0
	}
	n, _ := v.Value().(uint32)
	return n
}

// sessionHandle checks the session_handle of CreateSession's result: the path predicted from the token (TY-21).
func (c *Client) sessionHandle(res map[string]dbus.Variant, token string) (dbus.ObjectPath, error) {
	want := dbus.ObjectPath(sessionPrefix + c.sender() + "/" + token)
	var got dbus.ObjectPath
	switch v := res["session_handle"].Value().(type) {
	case string:
		got = dbus.ObjectPath(v)
	case dbus.ObjectPath:
		got = v
	}
	if got != want {
		if got != "" {
			c.closeSession(got)
		}
		return "", errSession
	}
	return got, nil
}

// request calls a method of iface that answers through a Request object and waits for its Response from owner on the
// predicted path (TY-21). Response 0 returns the results; any other is autotype.ErrDenied.
func (c *Client) request(ctx context.Context, owner, iface, method string, opts map[string]dbus.Variant,
	args ...any) (map[string]dbus.Variant, error) {
	token := c.token()
	opts["handle_token"] = dbus.MakeVariant(token)
	path := dbus.ObjectPath(requestPrefix + c.sender() + "/" + token)
	ch := make(chan *dbus.Signal, 16)
	c.conn.Signal(ch)
	defer c.conn.RemoveSignal(ch)
	match := []dbus.MatchOption{dbus.WithMatchObjectPath(path), dbus.WithMatchInterface(ifRequest),
		dbus.WithMatchMember("Response")}
	if err := c.conn.AddMatchSignalContext(ctx, match...); err != nil {
		return nil, err
	}
	defer func() { _ = c.conn.RemoveMatchSignal(match...) }()
	c.at("call", method)
	var handle dbus.ObjectPath
	if err := c.portal().CallWithContext(ctx, iface+"."+method, 0, append(args, opts)...).Store(&handle); err != nil {
		if ctx.Err() != nil {
			c.closeObject(owner, path, ifRequest) // the dialog may be up already
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", autotype.ErrUnavailable, err)
	}
	if handle != path {
		return nil, errAnswer // an xdg-desktop-portal before 0.9 (2017) or a confused portal
	}
	c.at("wait", method)
	for {
		select {
		case <-ctx.Done():
			c.closeObject(owner, handle, ifRequest)
			return nil, ctx.Err()
		case sig := <-ch:
			if res, done, err := response(sig, owner, path); done {
				return res, err
			}
		}
	}
}

// at runs the test hook of a stage.
func (c *Client) at(stage, method string) {
	if c.stage != nil {
		c.stage(stage, method)
	}
}

// response reads a Response signal; done is false for signals of other senders, paths or members.
func response(sig *dbus.Signal, owner string, path dbus.ObjectPath) (map[string]dbus.Variant, bool, error) {
	if sig.Sender != owner {
		return nil, false, nil
	}
	if sig.Path != path {
		return nil, false, nil
	}
	if sig.Name != ifRequest+".Response" {
		return nil, false, nil
	}
	if len(sig.Body) != 2 {
		return nil, true, errAnswer
	}
	code, ok := sig.Body[0].(uint32)
	if !ok {
		return nil, true, errAnswer
	}
	if code != 0 {
		return nil, true, autotype.ErrDenied
	}
	res, ok := sig.Body[1].(map[string]dbus.Variant)
	if !ok {
		return nil, true, errAnswer
	}
	return res, true, nil
}

// watch drops the session when the portal reports it closed (TY-11).
func (c *Client) watch(ctx context.Context, session dbus.ObjectPath, owner string) {
	ch := make(chan *dbus.Signal, 16)
	c.conn.Signal(ch)
	defer c.conn.RemoveSignal(ch)
	match := []dbus.MatchOption{dbus.WithMatchObjectPath(session), dbus.WithMatchInterface(ifSession),
		dbus.WithMatchMember("Closed")}
	if err := c.conn.AddMatchSignalContext(ctx, match...); err != nil {
		return
	}
	defer func() { _ = c.conn.RemoveMatchSignal(match...) }()
	for {
		select {
		case <-ctx.Done():
			return
		case sig, ok := <-ch:
			if !ok {
				return // the connection closed (godbus closes the channels it delivers to)
			}
			if closedSignal(sig, owner, session) {
				c.drop(session)
				c.dropped()
				return
			}
		}
	}
}

// closedSignal reports a Closed signal of the session from the portal.
func closedSignal(sig *dbus.Signal, owner string, session dbus.ObjectPath) bool {
	if sig.Sender != owner {
		return false
	}
	if sig.Path != session {
		return false
	}
	return sig.Name == ifSession+".Closed"
}

// drop forgets the session if it is still the open one.
func (c *Client) drop(session dbus.ObjectPath) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == session {
		c.session = ""
		c.stop()
	}
}

// Key presses or releases one keysym (NotifyKeyboardKeysym). Without a session it is autotype.ErrClosed; an error
// of the portal ends the session.
func (c *Client) Key(ctx context.Context, keysym uint32, pressed bool) error {
	c.mu.Lock()
	session, owner := c.session, c.owner
	c.mu.Unlock()
	if session == "" {
		return autotype.ErrClosed
	}
	state := keyReleased
	if pressed {
		state = keyPressed
	}
	err := c.conn.Object(owner, objPath).CallWithContext(ctx, ifRemote+".NotifyKeyboardKeysym", 0, session,
		map[string]dbus.Variant{}, int32(keysym), state).Err //nolint:gosec // G115: keysyms are below 2^31 (TY-7)
	if err != nil {
		c.Close()
		return err
	}
	return nil
}

// Close ends the open session, if any, and makes a pending Open close the session it gets (TY-11). It does not wait
// for the portal: the lock calls it (07 KS-5a).
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if c.session == "" {
		return
	}
	c.conn.Object(busName, c.session).Go(ifSession+".Close", dbus.FlagNoReplyExpected, nil)
	c.session = ""
	c.stop()
}

// closeSession calls Session.Close without waiting long.
func (c *Client) closeSession(session dbus.ObjectPath) { c.closeObject(busName, session, ifSession) }

// closeObject calls Close of a request or session without waiting long.
func (c *Client) closeObject(dest string, path dbus.ObjectPath, iface string) {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	_ = c.conn.Object(dest, path).CallWithContext(ctx, iface+".Close", 0).Err
}

// ownerOf returns the unique name that owns the portal's name.
func (c *Client) ownerOf(ctx context.Context) (string, error) {
	var owner string
	err := c.conn.BusObject().CallWithContext(ctx, ifDBus+".GetNameOwner", 0, busName).Store(&owner)
	return owner, err
}

// sender is the connection's unique name in the form of the portal's paths (TY-21).
func (c *Client) sender() string {
	return strings.ReplaceAll(strings.TrimPrefix(c.conn.Names()[0], ":"), ".", "_")
}

// token returns a fresh handle token of 128 random bits (TY-21).
func (c *Client) token() string {
	b := make([]byte, tokenBytes)
	if _, err := io.ReadFull(c.rand, b); err != nil {
		panic("portal: no randomness: " + err.Error())
	}
	return "symbolon_" + hex.EncodeToString(b)
}
