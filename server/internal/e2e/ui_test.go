package e2e_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	stdsync "sync"
	"sync/atomic"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// The Go side of the end-to-end test of the user interface (extension/e2e/ui.test.mjs, docs/desktop.md
// "Ende-zu-Ende-Test"): the test program runs the built UI of the desktop app in Chromium, starts this test binary with
// -test.run '^TestUI$' and passes every call of the UI on to vaultapp.Bindings, as Wails does. Each app is an
// installation of its own (data directory, key store) and reaches the API server of newWorld over TLS. One JSON object
// per line in both directions; the calls run concurrently, as in Wails (AwaitPairing waits while others answer):
//
//	in:  {"id":1,"op":"call","app":"laptop","method":"GetItem","args":[…]}  a method of the app's bindings
//	in:  {"id":2,"op":"start","app":"laptop"}          starts an installation; a running one ends first (its data stays)
//	in:  {"id":2,"op":"invite"}                        a single-use invite of the operator
//	in:  {"id":3,"op":"offline","args":[true]}         cuts the apps off the server
//	in:  {"id":4,"op":"cli-init","args":["bob"]}       an account on another device (as the CLI) that expects a pairing
//	in:  {"id":5,"op":"cli-approve","args":["CODE"]}   approves a pairing code on that device
//	in:  {"id":6,"op":"cli-write","args":["title"]}    writes a new item there; "cli-titles" syncs and lists the titles
//	in:  {"id":7,"op":"cli-share","args":["title"]}    a third account shares a vault with this item with the CLI's
//	                                                   account; answers with the safety number the third account sees
//	out: {"id":1,"value":…} or {"id":1,"error":"code"}, and {"event":"symbolon:lock","app":"laptop","data":"locked"}
//
// It is part of the test binary only and skips in every normal test run. The test ends when stdin closes.
const uiEnv = "SYMBOLON_UI_E2E"

type uiCall struct {
	ID     int               `json:"id"`
	Op     string            `json:"op"`
	App    string            `json:"app"`
	Method string            `json:"method"`
	Args   []json.RawMessage `json:"args"`
}

type uiAnswer struct {
	ID    int    `json:"id,omitempty"`
	Value any    `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
	Event string `json:"event,omitempty"`
	App   string `json:"app,omitempty"`
	Data  string `json:"data,omitempty"`
}

func TestUI(t *testing.T) {
	if os.Getenv(uiEnv) == "" {
		t.Skip("only for the end-to-end test of the user interface (make ui-e2e)")
	}
	h := &uiHost{w: newWorld(t), dir: t.TempDir(), apps: map[string]*vaultapp.App{}, out: json.NewEncoder(os.Stdout)}
	h.send(uiAnswer{Event: "ready", Data: h.w.url})
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var c uiCall
		ok(t, json.Unmarshal(in.Bytes(), &c))
		if c.Op == "call" {
			a := h.apps[c.App]
			go h.answer(c.ID, func() (any, error) { return invoke(vaultapp.NewBindings(a), c.Method, c.Args) })
			continue
		}
		h.answer(c.ID, func() (any, error) { return h.operate(c) })
	}
	ok(t, in.Err())
}

// uiHost is what surrounds the UI: the apps, the server and the other devices.
type uiHost struct {
	w       *world
	dir     string
	apps    map[string]*vaultapp.App
	offline atomic.Bool
	cli     *dev

	mu  stdsync.Mutex // serialises out
	out *json.Encoder
}

func (h *uiHost) send(a uiAnswer) { // also on the apps' goroutines: no t.Fatal here
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.out.Encode(a); err != nil {
		h.w.t.Error(err)
	}
}

func (h *uiHost) answer(id int, fn func() (any, error)) {
	v, err := fn()
	a := uiAnswer{ID: id, Value: v}
	if err != nil {
		a = uiAnswer{ID: id, Error: err.Error()}
	}
	h.send(a)
}

// start runs an installation of the app on its data directory, as a start of the program does.
func (h *uiHost) start(name string) {
	if old := h.apps[name]; old != nil {
		old.Shutdown()
	}
	dir := filepath.Join(h.dir, name)
	a := vaultapp.New(vaultapp.Config{Dir: dir, Store: keystore.File{Dir: filepath.Join(dir, "keys")},
		Net: vaultapp.NewClientConnector(h), Clipboard: &uiClipboard{}, Platform: "linux",
		OnLock: func(state string) { h.send(uiAnswer{Event: "symbolon:lock", App: name, Data: state}) }})
	h.w.t.Cleanup(a.Shutdown)
	h.apps[name] = a
}

// RoundTrip is the apps' way to the server; offline cuts it.
func (h *uiHost) RoundTrip(r *http.Request) (*http.Response, error) {
	if h.offline.Load() {
		return nil, errors.New("offline")
	}
	return h.w.srv.Client().Transport.RoundTrip(r)
}

// operate runs the operations besides the UI's calls.
func (h *uiHost) operate(c uiCall) (any, error) {
	w := h.w
	arg := func(v any) {
		if len(c.Args) != 1 {
			w.t.Fatalf("%s: %d arguments, want 1", c.Op, len(c.Args))
		}
		ok(w.t, json.Unmarshal(c.Args[0], v))
	}
	var text string
	switch c.Op {
	case "start":
		h.start(c.App)
		return nil, nil
	case "invite":
		return w.invite(), nil
	case "offline":
		var off bool
		arg(&off)
		h.offline.Store(off)
		return nil, nil
	case "cli-init":
		arg(&text)
		h.cli = w.newAccount(text)
		return nil, h.cli.e.OpenPairingWindow(w.ctx)
	case "cli-approve":
		arg(&text)
		return nil, h.cli.e.ApprovePairing(w.ctx, h.cli.d, text, func(*account.PairingRequest) bool { return true })
	case "cli-write":
		arg(&text)
		h.cli.write(logs.NewID(), text)
		return nil, nil
	case "cli-titles":
		if _, err := h.cli.e.Sync(w.ctx); err != nil {
			return nil, err
		}
		return h.cli.titles(h.cli.vault)
	case "cli-share":
		arg(&text)
		return h.share(text)
	}
	return nil, fmt.Errorf("unknown op %q", c.Op)
}

// share lets carol, who is in an org with the CLI's account, share a vault with it (05 §8).
func (h *uiHost) share(title string) (string, error) {
	w, member := h.w, h.cli.d.Log().Account()
	carol := w.newAccount("carol")
	org, err := carol.e.CreateOrg(w.ctx, carol.d)
	ok(w.t, err)
	inv, err := carol.e.Invite(w.ctx, org.Org)
	ok(w.t, err)
	ok(w.t, h.cli.e.JoinOrg(w.ctx, inv))
	_, err = carol.e.SyncOrg(w.ctx, org.Org)
	ok(w.t, err)
	_, err = carol.e.Contact(w.ctx, member)
	ok(w.t, err)
	ok(w.t, carol.e.AddMember(w.ctx, carol.d, org.Org, member))
	vault, err := carol.e.CreateVault(w.ctx, carol.d, logs.VaultShared, nil)
	ok(w.t, err)
	_, err = carol.e.SyncVault(w.ctx, vault)
	ok(w.t, err)
	carol.writeIn(vault, logs.NewID(), note(title))
	ok(w.t, carol.e.Grant(w.ctx, carol.d, vault, []sync.Share{{Account: member, Role: logs.RoleRead}}))
	return carol.e.SafetyNumber(member)
}

// invoke calls a bound method with JSON arguments, as the Wails runtime does.
func invoke(b *vaultapp.Bindings, name string, args []json.RawMessage) (any, error) {
	m := reflect.ValueOf(b).MethodByName(name)
	if !m.IsValid() {
		return nil, fmt.Errorf("no method %s", name)
	}
	if len(args) != m.Type().NumIn() {
		return nil, fmt.Errorf("%s: %d arguments, want %d", name, len(args), m.Type().NumIn())
	}
	in := make([]reflect.Value, len(args))
	for i, raw := range args {
		v := reflect.New(m.Type().In(i))
		if err := json.Unmarshal(raw, v.Interface()); err != nil {
			return nil, fmt.Errorf("%s: argument %d: %w", name, i, err)
		}
		in[i] = v.Elem()
	}
	out := m.Call(in)
	err, _ := out[len(out)-1].Interface().(error)
	if len(out) == 1 {
		return nil, err
	}
	return out[0].Interface(), err
}

// uiClipboard is an app's clipboard.
type uiClipboard struct {
	mu   stdsync.Mutex
	text string
}

func (c *uiClipboard) SetText(text string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.text = text
	return nil
}

func (c *uiClipboard) GetText() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text, nil
}
