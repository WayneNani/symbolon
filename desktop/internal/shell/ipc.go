package shell

import (
	"encoding/json"
	"reflect"
	"strings"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// BoundPrefix is the call name prefix of the bound object (Wails v2 names calls "<package>.<type>.<method>").
const BoundPrefix = "vaultapp.Bindings."

// AllowMessage decides which IPC messages of the webview reach the Wails runtime (OI-78). Besides calls of the bound
// object, the runtime accepts messages that open URLs in the system browser ("BO:"), read and write the clipboard
// (":wails:Clipboard…" calls), control and quit the window ("W…", "Q", "S", "H") and more; a script injected into
// the webview could use them past the CSP. Only these pass:
//
//   - "runtime:ready", sent once by the runtime at start;
//   - log ("L…") and event ("E…") messages: the app registers no Go event listeners;
//   - calls ("C" + JSON) whose name, decoded exactly as Wails decodes it (encoding/json, the last duplicate key
//     wins), is a method of the bound object (the exported methods of vaultapp.Bindings, which Wails binds: the
//     surface pinned by its golden test, including the SSH agent's calls of AP 2.12).
func AllowMessage(msg string) bool {
	switch {
	case msg == "runtime:ready":
		return true
	case strings.HasPrefix(msg, "L"):
		return true
	case strings.HasPrefix(msg, "E"):
		return true
	case strings.HasPrefix(msg, "C"):
		return boundCall(msg[1:])
	}
	return false
}

// boundCall reports whether a call payload names a method of the bound object.
func boundCall(payload string) bool {
	var call struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(payload), &call); err != nil {
		return false
	}
	method, ok := strings.CutPrefix(call.Name, BoundPrefix)
	if !ok {
		return false
	}
	return boundMethods[method]
}

// boundMethods are the names Wails binds for vaultapp.Bindings: its exported methods.
var boundMethods = func() map[string]bool {
	t := reflect.TypeFor[*vaultapp.Bindings]()
	m := map[string]bool{}
	for i := range t.NumMethod() {
		m[t.Method(i).Name] = true
	}
	return m
}()

// Kind names the kind of an IPC message for a log line without its content: the first byte, or "" for none.
func Kind(msg string) string {
	if msg == "" {
		return ""
	}
	return msg[:1]
}
