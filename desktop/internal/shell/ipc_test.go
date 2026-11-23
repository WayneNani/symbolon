package shell

import "testing"

func TestAllowMessage(t *testing.T) {
	for _, c := range []struct {
		msg string
		ok  bool
	}{
		{"runtime:ready", true},
		{"Lerror text", true},
		{`EE{"name":"x","data":[]}`, true},
		{`C{"name":"vaultapp.Bindings.GetItem","args":["x"],"callbackID":"1"}`, true},
		{`C{"name":":wails:ClipboardGetText","args":[],"callbackID":"1"}`, false},
		{`C{"name":"vaultapp.Bindings.GetItem","name":":wails:ClipboardGetText"}`, false}, // last key wins in Wails too
		{`C{"name":":wails:ClipboardGetText","name":"vaultapp.Bindings.GetItem"}`, true},  // decoded as the bound call
		{`C{"NAME":"vaultapp.Bindings.Lock"}`, true},                                      // case-insensitive like Wails
		{`C{"name":"vaultapp.Bindings."}`, false},
		{`C{"name":"vaultapp.Bindings.a.b"}`, false},
		{`C{"name":"vaultapp.Bindings.x:y"}`, false},
		{`C{"name":"main.App.Quit"}`, false},
		{`Cnot json`, false},
		{"BO:https://evil.example.org/?secret", false},
		{"Q", false},
		{"S", false},
		{"H", false},
		{"WT title", false},
		{`c{"name":"vaultapp.Bindings.GetItem"}`, false},
		{"drag", false},
		{"resize:n", false},
		{"", false},
	} {
		if got := AllowMessage(c.msg); got != c.ok {
			t.Errorf("%q: %v", c.msg, got)
		}
	}
}

func TestKind(t *testing.T) {
	if Kind("") != "" || Kind("BO:https://x") != "B" {
		t.Fatal("kind")
	}
}
