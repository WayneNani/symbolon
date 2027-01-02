package browserext

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

func rep(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestParseObject(t *testing.T) {
	ok := []struct {
		in   string
		want object
	}{
		{`{}`, object{}},
		{` {"a":"x","b":0} `, object{"a": "x", "b": uint64(0)}},
		{`{"n":9007199254740991}`, object{"n": uint64(maxSafe)}},
		{`{"s":"ä\n"}`, object{"s": "ä\n"}},
	}
	for _, c := range ok {
		got, err := parseObject([]byte(c.in), 100)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: %v", c.in, got)
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %v", c.in, k, got[k])
			}
		}
	}
	bad := []string{
		``, `[]`, `"x"`, `{`, `{"a"}`, `{"a":}`, `{"a":"x",}`, `{"a":"x"}{}`, `{"a":"x"} x`, `{"a":"x"`,
		`{"a":"x","a":"y"}`, `{"a":{}}`, `{"a":[]}`, `{"a":true}`, `{"a":null}`, `{"a":-1}`, `{"a":1.5}`,
		`{"a":1e3}`, `{"a":01}`, `{"a":9007199254740992}`, `{"a":12345678901234567}`, "{\"a\":\"\xff\"}",
		`{"a":"x"}` + strings.Repeat(" ", 100), `{"a":"x"]`, `{"a":"x" "b":"y"}`, `{1:"x"}`,
	}
	for _, in := range bad {
		if _, err := parseObject([]byte(in), 100); !errors.Is(err, ErrMessage) {
			t.Errorf("%q accepted: %v", in, err)
		}
	}
	if _, err := parseObject([]byte(`{"a":"x"}`), 8); !errors.Is(err, ErrMessage) {
		t.Error("oversized object accepted")
	}
	if _, err := parseObject([]byte(`{"a":"x"}`), 9); err != nil {
		t.Errorf("object of exactly the limit: %v", err)
	}
	if n, err := parseInt("0"); err != nil || n != 0 {
		t.Error("zero")
	}
	if ErrMessage.Error() != string(ErrMessage) {
		t.Error("error text")
	}
}

func TestObjectAccessors(t *testing.T) {
	o := object{"s": "abc", "n": uint64(5), "b": enc(rep(1, 4)), "bad": "a=b", "nl": "AQID\n", "pad": "AQ==", "bits": "AR"}
	if _, err := o.str("n", 0, 9); !errors.Is(err, ErrMessage) {
		t.Error("number as string")
	}
	if _, err := o.str("s", 4, 9); !errors.Is(err, ErrMessage) {
		t.Error("short string")
	}
	if _, err := o.str("s", 0, 2); !errors.Is(err, ErrMessage) {
		t.Error("long string")
	}
	if _, err := o.num("s", 0, 9); !errors.Is(err, ErrMessage) {
		t.Error("string as number")
	}
	if _, err := o.num("n", 6, 9); !errors.Is(err, ErrMessage) {
		t.Error("small number")
	}
	if _, err := o.num("n", 0, 4); !errors.Is(err, ErrMessage) {
		t.Error("large number")
	}
	if b, err := o.bytesOf("b", 4, 4); err != nil || len(b) != 4 {
		t.Errorf("bytes: %v", err)
	}
	for _, k := range []string{"bad", "nl", "pad", "bits", "n"} {
		if _, err := o.bytesOf(k, 0, 8); !errors.Is(err, ErrMessage) {
			t.Errorf("%s accepted", k)
		}
	}
	if _, err := o.bytesOf("b", 5, 8); !errors.Is(err, ErrMessage) {
		t.Error("short bytes")
	}
	if _, err := o.bytesOf("b", 0, 3); !errors.Is(err, ErrMessage) {
		t.Error("long bytes")
	}
	if err := (object{"a": "x"}).exact("b"); !errors.Is(err, ErrMessage) {
		t.Error("other key")
	}
	if err := (object{"a": "x"}).exact("a", "b"); !errors.Is(err, ErrMessage) {
		t.Error("missing key")
	}
}

// examples returns one valid message of every outer type.
func examples() []Outer {
	return []Outer{
		{T: TPairCommit, Commit: rep(1, 32)},
		{T: TPairReveal, PK: rep(2, 32), Nonce: rep(3, 32)},
		{T: THello, ID: rep(4, 16), Nonce: rep(5, 32)},
		{T: TReq, C: 1, Box: rep(6, minBox+10)},
		{T: TWake},
		{T: TPairKeys, PK: rep(7, 32), Nonce: rep(8, 32)},
		{T: TPairDone, ID: rep(9, 16), MAC: rep(10, 32)},
		{T: THelloOK, Nonce: rep(11, 32)},
		{T: TRes, C: maxSafe, Box: rep(12, minBox)},
		{T: TAwake},
		{T: TError, Code: CodeLocked},
		{T: TAttach, Caller: "symbolon@symbolon.space", Browser: "/usr/lib/firefox/firefox"},
	}
}

func fromExtension(t string) bool {
	return t == TPairCommit || t == TPairReveal || t == THello || t == TReq || t == TWake
}

func TestOuterRoundTrip(t *testing.T) {
	for _, m := range examples() {
		b := m.Marshal()
		var got Outer
		var err error
		switch {
		case m.T == TAttach:
			got, err = ParseAttach(b)
		case fromExtension(m.T):
			got, err = ParseFromExtension(b)
		default:
			got, err = ParseFromApp(b)
		}
		if err != nil {
			t.Errorf("%s: %v (%s)", m.T, err, b)
			continue
		}
		if !bytes.Equal(got.Marshal(), b) {
			t.Errorf("%s: round trip %s", m.T, got.Marshal())
		}
		// The other direction refuses every message of this one.
		if m.T != TAttach {
			other := ParseFromApp
			if !fromExtension(m.T) {
				other = ParseFromExtension
			}
			if _, err := other(b); !errors.Is(err, ErrMessage) {
				t.Errorf("%s accepted in the wrong direction", m.T)
			}
			if _, err := ParseAttach(b); !errors.Is(err, ErrMessage) {
				t.Errorf("%s accepted as attach", m.T)
			}
		}
	}
	if string(ErrorMessage(CodeRate).Marshal()) != `{"t":"error","code":"rate"}` {
		t.Error("error message")
	}
}

func TestOuterRejects(t *testing.T) {
	b32, b16 := enc(rep(1, 32)), enc(rep(1, 16))
	box := enc(rep(1, minBox))
	ext := []string{
		`{"t":"x"}`, `{"t":""}`, `{"v":1}`, `not json`,
		`{"t":"pair-commit","commit":"` + b32 + `"}`, `{"t":"pair-commit","v":2,"commit":"` + b32 + `"}`,
		`{"t":"pair-commit","v":1,"commit":"` + b16 + `"}`, `{"t":"pair-commit","v":1,"commit":"` + b32 + `","x":1}`,
		`{"t":"pair-reveal","pk":"` + b16 + `","nonce":"` + b32 + `"}`, `{"t":"pair-reveal","pk":"` + b32 + `","nonce":"` + b16 + `"}`,
		`{"t":"pair-reveal","pk":"` + b32 + `"}`,
		`{"t":"hello","v":1,"id":"` + b32 + `","nonce":"` + b32 + `"}`, `{"t":"hello","v":1,"id":"` + b16 + `","nonce":"` + b16 + `"}`,
		`{"t":"hello","v":0,"id":"` + b16 + `","nonce":"` + b32 + `"}`, `{"t":"hello","id":"` + b16 + `","nonce":"` + b32 + `"}`,
		`{"t":"req","c":0,"box":"` + box + `"}`, `{"t":"req","c":1,"box":"` + b32 + `"}`, `{"t":"req","c":1}`,
		`{"t":"wake"}`, `{"t":"wake","v":2}`, `{"t":"wake","v":1,"origin":"https://example.org"}`,
		`{"t":"req","c":"1","box":"` + box + `"}`, `{"t":"req","c":1,"box":"` + enc(rep(1, maxReqBox+1)) + `"}`,
	}
	for _, s := range ext {
		if _, err := ParseFromExtension([]byte(s)); !errors.Is(err, ErrMessage) {
			t.Errorf("extension message %s accepted: %v", s, err)
		}
	}
	if _, err := ParseFromExtension([]byte(`{"t":"req","c":1,"box":"` + enc(rep(1, maxReqBox)) + `"}`)); err != nil {
		t.Errorf("largest request box: %v", err)
	}
	app := []string{
		`{"t":"pair-done","id":"` + b32 + `","mac":"` + b32 + `"}`, `{"t":"pair-done","id":"` + b16 + `","mac":"` + b16 + `"}`,
		`{"t":"pair-done","id":"` + b16 + `"}`, `{"t":"hello-ok"}`, `{"t":"hello-ok","nonce":"` + b16 + `"}`,
		`{"t":"error","code":"other"}`, `{"t":"error","code":""}`, `{"t":"error"}`, `{"t":"error","code":"` + strings.Repeat("a", 17) + `"}`,
		`{"t":"pair-keys","pk":"` + b32 + `"}`, `{"t":"res","c":1,"box":"` + enc(rep(1, maxResBox+1)) + `"}`,
		`{"t":"awake","v":1}`, `{"t":"wake","v":1}`,
		`{"t":"attach","v":1,"caller":"a","browser":""}`, `not json`, `{"t":"req","c":1,"box":"` + box + `"}`,
	}
	for _, s := range app {
		if _, err := ParseFromApp([]byte(s)); !errors.Is(err, ErrMessage) {
			t.Errorf("app message %s accepted: %v", s, err)
		}
	}
	attach := []string{
		`{"t":"attach","v":1,"caller":"a b","browser":""}`, `{"t":"attach","v":1,"caller":"","browser":""}`,
		`{"t":"attach","v":2,"caller":"a","browser":""}`, `{"t":"attach","v":1,"caller":"a"}`,
		`{"t":"attach","v":1,"caller":"a","browser":"` + strings.Repeat("b", maxBrowser+1) + `"}`,
		`{"t":"hello"}`, `[]`,
	}
	for _, s := range attach {
		_, err := ParseAttach([]byte(s))
		if err == nil {
			t.Errorf("attach %s accepted", s)
		}
	}
	if _, err := ParseAttach([]byte(`{"t":"attach","v":1,"caller":"a b","browser":""}`)); !errors.Is(err, ErrCaller) {
		t.Errorf("caller: %v", err)
	}
}

func TestCaller(t *testing.T) {
	chrome := "chrome-extension://" + strings.Repeat("a", 31) + "p/"
	cases := []struct {
		caller, browser string
	}{
		{chrome, BrowserChromium},
		{"symbolon@symbolon.space", BrowserFirefox},
		{"{12345678-aaaa-bbbb-cccc-1234567890ab}", BrowserFirefox},
		{strings.Repeat("a", maxFirefoxID), BrowserFirefox},
		{"", ""},
		{strings.Repeat("a", maxFirefoxID+1), ""},
		{"a/b", ""},
		{"chrome-extension://" + strings.Repeat("a", 32), ""},
		{"chrome-extension://" + strings.Repeat("a", 31) + "/", ""},
		{"chrome-extension://" + strings.Repeat("a", 31) + "q/", ""},
		{"moz-extension://x/", ""},
	}
	for _, c := range cases {
		b, err := BrowserOf(c.caller)
		if b != c.browser {
			t.Errorf("%q: %q %v", c.caller, b, err)
		}
		if c.browser == "" {
			if !errors.Is(err, ErrCaller) {
				t.Errorf("%q: %v", c.caller, err)
			}
		}
	}
	args := []struct {
		args []string
		want string
	}{
		{[]string{chrome}, chrome},
		{[]string{chrome, "--parent-window=7"}, chrome},
		{[]string{chrome, "x"}, ""},
		{[]string{chrome, "--parent-window=7", "x"}, ""},
		{[]string{"chrome-extension://bad/"}, ""},
		{[]string{"/home/u/.mozilla/native-messaging-hosts/space.symbolon.nm.json", "symbolon@symbolon.space"}, "symbolon@symbolon.space"},
		{[]string{"/m.json", chrome}, ""},
		{[]string{"/m.json", "a b"}, ""},
		{[]string{"/m.json"}, ""},
		{nil, ""},
	}
	for _, a := range args {
		got, err := CallerFromArgs(a.args)
		if got != a.want {
			t.Errorf("%q: %q %v", a.args, got, err)
		}
		if a.want == "" {
			if !errors.Is(err, ErrCaller) {
				t.Errorf("%q: %v", a.args, err)
			}
		}
	}
}

func TestCryptoSizes(t *testing.T) {
	// The outer limits follow from MaxFrame: the largest boxes fit a frame after base64.
	if l := len((Outer{T: TRes, C: maxSafe, Box: rep(1, maxResBox)}).Marshal()); l > MaxFrame {
		t.Fatalf("largest res is %d bytes", l)
	}
	if crypto.GCMOverhead != minBox {
		t.Fatal("box overhead")
	}
}

func TestOuterExtraKeysAndTypes(t *testing.T) {
	// Every message with one more key, and with the keys of its type under another type, is refused.
	for _, m := range examples() {
		b := m.Marshal()
		extra := append(append([]byte{}, b[:len(b)-1]...), []byte(`,"x":"y"}`)...)
		retyped := bytes.Replace(b, []byte(`"t":"`+m.T+`"`), []byte(`"t":"hello"`), 1)
		if m.T == THello {
			retyped = bytes.Replace(b, []byte(`"t":"hello"`), []byte(`"t":"pair-commit"`), 1)
		}
		parse := ParseFromApp
		switch {
		case m.T == TAttach:
			parse = ParseAttach
		case fromExtension(m.T):
			parse = ParseFromExtension
		}
		if _, err := parse(extra); !errors.Is(err, ErrMessage) {
			t.Errorf("%s with an extra key: %v", m.T, err)
		}
		if _, err := parse(retyped); !errors.Is(err, ErrMessage) {
			t.Errorf("%s under another type: %v", m.T, err)
		}
	}
	if _, err := ParseAttach([]byte(`{"t":"attach","v":1,"caller":"","browser":""}`)); !errors.Is(err, ErrMessage) {
		t.Errorf("empty caller: %v", err)
	}
	for _, in := range []string{`[1]`, `"x"`, `{"a":"x","a":"b","c":1}`} {
		if _, err := parseObject([]byte(in), 100); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: %v", in, err)
		}
	}
	chrome := "chrome-extension://" + strings.Repeat("a", 32) + "/"
	if _, err := CallerFromArgs([]string{chrome, "--parent-window=1", "--parent-window=2"}); !errors.Is(err, ErrCaller) {
		t.Errorf("two window flags: %v", err)
	}
	if _, err := CallerFromArgs([]string{"/m.json", "symbolon@symbolon.space", "x"}); !errors.Is(err, ErrCaller) {
		t.Errorf("three arguments: %v", err)
	}
}
