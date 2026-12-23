package agentproxy

import (
	"bytes"
	"errors"
	"testing"
)

func TestRedactor(t *testing.T) { // PX-8
	vals := [][]byte{[]byte("Bearer s3cr3t, x"), []byte("s3cr3t"), []byte("abcab"), []byte("tok"), []byte("abc")}
	repl := [][]byte{[]byte("<H>"), []byte("<A>"), []byte("<D>"), []byte("<B>"), []byte("<C>")}
	cases := []struct {
		name   string
		chunks []string
		want   string
	}{
		{"none", []string{"hello"}, "hello"},
		{"one write", []string{"x s3cr3t y tok z"}, "x <A> y <B> z"},
		{"split value", []string{"x s3c", "r3t y"}, "x <A> y"},
		{"byte by byte", []string{"s", "3", "c", "r", "3", "t"}, "<A>"},
		{"prefix at the end", []string{"x s3cr"}, "x s3cr"},
		{"prefix then other", []string{"s3cX"}, "s3cX"},
		{"adjacent", []string{"tokt", "ok"}, "<B><B>"},
		{"empty write", []string{"", "tok"}, "<B>"},
		{"longest first", []string{"Bearer s3cr3t, x"}, "<H>"},
		{"shorter value inside a prefix at the end", []string{"Bearer s3cr3t"}, "Bearer <A>"},
		{"shorter value inside a prefix, then other", []string{"Bearer s3cr3t", ", y"}, "Bearer <A>, y"},
		{"shorter value starts a longer one", []string{"abc", "ab."}, "<D>."},
		{"shorter value starts a longer one, at the end", []string{"abc"}, "<C>"},
		{"overlap", []string{"abcabc."}, "<D><C>."},
		{"overlap split", []string{"abcab", "c."}, "<D><C>."},
		{"overlap split twice", []string{"abcabc", "ab", "."}, "<D><D>."},
		{"overlap at the end", []string{"abcabca"}, "<D><C>a"},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		r := newRedactor(&out, vals, repl)
		for _, c := range tc.chunks {
			if n, err := r.Write([]byte(c)); err != nil || n != len(c) {
				t.Fatalf("%s: %d %v", tc.name, n, err)
			}
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if out.String() != tc.want {
			t.Errorf("%s: %q", tc.name, out.String())
		}
	}
	if got := redactString("a tok s3cr3t abcabc Bearer s3cr3t", vals, repl); got != "a <B> <A> <D><C> Bearer <A>" {
		t.Errorf("redactString: %q", got)
	}
	r := newRedactor(failWriter{}, vals, repl)
	if _, err := r.Write([]byte("x")); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// redactions skips forms that are empty or unchanged (an empty form would match everywhere) and Basic credentials
// unless both the injected and the sent value are Basic.
func TestRedactionsSkip(t *testing.T) {
	var r redactions
	r.add("", "x")
	r.add("same", "same")
	r.addBasic("Basic dg==", "Bearer x")
	r.addBasic("Bearer x", "Basic dg==")
	if vals, _ := r.sorted(); len(vals) != 0 {
		t.Fatalf("added %q", vals)
	}
	r.addBasic("Basic dg==", "basic eA==")
	vals, repl := r.sorted()
	if len(vals) != 4 || string(vals[0]) != "dg==" || string(repl[0]) != "eA==" {
		t.Fatalf("basic: %q %q", vals, repl)
	}
}

func TestRedactionsWipe(t *testing.T) {
	var r redactions
	r.add("secret", "x")
	vals, _ := r.sorted()
	r.wipe()
	for _, v := range vals {
		if bytes.Count(v, []byte{0}) != len(v) {
			t.Fatalf("left %q", v)
		}
	}
}
