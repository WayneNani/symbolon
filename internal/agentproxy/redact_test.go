package agentproxy

import (
	"bytes"
	"errors"
	"testing"
)

func TestRedactor(t *testing.T) { // PX-8
	vals := [][]byte{[]byte("s3cr3t"), []byte("tok")}
	repl := [][]byte{[]byte("<A>"), []byte("<B>")}
	cases := []struct {
		name   string
		chunks []string
		want   string
	}{
		{"none", []string{"hello"}, "hello"},
		{"one write", []string{"x s3cr3t y tok z"}, "x <A> y <B> z"},
		{"split value", []string{"x s3c", "r3t y"}, "x <A> y"},
		{"byte by byte", []string{"s", "3", "c", "r", "3", "t"}, "<A>"},
		{"prefix at the end", []string{"abc s3cr"}, "abc s3cr"},
		{"prefix then other", []string{"s3cX"}, "s3cX"},
		{"adjacent", []string{"tokt", "ok"}, "<B><B>"},
		{"empty write", []string{"", "tok"}, "<B>"},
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
	if got := redactString("a tok s3cr3t", vals, repl); got != "a <B> <A>" {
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
