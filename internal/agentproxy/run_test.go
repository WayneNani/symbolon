package agentproxy

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"testing"
)

func TestListen(t *testing.T) { // PX-2
	for _, addr := range []string{"0.0.0.0:0", "example.org:80", "nonsense"} {
		if _, err := Listen(addr); !errors.Is(err, ErrListen) {
			t.Errorf("%s: %v", addr, err)
		}
	}
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

func TestServeClosedListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if err := Serve(context.Background(), l, &Proxy{}, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("serve on a closed listener")
	}
}

func TestQuietLog(t *testing.T) {
	var b bytes.Buffer
	q := quiet{slog.New(slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if n, err := q.Write([]byte("secret header value")); n != 19 || err != nil || bytes.Contains(b.Bytes(), []byte("secret")) {
		t.Fatalf("quiet: %d %v %q", n, err, b.String())
	}
}

func TestParseSecret(t *testing.T) {
	s, err := ParseSecret("forgejo@API.example.org,git.example.org:8443/private-token,authorization")
	if err != nil || s.Hosts[0] != "api.example.org" || s.Headers[0] != "Private-Token" || s.Headers[1] != "Authorization" {
		t.Fatalf("%+v %v", s, err)
	}
	if s, err := ParseSecret("a@b.org,a.org,b.org"); err != nil || !slices.Equal(s.Hosts, []string{"a.org", "b.org"}) {
		t.Fatalf("hosts: %+v %v", s, err)
	}
	if s, err := ParseSecret("a@a.org"); err != nil || s.Headers[0] != "Authorization" {
		t.Fatalf("default header: %+v %v", s, err)
	}
	for _, bad := range []string{"a", "A@a.org", "a@a", "a@a.org/"} {
		if _, err := ParseSecret(bad); !errors.Is(err, ErrConfig) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
