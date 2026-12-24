package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/witness"
)

// offline is a server that cannot be reached.
type offline struct{ witness.Server }

func (offline) GetTreeHead(context.Context, string) (tlog.Served, error) {
	return tlog.Served{}, errors.New("offline")
}

func TestCommands(t *testing.T) {
	key, err := crypto.NewNoteSigner("vault.example.org/symbolon-tlog/1", crypto.NoteEd25519, make([]byte, crypto.NoteSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	at := func(server string) []string {
		return []string{"init", "--dir", dir, "--server", server, "--name", "w.example/a", "--log-vkey",
			tlog.NewVerifierKey(key.Key()).String()}
	}
	create := at("https://vault.example.org")
	done, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	fake := func(string) (witness.Server, error) { return offline{}, nil }
	runCmd := func(want int, dial func(string) (witness.Server, error), args ...string) string {
		t.Helper()
		out.Reset()
		errb.Reset()
		if code := realMain(done, args, &out, &errb, dial); code != want {
			t.Fatalf("%v: exit %d, %s", args, code, errb.String())
		}
		return out.String()
	}
	for _, args := range [][]string{nil, {"init"}, {"init", "--bogus"}, {"frob", "--dir", dir}} {
		runCmd(2, fake, args...)
	}
	runCmd(1, fake, "keys", "--dir", dir)
	runCmd(1, fake, "run", "--dir", dir)
	// The form of the server's URL is checked by the real client, the other values by the witness.
	runCmd(1, dial, at("http://x")...)
	runCmd(1, dial, "init", "--dir", dir, "--server", "https://vault.example.org", "--name", "w.example/a")
	keys := runCmd(0, dial, create...)
	if fields := strings.Fields(keys); len(fields) != 2 || !strings.HasPrefix(fields[1], "w.example/a+") {
		t.Fatalf("keys %q", keys)
	}
	runCmd(1, dial, create...)
	if got := runCmd(0, fake, "keys", "--dir", dir); got != keys {
		t.Fatalf("keys %q", got)
	}
	runCmd(0, fake, "run", "--dir", dir, "--interval", "1s")
	if !strings.Contains(errb.String(), "witness running") || !strings.Contains(errb.String(), "offline") {
		t.Fatalf("log %s", errb.String())
	}
	runCmd(1, func(string) (witness.Server, error) { return nil, errors.New("no server") }, "run", "--dir", dir)
	runCmd(0, dial, "run", "--dir", dir) // dials the server of the state; the context has ended
}
