package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// TestTransfer (04 MV-9): how many requests moving and copying send to the real server through the real client.
func TestTransfer(t *testing.T) {
	w := newWorld(t)
	net := &wire{next: w.srv.Client().Transport}
	var err error
	w.cl, err = client.New(client.Config{Server: w.url, RoundTripper: net})
	ok(t, err)
	a := w.newAccount("alice")
	to, err := a.e.CreateVault(w.ctx, a.d, logs.VaultSecrets, nil)
	ok(t, err)
	s := &devicelayer.Session{Eng: a.e, D: a.d, Writable: func() error { return nil },
		Sleep: func(context.Context, time.Duration) error { return nil }}
	ok(t, s.SyncVault(w.ctx, a.vault))
	ok(t, s.SyncVault(w.ctx, to))

	var ids []logs.ID
	plains := map[logs.ID]*items.Plain{}
	for n := range 100 {
		id := logs.NewID()
		ids = append(ids, id)
		plains[id] = &items.Plain{Type: items.TypeLogin, Title: fmt.Sprintf("Konto %d", n), URLs: []string{"https://example.org/login"},
			Fields: []items.Field{{Kind: items.KindUsername, Value: "alice@example.org"}, {Kind: items.KindPassword, Value: fmt.Sprintf("geheim-%d", n)}}}
	}
	ok(t, a.put(a.vault, plains))
	file := logs.NewID()
	data := bytes.Repeat([]byte("symbolon"), 10*items.ChunkSize/8)
	ok(t, s.WriteItem(w.ctx, a.vault, file, func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		ref, err := sync.UploadAttachment(w.ctx, a.s, a.vault, k, "a.bin", "application/octet-stream", uint64(len(data)), bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		return &items.Plain{Type: items.TypeFile, Title: "Vertrag", Attachments: []items.AttachmentRef{*ref}}, nil
	}))

	step := func(move bool, items ...logs.ID) devicelayer.Transfer {
		return devicelayer.Transfer{From: a.vault, To: to, Items: items, Move: move, Chunks: a.s, Active: func() {}, Now: 1,
			Stops: func(context.Context, error) bool { return false }}
	}
	for _, c := range []struct {
		name string
		t    devicelayer.Transfer
		want int
	}{
		{"copy one", step(false, ids[0]), 2},
		{"copy it again", step(false, ids[0]), 1},
		{"move a hundred, one of them there", step(true, ids...), 4},
		{"move 10 MiB", step(true, file), 1 + 11 + 11 + 1 + 1 + 3},
	} {
		net.take()
		out, err := s.Transfer(w.ctx, c.t)
		ok(t, err)
		if got := net.take(); len(got) != c.want {
			t.Errorf("%s: %d requests, want %d: %v", c.name, len(got), c.want, got)
		}
		for _, o := range out {
			if o.Place != devicelayer.PlaceTarget {
				t.Errorf("%s: place %d", c.name, o.Place)
			}
		}
	}
	titles, err := a.titles(to)
	ok(t, err)
	if len(titles) != 101 {
		t.Fatalf("%d items in the target", len(titles))
	}
}
