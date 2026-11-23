package harness_test

// External share links (spec/08, attack matrix row A13 and the share-meta part of BW07): a malicious server tampers
// with the meta or the ciphertext, replays another link's content, strips the password flag, adds KDF parameters or
// withholds the content; the recipient (core/sharelink, the same checks as the page) rejects every change. Ignoring
// expiry, view limits and revocation is out of scope (SL-3): the tests document that a server can do so and that it
// still learns nothing.

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const shareNow = 1_800_000_000

var shareContent = sharelink.Content{Title: "WLAN", Fields: []sharelink.Field{{Name: "Passwort", Value: "s3cret", Concealed: true}}}

type shareWorld struct {
	t      *testing.T
	srv    *harness.Server
	owner  *harness.ShareLinks
	viewer *harness.ShareLinks
}

func newShareWorld(t *testing.T) *shareWorld {
	back := memserver.New(func() uint64 { return shareNow })
	srv := harness.New(back)
	owner := logs.NewID()
	return &shareWorld{t: t, srv: srv, owner: srv.ShareLinks("alice", owner), viewer: srv.ShareLinks("recipient", logs.ID{})}
}

// share creates and uploads a share.
func (w *shareWorld) share(password string, views uint64) *sharelink.Share {
	w.t.Helper()
	s, err := sharelink.Create(shareContent, sharelink.Options{Password: password, Created: shareNow,
		Expires: shareNow + 3600, MaxViews: views})
	noErr(w.t, err)
	noErr(w.t, w.owner.Create(context.Background(), s.Link.ID, s.Meta, s.Blob, s.Verifier[:]))
	return s
}

// open is the recipient: it fetches through the harness and opens with core/sharelink.
func (w *shareWorld) open(s *sharelink.Share, password string) (sharelink.Content, error) {
	w.t.Helper()
	o, err := sharelink.NewOpener(s.Link, password)
	noErr(w.t, err)
	meta, blob, err := w.viewer.Open(context.Background(), s.Link.ID, o.Access())
	if err != nil {
		return sharelink.Content{}, err
	}
	c, _, err := o.Open(meta, blob)
	return c, err
}

func wantShareErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: err = %v, want %v", what, err, want)
	}
}

// addKey adds a key to every CBOR map object of the payload (a KDF parameter the format does not have).
func addKey(sel harness.Sel, key string, value any) harness.Mutation {
	return harness.Mutation{Name: "AddKey", Sel: sel, Edit: func(_ harness.Call, p *harness.Payload) {
		for i, b := range p.Bytes {
			var m map[string]any
			if cbor.Unmarshal(b, &m) != nil {
				continue
			}
			m[key] = value
			if out, err := cbor.Marshal(m); err == nil {
				p.Bytes[i] = out
			}
		}
	}}
}

func TestRule_A13_ShareLink(t *testing.T) {
	open := harness.Sel{Op: harness.OpOpenShareLink}

	t.Run("honest server", func(t *testing.T) {
		w := newShareWorld(t)
		s := w.share("", 1)
		c, err := w.open(s, "")
		noErr(t, err)
		if c.Fields[0].Value != "s3cret" {
			t.Fatalf("content %+v", c)
		}
	})

	// Integrity of the ciphertext and of the meta (SL-8): any change is detected.
	tamper := []struct {
		name     string
		password string
		mut      func(w *shareWorld) harness.Mutation
		want     error
	}{
		{"ciphertext bit flipped", "", func(*shareWorld) harness.Mutation { return harness.Flip(open, 1, 70, 0x01) }, sharelink.ErrIntegrity},
		{"commitment bit flipped", "", func(*shareWorld) harness.Mutation { return harness.Flip(open, 1, 20, 0x80) }, sharelink.ErrIntegrity},
		{"ciphertext truncated", "", func(*shareWorld) harness.Mutation {
			return harness.Mutation{Name: "Truncate", Sel: open, Edit: func(_ harness.Call, p *harness.Payload) {
				p.Bytes[1] = p.Bytes[1][:len(p.Bytes[1])-16]
			}}
		}, sharelink.ErrIntegrity},
		{"expiry extended in meta", "", func(*shareWorld) harness.Mutation {
			return harness.ChangeParam(open, []string{"expires"}, uint64(shareNow+30*86400))
		}, sharelink.ErrIntegrity},
		{"view limit raised in meta", "", func(*shareWorld) harness.Mutation {
			return harness.ChangeParam(open, []string{"max_views"}, uint64(100))
		}, sharelink.ErrIntegrity},
		{"password flag stripped from meta", "pw for the call", func(*shareWorld) harness.Mutation {
			return harness.ChangeParam(open, []string{"password"}, false)
		}, sharelink.ErrMeta},
		{"KDF parameter added to meta (BW07)", "pw for the call", func(*shareWorld) harness.Mutation {
			return addKey(open, "iterations", uint64(1))
		}, sharelink.ErrMeta},
		{"meta version changed", "", func(*shareWorld) harness.Mutation { return harness.Downgrade(open, 2) }, sharelink.ErrMeta},
		{"content withheld", "", func(*shareWorld) harness.Mutation { return harness.DropAll(open) }, sharelink.ErrMeta},
	}
	for _, tc := range tamper {
		t.Run(tc.name, func(t *testing.T) {
			w := newShareWorld(t)
			s := w.share(tc.password, 1)
			w.srv.Add(tc.mut(w))
			_, err := w.open(s, tc.password)
			wantShareErr(t, tc.name, err, tc.want)
		})
	}

	// Replay of another link's content (SL-8: the id is in the meta, the AD and the key schedule).
	t.Run("replayed content of another link", func(t *testing.T) {
		w := newShareWorld(t)
		old := w.share("", 5)
		o, err := sharelink.NewOpener(old.Link, "")
		noErr(t, err)
		oldMeta, oldBlob, err := w.viewer.Open(context.Background(), old.Link.ID, o.Access())
		noErr(t, err)
		s := w.share("", 5)
		w.srv.Add(harness.Serve(open, [][]byte{oldMeta, oldBlob}))
		_, err = w.open(s, "")
		wantShareErr(t, "old meta and ciphertext", err, sharelink.ErrMeta)
		w.srv.Reset()
		w.srv.Add(harness.Replay(open, 1, oldBlob))
		_, err = w.open(s, "")
		wantShareErr(t, "old ciphertext under the current meta", err, sharelink.ErrIntegrity)
	})

	// A server that accepts a wrong access secret still cannot make a wrong password decrypt.
	t.Run("wrong password served anyway", func(t *testing.T) {
		w := newShareWorld(t)
		s := w.share("pw for the call", 2)
		right, err := sharelink.NewOpener(s.Link, "pw for the call")
		noErr(t, err)
		meta, blob, err := w.viewer.Open(context.Background(), s.Link.ID, right.Access())
		noErr(t, err)
		wrong, err := sharelink.NewOpener(s.Link, "pw for the cell")
		noErr(t, err)
		_, _, err = wrong.Open(meta, blob)
		wantShareErr(t, "wrong password", err, sharelink.ErrIntegrity)
		_, _, err = w.viewer.Open(context.Background(), s.Link.ID, wrong.Access())
		wantShareErr(t, "honest server refuses the wrong access secret", err, sync.ErrForbidden)
	})

	// Documented limits (SL-3): expiry, view limit and revocation are server-enforced only. A server that keeps a
	// copy can serve it after revocation or beyond the limit; the content still needs the link key.
	t.Run("server ignores revocation and view limit (out of scope, documented)", func(t *testing.T) {
		w := newShareWorld(t)
		s := w.share("", 2)
		branch := w.srv.Backend().Clone() // a copy the server keeps
		w.srv.Add(harness.DropAll(harness.Sel{Op: harness.OpRevokeShareLink}))
		noErr(t, w.owner.Revoke(context.Background(), s.Link.ID)) // the owner sees success; the server ignores it
		w.srv.Reset()
		for i := range 2 {
			c, err := w.open(s, "")
			noErr(t, err)
			if c.Fields[0].Value != "s3cret" {
				t.Fatalf("view %d: %+v", i, c)
			}
		}
		_, err := w.open(s, "")
		wantShareErr(t, "honest backend after the last view", err, sync.ErrNotFound)
		w.srv.Add(harness.Fork([]string{"recipient"}, branch))
		_, err = w.open(s, "")
		noErr(t, err) // served beyond the limit from the kept copy: not detectable by the recipient (SL-3)
	})

	t.Run("honest revocation", func(t *testing.T) {
		w := newShareWorld(t)
		s := w.share("", 3)
		noErr(t, w.owner.Revoke(context.Background(), s.Link.ID))
		_, err := w.open(s, "")
		wantShareErr(t, "revoked", err, sync.ErrNotFound)
	})
}
