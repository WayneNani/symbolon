package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
)

// submitLink plays the submitter: it parses the printed URL, fetches the form through the memserver, checks it
// and submits values. It returns the encapsulated key and ciphertext it sent.
func (w *world) submitLink(url, password string, values ...string) (enc, ct []byte, err error) {
	w.t.Helper()
	prefix := origin + requestlink.Path + "#"
	if !strings.HasPrefix(url, prefix) {
		w.t.Fatalf("link %q does not start with %q", url, prefix)
	}
	l, err := requestlink.ParseFragment(strings.TrimPrefix(url, prefix))
	noErr(w.t, err)
	s, err := requestlink.NewSubmitter(l, password)
	noErr(w.t, err)
	anon := w.srv.Session(logs.ID{})
	terms, blob, err := anon.OpenRequestLink(context.Background(), l.ID, s.Access(), "")
	if err != nil {
		return nil, nil, err
	}
	if _, _, err := s.Open(terms, blob); err != nil {
		return nil, nil, err
	}
	enc, ct, err = s.Seal(values)
	noErr(w.t, err)
	return enc, ct, anon.SubmitRequestLink(context.Background(), l.ID, s.Access(), "", enc, ct)
}

// requestID returns the first column of the list line that contains want.
func requestLinkID(t *testing.T, list, want string) string {
	t.Helper()
	for _, line := range strings.Split(list, "\n") {
		if strings.Contains(line, want) {
			return strings.Fields(line)[0]
		}
	}
	t.Fatalf("no line with %q in\n%s", want, list)
	return ""
}

// TestRequestLinkCLI: create with fields and a password; a submitter sends values; the inbox shows them unconfirmed
// and masked; accept imports them as an item into the target vault and deletes the submission; list, revoke,
// duplicates, damaged submissions and discard (spec/18, docs/cli.md).
func TestRequestLinkCLI(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	if out := a.must("", "request-link", "list"); !strings.Contains(out, "No request links.") {
		t.Fatalf("empty list: %q", out)
	}
	if out := a.must("", "request-link", "inbox"); !strings.Contains(out, "No pending submissions.") {
		t.Fatalf("empty inbox: %q", out)
	}

	r := a.run("short\nshort\n", "request-link", "create", "--purpose", "Zugang zum Kundenserver web-01", "--field",
		"Benutzer", "--field", "Passwort:secret", "--password", "--submissions", "2", "--expires", "2d")
	if r.code != 0 || !strings.Contains(r.err, "at most 2 submission(s)") || !strings.Contains(r.err, "another channel") ||
		!strings.Contains(r.err, "not authenticated") {
		t.Fatalf("create: %+v", r)
	}
	url := strings.TrimSpace(r.out)
	if _, _, err := w.submitLink(url, "wrong", "x", "y"); err == nil {
		t.Fatal("wrong password accepted")
	}
	enc, ct, err := w.submitLink(url, "short", "admin", "s3cret pw")
	noErr(t, err)
	// The server stores the same submission twice (a replay): the inbox flags it.
	noErr(t, w.srv.Session(logs.ID{}).SubmitRequestLink(context.Background(), parseRequestURL(t, url).ID,
		accessOf(t, url, "short"), "", enc, ct))

	list := a.must("", "request-link", "list")
	id := requestLinkID(t, list, "used")
	if !strings.Contains(list, "2/2") {
		t.Fatalf("list:\n%s", list)
	}
	out := a.must("", "request-link", "inbox")
	if !strings.Contains(out, `"Zugang zum Kundenserver web-01"`) || !strings.Contains(out, "Benutzer: admin") ||
		strings.Contains(out, "s3cret pw") || !strings.Contains(out, "unconfirmed") ||
		!strings.Contains(out, "duplicate of #1") {
		t.Fatalf("inbox:\n%s", out)
	}
	if out := a.must("", "request-link", "inbox", id[:8], "--reveal"); !strings.Contains(out, "Passwort: s3cret pw") {
		t.Fatalf("revealed inbox:\n%s", out)
	}

	a.fail("not imported", "n\n", "request-link", "accept", id[:8]+"/1")
	out = a.must("y\n", "request-link", "accept", id[:8]+"/1")
	if !strings.Contains(out, "Imported \"Zugang zum Kundenserver web-01\"") {
		t.Fatalf("accept: %q", out)
	}
	if got := a.must("", "item", "get", "Zugang zum Kundenserver web-01", "--reveal"); !strings.Contains(got, "s3cret pw") ||
		!strings.Contains(got, "admin") {
		t.Fatalf("imported item:\n%s", got)
	}
	a.fail("exists", "", "request-link", "accept", id[:8]+"/2", "--yes")
	a.must("", "request-link", "accept", id[:8]+"/2", "--yes", "--title", "Kundenserver (2)")
	a.fail("no pending submission #2", "", "request-link", "accept", id[:8]+"/2", "--yes")
	if out := a.must("", "request-link", "inbox", id[:8]); !strings.Contains(out, "No pending submissions.") {
		t.Fatalf("inbox after accept:\n%s", out)
	}

	// A damaged submission (valid sizes, not sealed to the request) is shown as such and can only be discarded.
	r = a.run("", "request-link", "create", "--purpose", "PIN des Routers")
	url = strings.TrimSpace(r.out)
	l := parseRequestURL(t, url)
	noErr(t, w.srv.Session(logs.ID{}).SubmitRequestLink(context.Background(), l.ID, accessOf(t, url, ""), "",
		make([]byte, requestlink.EncSize), make([]byte, requestlink.MinCiphertext)))
	other := requestLinkID(t, a.must("", "request-link", "list"), "1/1")
	if other == id {
		other = requestLinkID(t, strings.Replace(a.must("", "request-link", "list"), id, "", 1), "1/1")
	}
	if out := a.must("", "request-link", "inbox", other[:8]); !strings.Contains(out, "damaged") {
		t.Fatalf("damaged:\n%s", out)
	}
	a.fail("damaged", "", "request-link", "accept", other[:8]+"/1", "--yes")
	a.fail("not discarded", "\n", "request-link", "discard", other[:8]+"/1")
	if out := a.must("y\n", "request-link", "discard", other[:8]+"/1"); !strings.Contains(out, "Discarded submission #1") {
		t.Fatalf("discard: %q", out)
	}

	// Revoke an open request.
	r = a.run("", "request-link", "create", "--purpose", "API-Schlüssel", "--field", "Key:secret", "--vault", "personal")
	third := parseRequestURL(t, strings.TrimSpace(r.out))
	if out := a.must("", "request-link", "revoke", logs.ID(third.ID).String()[:8]); !strings.Contains(out, "Revoked request link") {
		t.Fatalf("revoke: %q", out)
	}
	if _, _, err := w.submitLink(strings.TrimSpace(r.out), "", "k"); err == nil {
		t.Fatal("submitted to a revoked request")
	}
	if list := a.must("", "request-link", "list"); !strings.Contains(list, logs.ID(third.ID).String()[:12]+"  revoked") {
		t.Fatalf("list after revoke:\n%s", list)
	}
	a.fail("no request link", "", "request-link", "revoke", "ffffffffffff")

	// An empty value becomes no field of the item.
	url = strings.TrimSpace(a.must("", "request-link", "create", "--purpose", "Nur ein Wert", "--field", "Leer",
		"--field", "Wert:secret"))
	_, _, err = w.submitLink(url, "", "", "v4lue")
	noErr(t, err)
	a.must("", "request-link", "accept", logs.ID(parseRequestURL(t, url).ID).String()[:8]+"/1", "--yes")
	if got := a.must("", "item", "get", "Nur ein Wert", "--reveal"); strings.Contains(got, "Leer") || !strings.Contains(got, "v4lue") {
		t.Fatalf("item with an empty value:\n%s", got)
	}
}

func parseRequestURL(t *testing.T, url string) requestlink.Link {
	t.Helper()
	l, err := requestlink.ParseFragment(strings.TrimPrefix(url, origin+requestlink.Path+"#"))
	noErr(t, err)
	return l
}

func accessOf(t *testing.T, url, password string) []byte {
	t.Helper()
	s, err := requestlink.NewSubmitter(parseRequestURL(t, url), password)
	noErr(t, err)
	return s.Access()
}

func TestRequestLinkCLIRejects(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	for _, args := range [][]string{
		{"request-link"}, {"request-link", "frob"}, {"request-link", "create", "--bogus"},
		{"request-link", "list", "--bogus"}, {"request-link", "revoke", "--bogus"}, {"request-link", "inbox", "--bogus"},
		{"request-link", "accept", "--bogus"}, {"request-link", "discard", "--bogus"},
		{"request-link", "create"}, {"request-link", "create", "x", "--purpose", "p"},
		{"request-link", "create", "--purpose", "p", "--submissions", "0"},
		{"request-link", "create", "--purpose", "p", "--submissions", "11"},
		{"request-link", "create", "--purpose", "p", "--expires", "31d"},
		{"request-link", "list", "x"}, {"request-link", "revoke"}, {"request-link", "revoke", "abc"},
		{"request-link", "inbox", "a", "b"}, {"request-link", "inbox", "abc"},
		{"request-link", "accept"}, {"request-link", "accept", "abcdef01"}, {"request-link", "accept", "abcdef01/x"},
		{"request-link", "accept", "abcdef01/0"}, {"request-link", "accept", "abcdef01/11"},
		{"request-link", "discard"}, {"request-link", "discard", "abcdef01"},
	} {
		if r := a.run("", args...); r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr %q)", args, r.code, r.err)
		}
	}
	if r := a.run("\n", "request-link", "create", "--purpose", "p", "--password"); r.code != 2 || !strings.Contains(r.err, "empty") {
		t.Errorf("empty password: %+v", r)
	}
	a.fail("no vault", "", "request-link", "create", "--purpose", "p", "--vault", "nope")
	a.fail("invalid form", "", "request-link", "create", "--purpose", "p", "--field", "a", "--field", "a")
	a.fail("no request link", "", "request-link", "accept", "abcdef01/1")
	a.fail("no request link", "", "request-link", "inbox", "abcdef01")

	// Two requests whose ids share the first 8 hex digits: a prefix that matches both is refused.
	acct := w.handles["alice"]
	for _, last := range []byte{1, 2} {
		r, err := requestlink.Create(requestlink.Options{Purpose: "p", Fields: []requestlink.Field{{Name: "n"}},
			Created: uint64(w.clock), Expires: uint64(w.clock) + 60, MaxSubmissions: 1}, requestlink.Owner{AK: make([]byte, 32)})
		noErr(t, err)
		var id logs.ID
		id[0], id[1], id[2], id[3], id[15] = 0xab, 0xcd, 0xef, 0x01, last
		terms := strings.Replace(string(r.Terms), string(r.Link.ID[:]), string(id[:]), 1)
		noErr(t, w.srv.Session(acct).CreateRequestLink(context.Background(), id, []byte(terms), r.Blob, r.Verifier[:], r.State, nil))
	}
	a.fail("ambiguous", "", "request-link", "revoke", "abcdef01")
	// A state the device cannot open (wrapped under another key) fails the inbox.
	a.fail("request state", "", "request-link", "inbox", "abcdef01"+strings.Repeat("0", 22)+"01")
	a.must("", "request-link", "revoke", "abcdef01"+strings.Repeat("0", 22)+"02")
}

// TestRequestLinkUnconfirmed: a device that joined by recovery and is not confirmed yet cannot create request links.
func TestRequestLinkUnconfirmed(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	r.fail("unconfirmed", "", "request-link", "create", "--purpose", "p")
}

// TestRequestLinkFaults fails every transport call of the request-link commands once.
func TestRequestLinkFaults(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	w.sweep(func() result { return a.run("", "request-link", "create", "--purpose", "p", "--submissions", "10") })
	var url, id string
	w.quiet(func() {
		url = strings.TrimSpace(a.must("", "request-link", "create", "--purpose", "q", "--submissions", "10"))
		id = logs.ID(parseRequestURL(t, url).ID).String()
		for range 3 {
			_, _, err := w.submitLink(url, "", "v")
			noErr(t, err)
		}
	})
	w.sweep(func() result { return a.run("", "request-link", "list") })
	w.sweep(func() result { return a.run("", "request-link", "inbox") })
	w.sweep(func() result { return a.run("", "request-link", "inbox", id[:8]) })
	for _, f := range []fault{faultCall} {
		t.Run(fmt.Sprint(f), func(t *testing.T) {
			freshSweep(t, f, w, func(w *world) result {
				return w.of(a).run("", "request-link", "accept", id[:8]+"/1", "--yes")
			})
			freshSweep(t, f, w, func(w *world) result {
				return w.of(a).run("", "request-link", "discard", id[:8]+"/2", "--yes")
			})
		})
	}
	w.sweep(func() result { return a.run("", "request-link", "revoke", id[:8]) })
}

// TestSubmissionHelpers covers the item built from a submission and the duplicate detection.
func TestSubmissionHelpers(t *testing.T) {
	subs := []client.RequestSubmission{{Seq: 1, Enc: []byte{1}}, {Seq: 2, Enc: []byte{2}}, {Seq: 3, Enc: []byte{1}}}
	d := duplicates(subs)
	if d[1] != 0 || d[2] != 0 || d[3] != 1 {
		t.Fatalf("duplicates %v", d)
	}
	if got := displaySafe("a\x1b[2Jb\tc\nd\u202ee\u0085"); got != "a\\u001b[2Jb\tc\nd\\u202ee\\u0085" {
		t.Fatalf("displaySafe: %q", got)
	}
	if f := requestFields(nil); len(f) != 1 || !f[0].Concealed {
		t.Fatalf("default field %+v", f)
	}
	if f := requestFields([]string{"a", "b:secret", "c:secretx"}); f[0].Concealed || !f[1].Concealed || f[1].Name != "b" ||
		f[2].Concealed || f[2].Name != "c:secretx" {
		t.Fatalf("fields %+v", f)
	}
}
