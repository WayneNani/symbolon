package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// runRacing runs a command of c whose readCall-th read of vault items (env.entries) first lets other write: another
// device wins the race for the vault's next head between the command's sync and its write (04 SY-3). readCall 0
// only counts the reads; the count is returned.
func (c *cli) runRacing(readCall int, other func(), stdin string, args ...string) (result, int) {
	c.w.t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c.out = out
	e := c.env(stdin, out, errb)
	reads := 0
	e.entries = func(read func() ([]entry, error)) ([]entry, error) {
		reads++
		if reads == readCall {
			c.w.quiet(other)
		}
		return read()
	}
	code := run(context.Background(), args, e)
	return result{out: out.String(), err: errb.String(), code: code}, reads
}

// raceBase is alice with a laptop and a paired phone that both write the personal vault.
func raceBase(t *testing.T) (w *world, laptop, phone *cli) {
	t.Helper()
	w = newWorld(t)
	laptop = w.cli()
	laptop.initAccount("alice")
	phone = pairWith(w, laptop, "alice")
	laptop.must("", "item", "list")
	return w, laptop, phone
}

// TestLostRace (04 SY-3): when another device appended the vault's next head after the command synced, the write
// syncs again and seals the item again under fresh keys; both items are kept. Every transport failure of the retry
// ends with a message.
func TestLostRace(t *testing.T) {
	t.Parallel()
	base, laptop, phone := raceBase(t)
	csv := tempFile(t, "in.csv", []byte(importCSV))
	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
		want  []string
	}{
		{"item add", "pw-1\n", []string{"item", "add", "--title", "mine", "--password"}, []string{"mine"}},
		{"import", "", []string{"import", csv}, []string{"GitHub", "Mail"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			other := func(w *world) func() {
				return func() { w.of(phone).must("pw-2\n", "item", "add", "--title", "theirs", "--password") }
			}
			probe := base.fork(t)
			_, reads := probe.of(laptop).runRacing(0, nil, tc.stdin, tc.args...)
			if reads == 0 {
				t.Fatal("the command reads no items")
			}
			w := base.fork(t)
			r, _ := w.of(laptop).runRacing(reads, other(w), tc.stdin, tc.args...)
			if w.calls <= probe.calls { // the race itself is not counted (quiet)
				t.Fatalf("no second sync after the lost race: %d calls, %d without the race", w.calls, probe.calls)
			}
			if r.code != 0 {
				t.Fatalf("%s after a lost race: %+v", tc.name, r)
			}
			list := w.of(laptop).must("", "item", "list")
			hasAll(t, "both items", list, append(tc.want, "theirs")...)
			if strings.Count(list, tc.want[0]) != 1 {
				t.Fatalf("written twice:\n%s", list)
			}
			freshSweep(t, faultCall, base, func(w *world) result {
				r, _ := w.of(laptop).runRacing(reads, other(w), tc.stdin, tc.args...)
				return r
			})
		})
	}
}

// TestRaceWithPurge (TR-1…TR-3, SY-3): the phone purges an item while the laptop moves it to the trash or restores
// it; the laptop's write finds the item gone and fails with a message instead of bringing the item back.
func TestRaceWithPurge(t *testing.T) {
	t.Parallel()
	base, laptop, phone := raceBase(t)
	laptop.must("", "item", "add", "--type", "note", "--title", "gone")
	laptop.must("", "item", "add", "--type", "note", "--title", "binned")
	laptop.must("", "item", "rm", "binned")
	phone.must("", "item", "list")
	for _, tc := range []struct {
		name  string
		args  []string
		purge []string
	}{
		{"rm", []string{"item", "rm", "gone"}, []string{"gone"}},
		{"restore", []string{"trash", "restore", "binned"}, []string{"binned"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			probe := base.fork(t)
			_, reads := probe.of(laptop).runRacing(0, nil, "", tc.args...)
			w := base.fork(t)
			r, _ := w.of(laptop).runRacing(reads, func() {
				p := w.of(phone)
				if tc.name == "rm" {
					p.must("", "item", "rm", tc.purge[0])
				}
				p.must("", "trash", "purge", tc.purge[0], "--yes")
			}, "", tc.args...)
			if r.code == 0 || r.err == "" {
				t.Fatalf("%s of a purged item: %+v", tc.name, r)
			}
			if !strings.Contains(r.err, "lost a race") { // ErrSequence: the purge won (SY-3)
				t.Fatalf("%s of a purged item: no clear message: %q", tc.name, r.err)
			}
			out := w.of(laptop).must("", "trash", "list")
			if strings.Contains(out, tc.purge[0]) {
				t.Fatalf("a purged item is back in the trash:\n%s", out)
			}
			if strings.Contains(w.of(laptop).must("", "item", "list"), tc.purge[0]) {
				t.Fatal("a purged item is back")
			}
		})
	}
}

// TestEditMeetsOtherDevice (04 SY-3a): the phone changes an item while the laptop asks for a new password. A change of
// other parts stays and the edit is applied to it; a change of the same part, a removal and a purge end the edit with a
// message, and what the phone wrote stays.
func TestEditMeetsOtherDevice(t *testing.T) {
	t.Parallel()
	base, laptop, phone := raceBase(t)
	laptop.must("old-pw\n", "item", "add", "--title", "mail", "--username", "alice", "--password")
	phone.must("", "item", "list")
	edit := []string{"item", "edit", "mail", "--password", "--title", "post"}
	for _, tc := range []struct {
		name  string
		other func(p *cli)
		want  string // the message; "" if the edit succeeds
		title string // the item afterwards ("" if it is gone)
		pw    string
	}{
		{"other parts", func(p *cli) {
			p.must("a note\n", "item", "edit", "mail", "--url", "https://mail.example", "--username", "bob", "--notes")
		}, "", "post", "new-pw"},
		{"same value", func(p *cli) { p.must("", "item", "edit", "mail", "--title", "post") }, "", "post", "new-pw"},
		{"same part", func(p *cli) { p.must("their-pw\n", "item", "edit", "mail", "--password") },
			"changed this item meanwhile (password); nothing was written", "mail", "their-pw"},
		{"trash", func(p *cli) { p.must("", "item", "rm", "mail") }, "to the trash meanwhile", "", ""},
		{"purge", func(p *cli) { p.must("", "item", "rm", "mail", "--purge", "--yes") }, "lost a race", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := base.fork(t)
			r := w.of(laptop).runAsked(func() { w.quiet(func() { tc.other(w.of(phone)) }) }, "new-pw\n", edit...)
			if (r.code == 0) != (tc.want == "") || !strings.Contains(r.err, tc.want) {
				t.Fatalf("edit: %+v, want %q", r, tc.want)
			}
			for _, secret := range []string{"new-pw", "their-pw", "old-pw"} {
				if strings.Contains(r.out+r.err, secret) {
					t.Fatalf("a value is printed: %+v", r)
				}
			}
			if tc.title == "" {
				if out := w.of(laptop).must("", "item", "list"); out != "" {
					t.Fatalf("a removed item is back: %s", out)
				}
				return
			}
			out := w.of(phone).must("", "item", "get", tc.title, "--reveal")
			hasAll(t, "item", out, "password: "+tc.pw)
			if tc.name == "other parts" {
				hasAll(t, "both edits", out, "https://mail.example", "bob", "a note")
			}
		})
	}
}

// TestReplaceMeetsOtherDevice (04 SY-3a): a purge and the restore of an earlier revision replace the whole content, so
// they are written only on the revision the user saw.
func TestReplaceMeetsOtherDevice(t *testing.T) {
	t.Parallel()
	base, laptop, phone := raceBase(t)
	laptop.must("one\n", "item", "add", "--title", "mail", "--password")
	laptop.must("two\n", "item", "edit", "mail", "--password")
	laptop.must("", "item", "add", "--type", "note", "--title", "binned")
	laptop.must("", "item", "rm", "binned")
	phone.must("", "item", "list")
	t.Run("purge", func(t *testing.T) {
		t.Parallel()
		w := base.fork(t)
		r := w.of(laptop).runAsked(func() {
			w.quiet(func() { w.of(phone).must("", "trash", "restore", "binned") })
		}, "y\n", "trash", "purge", "binned")
		if r.code == 0 || !strings.Contains(r.err, "changed this item meanwhile") {
			t.Fatalf("purge of a restored item: %+v", r)
		}
		hasAll(t, "restored item", w.of(laptop).must("", "item", "list"), "binned")
	})
	t.Run("restore", func(t *testing.T) {
		t.Parallel()
		probe := base.fork(t)
		_, reads := probe.of(laptop).runRacing(0, nil, "", "item", "restore", "mail", "--rev", "0")
		w := base.fork(t)
		r, _ := w.of(laptop).runRacing(reads, func() {
			w.of(phone).must("three\n", "item", "edit", "mail", "--password")
		}, "", "item", "restore", "mail", "--rev", "0")
		if r.code == 0 || !strings.Contains(r.err, "changed this item meanwhile") {
			t.Fatalf("restore over a change: %+v", r)
		}
		hasAll(t, "changed item", w.of(laptop).must("", "item", "get", "mail", "--reveal"), "three")
	})
}

// TestTrashPurgeBatches (04 TR-3): more than one head holds goes through several, and a run that breaks off says how many items it
// deleted.
func TestTrashPurgeBatches(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	list := make([]importer.Item, devicelayer.PurgeBatch+1)
	for i := range list {
		list[i].Plain = &items.Plain{Type: items.TypeNote, Title: "old", Trashed: uint64(w.clock)}
	}
	x := openDeviceForTest(t, a)
	noErr(t, x.layer().WriteImport(t.Context(), x.conn, x.personal(), list, uint64(w.clock)))
	w.clock += 31 * day

	whole := w.fork(t)
	if out := whole.of(a).must("", "trash", "purge"); !strings.Contains(out, "Purged 101 item(s)") {
		t.Fatal(out)
	}
	w.onPutHead = func() { w.failAt = w.calls + devicelayer.PurgeBatch/2 } // while the server drops the revisions of the first head
	r := a.run("", "trash", "purge")
	if r.code == 0 || !strings.Contains(r.out, "Purged 100 item(s)") || !strings.Contains(r.err, "did not drop its older revisions") {
		t.Fatalf("%+v", r)
	}
	if out := a.must("", "trash", "purge"); !strings.Contains(out, "Purged 1 item(s)") {
		t.Fatal(out)
	}
}

// TestTrashPurgeExpiredFaults (TR-4): every transport failure while purging the expired items of the trash ends with a
// message; a second run purges what is left.
func TestTrashPurgeExpiredFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("", "item", "add", "--type", "note", "--title", "one")
	a.must("", "item", "rm", "one")
	base.clock += 31 * day
	freshSweepFrom(t, faultCall, base, openCost(t, faultCall, base, a), func(w *world) result {
		r := w.of(a).run("", "trash", "purge", "--yes")
		if r.code != 0 {
			w.quiet(func() {
				w.of(a).must("", "trash", "purge", "--yes")
				if out := w.of(a).must("", "trash", "list"); strings.Contains(out, "one") {
					w.t.Fatalf("after %q and a second purge:\n%s", r.err, out)
				}
			})
		}
		return r
	})
}
