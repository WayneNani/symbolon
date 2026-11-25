package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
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
