package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// runCodes runs a command that prints a recovery sheet: stdin serves lines, then the first code printed.
func (c *cli) runCodes(lines []string, args ...string) result {
	c.w.t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c.out = out
	e := c.env("", out, errb)
	e.stdin = &lazyStdin{lines: lines, out: out}
	code := run(context.Background(), args, e)
	return result{out: out.String(), err: errb.String(), code: code}
}

// codesOf returns the recovery codes printed in out.
func codesOf(out string) []string {
	var codes []string
	for _, m := range codeLine.FindAllStringSubmatch(out, -1) {
		codes = append(codes, m[1])
	}
	return codes
}

// recoveryIDs returns the active recovery authorities of a cli's account log.
func recoveryIDs(t *testing.T, c *cli) []logs.ID {
	t.Helper()
	var out []logs.ID
	for _, a := range openDeviceForTest(t, c).d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery && !a.Removed {
			out = append(out, a.ID)
		}
	}
	return out
}

// TestRecoveryCodesNew (05 §7, RC-K2, RV-5, OI-75): 'recovery-codes new' prints a new sheet with the pinned RP
// ID, stores nothing until a code is typed back, then removes the old codes with a rotation and revokes them at the
// server. Old codes no longer recover, new ones do; the other device adopts the rotation.
func TestRecoveryCodesNew(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	b := pairWith(w, a, "alice")
	a.must("pw\n", "item", "add", "--title", "mail", "--password")
	for _, args := range [][]string{{"recovery-codes"}, {"recovery-codes", "bogus"}, {"recovery-codes", "new", "x"},
		{"recovery-codes", "--nope"}} {
		a.fail("invalid usage", "", args...)
	}
	w.cli().fail("no Symbolon device", "", "recovery-codes", "new")
	a.fail("cancelled", "n\n", "recovery-codes", "new")
	old := recoveryIDs(t, a)
	// Typed back wrong three times: nothing is stored, the old codes stay.
	r := a.runCodes([]string{"y", "bad", "bad", "bad"}, "recovery-codes", "new")
	if r.code == 0 || !strings.Contains(r.err, "recovery codes not confirmed") || len(codesOf(r.out)) != 8 ||
		!strings.Contains(r.err, "The 8 active codes stop working") {
		t.Fatalf("unconfirmed: %+v", r)
	}
	if !slices.Equal(recoveryIDs(t, a), old) || statusField(a.must("", "status"), "Recovery codes") != "8 active" {
		t.Fatal("an unconfirmed set was stored")
	}
	r = a.runCodes([]string{"y"}, "recovery-codes", "new")
	fresh := codesOf(r.out)
	if r.code != 0 || len(fresh) != 8 || !strings.Contains(r.out, "Passkey RP ID: symbolon.space") ||
		!strings.Contains(r.out, "Account: alice") || !strings.Contains(r.out, "the 8 old codes were removed and "+
		"the account keys rotated (epoch 1)") {
		t.Fatalf("new: %+v", r)
	}
	for _, id := range old {
		if !slices.Contains(w.revoked, id) {
			t.Fatalf("old code %s not revoked at the server", shortID(id))
		}
	}
	if slices.ContainsFunc(recoveryIDs(t, a), func(id logs.ID) bool { return slices.Contains(old, id) }) {
		t.Fatal("an old code is still active")
	}
	w.cli().fail("not valid for this account", "y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	n := w.cli()
	n.must("y\n"+fresh[4]+"\n", "recover", "--server", origin, "--account", "alice")
	n.fail("unconfirmed", "y\n", "recovery-codes", "new")
	if out := b.must("", "item", "get", "mail", "--reveal"); !strings.Contains(out, "pw") {
		t.Fatalf("b after the rotation: %s", out)
	}
	if statusField(b.must("", "status"), "Recovery codes") != "8 active" {
		t.Fatal("b does not see the new set")
	}
	w.appendFail = logs.KindAccount
	if r := a.runCodes([]string{"y"}, "recovery-codes", "new"); r.code == 0 {
		t.Fatalf("upload failure not reported: %+v", r)
	}
}

// TestRecoveryCodesNewWithoutCodes: an account whose codes are all gone gets a set without a rotation.
func TestRecoveryCodesNewWithoutCodes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	ids := recoveryIDs(t, a)
	x := openDeviceForTest(t, a)
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.eng.VaultLog(x.personal()), ids...)
	noErr(t, err)
	noErr(t, x.rotatePublish(context.Background(), out))
	noErr(t, x.save())
	w.appendFail = logs.KindAccount
	if r := a.runCodes([]string{"y"}, "recovery-codes", "new"); r.code == 0 {
		t.Fatalf("upload failure not reported: %+v", r)
	}
	w.appendFail = ""
	r := a.runCodes([]string{"y"}, "recovery-codes", "new")
	if r.code != 0 || !strings.Contains(r.err, "Create a new set of 8 recovery codes? [y/N]") ||
		!strings.Contains(r.out, "New recovery codes stored.\n") || len(codesOf(r.out)) != 8 {
		t.Fatalf("new: %+v", r)
	}
	if st := a.must("", "status"); statusField(st, "Recovery codes") != "8 active" ||
		!strings.Contains(st, "key epoch 1") {
		t.Fatalf("status: %s", st)
	}
}
