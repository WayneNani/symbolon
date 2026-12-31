package devicelayer

import (
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestAuthorityName(t *testing.T) {
	full := strings.Repeat("x", account.MaxName)
	for _, c := range [][2]string{{"\tUSB-C ", "USB-C"}, {"Schlu\u0308ssel", "Schl\u00fcssel"}, {full, full}} {
		if got, ok := AuthorityName(c[0]); !ok || got != c[1] {
			t.Errorf("%q is %q, %v", c[0], got, ok)
		}
	}
	for _, in := range []string{"", " ", full + "x"} {
		if _, ok := AuthorityName(in); ok {
			t.Errorf("%q is a name", in)
		}
	}
}

// TestRenameAuthority (05 SH-8a): a device has one record, and two that own devices wrote at the same moment get the same name.
func TestRenameAuthority(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	a, b := logs.NewID(), logs.NewID()
	names := func(id logs.ID, want ...string) {
		t.Helper()
		var got []string
		for _, r := range s.personalRecords(TagAuthority, LabelAuthority, id) {
			got = append(got, r.Name)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("names %v, want %v", got, want)
		}
	}
	must(t, s.RenameAuthority(w.ctx, a, "one"))
	must(t, s.RenameAuthority(w.ctx, b, "other"))
	must(t, s.RenameAuthority(w.ctx, a, "two"))
	names(a, "two")
	must(t, s.WriteItem(w.ctx, w.personal(), logs.NewID(), true, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
		return NewRecord(TagAuthority, "race", map[string]string{LabelAuthority: a.String()}), nil
	}))
	must(t, s.RenameAuthority(w.ctx, a, "three"))
	names(a, "three", "three")
	names(b, "other")
	w.tr.fail["PutHead"] = errors.New("boom")
	if err := s.RenameAuthority(w.ctx, a, "four"); err == nil {
		t.Fatal("a failed write is no error")
	}
}
