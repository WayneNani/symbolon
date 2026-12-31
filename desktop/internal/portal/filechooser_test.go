package portal

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

// files is the FileChooser of the fake portal: it answers with uris.
type files struct {
	f    *fakePortal
	uris *any
}

func (c files) OpenFile(sender dbus.Sender, parent, title string, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	return c.choose(sender, "OpenFile", parent, title, opts)
}

func (c files) SaveFile(sender dbus.Sender, parent, title string, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	return c.choose(sender, "SaveFile", parent, title, opts)
}

func (c files) choose(sender dbus.Sender, method, parent, title string, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	if parent != "" || title != "Title" {
		return "", dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
	}
	c.f.mu.Lock()
	uris := *c.uris
	c.f.mu.Unlock()
	return c.f.answer(sender, method, opts, map[string]dbus.Variant{"uris": dbus.MakeVariant(uris)})
}

func TestFileChooser(t *testing.T) {
	f, c, _ := setup(t)
	var uris any
	must(t, f.conn.Export(files{f, &uris}, objPath, ifFile))
	offer := func(next any) { f.set(func() { uris = next }) }
	offer([]string{"file:///run/user/1000/doc/1a2b/Mein%20Vertrag%20%231.pdf"})
	const want = "/run/user/1000/doc/1a2b/Mein Vertrag #1.pdf"
	if p, err := c.OpenFile(ctx(t), "Title"); err != nil || p != want {
		t.Fatalf("open: %q, %v", p, err)
	}
	if p, err := c.SaveFile(ctx(t), "Title", "a.txt"); err != nil || p != want {
		t.Fatalf("save: %q, %v", p, err)
	}
	if got := f.opts("SaveFile")["current_name"].Value(); got != "a.txt" {
		t.Fatalf("proposed name %v", got)
	}
	for _, bad := range []any{[]string{}, []string{"file:///a", "file:///b"}, []string{"https://example.org/a"},
		[]string{"file://other/a"}, []string{"file:a"}, []string{"file:///%zz"}, "file:///a"} {
		offer(bad)
		if p, err := c.OpenFile(ctx(t), "Title"); !errors.Is(err, errAnswer) {
			t.Errorf("%v: %q, %v", bad, p, err)
		}
	}
	f.set(func() { f.code["OpenFile"] = 1 })
	if p, err := c.OpenFile(ctx(t), "Title"); err != nil || p != "" {
		t.Fatalf("cancelled: %q, %v", p, err)
	}
	f.set(func() { f.fail["OpenFile"] = true })
	if _, err := c.OpenFile(ctx(t), "Title"); err == nil {
		t.Fatal("a failed call is no error")
	}
}

func TestFileChooserNoPortal(t *testing.T) {
	addr := privateBus(t)
	if _, err := New(connect(t, addr), nil).OpenFile(ctx(t), "Title"); err == nil {
		t.Fatal("no portal is no error")
	}
}
