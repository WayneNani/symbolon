package mobile

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/internal/sandbox"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

func TestAutofill(t *testing.T) {
	w := newWorld(t)
	w.laptop.put(login("Mail", "https://mail.example.org/login", "alice@example.org", "mail-secret"),
		login("Bank", "androidapp://org.example.bank", "bob", "bank-secret"),
		login("Other", "https://other.example", "carol", "other-secret"),
		&items.Plain{Type: items.TypeLogin, Title: "Passkey", URLs: []string{"https://pk.example"},
			Passkey: &items.Passkey{CredentialID: []byte{1}, RPID: "pk.example", UserHandle: []byte{2},
				PrivateKey: []byte{3}}})
	p := w.phone()
	p.pair()

	cs, err := read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates("https://mail.example.org", ""))
	must(t, err)
	if len(cs) != 1 {
		t.Fatalf("%d candidates", len(cs))
	}
	c := cs[0]
	if c.Title != "Mail" || c.Username != "alice@example.org" {
		t.Fatalf("candidate %+v", c)
	}
	l, err := p.app.AutofillLogin(c.ItemID, "https://mail.example.org", "")
	must(t, err)
	if l.Username != "alice@example.org" || l.Password != "mail-secret" {
		t.Fatal("wrong login")
	}
	// The picked item checked again for another target (AF-6).
	_, err = p.app.AutofillLogin(c.ItemID, "https://evil.example", "")
	wantCode(t, err, vaultapp.CodeNotFound)
	_, err = p.app.AutofillLogin(c.ItemID, "", "org.example.bank")
	wantCode(t, err, vaultapp.CodeNotFound)

	cs, err = read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates("", "org.example.bank"))
	must(t, err)
	if len(cs) != 1 || cs[0].Title != "Bank" {
		t.Fatal("app match")
	}
	cs, err = read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates("", "org.example.evil"))
	must(t, err)
	if len(cs) != 0 {
		t.Fatal("a foreign app matched")
	}

	// Targets: exactly one, each valid (AF-1).
	for _, tg := range [][2]string{{"", ""}, {"https://mail.example.org", "org.example.bank"},
		{"https://mail.example.org/login", ""}, {"", "org..bank"}} {
		_, err = p.app.AutofillCandidates(tg[0], tg[1])
		wantCode(t, err, vaultapp.CodeInvalid)
		_, err = p.app.AutofillLogin(c.ItemID, tg[0], tg[1])
		wantCode(t, err, vaultapp.CodeInvalid)
	}

	// The passkey item shows its relying party, never its key.
	list, err := read[[]vaultapp.ItemSummary](p.app.ListItems("all", "", "Passkey", "passkey"))
	must(t, err)
	it, err := read[vaultapp.ItemDetail](p.app.Item(list[0].ID))
	must(t, err)
	if it.Passkey == nil || it.Passkey.RPID != "pk.example" {
		t.Fatalf("passkey %+v", it)
	}
}

// Memory budget of an autofill lookup (AP 3.1). The vault has autofillItems logins; the app keeps the decrypted
// index in memory while it is unlocked (07 CS-6), the lookup scans it (one URL parse per item URL). Budgets: the
// unlocked app retains at most maxRetained bytes of Go heap beyond the locked app, an unlock allocates at most
// maxUnlock bytes in all until its first sync ended (garbage included; about 300 MiB before OI-85; since then the health check
// runs on first use and allocates per password, not per segment, and a refresh decodes every blob once. Of about
// 185 MiB some 65 MiB show the device's own copy first, 07 CS-24; the download it saves does not show here), a
// lookup at most maxLookup bytes. HeapSys after the unlock bounds the Go heap's footprint in the process. Measured values are logged
// (go test -run TestAutofillMemory -v ./mobile) and written down in docs/android.md. Under the race detector an unlock
// allocates half as much again, and not always the same: maxUnlock holds only without it.
const (
	autofillItems = 2000
	maxRetained   = 32 << 20
	maxUnlock     = 224 << 20
	maxLookup     = 1 << 20
)

func bigVault(t testing.TB) *phone {
	w := newWorld(t)
	ps := make([]*items.Plain, 0, autofillItems)
	for i := range autofillItems {
		host := fmt.Sprintf("https://site-%04d.example.org/login", i%(autofillItems-10))
		ps = append(ps, &items.Plain{Type: items.TypeLogin, Title: fmt.Sprintf("Site %04d", i),
			URLs: []string{host}, Notes: "Security questions: first pet, first school, favourite teacher.",
			Fields: []items.Field{
				{Kind: items.KindUsername, Value: fmt.Sprintf("user%04d@example.org", i)},
				{Kind: items.KindPassword, Value: fmt.Sprintf("Tr0ub4dor&3-%04d-correct-horse", i)}}})
	}
	for i := 0; i < len(ps); i += 250 {
		w.laptop.put(ps[i:min(i+250, len(ps))]...)
	}
	return w.phone()
}

// unlock unlocks and waits for the end of the first sync.
func (p *phone) unlock() {
	p.w.t.Helper()
	must(p.w.t, p.app.Unlock())
	if code := <-p.lock.synced; code != "" {
		p.w.t.Fatal(code)
	}
}

func heap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func TestAutofillMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a vault of 2000 items")
	}
	p := bigVault(t)
	before := heap()
	p.pair()
	p.lock.synced = make(chan string, 1)
	unlocked := heap()
	retained := int64(unlocked) - int64(before)
	// Eleven of the 2000 items match: indices 0…9 share their host with 1990…1999.
	target := "https://site-0005.example.org"
	cs, err := read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates(target, ""))
	must(t, err)
	if len(cs) != 2 {
		t.Fatalf("%d candidates", len(cs))
	}
	var m0, m1 runtime.MemStats
	const runs = 50
	runtime.ReadMemStats(&m0)
	for range runs {
		_, _ = p.app.AutofillCandidates(target, "")
	}
	runtime.ReadMemStats(&m1)
	perLookup := (m1.TotalAlloc - m0.TotalAlloc) / runs
	allocs := testing.AllocsPerRun(runs, func() { _, _ = p.app.AutofillCandidates(target, "") })
	p.app.Lock()
	locked := heap()
	// A second unlock (the usual case: device record and client state on disk, sync without new entries).
	runtime.ReadMemStats(&m0)
	p.unlock()
	runtime.ReadMemStats(&m1)
	unlockAlloc := m1.TotalAlloc - m0.TotalAlloc
	sys := m1.HeapSys - m1.HeapReleased
	again := heap()
	p.app.Lock()
	t.Logf("items %d: retained while unlocked %d KiB (after a second unlock %d KiB), freed by the lock to %d KiB "+
		"of the start; unlock allocates %d KiB in all, heap footprint %d KiB; lookup %d B in %.0f allocations",
		autofillItems,
		retained>>10, (int64(again)-int64(locked))>>10, (int64(locked)-int64(before))>>10,
		unlockAlloc>>10, sys>>10, perLookup, allocs)
	if unlockAlloc > maxUnlock && !sandbox.RaceEnabled {
		t.Fatalf("an unlock allocates %d bytes (budget %d)", unlockAlloc, maxUnlock)
	}
	if retained > maxRetained {
		t.Fatalf("the unlocked app retains %d bytes (budget %d)", retained, maxRetained)
	}
	if perLookup > maxLookup {
		t.Fatalf("a lookup allocates %d bytes (budget %d)", perLookup, maxLookup)
	}
}

func BenchmarkAutofillCandidates(b *testing.B) {
	p := bigVault(b)
	p.pair()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = p.app.AutofillCandidates("https://site-0005.example.org", "")
	}
}

// BenchmarkUnlock measures a second unlock of a vault with autofillItems logins (OI-85: allocations per unlock).
func BenchmarkUnlock(b *testing.B) {
	p := bigVault(b)
	p.pair()
	p.app.Lock()
	p.lock.synced = make(chan string, 1)
	b.ReportAllocs()
	for b.Loop() {
		p.unlock()
		p.app.Lock()
	}
}
