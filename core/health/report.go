package health

import (
	"cmp"
	"context"
	"crypto/rand"
	"math"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// The report of spec 10 §8 (HE-33) over the items a device reads (HE-4…HE-6).

const (
	// OldAfter is the age from which a password is old, in seconds (HE-27).
	OldAfter = 365 * 86400
	day      = 86400
	// labelReuse is the MAC label of the per-run keyed hashes (HE-13).
	labelReuse = "health-reuse"
)

// LeakStatus is the state of the breach check of a report (HE-23…HE-25).
type LeakStatus string

// Leak-check states.
const (
	LeakChecked    LeakStatus = "checked"
	LeakIncomplete LeakStatus = "incomplete"
	LeakSkipped    LeakStatus = "skipped"
	LeakOff        LeakStatus = "off"
)

// Input is one item as the client decrypted and verified it.
type Input struct {
	Vault items.ID
	Item  items.ID
	Plain *items.Plain
	// Strength returns Strength(Plain); nil computes it. A caller that checks the same items again keeps the results.
	Strength func() float64
	// NoBreachCheck leaves the item's passwords out of the breach check: no range query is made for them (an org
	// policy, spec 13 PO-2 breach_check). The other checks still run.
	NoBreachCheck bool
}

// Options configure a check.
type Options struct {
	// Now is the client's clock in Unix seconds.
	Now uint64
	// Fetcher queries the range service; nil skips the breach check for this run (HE-24).
	Fetcher Fetcher
	// Cache is the health file; nil uses none. Cache.Off switches the breach check off (HE-25).
	Cache *Cache
	// Sites is the site list for the hints; nil gives none.
	Sites *Sites
}

// Ref names an item of a report.
type Ref struct {
	Vault items.ID
	Item  items.ID
	Title string
}

// Finding is everything the report says about one item. Zero values mean "nothing to report".
type Finding struct {
	Ref
	// Exposed is the highest breach count of the item's passwords (HE-21); 0 if none is known to be exposed.
	Exposed uint64
	// Reused is the number of items sharing a password with this one, itself included (HE-14); 0 if none.
	Reused int
	// Weak is set if a password of the item is weak; Bits is the lowest estimate among its passwords (HE-11).
	Weak bool
	Bits int
	// Old is set if the passwords are unchanged for OldAfter; AgeDays is their age (HE-27).
	Old     bool
	AgeDays uint64
	// TOTP and Passkey are the hints of HE-28.
	TOTP    bool
	Passkey bool
	// OneWay and WeakWay are the hints of HE-28a about the documented ways to sign in.
	OneWay  bool
	WeakWay bool
}

// Problem reports whether the finding is a problem (exposed, reused or weak), not only a hint (HE-34).
func (f *Finding) Problem() bool {
	if f.Exposed > 0 {
		return true
	}
	if f.Reused >= 2 {
		return true
	}
	return f.Weak
}

// Report is the result of a check.
type Report struct {
	// Items and Passwords count the analysed items (with at least one password) and password values.
	Items, Passwords int
	// Findings lists the items with a problem or a hint, in input order.
	Findings []Finding
	// Groups are the sets of items that share a password (HE-14), each with at least two items.
	Groups [][]Ref
	// Leak is the state of the breach check; Checked counts the password values whose breach state is known.
	Leak    LeakStatus
	Checked int
	// LeakErr is the error that stopped the breach check (HE-23), nil otherwise. It carries no secret material.
	LeakErr error
}

// Count returns the number of findings for which pick is true.
func (r *Report) Count(pick func(*Finding) bool) int {
	n := 0
	for i := range r.Findings {
		if pick(&r.Findings[i]) {
			n++
		}
	}
	return n
}

// Problems reports whether any finding is a problem (HE-34).
func (r *Report) Problems() bool { return r.Count((*Finding).Problem) >= 1 }

// subject is an analysed item: its input and its passwords.
type subject struct {
	in        Input
	passwords []string
	f         Finding
}

// Check analyses the items (spec 10 §2–§7). Items in the trash, tombstones and unsupported items are skipped
// (HE-4). The breach check runs last; its failure does not fail the check (HE-23).
func Check(ctx context.Context, in []Input, opt Options) *Report {
	subs := make([]*subject, len(in))
	items.Parallel(len(in), func(i int) { subs[i] = newSubject(in[i], opt) })
	subs = slices.DeleteFunc(subs, func(s *subject) bool { return s == nil })
	r := &Report{}
	for _, s := range subs {
		if len(s.passwords) > 0 {
			r.Items++
		}
		r.Passwords += len(s.passwords)
	}
	r.Groups = reuse(subs)
	leakCheck(ctx, subs, opt, r)
	for _, s := range subs {
		if s.f.Problem() {
			r.Findings = append(r.Findings, s.f)
			continue
		}
		if hint(&s.f) {
			r.Findings = append(r.Findings, s.f)
		}
	}
	return r
}

// hint reports whether a finding carries a hint (old, TOTP, passkey, ways to sign in).
func hint(f *Finding) bool {
	if f.Old {
		return true
	}
	if f.TOTP {
		return true
	}
	if f.Passkey {
		return true
	}
	if f.OneWay {
		return true
	}
	return f.WeakWay
}

// analysed reports whether an item takes part in the check (HE-4).
func analysed(p *items.Plain) bool {
	if p == nil {
		return false
	}
	if !p.Supported() {
		return false
	}
	if p.IsTombstone() {
		return false
	}
	return !p.InTrash()
}

// newSubject collects the passwords of an item (HE-5) and computes strength, age and hints; nil if the item is
// not analysed.
func newSubject(x Input, opt Options) *subject {
	p := x.Plain
	if !analysed(p) {
		return nil
	}
	s := &subject{in: x, f: Finding{Ref: Ref{Vault: x.Vault, Item: x.Item, Title: p.Title}}}
	s.passwords = passwords(p)
	s.strength()
	s.age(opt.Now)
	s.hints(opt.Sites)
	s.ways()
	return s
}

// strength sets Weak and Bits from the weakest password (HE-11).
func (s *subject) strength() {
	if len(s.passwords) == 0 {
		return
	}
	var lowest float64
	if s.in.Strength != nil {
		lowest = s.in.Strength()
	} else {
		lowest = Strength(s.in.Plain)
	}
	s.f.Bits = int(lowest)
	s.f.Weak = lowest < WeakBits
}

// Strength returns the estimate of the weakest password of an item in bits (HE-11).
func Strength(p *items.Plain) float64 {
	lowest := inf
	for _, pw := range passwords(p) {
		lowest = math.Min(lowest, Estimate(pw))
	}
	return lowest
}

// passwords returns the passwords of an item (HE-5).
func passwords(p *items.Plain) []string {
	var out []string
	for _, f := range p.Fields {
		if f.Kind != items.KindPassword {
			continue
		}
		if f.Value != "" {
			out = append(out, f.Value)
		}
	}
	return out
}

// age sets Old and AgeDays from pw_changed (HE-27): only for items with a password and a known change time.
func (s *subject) age(now uint64) {
	if len(s.passwords) == 0 {
		return
	}
	changed := s.in.Plain.PwChanged
	if changed == 0 {
		return
	}
	age := now - min(now, changed) // a change time in the future counts as age 0
	s.f.AgeDays = age / day
	s.f.Old = age >= OldAfter
}

// hints sets the TOTP and passkey hints of a login item from its URLs (HE-28, IT-8).
func (s *subject) hints(sites *Sites) {
	if sites == nil {
		return
	}
	p := s.in.Plain
	if p.Type != items.TypeLogin {
		return
	}
	var flags Flags
	for _, u := range p.NetworkURLs() {
		flags |= sites.Lookup(u)
	}
	if p.TOTP == nil && !documents(p, items.SignInSecurityKey, items.SignInPasskey, items.SignInTOTP, items.SignInPush) {
		s.f.TOTP = flags&FlagTOTP != 0
	}
	if p.Passkey == nil && !documents(p, items.SignInPasskey) {
		s.f.Passkey = flags&FlagPasskey != 0
	}
}

// documents reports whether the item names a way to sign in of one of the kinds.
func documents(p *items.Plain, kinds ...string) bool {
	return slices.ContainsFunc(p.SignIn, func(w items.SignIn) bool { return slices.Contains(kinds, w.Kind) })
}

// ways sets the hints about the documented ways to sign in (HE-28a).
func (s *subject) ways() {
	s.f.OneWay = OnlyPlace(s.in.Plain) != ""
	s.f.WeakWay = documents(s.in.Plain, items.SignInPhone, items.SignInEmail)
}

// OnlyPlace returns the place that holds every documented way to sign in, "" if they are in several places or one of them is in
// the item itself: without that place the user is locked out. A way without a place stands for itself.
func OnlyPlace(p *items.Plain) string {
	if p.TOTP != nil || p.Passkey != nil {
		return ""
	}
	if len(p.SignIn) == 0 {
		return ""
	}
	place := func(w items.SignIn) string { return cmp.Or(w.Where, w.Kind) }
	only := place(p.SignIn[0])
	if slices.ContainsFunc(p.SignIn, func(w items.SignIn) bool { return !items.SamePlace(place(w), only) }) {
		return ""
	}
	return only
}

// reuse groups the subjects by keyed hashes of their passwords under a fresh per-run key (HE-13, HE-14) and sets
// Reused; it returns the groups of at least two items.
func reuse(subs []*subject) [][]Ref {
	key := make(crypto.Secret, crypto.KeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never fails (Go ≥ 1.24)
	defer key.Wipe()
	byTag := map[string][]int{}
	var order []string
	for i, s := range subs {
		for _, pw := range s.passwords {
			t, _ := crypto.MAC(key, labelReuse, []byte(pw)) // a 32-byte key and a fixed label never fail
			tag := string(t)
			list := byTag[tag]
			if slices.Contains(list, i) {
				continue
			}
			if len(list) == 0 {
				order = append(order, tag)
			}
			byTag[tag] = append(list, i)
		}
	}
	var groups [][]Ref
	for _, tag := range order {
		members := byTag[tag]
		if len(members) < 2 {
			continue
		}
		var g []Ref
		for _, i := range members {
			subs[i].f.Reused = max(subs[i].f.Reused, len(members))
			g = append(g, subs[i].f.Ref)
		}
		groups = append(groups, g)
	}
	return groups
}

// leakCheck runs the breach check (HE-15…HE-25) and sets Exposed, Leak, Checked and LeakErr.
func leakCheck(ctx context.Context, subs []*subject, opt Options, r *Report) {
	if opt.Cache != nil {
		if opt.Cache.Off() {
			r.Leak = LeakOff
			return
		}
	}
	if opt.Fetcher == nil {
		r.Leak = LeakSkipped
		return
	}
	known, err := pwned(ctx, subs, opt)
	r.Leak, r.LeakErr = LeakChecked, err
	if err != nil {
		r.Leak = LeakIncomplete
	}
	for _, s := range subs {
		for _, pw := range s.passwords {
			count, ok := known[crypto.PwnedDigest([]byte(pw))]
			if !ok {
				continue
			}
			r.Checked++
			s.f.Exposed = max(s.f.Exposed, count)
		}
	}
}

// pwned returns the breach counts of the digests of every password: from the cache when fresh, otherwise from one
// query per distinct prefix in ascending order (HE-16). It stops at the first failing prefix (HE-23) and returns the
// counts known so far with the error; fetched counts go into the cache.
func pwned(ctx context.Context, subs []*subject, opt Options) (map[string]uint64, error) {
	known := map[string]uint64{}
	byPrefix := map[string][]string{}
	for _, s := range subs {
		if s.in.NoBreachCheck {
			continue
		}
		for _, pw := range s.passwords {
			d := crypto.PwnedDigest([]byte(pw))
			if c, ok := cached(opt.Cache, d, opt.Now); ok {
				known[d] = c
				continue
			}
			p := d[:PrefixSize]
			if !slices.Contains(byPrefix[p], d) {
				byPrefix[p] = append(byPrefix[p], d)
			}
		}
	}
	prefixes := make([]string, 0, len(byPrefix))
	for p := range byPrefix {
		prefixes = append(prefixes, p)
	}
	slices.Sort(prefixes)
	for _, p := range prefixes {
		body, err := opt.Fetcher.Range(ctx, p)
		if err != nil {
			return known, err
		}
		rg, err := ParseRange(body)
		if err != nil {
			return known, err
		}
		for _, d := range byPrefix[p] {
			c := rg.Count(d[PrefixSize:])
			known[d] = c
			if opt.Cache != nil {
				opt.Cache.put(d, c, opt.Now)
			}
		}
	}
	return known, nil
}

// cached looks a digest up in the cache, if there is one.
func cached(c *Cache, digest string, now uint64) (uint64, bool) {
	if c == nil {
		return 0, false
	}
	return c.lookup(digest, now)
}
