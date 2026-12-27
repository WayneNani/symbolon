package vaultapp

import (
	"cmp"
	"context"
	"crypto/sha256"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/ctap"
)

// Ways to sign in that are outside an item (04 IT-16): the places they are in, and the passkeys that a security key lists.

// SignInWay is a way to sign in: one of items.SignInKinds and the user's name of the place, "" if they gave none.
type SignInWay struct {
	Kind  string `json:"kind"`
	Where string `json:"where"`
}

// SignInPlace is a place with the logins that have a way there.
type SignInPlace struct {
	Name  string        `json:"name"`
	Items []PlacedLogin `json:"items"`
}

// PlacedLogin is a login of a place with its ways there. Only: it has no way elsewhere, so that without the place the user is
// locked out.
type PlacedLogin struct {
	ItemID string   `json:"itemId"`
	Title  string   `json:"title"`
	Kinds  []string `json:"kinds"`
	Only   bool     `json:"only"`
}

// TagCount is a tag with the number of its live items.
type TagCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// KeyPasskeys is readKeyPasskeys: the passkeys on a security key, and the logins that name the key for one although no
// passkey on it could be matched to them.
type KeyPasskeys struct {
	Passkeys []KeyPasskey  `json:"passkeys"`
	Missing  []ItemSummary `json:"missing"`
}

// KeyPasskey is a passkey on a security key. RPID and User are what the key says.
type KeyPasskey struct {
	RPID string `json:"rpId"`
	User string `json:"user"`
	// Items are the logins of the website that this device may change; ItemID is the one that the passkey belongs to, "" when the
	// user has to say.
	Items  []ItemSummary `json:"items"`
	ItemID string        `json:"itemId"`
	// Known: that login names the passkey already.
	Known bool `json:"known"`
}

func waysView(p *items.Plain) []SignInWay {
	out := []SignInWay{}
	for _, w := range p.SignIn {
		out = append(out, SignInWay{Kind: w.Kind, Where: w.Where})
	}
	return out
}

// draftWays returns the ways of a draft, each once.
func draftWays(ways []SignInWay) []items.SignIn {
	var out []items.SignIn
	for _, w := range ways {
		way := items.SignIn{Kind: w.Kind, Where: placeName(w.Where)}
		if !slices.ContainsFunc(out, way.Same) {
			out = append(out, way)
		}
	}
	return out
}

func placeName(s string) string { return norm.NFC.String(strings.TrimSpace(s)) }

// tags counts the live items of each tag, the most used first.
func (s *session) tags() []TagCount {
	counts := map[string]int{}
	for _, e := range s.sorted() {
		if inTrash(e) || isAgent(e) {
			continue
		}
		for _, t := range slices.Compact(slices.Sorted(slices.Values(e.plain.Tags))) {
			counts[t]++
		}
	}
	out := []TagCount{}
	for t, n := range counts {
		out = append(out, TagCount{Name: t, Count: n})
	}
	slices.SortFunc(out, func(a, b TagCount) int { return cmp.Or(b.Count-a.Count, strings.Compare(a.Name, b.Name)) })
	return out
}

// logins returns the live logins in display order.
func (s *session) logins() []*entry {
	return slices.DeleteFunc(s.sorted(), func(e *entry) bool { return inTrash(e) || e.plain.Type != items.TypeLogin })
}

// placeNames returns the names of places.
func (s *session) placeNames() []string {
	out := []string{}
	for _, p := range s.places() {
		out = append(out, p.Name)
	}
	return out
}

// places returns the places of the documented ways by name, each as the first login spells it.
func (s *session) places() []SignInPlace {
	out := []SignInPlace{}
	for _, e := range s.logins() {
		only := health.OnlyPlace(e.plain)
		for _, w := range e.plain.SignIn {
			if w.Where == "" {
				continue
			}
			i := slices.IndexFunc(out, func(p SignInPlace) bool { return items.SamePlace(p.Name, w.Where) })
			if i < 0 {
				i = len(out)
				out = append(out, SignInPlace{Name: w.Where})
			}
			p := &out[i]
			id := itemID(e.key)
			if n := len(p.Items); n == 0 || p.Items[n-1].ItemID != id {
				p.Items = append(p.Items, PlacedLogin{ItemID: id, Title: title(e), Only: items.SamePlace(only, w.Where)})
			}
			last := &p.Items[len(p.Items)-1]
			last.Kinds = append(last.Kinds, w.Kind)
		}
	}
	slices.SortFunc(out, func(a, b SignInPlace) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Name, b.Name))
	})
	return out
}

// setWay adds a way to a login or removes it and leaves the rest of the item as it is.
func (s *session) setWay(ctx context.Context, id string, way items.SignIn, present bool) error {
	e, err := s.item(id)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(e.plain.SignIn, way.Same) == present {
		return nil
	}
	return s.write(ctx, e.vault, e.item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := nextOf(k, cur, noAttachment)
		if err != nil {
			return nil, err
		}
		p.SignIn = slices.DeleteFunc(slices.Clone(p.SignIn), way.Same)
		if present {
			p.SignIn = append(p.SignIn, way)
		}
		return p, nil
	})
}

// ReadKeyPasskeys reads which passkeys the one connected security key holds (05 SK-6a) and matches them to the logins. name is
// the user's name of the key: over FIDO a key tells its model, not which one it is. The ceremony runs outside the app's mutex;
// nothing is written.
func (a *App) ReadKeyPasskeys(ctx context.Context, pin, name string) (KeyPasskeys, error) {
	a.mu.Lock()
	s, err := a.session()
	if err != nil {
		a.mu.Unlock()
		return KeyPasskeys{}, err
	}
	ctx, end, err := a.beginKeyCeremony(ctx)
	a.mu.Unlock()
	if err != nil {
		return KeyPasskeys{}, err
	}
	list, err := a.connectedPasskeys(ctx, pin)
	end()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.s != s {
		return KeyPasskeys{}, CodeLocked
	}
	if err != nil {
		return KeyPasskeys{}, err
	}
	return s.matchPasskeys(placeName(name), list), nil
}

func (a *App) connectedPasskeys(ctx context.Context, pin string) ([]ctap.Resident, error) {
	auths, err := a.securityKeys(ctx)
	if err != nil {
		return nil, err
	}
	defer ctap.CloseAll(auths)
	if len(auths) != 1 {
		return nil, CodeSecurityKey // connect exactly the key to read
	}
	p := &keyPrompt{pin: []byte(pin)}
	defer p.wipe()
	return ctap.Residents(ctx, auths[0], p)
}

// matchPasskeys matches the passkeys of the key called name to the logins of their websites. Of several with the same user name it
// is the one that names the key already: the user chose it.
func (s *session) matchPasskeys(name string, list []ctap.Resident) KeyPasskeys {
	way := items.SignIn{Kind: items.SignInPasskey, Where: name}
	names := func(e *entry) bool { return slices.ContainsFunc(e.plain.SignIn, way.Same) }
	var logins, named []*entry
	for _, e := range s.logins() {
		if !s.vaultOf(e).writable {
			continue
		}
		logins = append(logins, e)
		if names(e) {
			named = append(named, e)
		}
	}
	out := KeyPasskeys{Passkeys: []KeyPasskey{}, Missing: []ItemSummary{}}
	found := map[key]bool{}
	for _, r := range list {
		site := slices.DeleteFunc(slices.Clone(logins), func(e *entry) bool { return !ofSite(e.plain, r) })
		k := KeyPasskey{RPID: text.Display(r.RPID), User: text.Display(r.User), Items: []ItemSummary{}}
		var chosen []*entry
		for _, e := range site {
			k.Items = append(k.Items, s.summary(e))
			if names(e) {
				chosen = append(chosen, e)
			}
		}
		e := cmp.Or(belongs(site, r.User), sameUser(chosen, r.User))
		if e != nil {
			k.ItemID, k.Known = itemID(e.key), names(e)
			found[e.key] = k.Known
		}
		out.Passkeys = append(out.Passkeys, k)
	}
	for _, e := range named {
		if !found[e.key] {
			out.Missing = append(out.Missing, s.summary(e))
		}
	}
	return out
}

// ofSite reports whether a login has a URL of the passkey's website: its host is the RP ID or below it.
func ofSite(p *items.Plain, r ctap.Resident) bool {
	for _, u := range p.NetworkURLs() {
		for host, more := health.HostOf(u), true; more; _, host, more = strings.Cut(host, ".") {
			if sha256.Sum256([]byte(host)) == r.RPIDHash {
				return true
			}
		}
	}
	return false
}

// belongs returns the login of a website that a passkey of user belongs to: the only one with that user name, else the only one
// of the website if one of both names no user. nil: the user has to say.
func belongs(site []*entry, user string) *entry {
	if e := sameUser(site, user); e != nil {
		return e
	}
	if len(site) != 1 {
		return nil
	}
	if user != "" && len(userNames(site[0].plain)) > 0 {
		return nil
	}
	return site[0]
}

// sameUser returns the only login of the list with the user name, else nil.
func sameUser(list []*entry, user string) *entry {
	var out *entry
	for _, e := range list {
		if !slices.ContainsFunc(userNames(e.plain), func(n string) bool { return strings.EqualFold(n, user) }) {
			continue
		}
		if out != nil {
			return nil
		}
		out = e
	}
	return out
}

func userNames(p *items.Plain) []string {
	var out []string
	for _, f := range p.Fields {
		if f.Value != "" && (f.Kind == items.KindUsername || f.Kind == items.KindEmail) {
			out = append(out, f.Value)
		}
	}
	return out
}

// GetSignInPlaces lists where the ways to sign in are, with the logins that depend on each place (04 IT-16).
func (b *Bindings) GetSignInPlaces() ([]SignInPlace, error) {
	return on(b, func(_ context.Context, s *session) ([]SignInPlace, error) { return s.places(), nil })
}

// ReadKeyPasskeys reads the passkeys of the one connected security key and matches them to the logins; name is the user's name
// of the key (App.ReadKeyPasskeys). Nothing is written.
func (b *Bindings) ReadKeyPasskeys(pin, name string) (KeyPasskeys, error) {
	return run(b, func(ctx context.Context) (KeyPasskeys, error) { return b.app.ReadKeyPasskeys(ctx, pin, name) })
}

// SetKeyPasskey records that a login has a passkey on the security key called name, or that it has none there any more.
func (b *Bindings) SetKeyPasskey(itemID, name string, present bool) error {
	return b.write(func(ctx context.Context, s *session) error {
		return s.setWay(ctx, itemID, items.SignIn{Kind: items.SignInPasskey, Where: placeName(name)}, present)
	})
}
