package mobile

import "github.com/WayneNani/symbolon/internal/vaultapp"

// Ways to sign in that are outside an item (04 IT-16), and where they are. Reading them from a security key is part of the
// desktop app only.

// SignIn is a way to sign in: Kind is "security-key", "passkey", "totp", "push", "phone", "email", "codes" or "other", Where the
// user's name of the place, "" if they gave none.
type SignIn struct {
	Kind  string
	Where string
}

// SignInList is a list of ways.
type SignInList struct{ v []SignIn }

// Len returns the number of ways.
func (l *SignInList) Len() int { return len(l.v) }

// Get returns way i, nil if i is out of range.
func (l *SignInList) Get(i int) *SignIn { return get(l.v, i) }

func signInList(in []vaultapp.SignInWay) *SignInList {
	out := make([]SignIn, 0, len(in))
	for _, w := range in {
		out = append(out, SignIn(w))
	}
	return &SignInList{v: out}
}

// AddSignIn adds a way to sign in to a login; a way that is there already is dropped.
func (d *ItemDraft) AddSignIn(kind, where string) {
	d.d.SignIn = append(d.d.SignIn, vaultapp.SignInWay{Kind: kind, Where: where})
}

// Tag is a tag with the number of its items.
type Tag struct {
	Name  string
	Count int
}

// TagList is a list of tags.
type TagList struct{ v []Tag }

// Len returns the number of tags.
func (l *TagList) Len() int { return len(l.v) }

// Get returns tag i, nil if i is out of range.
func (l *TagList) Get(i int) *Tag { return get(l.v, i) }

func tagList(in []vaultapp.TagCount) *TagList {
	out := make([]Tag, 0, len(in))
	for _, t := range in {
		out = append(out, Tag(t))
	}
	return &TagList{v: out}
}

// PlacedLogin is a login with a way to sign in at a place. Only: it has no way elsewhere.
type PlacedLogin struct {
	ItemID string
	Title  string
	Kinds  *StringList
	Only   bool
}

// Place is a place of ways to sign in, such as a security key, with its logins.
type Place struct {
	Name string
	v    []PlacedLogin
}

// Len returns the number of logins.
func (p *Place) Len() int { return len(p.v) }

// Get returns login i, nil if i is out of range.
func (p *Place) Get(i int) *PlacedLogin { return get(p.v, i) }

// PlaceList is a list of places.
type PlaceList struct{ v []Place }

// Len returns the number of places.
func (l *PlaceList) Len() int { return len(l.v) }

// Get returns place i, nil if i is out of range.
func (l *PlaceList) Get(i int) *Place { return get(l.v, i) }

// SignInPlaces lists where the ways to sign in are, with the logins that depend on each place.
func (x *App) SignInPlaces() (*PlaceList, error) {
	ps, err := x.b.GetSignInPlaces()
	if err != nil {
		return nil, err
	}
	out := make([]Place, 0, len(ps))
	for _, p := range ps {
		place := Place{Name: p.Name}
		for _, l := range p.Items {
			place.v = append(place.v, PlacedLogin{ItemID: l.ItemID, Title: l.Title, Kinds: stringList(l.Kinds), Only: l.Only})
		}
		out = append(out, place)
	}
	return &PlaceList{v: out}, nil
}
