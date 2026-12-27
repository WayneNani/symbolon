package vaultapp

import (
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Identifiers of the binding surface are opaque strings for the UI: an item is "<vault id>:<item id>" (item ids are
// only unique within a vault), a field "<rev>.<index>" of the revision the UI saw, so that a value is never taken
// from a newer revision than the one shown.

func itemID(k key) string { return k.vault.String() + ":" + k.item.String() }

func parseID(s string) (logs.ID, bool) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return logs.ID{}, false
	}
	if len(b) != logs.IDSize {
		return logs.ID{}, false
	}
	return logs.ID(b), true
}

func parseItemID(s string) (key, error) {
	v, i, found := strings.Cut(s, ":")
	if !found {
		return key{}, CodeNotFound
	}
	vault, ok := parseID(v)
	if !ok {
		return key{}, CodeNotFound
	}
	item, ok := parseID(i)
	if !ok {
		return key{}, CodeNotFound
	}
	return key{vault: vault, item: item}, nil
}

func fieldID(rev uint64, index int) string {
	return strconv.FormatUint(rev, 10) + "." + strconv.Itoa(index)
}

// parseFieldID returns the field index of id if it names a field of revision rev.
func parseFieldID(id string, rev uint64, n int) (int, error) {
	r, i, found := strings.Cut(id, ".")
	if !found {
		return 0, CodeNotFound
	}
	if r != strconv.FormatUint(rev, 10) {
		return 0, CodeNotFound
	}
	idx, err := strconv.Atoi(i)
	if err != nil {
		return 0, CodeNotFound
	}
	if idx < 0 {
		return 0, CodeNotFound
	}
	if idx >= n {
		return 0, CodeNotFound
	}
	return idx, nil
}

// item returns a live item of the index; trashed items are not found (TR-1: only listTrash shows them).
func (s *session) item(id string) (*entry, error) {
	e, err := s.anyItem(id)
	if err != nil {
		return nil, err
	}
	if e.plain.InTrash() {
		return nil, CodeNotFound
	}
	return e, nil
}

// anyItem returns a supported item of the index, live or trashed.
func (s *session) anyItem(id string) (*entry, error) {
	k, err := parseItemID(id)
	if err != nil {
		return nil, err
	}
	e, ok := s.entries[k]
	if !ok {
		return nil, CodeNotFound
	}
	if !e.plain.Supported() {
		return nil, CodeNotFound // unsupported items are listed but have no values to read (IT-9)
	}
	return e, nil
}

// inTrash reports whether an entry is in the trash.
func inTrash(e *entry) bool { return e.plain.InTrash() }

// isAgent reports whether e is an agent record: the list of agents shows it (GetAgents), the list of items does not.
func isAgent(e *entry) bool { return e.plain.Type == items.TypeAgent }

func (s *session) touchRecent(k key) {
	s.recent = slices.DeleteFunc(s.recent, func(r key) bool { return r == k })
	s.recent = append([]key{k}, s.recent...)
	if len(s.recent) > 20 {
		s.recent = s.recent[:20]
	}
}

// overview counts vaults, favourites, live items, trash and problems.
func (s *session) overview() Overview {
	o := Overview{Vaults: []VaultSummary{}, Waiting: s.waiting, MoreWaiting: s.moreWaiting, Tags: s.tags(), Places: s.placeNames()}
	counts := map[logs.ID]int{}
	for _, e := range s.entries {
		if inTrash(e) {
			o.TrashCount++
			continue
		}
		if isAgent(e) {
			continue
		}
		counts[e.vault]++
		o.AllCount++
		if s.favorites[e.key] {
			o.FavoriteCount++
		}
	}
	for i, v := range s.vaults {
		o.Vaults = append(o.Vaults, VaultSummary{ID: v.id.String(), Name: v.name, Section: v.section,
			Color: accentColors[i%len(accentColors)], ItemCount: counts[v.id], Writable: v.writable})
	}
	o.SecurityAttention = s.healthReport().Count(func(f *health.Finding) bool { return f.Problem() })
	alerts := s.alertList()
	o.Alerts = len(alerts)
	if len(alerts) > 0 {
		o.Alarm = alerts[0].Severity == severityAlarm // alarms come first
	}
	return o
}

var accentColors = []string{"blue", "orange", "purple", "green", "yellow", "teal", "red", "gray"}

// list returns the live items of a query.
func (s *session) list(q ListQuery) ([]ItemSummary, error) {
	in, err := s.scope(q.Scope)
	if err != nil {
		return nil, err
	}
	text := strings.ToLower(strings.TrimSpace(q.Text))
	out := []ItemSummary{}
	for _, e := range in {
		if inTrash(e) || isAgent(e) {
			continue
		}
		if !filterMatches(e.plain, q.Filter) {
			continue
		}
		sum := s.summary(e)
		if !textMatches(e.plain, sum.Subtitle, text) {
			continue
		}
		out = append(out, sum)
	}
	return out, nil
}

// scope returns the entries of a list scope in display order.
func (s *session) scope(sc ListScope) ([]*entry, error) {
	switch sc.Kind {
	case "all":
		return s.sorted(), nil
	case "favorites":
		return slices.DeleteFunc(s.sorted(), func(e *entry) bool { return !s.favorites[e.key] }), nil
	case "recent":
		var out []*entry
		for _, k := range s.recent {
			if e, ok := s.entries[k]; ok {
				out = append(out, e)
			}
		}
		return out, nil
	case "vault":
		id, ok := parseID(sc.VaultID)
		if !ok {
			return nil, CodeNotFound
		}
		if _, ok := s.vault(id); !ok {
			return nil, CodeNotFound
		}
		return slices.DeleteFunc(s.sorted(), func(e *entry) bool { return e.vault != id }), nil
	case "tag":
		return slices.DeleteFunc(s.sorted(), func(e *entry) bool { return !slices.Contains(e.plain.Tags, sc.Tag) }), nil
	}
	return nil, CodeInvalid
}

// filterMatches applies a filter chip; an unsupported item only matches "all".
func filterMatches(p *items.Plain, filter string) bool {
	switch filter {
	case "all", "":
		return true
	case "passkey":
		return p.Passkey != nil
	}
	return p.Type == filter
}

// textMatches searches title, subtitle, URLs, tags and the places of the ways to sign in (the server never sees queries).
func textMatches(p *items.Plain, subtitle, text string) bool {
	if text == "" {
		return true
	}
	hay := append([]string{p.Title, subtitle}, p.URLs...)
	hay = append(hay, p.Tags...)
	for _, w := range p.SignIn {
		hay = append(hay, w.Where)
	}
	return slices.ContainsFunc(hay, func(h string) bool { return strings.Contains(strings.ToLower(h), text) })
}

// typeOf returns the type for the UI: nil for an unsupported plaintext (IT-9).
func typeOf(p *items.Plain) *string {
	if !p.Supported() {
		return nil
	}
	return ptr(p.Type)
}

func (s *session) summary(e *entry) ItemSummary {
	sum := ItemSummary{ID: itemID(e.key), VaultID: e.vault.String(), Type: typeOf(e.plain), Title: title(e),
		Badges: []string{}, Favorite: s.favorites[e.key]}
	if !e.plain.Supported() {
		return sum
	}
	sum.Subtitle = subtitle(e.plain)
	sum.Badges = s.badges(e)
	for i, f := range e.plain.Fields {
		if f.Kind == items.KindPassword {
			sum.CopyFieldID = ptr(fieldID(e.rev.Header.Rev, i))
			break
		}
	}
	return sum
}

// subtitle is the user name, else the host of the first URL.
func subtitle(p *items.Plain) string {
	for _, f := range p.Fields {
		if f.Kind == items.KindUsername {
			return f.Value
		}
	}
	for _, raw := range p.URLs {
		if u, err := url.Parse(raw); err == nil {
			return u.Host
		}
	}
	return ""
}

func (s *session) badges(e *entry) []string {
	b := []string{}
	if e.plain.Passkey != nil {
		b = append(b, "passkey")
	}
	if e.plain.TOTP != nil {
		b = append(b, "2fa")
	}
	if s.vaultOf(e).members > 1 {
		b = append(b, "shared")
	}
	s.healthReport()
	f, ok := s.findings[e.key]
	if !ok {
		return b
	}
	if f.Exposed > 0 {
		b = append(b, "exposed")
	}
	if f.Reused > 0 {
		b = append(b, "reused")
	}
	if f.Weak {
		b = append(b, "weak")
	}
	if f.Old {
		b = append(b, "old")
	}
	return b
}

// detail returns an item without concealed values.
func (s *session) detail(e *entry) ItemDetail {
	p := e.plain
	rev := e.rev.Header.Rev
	d := ItemDetail{ID: itemID(e.key), VaultID: e.vault.String(), Type: typeOf(p), Title: p.Title,
		URLs: append([]string{}, p.URLs...), Fields: []FieldView{}, Tags: append([]string{}, p.Tags...),
		SignIn: waysView(p), Attachments: []AttachmentView{}, Favorite: s.favorites[e.key], Sharing: SharingState{Kind: "private"},
		Versions: rev + 1, LastModified: s.modification(e.rev)}
	for i, f := range p.Fields {
		fv := FieldView{ID: fieldID(rev, i), Kind: f.Kind, Concealed: items.SecretKind(f.Kind)}
		if f.Label != "" {
			fv.Label = ptr(f.Label)
		}
		if !fv.Concealed {
			fv.Value = ptr(f.Value)
		}
		d.Fields = append(d.Fields, fv)
	}
	if p.Notes != "" {
		d.Notes = ptr(p.Notes)
	}
	if p.TOTP != nil {
		d.TOTP = &TotpView{Issuer: optional(p.TOTP.Issuer), Account: optional(p.TOTP.Account)}
	}
	if p.Passkey != nil {
		d.Passkey = &PasskeyView{RPID: p.Passkey.RPID, UserName: optional(p.Passkey.UserName)}
	}
	for _, a := range p.Attachments {
		d.Attachments = append(d.Attachments, AttachmentView{ID: logs.ID(a.ID).String(), Name: a.Name,
			MediaType: a.MediaType, Size: a.Length})
	}
	if v := s.vaultOf(e); v.members > 1 {
		d.Sharing = SharingState{Kind: "vault", Members: ptr(v.members)}
	}
	return d
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// modification names the author of a revision: the account's handle for the own account, a short id for others
// (the contact names of the CLI are not read yet). Revisions are signed by the account identity and carry neither
// the device nor a time (04 §1), so both stay empty.
func (s *session) modification(r *items.Revision) Modification {
	acct := logs.ID(r.Header.Author.Account)
	if acct == s.d.Log().Account() {
		return Modification{By: s.rec.Handle}
	}
	return Modification{By: acct.String()[:8]}
}

// field returns a field of the revision the UI saw.
func (s *session) field(itemID, fid string) (items.Field, error) {
	e, err := s.item(itemID)
	if err != nil {
		return items.Field{}, err
	}
	i, err := parseFieldID(fid, e.rev.Header.Rev, len(e.plain.Fields))
	if err != nil {
		return items.Field{}, err
	}
	s.touchRecent(e.key)
	return e.plain.Fields[i], nil
}

// totp computes the current TOTP code of an item (RFC 6238; the seed never leaves Go).
func (s *session) totp(id string, now time.Time) (TotpCode, error) {
	e, err := s.item(id)
	if err != nil {
		return TotpCode{}, err
	}
	t := e.plain.TOTP
	if t == nil {
		return TotpCode{}, CodeNotFound
	}
	period, digits, alg := t.Period, t.Digits, t.Algorithm
	if period == 0 {
		period = 30
	}
	if digits == 0 {
		digits = 6
	}
	if alg == "" {
		alg = items.TOTPSHA1
	}
	unix := uint64(now.Unix()) //nolint:gosec // G115: the clock is after 1970
	code, err := crypto.TOTP(crypto.Secret(t.Secret), alg, digits, period, unix)
	invariant(err) // the item schema admits only valid configurations (04 §1)
	s.touchRecent(e.key)
	until := (unix/period + 1) * period * 1000
	return TotpCode{Code: code, Period: period, ValidUntil: int64(until)}, nil //nolint:gosec // G115: milliseconds of a 64-bit time fit
}

// openURL returns URL i of an item if it is an http or https URL (IT-8: only Plain.NetworkURLs, after a user
// action).
func (s *session) openURL(id string, i int) (string, error) {
	e, err := s.item(id)
	if err != nil {
		return "", err
	}
	urls := e.plain.NetworkURLs()
	if i < 0 {
		return "", CodeNotFound
	}
	if i >= len(urls) {
		return "", CodeNotFound
	}
	u, err := url.Parse(urls[i])
	if err != nil {
		return "", CodeInvalid
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return "", CodeInvalid
	}
	if u.Host == "" {
		return "", CodeInvalid
	}
	s.touchRecent(e.key)
	return u.String(), nil
}

// passwordAlphabet is the generator alphabet of the CLI (letters, digits, symbols without quotes and backslash).
const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&()*+,-./:;<=>?@[]^_{|}~"

// generatePassword returns a uniformly random password of n characters (crypto/rand).
func generatePassword(n int) string {
	var b strings.Builder
	limit := big.NewInt(int64(len(passwordAlphabet)))
	for range n {
		i, _ := rand.Int(rand.Reader, limit) // crypto/rand never fails (Go >= 1.24) and limit > 0
		b.WriteByte(passwordAlphabet[i.Int64()])
	}
	return b.String()
}
