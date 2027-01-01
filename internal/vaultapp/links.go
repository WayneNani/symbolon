package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Request links and share links of the desktop app (spec/18, spec/08; OI-170, OI-75), as the CLI does them
// (cmd/symbolon requestlink_cmds.go, sharelink_cmds.go). The link of a new request or share contains its key: it
// never enters the webview but goes to the clipboard (cleared like a copied value) and is not stored. Submissions
// are not authenticated (RL-3): their values are display data only, with control and bidirectional formatting
// characters made visible; concealed values leave Go only through RevealSubmissionValue, one at a time.

// Limits of the link dialogs (the formats bound the rest: 18 §3, 08 §3).
const (
	maxLinkHours = 30 * 24
	untitled     = "Text"
)

// LinkMail is the email confirmation of a link (18 §10) as the server reports it, never the address (MC-9): whether
// the link has it, codes sent and wrong codes tried.
type LinkMail struct {
	Email        bool `json:"email"`
	CodesSent    int  `json:"codesSent"`
	CodeFailures int  `json:"codeFailures"`
}

// RequestLinkView is a request link of the account as the server reports it, with the purpose and target vault
// from the requester's state (null when the state does not open).
type RequestLinkView struct {
	ID             string  `json:"id"`
	State          string  `json:"state"`
	Purpose        *string `json:"purpose"`
	VaultID        *string `json:"vaultId"`
	VaultName      *string `json:"vaultName"`
	CreatedAt      string  `json:"createdAt"`
	ExpiresAt      string  `json:"expiresAt"`
	MaxSubmissions int     `json:"maxSubmissions"`
	Submissions    int     `json:"submissions"`
	Pending        int     `json:"pending"`
	Failed         int     `json:"failed"`
	LinkMail
}

// SubmissionField is one field of a submission; value is null for a concealed field.
type SubmissionField struct {
	Name      string  `json:"name"`
	Concealed bool    `json:"concealed"`
	Value     *string `json:"value"`
}

// SubmissionView is a pending submission (unconfirmed, RL-3). duplicateOf names an earlier submission with the same
// encapsulated key (a replay by the server, 18 §6); a damaged one does not open and has no fields.
type SubmissionView struct {
	Seq         int               `json:"seq"`
	ReceivedAt  string            `json:"receivedAt"`
	DuplicateOf *int              `json:"duplicateOf"`
	Damaged     bool              `json:"damaged"`
	Fields      []SubmissionField `json:"fields"`
}

// RequestInboxView is a request with pending submissions.
type RequestInboxView struct {
	RequestID   string           `json:"requestId"`
	Purpose     string           `json:"purpose"`
	VaultID     string           `json:"vaultId"`
	VaultName   *string          `json:"vaultName"`
	Writable    bool             `json:"writable"`
	Submissions []SubmissionView `json:"submissions"`
}

// RequestFieldDraft is a field the submitter fills in.
type RequestFieldDraft struct {
	Name      string `json:"name"`
	Concealed bool   `json:"concealed"`
}

// RequestLinkDraft is a new request (18 §3): purpose, fields, target vault, lifetime, submissions, password, and the
// address that the submitter confirms with a mailed code (18 §10).
type RequestLinkDraft struct {
	Purpose        string              `json:"purpose"`
	Fields         []RequestFieldDraft `json:"fields"`
	VaultID        string              `json:"vaultId"`
	ExpiresHours   int                 `json:"expiresHours"`
	MaxSubmissions int                 `json:"maxSubmissions"`
	Password       *string             `json:"password"`
	Email          *string             `json:"email"`
}

// CreatedLink is a new link: its id and expiry; the link itself went to the clipboard.
type CreatedLink struct {
	ID                 string `json:"id"`
	ExpiresAt          string `json:"expiresAt"`
	ClearsAfterSeconds int    `json:"clearsAfterSeconds"`
}

// ShareLinkView is a share link of the account as the server reports it.
type ShareLinkView struct {
	ID         string  `json:"id"`
	State      string  `json:"state"`
	CreatedAt  string  `json:"createdAt"`
	ExpiresAt  string  `json:"expiresAt"`
	MaxViews   int     `json:"maxViews"`
	Views      int     `json:"views"`
	LastViewAt *string `json:"lastViewAt"`
	Failed     int     `json:"failed"`
	LinkMail
}

// ShareLinkDraft selects what a share link of an item carries (08 §4): fields by id (of the revision the UI
// showed), the URLs and the notes; never the TOTP secret or a passkey. A private SSH key needs allowPrivateKey. Email is
// the address that the recipient confirms with a mailed code (18 §10).
type ShareLinkDraft struct {
	FieldIDs        []string `json:"fieldIds"`
	URLs            bool     `json:"urls"`
	Notes           bool     `json:"notes"`
	Title           *string  `json:"title"`
	ExpiresHours    int      `json:"expiresHours"`
	MaxViews        int      `json:"maxViews"`
	Password        *string  `json:"password"`
	Email           *string  `json:"email"`
	AllowPrivateKey bool     `json:"allowPrivateKey"`
}

// lifetime checks a lifetime in hours and returns it in seconds.
func lifetime(hours int) (uint64, error) {
	if hours < 1 {
		return 0, CodeInvalid
	}
	if hours > maxLinkHours {
		return 0, CodeInvalid
	}
	return uint64(hours) * 3600, nil
}

// password returns the link password of a draft ("" for none).
func password(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// linkEmail returns the address of a draft in the form that is sealed (18 MC-3), "" for none.
func linkEmail(p *string) (string, error) {
	if p == nil {
		return "", nil
	}
	a, err := mailconfirm.NormalizeAddress(strings.TrimSpace(*p))
	if err != nil {
		return "", CodeMailAddress
	}
	return a, nil
}

// mailRefused names the refusal of a link with an address: the server mails no codes (18 MC-16).
func mailRefused(err error, address string) error {
	if address == "" {
		return err
	}
	if errors.Is(err, sync.ErrSequence) {
		return CodeNoMail
	}
	return err
}

// openedRequest is a request whose state this device opened.
type openedRequest struct {
	id   logs.ID
	in   *requestlink.Inbox
	subs []client.RequestSubmission
}

// openRequest reads a request's state and pending submissions and opens the state with the account key (18 §5).
func (s *session) openRequest(ctx context.Context, id logs.ID) (*openedRequest, error) {
	state, subs, err := s.conn.RequestInbox(ctx, id)
	if err != nil {
		return nil, err
	}
	in, err := requestlink.OpenState(state, id, s.d.Log().Account(), s.d.AKOf)
	if err != nil {
		return nil, err
	}
	return &openedRequest{id: id, in: in, subs: subs}, nil
}

// vaultName returns the name of a vault this device reads, or null.
func (s *session) vaultName(id logs.ID) *string {
	v, ok := s.vault(id)
	if !ok {
		return nil
	}
	return ptr(v.name)
}

// requestLinks lists the account's request links, newest first.
func (s *session) requestLinks(ctx context.Context) ([]RequestLinkView, error) {
	links, err := s.conn.ListRequestLinks(ctx)
	if err != nil {
		return nil, err
	}
	out := []RequestLinkView{}
	for _, l := range links {
		v := RequestLinkView{ID: l.ID.String(), State: l.State, CreatedAt: iso(l.Created), ExpiresAt: iso(l.Expires),
			MaxSubmissions: int(l.MaxSubmissions), Submissions: int(l.Submissions), Pending: int(l.Pending),
			Failed: int(l.Failed), LinkMail: LinkMail{l.Email, int(l.CodesSent), int(l.CodeFailures)}}
		if r, err := s.openRequest(ctx, l.ID); err == nil {
			vault := logs.ID(r.in.Vault())
			v.Purpose, v.VaultID, v.VaultName = ptr(text.Display(r.in.Form().Purpose)), ptr(vault.String()), s.vaultName(vault)
		}
		out = append(out, v)
	}
	slices.SortStableFunc(out, func(a, b RequestLinkView) int { return strings.Compare(b.CreatedAt, a.CreatedAt) })
	return out, nil
}

// inbox lists the requests with pending submissions (a request whose state does not open is left out; the list of
// request links shows it without a purpose).
func (s *session) inbox(ctx context.Context) ([]RequestInboxView, error) {
	links, err := s.conn.ListRequestLinks(ctx)
	if err != nil {
		return nil, err
	}
	out := []RequestInboxView{}
	for _, l := range links {
		if l.Pending == 0 {
			continue
		}
		r, err := s.openRequest(ctx, l.ID)
		if err != nil {
			continue
		}
		if len(r.subs) == 0 {
			continue
		}
		vault := logs.ID(r.in.Vault())
		v := RequestInboxView{RequestID: l.ID.String(), Purpose: text.Display(r.in.Form().Purpose),
			VaultID: vault.String(), VaultName: s.vaultName(vault), Writable: s.writableVault(vault),
			Submissions: []SubmissionView{}}
		for _, sub := range r.subs {
			v.Submissions = append(v.Submissions, submissionView(r, sub))
			s.show(answerID{r.id, sub.Seq}, sub)
		}
		out = append(out, v)
	}
	return out, nil
}

// show records a submission that the inbox shows; one that was imported keeps its item.
func (s *session) show(id answerID, sub client.RequestSubmission) {
	if a := s.answers[id]; a != nil && bytes.Equal(a.enc, sub.Enc) && bytes.Equal(a.ct, sub.Ct) {
		return
	}
	s.answers[id] = &answer{enc: sub.Enc, ct: sub.Ct}
}

// writableVault reports whether this device reads a vault and may write it.
func (s *session) writableVault(id logs.ID) bool {
	v, ok := s.vault(id)
	if !ok {
		return false
	}
	return v.writable
}

// submissionView describes one submission without concealed values.
func submissionView(r *openedRequest, sub client.RequestSubmission) SubmissionView {
	v := SubmissionView{Seq: int(sub.Seq), ReceivedAt: iso(sub.Received), Fields: []SubmissionField{}}
	for _, t := range r.subs {
		if t.Seq == sub.Seq {
			break
		}
		if bytes.Equal(t.Enc, sub.Enc) {
			v.DuplicateOf = ptr(int(t.Seq))
			break
		}
	}
	values, err := r.in.Open(sub.Enc, sub.Ct)
	if err != nil {
		v.Damaged = true
		return v
	}
	for i, f := range r.in.Form().Fields {
		sf := SubmissionField{Name: text.Display(f.Name), Concealed: f.Concealed}
		if !f.Concealed {
			sf.Value = ptr(text.Display(values[i]))
		}
		v.Fields = append(v.Fields, sf)
	}
	return v
}

// answerID names a submission: its request and its number there, which the server gives.
type answerID struct {
	request logs.ID
	seq     uint32
}

// answer is a submission as the inbox showed it, and the item that it was imported as.
type answer struct {
	enc, ct []byte
	item    string
}

// submission opens a request and returns it with the values of one pending submission. CodeChanged: the inbox did not show
// it, or the server delivers another one under its number by now.
func (s *session) submission(ctx context.Context, requestID string, seq int) (*openedRequest, client.RequestSubmission,
	[]string, error) {
	id, ok := parseID(requestID)
	if !ok {
		return nil, client.RequestSubmission{}, nil, CodeNotFound
	}
	r, err := s.openRequest(ctx, id)
	if err != nil {
		return nil, client.RequestSubmission{}, nil, err
	}
	for _, sub := range r.subs {
		if int(sub.Seq) != seq {
			continue
		}
		values, err := r.in.Open(sub.Enc, sub.Ct)
		if err != nil {
			return nil, client.RequestSubmission{}, nil, CodeIntegrity // damaged: it can only be discarded
		}
		shown := s.answers[answerID{r.id, sub.Seq}]
		if shown == nil || !bytes.Equal(shown.enc, sub.Enc) || !bytes.Equal(shown.ct, sub.Ct) {
			return nil, client.RequestSubmission{}, nil, CodeChanged
		}
		return r, sub, values, nil
	}
	return nil, client.RequestSubmission{}, nil, CodeNotFound
}

// revealSubmission returns one value of a submission, on an explicit user action.
func (s *session) revealSubmission(ctx context.Context, requestID string, seq, index int) (string, error) {
	r, _, values, err := s.submission(ctx, requestID, seq)
	if err != nil {
		return "", err
	}
	if index < 0 {
		return "", CodeNotFound
	}
	if index >= len(r.in.Form().Fields) {
		return "", CodeNotFound
	}
	return text.Display(values[index]), nil
}

// acceptSubmission imports a submission as a new login in the request's target vault (titled after the purpose
// unless a title is given), then deletes it at the server, also if this device has not read the item back yet: a second
// import would double it. After a deletion that failed, the next attempt only deletes. It returns the new item's id.
func (s *session) acceptSubmission(ctx context.Context, requestID string, seq int, title *string) (string, error) {
	r, sub, values, err := s.submission(ctx, requestID, seq)
	if err != nil {
		return "", err
	}
	shown := s.answers[answerID{r.id, sub.Seq}]
	if shown.item != "" {
		return shown.item, s.conn.DeleteRequestSubmission(ctx, r.id, sub.Seq)
	}
	id, err := s.add(ctx, logs.ID(r.in.Vault()), devicelayer.SubmissionItem(r.id, r.in.Form(), sub.Received, values,
		strings.TrimSpace(password(title))))
	if stored(err) != nil {
		return "", err
	}
	shown.item = id
	return id, errors.Join(err, s.conn.DeleteRequestSubmission(ctx, r.id, sub.Seq))
}

// discardSubmission deletes a submission without importing it.
func (s *session) discardSubmission(ctx context.Context, requestID string, seq int) error {
	id, ok := parseID(requestID)
	if !ok {
		return CodeNotFound
	}
	if seq < 1 {
		return CodeNotFound
	}
	if seq > requestlink.MaxSubmissions {
		return CodeNotFound
	}
	return s.conn.DeleteRequestSubmission(ctx, id, uint32(seq))
}

// createRequestLink creates a request into a writable vault and returns its link (18 §3-§5).
func (s *session) createRequestLink(ctx context.Context, d RequestLinkDraft) (string, CreatedLink, error) {
	if err := s.writable(); err != nil {
		return "", CreatedLink{}, err
	}
	vault, ok := parseID(d.VaultID)
	if !ok {
		return "", CreatedLink{}, CodeNotFound
	}
	if !s.writableVault(vault) {
		return "", CreatedLink{}, CodeInvalid
	}
	life, err := lifetime(d.ExpiresHours)
	if err != nil {
		return "", CreatedLink{}, err
	}
	if d.MaxSubmissions < 1 {
		return "", CreatedLink{}, CodeInvalid
	}
	address, err := linkEmail(d.Email)
	if err != nil {
		return "", CreatedLink{}, err
	}
	fields := make([]requestlink.Field, 0, len(d.Fields))
	for _, f := range d.Fields {
		fields = append(fields, requestlink.Field{Name: norm.NFC.String(strings.TrimSpace(f.Name)), Concealed: f.Concealed})
	}
	now := s.app.now()
	r, err := requestlink.Create(requestlink.Options{Purpose: norm.NFC.String(strings.TrimSpace(d.Purpose)),
		Fields: fields, Password: password(d.Password), Created: now, Expires: now + life,
		MaxSubmissions: uint64(d.MaxSubmissions), Vault: vault, Email: address},
		requestlink.Owner{Account: s.d.Log().Account(), AK: s.d.AK(), Epoch: s.d.AKEpoch()})
	if err != nil {
		return "", CreatedLink{}, err
	}
	if err := s.conn.CreateRequestLink(ctx, r.Link.ID, r.Terms, r.Blob, r.Verifier[:], r.State, r.Mail); err != nil {
		return "", CreatedLink{}, mailRefused(err, address)
	}
	return r.Link.URL(s.origin()), CreatedLink{ID: logs.ID(r.Link.ID).String(), ExpiresAt: iso(unix(now + life))}, nil
}

// origin is the server origin of links.
func (s *session) origin() string { return strings.TrimSuffix(s.rec.Server, "/") }

func unix(t uint64) time.Time { return time.Unix(int64(t), 0) } //nolint:gosec // G115: times this client computed

// shareLinks lists the account's share links, newest first.
func (s *session) shareLinks(ctx context.Context) ([]ShareLinkView, error) {
	links, err := s.conn.ListShareLinks(ctx)
	if err != nil {
		return nil, err
	}
	out := []ShareLinkView{}
	for _, l := range links {
		v := ShareLinkView{ID: l.ID.String(), State: l.State, CreatedAt: iso(l.Created), ExpiresAt: iso(l.Expires),
			MaxViews: int(l.MaxViews), Views: len(l.Views), Failed: int(l.Failed),
			LinkMail: LinkMail{l.Email, int(l.CodesSent), int(l.CodeFailures)}}
		if n := len(l.Views); n > 0 {
			v.LastViewAt = ptr(iso(l.Views[n-1]))
		}
		out = append(out, v)
	}
	slices.SortStableFunc(out, func(a, b ShareLinkView) int { return strings.Compare(b.CreatedAt, a.CreatedAt) })
	return out, nil
}

// createShareLink shares a copy of chosen parts of a live item (08 §2-§5) within the org policy of its vault (13
// PO-6) and returns the link.
func (s *session) createShareLink(ctx context.Context, itemID string, d ShareLinkDraft) (string, CreatedLink, error) {
	if err := s.writable(); err != nil {
		return "", CreatedLink{}, err
	}
	e, err := s.releasableItem(itemID)
	if err != nil {
		return "", CreatedLink{}, err
	}
	life, err := lifetime(d.ExpiresHours)
	if err != nil {
		return "", CreatedLink{}, err
	}
	if d.MaxViews < 1 {
		return "", CreatedLink{}, CodeInvalid
	}
	views := uint64(d.MaxViews)
	address, err := linkEmail(d.Email)
	if err != nil {
		return "", CreatedLink{}, err
	}
	pw := password(d.Password)
	pol, err := s.eng.HeldPolicy(e.vault)
	if err != nil {
		return "", CreatedLink{}, err
	}
	if pol != nil {
		if err := pol.CheckShareLink(pw != "", life, views); err != nil {
			return "", CreatedLink{}, err
		}
	}
	c, err := shareContent(e, d)
	if err != nil {
		return "", CreatedLink{}, err
	}
	now := s.app.now()
	sh, err := sharelink.Create(c, sharelink.Options{Password: pw, Created: now, Expires: now + life, MaxViews: views,
		Email: address})
	if err != nil {
		return "", CreatedLink{}, err
	}
	if err := s.conn.CreateShareLink(ctx, sh.Link.ID, sh.Meta, sh.Blob, sh.Verifier[:], sh.Mail); err != nil {
		return "", CreatedLink{}, mailRefused(err, address)
	}
	return sh.Link.URL(s.origin()), CreatedLink{ID: logs.ID(sh.Link.ID).String(), ExpiresAt: iso(unix(now + life))}, nil
}

// shareContent copies the chosen parts of an item: URLs, fields by the ids of the revision the UI showed (secret
// kinds concealed) and the notes (concealed). A private SSH key is shared only with AllowPrivateKey.
func shareContent(e *entry, d ShareLinkDraft) (sharelink.Content, error) {
	p := e.plain
	var fields []sharelink.Field
	if d.URLs {
		for _, u := range p.URLs {
			fields = append(fields, sharelink.Field{Name: "URL", Value: u})
		}
	}
	for _, id := range d.FieldIDs {
		i, err := parseFieldID(id, e.rev.Header.Rev, len(p.Fields))
		if err != nil {
			return sharelink.Content{}, err
		}
		f := p.Fields[i]
		if f.Kind == items.KindSSHPrivateKey {
			if !d.AllowPrivateKey {
				return sharelink.Content{}, CodeInvalid
			}
		}
		name := f.Label
		if name == "" {
			name = f.Kind
		}
		fields = append(fields, sharelink.Field{Name: name, Value: f.Value, Concealed: items.SecretKind(f.Kind)})
	}
	if d.Notes {
		if p.Notes != "" {
			fields = append(fields, sharelink.Field{Name: "Notes", Value: p.Notes, Concealed: true})
		}
	}
	if len(fields) == 0 {
		return sharelink.Content{}, CodeInvalid
	}
	title := p.Title
	if d.Title != nil {
		title = strings.TrimSpace(*d.Title)
	}
	if title == "" {
		title = untitled
	}
	return sharelink.Content{Title: norm.NFC.String(title), Fields: fields}, nil
}

// linkID parses the id of a link.
func linkID(s string) (logs.ID, error) {
	id, ok := parseID(s)
	if !ok {
		return logs.ID{}, CodeNotFound
	}
	return id, nil
}

// copyLink writes a new link to the clipboard; the result names the link and when the clipboard is cleared.
func (b *Bindings) copyLink(url string, c CreatedLink) (CreatedLink, error) {
	r, err := b.copy(url)
	if err != nil {
		return CreatedLink{}, err
	}
	c.ClearsAfterSeconds = r.ClearsAfterSeconds
	return c, nil
}

// ListRequestLinks lists the account's request links.
func (b *Bindings) ListRequestLinks() ([]RequestLinkView, error) {
	return on(b, func(ctx context.Context, s *session) ([]RequestLinkView, error) { return s.requestLinks(ctx) })
}

// GetRequestInbox lists the pending submissions, without concealed values.
func (b *Bindings) GetRequestInbox() ([]RequestInboxView, error) {
	return on(b, func(ctx context.Context, s *session) ([]RequestInboxView, error) { return s.inbox(ctx) })
}

// RevealSubmissionValue returns one value of a submission, on an explicit user action (rate limited).
func (b *Bindings) RevealSubmissionValue(requestID string, seq, index int) (string, error) {
	return on(b, func(ctx context.Context, s *session) (string, error) {
		if err := b.app.allowSecret(); err != nil {
			return "", err
		}
		return s.revealSubmission(ctx, requestID, seq, index)
	})
}

// AcceptSubmission imports a submission into the request's target vault and returns the new item's id.
func (b *Bindings) AcceptSubmission(requestID string, seq int, title *string) (string, error) {
	return on(b, func(ctx context.Context, s *session) (string, error) {
		return s.acceptSubmission(ctx, requestID, seq, title)
	})
}

// DiscardSubmission deletes a submission without importing it.
func (b *Bindings) DiscardSubmission(requestID string, seq int) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.discardSubmission(ctx, requestID, seq)
	})
	return err
}

// CreateRequestLink creates a request link and copies it to the clipboard (rate limited).
func (b *Bindings) CreateRequestLink(draft RequestLinkDraft) (CreatedLink, error) {
	return on(b, func(ctx context.Context, s *session) (CreatedLink, error) {
		if err := b.app.allowSecret(); err != nil {
			return CreatedLink{}, err
		}
		url, c, err := s.createRequestLink(ctx, draft)
		if err != nil {
			return CreatedLink{}, err
		}
		return b.copyLink(url, c)
	})
}

// RevokeRequestLink ends a request link at the server; pending submissions stay in the inbox.
func (b *Bindings) RevokeRequestLink(id string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		lid, err := linkID(id)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, s.conn.RevokeRequestLink(ctx, lid)
	})
	return err
}

// ListShareLinks lists the account's share links.
func (b *Bindings) ListShareLinks() ([]ShareLinkView, error) {
	return on(b, func(ctx context.Context, s *session) ([]ShareLinkView, error) { return s.shareLinks(ctx) })
}

// CreateShareLink shares parts of an item through a link and copies the link to the clipboard (rate limited).
func (b *Bindings) CreateShareLink(itemID string, draft ShareLinkDraft) (CreatedLink, error) {
	return on(b, func(ctx context.Context, s *session) (CreatedLink, error) {
		if err := b.app.allowSecret(); err != nil {
			return CreatedLink{}, err
		}
		url, c, err := s.createShareLink(ctx, itemID, draft)
		if err != nil {
			return CreatedLink{}, err
		}
		return b.copyLink(url, c)
	})
}

// RevokeShareLink ends a share link at the server.
func (b *Bindings) RevokeShareLink(id string) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		lid, err := linkID(id)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, s.conn.RevokeShareLink(ctx, lid)
	})
	return err
}
