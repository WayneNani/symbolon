package mailer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/server/internal/store"
)

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// fakeQueue serves fixed jobs and records the outcomes.
type fakeQueue struct {
	jobs      []store.MailJob
	claimErr  error
	resultErr error
	results   map[int64]string
	claims    int
}

func (q *fakeQueue) ClaimMail(_ context.Context, limit int) ([]store.MailJob, error) {
	q.claims++
	if q.claimErr != nil {
		return nil, q.claimErr
	}
	n := min(limit, len(q.jobs))
	out := q.jobs[:n]
	q.jobs = q.jobs[n:]
	return out, nil
}

func (q *fakeQueue) MailResult(_ context.Context, job int64, outcome string) error {
	if q.resultErr != nil {
		return q.resultErr
	}
	if q.results == nil {
		q.results = map[int64]string{}
	}
	q.results[job] = outcome
	return nil
}

// fakeSender records messages or fails.
type fakeSender struct {
	err  error
	sent []sentMail
}

type sentMail struct {
	from, to string
	msg      []byte
}

func (s *fakeSender) Send(_ context.Context, from, to string, msg []byte) error {
	if s.err != nil {
		return s.err
	}
	s.sent = append(s.sent, sentMail{from, to, msg})
	return nil
}

func key(b byte) []byte { return bytes.Repeat([]byte{b}, mailconfirm.KeySize) }

// job seals address for a link and returns the queue row the API server would write.
func job(t *testing.T, n int64, kind int, address, code string) store.MailJob {
	t.Helper()
	id := [16]byte{byte(n), 7}
	e, err := mailconfirm.Seal(key(byte(n)), kinds[kind], id, address)
	if err != nil {
		t.Fatal(err)
	}
	return store.MailJob{ID: n, Kind: kind, Link: id, Sealed: e, MailKey: key(byte(n)), Code: code,
		Expires: t0.Add(10 * time.Minute)}
}

// testMailer binds a mailer to its queue for the tests.
type testMailer struct {
	*Mailer
	q Queue
}

func (m testMailer) Once(ctx context.Context) (map[string]int, error) { return m.Mailer.Once(ctx, m.q) }

func newTestMailer(t *testing.T, q Queue, s Sender, perHour int) (testMailer, *time.Time) {
	t.Helper()
	now := t0
	m, err := New(Config{Origin: "https://vault.example.org", From: "symbolon@example.org", PerHour: perHour,
		Now: func() time.Time { return now }}, s)
	if err != nil {
		t.Fatal(err)
	}
	return testMailer{m, q}, &now
}

func TestNewConfig(t *testing.T) {
	q, s := &fakeQueue{}, &fakeSender{}
	bad := []Config{
		{Origin: "http://vault.example.org", From: "a@b.cd"},
		{Origin: "https://vault.example.org", From: "not an address"},
		{Origin: "https://vault.example.org", From: "a@b.cd", PerHour: -1},
	}
	for _, c := range bad {
		if _, err := New(c, s); !errors.Is(err, ErrConfig) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	_ = q
	m, err := New(Config{Origin: "https://vault.example.org", From: "a@b.cd"}, s)
	if err != nil {
		t.Fatal(err)
	}
	if m.cfg.PerHour != DefaultPerHour || m.cfg.Now == nil || m.cfg.Random == nil || m.cfg.Log == nil {
		t.Fatalf("defaults %+v", m.cfg)
	}
}

func TestCheckOrigin(t *testing.T) {
	for _, c := range []struct {
		origin string
		ok     bool
	}{
		{"https://vault.example.org", true},
		{"https://vault.example.org:8443", true},
		{"https://web-01.example.org", true},
		{"http://vault.example.org", false},
		{"https://vault.example.org/", false},
		{"https://vault.example.org/path", false},
		{"https://user@vault.example.org", false},
		{"https://vault.example.org?x=1", false},
		{"https://", false},
		{"https://:8443", false},
		{"https://vault_example.org", false},
		{"https://[::1]", false},
		{"https://vault.example.org\r\nBcc: x", false},
		{"%zz", false},
	} {
		if err := CheckOrigin(c.origin); (err == nil) != c.ok {
			t.Errorf("CheckOrigin(%q) = %v", c.origin, err)
		}
	}
}

// TestOnce: every job gets exactly one outcome; only valid jobs produce a mail, which carries the code and nothing
// from users (MC-10, MC-11).
func TestOnce(t *testing.T) {
	share := job(t, 1, store.MailKindShare, "jo@example.net", "012345")
	request := job(t, 2, store.MailKindRequest, "Ann@Example.ORG", "999999")
	badKind := job(t, 3, store.MailKindShare, "x@example.net", "111111")
	badKind.Kind = 7
	wrongKey := job(t, 4, store.MailKindShare, "x@example.net", "111111")
	wrongKey.MailKey = key(99)
	wrongAD := job(t, 5, store.MailKindShare, "x@example.net", "111111")
	wrongAD.Kind = store.MailKindRequest
	badCode := job(t, 6, store.MailKindShare, "x@example.net", "12345\r")
	q := &fakeQueue{jobs: []store.MailJob{share, request, badKind, wrongKey, wrongAD, badCode}}
	s := &fakeSender{}
	m, _ := newTestMailer(t, q, s, 0)
	counts, err := m.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[int64]string{1: store.MailSent, 2: store.MailSent, 3: store.MailInvalid, 4: store.MailInvalid,
		5: store.MailInvalid, 6: store.MailInvalid}
	for id, o := range want {
		if q.results[id] != o {
			t.Errorf("job %d: %q, want %q", id, q.results[id], o)
		}
	}
	if counts[store.MailSent] != 2 || counts[store.MailInvalid] != 4 {
		t.Fatalf("counts %v", counts)
	}
	if len(s.sent) != 2 || s.sent[0].to != "jo@example.net" || s.sent[1].to != "Ann@Example.ORG" ||
		s.sent[0].from != "symbolon@example.org" {
		t.Fatalf("sent %+v", s.sent)
	}
	body := decodeBody(t, s.sent[0].msg)
	if !strings.Contains(body, "Dein Bestätigungscode: 012345") || !strings.Contains(body, "eines Freigabe-Links") ||
		!strings.Contains(body, "https://vault.example.org") || strings.Contains(body, "Anfrage") {
		t.Fatalf("share mail body %q", body)
	}
	if b := decodeBody(t, s.sent[1].msg); !strings.Contains(b, "a request link") || !strings.Contains(b, "999999") {
		t.Fatalf("request mail body %q", b)
	}
	// nothing more queued: an empty batch
	if counts, err := m.Once(context.Background()); err != nil || len(counts) != 0 {
		t.Fatalf("empty batch: %v %v", counts, err)
	}
}

func TestOnceErrors(t *testing.T) {
	q := &fakeQueue{claimErr: errors.New("db down")}
	m, _ := newTestMailer(t, q, &fakeSender{}, 0)
	if _, err := m.Once(context.Background()); err == nil {
		t.Fatal("claim error swallowed")
	}
	q = &fakeQueue{jobs: []store.MailJob{job(t, 1, store.MailKindShare, "jo@example.net", "012345"),
		job(t, 2, store.MailKindShare, "jo@example.net", "012345")}, resultErr: errors.New("db down")}
	s := &fakeSender{}
	m, _ = newTestMailer(t, q, s, 0)
	if _, err := m.Once(context.Background()); err == nil {
		t.Fatal("result error swallowed")
	}
	if len(s.sent) != 1 {
		t.Fatalf("the batch did not stop: %d sent", len(s.sent))
	}
	q = &fakeQueue{jobs: []store.MailJob{job(t, 1, store.MailKindShare, "jo@example.net", "012345")}}
	m, _ = newTestMailer(t, q, &fakeSender{err: errors.New("smtp down")}, 0)
	if _, err := m.Once(context.Background()); err != nil || q.results[1] != store.MailFailed {
		t.Fatalf("send failure: %v %v", err, q.results)
	}
}

// TestLimits: per address 3 per hour and 10 per day, case-insensitive; globally PerHour (MC-13).
func TestLimits(t *testing.T) {
	var jobs []store.MailJob
	for i := range 24 {
		addr := "jo@example.net"
		if i%2 == 1 {
			addr = "JO@EXAMPLE.NET"
		}
		jobs = append(jobs, job(t, int64(i+1), store.MailKindShare, addr, "012345"))
	}
	q := &fakeQueue{}
	s := &fakeSender{}
	m, now := newTestMailer(t, q, s, 1000)
	sent := 0
	for hour := range 6 {
		*now = t0.Add(time.Duration(hour) * time.Hour)
		for range 4 {
			q.jobs = append(q.jobs, jobs[0])
			jobs = jobs[1:]
		}
		counts, err := m.Once(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		sent += counts[store.MailSent]
		if counts[store.MailSent] > PerAddressHour {
			t.Fatalf("hour %d: %d mails to one address", hour, counts[store.MailSent])
		}
	}
	if sent != PerAddressDay {
		t.Fatalf("%d mails in a day, want %d", sent, PerAddressDay)
	}
	// a day later the address may receive again
	*now = t0.Add(30 * time.Hour)
	q.jobs = []store.MailJob{job(t, 99, store.MailKindShare, "jo@example.net", "012345")}
	if counts, _ := m.Once(context.Background()); counts[store.MailSent] != 1 {
		t.Fatalf("after a day: %v", counts)
	}

	// global limit
	q = &fakeQueue{}
	m, now = newTestMailer(t, q, &fakeSender{}, 2)
	for i := range 3 {
		q.jobs = append(q.jobs, job(t, int64(i+1), store.MailKindShare, string(rune('a'+i))+"@example.net", "012345"))
	}
	if counts, _ := m.Once(context.Background()); counts[store.MailSent] != 2 || counts[store.MailLimited] != 1 {
		t.Fatalf("global: %v", counts)
	}
	*now = t0.Add(61 * time.Minute)
	q.jobs = []store.MailJob{job(t, 9, store.MailKindShare, "z@example.net", "012345")}
	if counts, _ := m.Once(context.Background()); counts[store.MailSent] != 1 {
		t.Fatalf("global after an hour: %v", counts)
	}
}

func TestRun(t *testing.T) {
	q := &fakeQueue{claimErr: errors.New("db down")}
	var logged bytes.Buffer
	m, err := New(Config{Origin: "https://vault.example.org", From: "a@b.cd",
		Log: slog.New(slog.NewTextHandler(&logged, nil))}, &fakeSender{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tick := make(chan time.Time)
	done := make(chan struct{})
	go func() { m.Run(ctx, q, tick); close(done) }()
	tick <- t0
	tick <- t0
	cancel()
	<-done
	if q.claims != 2 || !strings.Contains(logged.String(), "mail queue failed") {
		t.Fatalf("claims %d, log %q", q.claims, logged.String())
	}
	if strings.Contains(logged.String(), "@") {
		t.Fatal("an address reached the log")
	}
}

// TestRender: fixed headers, RFC 2047 subject, quoted-printable body with CRLF, the From domain in the message id.
func TestRender(t *testing.T) {
	msg := Render(Message{Origin: "https://vault.example.org", From: "symbolon@example.org", To: "jo@example.net",
		Kind: mailconfirm.KindRequest, Code: "424242", Date: t0, ID: "abc"})
	head, body, ok := strings.Cut(string(msg), "\r\n\r\n")
	if !ok {
		t.Fatal("no header end")
	}
	head += "\r\n"
	for _, h := range []string{"From: Symbolon <symbolon@example.org>", "To: <jo@example.net>",
		"Date: Tue, 24 Nov 2026 12:00:00 +0000", "Message-ID: <abc@example.org>", "MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: quoted-printable",
		"Auto-Submitted: auto-generated"} {
		if !strings.Contains(head, h+"\r\n") {
			t.Errorf("header %q missing in %q", h, head)
		}
	}
	dec := new(mime.WordDecoder)
	for _, l := range strings.Split(strings.TrimSuffix(head, "\r\n"), "\r\n") {
		if s, ok := strings.CutPrefix(l, "Subject: "); ok {
			if got, err := dec.DecodeHeader(s); err != nil || got != subject {
				t.Errorf("subject %q, %v", got, err)
			}
		}
	}
	if strings.Count(head, "\r\n") != 9 || strings.Contains(strings.ReplaceAll(head, "\r\n", ""), "\n") {
		t.Fatalf("unexpected header lines %q", head)
	}
	plain, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), "Your confirmation code: 424242\r\n") ||
		!strings.Contains(string(plain), "eines Anfrage-Links von https://vault.example.org") {
		t.Fatalf("body %q", plain)
	}
}

func decodeBody(t *testing.T, msg []byte) string {
	t.Helper()
	_, body, _ := strings.Cut(string(msg), "\r\n\r\n")
	plain, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	return string(plain)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestRandomnessFailures(t *testing.T) {
	for name, fn := range map[string]func(){
		"message id": func() { messageID(failingReader{}) },
		"limit key":  func() { newLimits(failingReader{}, 1) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			fn()
		}()
	}
}
