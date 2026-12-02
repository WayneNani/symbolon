package client

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// The request proof encoding matches the "request proof" vector of spec/test-vectors/session-sig.json.
func TestProofMessageVector(t *testing.T) {
	raw, err := os.ReadFile("../../spec/test-vectors/session-sig.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name  string            `json:"name"`
			Input map[string]string `json:"input"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Vectors {
		if v.Name != "request proof" {
			continue
		}
		msg, _ := hex.DecodeString(v.Input["msg"])
		var p requestProof
		if err := cbor.Unmarshal(msg, &p); err != nil {
			t.Fatal(err)
		}
		if got := proofMessage(p.Procedure, p.Token, p.Time, p.Nonce, p.Body); !bytes.Equal(got, msg) {
			t.Fatalf("proof message\n got %x\nwant %x", got, msg)
		}
		return
	}
	t.Fatal("vector not found")
}

// A signed request carries a proof that verifies under the session key over the body as sent; requests without a
// body and bodies that cannot be read or exceed the limit are handled.
func TestSign(t *testing.T) {
	c := &Client{now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	s := &Session{c: c}
	key := crypto.GenerateSessionKey()
	token := bytes.Repeat([]byte{7}, tokenSize)
	tr := &signer{s: s, max: 1 << 20}
	r, _ := http.NewRequest(http.MethodPost, "https://vault.example.org/symbolon.v1.AuthService/SignOut", strings.NewReader("body"))
	out, err := tr.sign(r, token, key)
	if err != nil {
		t.Fatal(err)
	}
	if out.Header.Get(headerAuth) != authScheme+"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc" {
		t.Fatalf("authorization %q", out.Header.Get(headerAuth))
	}
	body, _ := io.ReadAll(out.Body)
	again, _ := out.GetBody()
	body2, _ := io.ReadAll(again)
	if string(body) != "body" || string(body2) != "body" || out.ContentLength != 4 {
		t.Fatal("body not restored")
	}
	verifyProof(t, key, out, token, body)

	empty, _ := http.NewRequest(http.MethodPost, "https://vault.example.org/p", nil)
	out, err = tr.sign(empty, token, key)
	if err != nil {
		t.Fatal(err)
	}
	verifyProof(t, key, out, token, nil)

	broken, _ := http.NewRequest(http.MethodPost, "https://vault.example.org/p", io.NopCloser(failReader{}))
	if _, err := tr.sign(broken, token, key); !errors.Is(err, errRead) {
		t.Fatalf("unreadable body: %v", err)
	}
	huge, _ := http.NewRequest(http.MethodPost, "https://vault.example.org/p", bytes.NewReader(make([]byte, maxRequest+1)))
	if _, err := tr.sign(huge, token, key); err == nil {
		t.Fatal("oversized body signed")
	}

	// RoundTrip refuses to send a request it cannot sign.
	s.token, s.key = token, key
	if _, err := tr.RoundTrip(broken); err == nil {
		t.Fatal("unsigned request sent")
	}
}

func verifyProof(t *testing.T, key *crypto.SessionKey, r *http.Request, token, body []byte) {
	t.Helper()
	raw, err := base64Decode(r.Header.Get(headerProof))
	if err != nil {
		t.Fatal(err)
	}
	var p proofWire
	if err := cbor.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.Time != 1_800_000_000 || len(p.Nonce) != nonceSize {
		t.Fatalf("proof time %d nonce %d", p.Time, len(p.Nonce))
	}
	th := crypto.Hash(crypto.Label("session-token"), token)
	bh := crypto.Hash(crypto.Label("request-body"), body)
	if err := crypto.VerifySession(key.Public(), labelRequest, proofMessage(r.URL.Path, th[:], p.Time, p.Nonce, bh[:]), p.Sig); err != nil {
		t.Fatal(err)
	}
}

var errRead = errors.New("read failed")

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errRead }

func TestLimited(t *testing.T) {
	l := &limited{r: io.NopCloser(strings.NewReader("12345")), max: 4}
	if _, err := io.ReadAll(l); !errors.Is(err, ErrLimit) {
		t.Fatalf("over the limit: %v", err)
	}
	l = &limited{r: io.NopCloser(strings.NewReader("1234")), max: 4}
	if b, err := io.ReadAll(l); err != nil || string(b) != "1234" {
		t.Fatalf("at the limit: %q %v", b, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMapErr(t *testing.T) {
	plain := errors.New("plain")
	if err := mapErr(plain); !errors.Is(err, plain) || err.Error() != "plain" {
		t.Fatal("an error without a code changed")
	}
	// The IdP gate's detail (spec/24 IP-14) maps to sync.ErrIdPLogin; other details and unreadable ones do not.
	gate := connect.NewError(connect.CodePermissionDenied, errors.New("IdP login required"))
	other := connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
	for _, m := range []proto.Message{&anypb.Any{TypeUrl: "type.googleapis.com/x.Unknown"}, &symbolonv1.OrgIdP{}} {
		d, err := connect.NewErrorDetail(m)
		if err != nil {
			t.Fatal(err)
		}
		gate.AddDetail(d)
		other.AddDetail(d)
	}
	d, err := connect.NewErrorDetail(&symbolonv1.IdPLoginRequired{OrgId: make([]byte, 16)})
	if err != nil {
		t.Fatal(err)
	}
	gate.AddDetail(d)
	if err := mapErr(gate); !errors.Is(err, sync.ErrIdPLogin) || errors.Is(err, sync.ErrForbidden) {
		t.Fatal("gate refusal:", err)
	}
	if err := mapErr(other); errors.Is(err, sync.ErrIdPLogin) || !errors.Is(err, sync.ErrForbidden) {
		t.Fatal("other refusal:", err)
	}
}

// TestClockRefusal (SV-11): only Unauthenticated with the detail ProofTimeRejected is a clock refusal; unreadable
// and other details are skipped. The ClockError reads the direction from the sign of the offset and matches
// ErrClock and the Connect error.
func TestClockRefusal(t *testing.T) {
	detail := func(m proto.Message) *connect.ErrorDetail {
		d, err := connect.NewErrorDetail(m)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	clock := detail(&symbolonv1.ProofTimeRejected{ServerTime: 1_800_000_000})
	refusal := connect.NewError(connect.CodeUnauthenticated, errors.New("request time outside the accepted window"))
	refusal.AddDetail(detail(&anypb.Any{TypeUrl: "type.googleapis.com/x.Unknown"}))
	refusal.AddDetail(detail(&symbolonv1.OrgIdP{}))
	refusal.AddDetail(clock)
	if server, ok := clockRefusal(refusal); !ok || server != 1_800_000_000 {
		t.Fatalf("refusal: %d %v", server, ok)
	}
	denied := connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
	denied.AddDetail(clock)
	for name, err := range map[string]error{
		"nil":                    nil,
		"plain":                  errors.New("plain"),
		"other code":             denied,
		"unauthenticated, plain": connect.NewError(connect.CodeUnauthenticated, errors.New("invalid session")),
	} {
		if _, ok := clockRefusal(err); ok {
			t.Errorf("%s: read as a clock refusal", name)
		}
	}
	now := time.Unix(1_800_000_000, 400_000_000)
	behind := clockError(1_800_000_000-90, now, refusal)
	var ce *ClockError
	if !errors.As(behind, &ce) || ce.Offset != -90*time.Second || !errors.Is(behind, ErrClock) ||
		!errors.Is(behind, refusal) || !strings.Contains(behind.Error(), "1m30s behind this device's") {
		t.Fatalf("behind: %v", behind)
	}
	ahead := clockError(1_800_000_000+45, now, refusal)
	if !errors.As(ahead, &ce) || ce.Offset != 45*time.Second || !strings.Contains(ahead.Error(), "45s ahead of this device's") {
		t.Fatalf("ahead: %v", ahead)
	}
	if errors.Is(ahead, ErrUnauthenticated) {
		t.Fatal("a clock refusal reads as a missing session")
	}
}

// more: a page that announces more must be non-empty and advance.
func TestMore(t *testing.T) {
	cases := []struct {
		hasMore, advanced bool
		n                 int
		again             bool
		err               error
	}{
		{false, false, 0, false, nil},
		{true, true, 1, true, nil},
		{true, true, 0, false, ErrProtocol},
		{true, false, 1, false, ErrProtocol},
	}
	for _, tc := range cases {
		again, err := more(tc.hasMore, tc.n, tc.advanced)
		if again != tc.again || !errors.Is(err, tc.err) {
			t.Errorf("more(%v, %d, %v) = %v, %v", tc.hasMore, tc.n, tc.advanced, again, err)
		}
	}
}

func TestMustPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	must(0, errRead)
}

func base64Decode(s string) ([]byte, error) { return base64RawURL.DecodeString(s) }

var base64RawURL = base64.RawURLEncoding
