package harness_test

// Attack-matrix row of the clock refusal (spec/05 SV-11): a server may refuse a request because the time of its
// proof lies outside the window and then says what its clock reads. The client only shows the difference; it never
// signs with the server's time, never treats the refusal as a lost session and never renews in a loop.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	stdsync "sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// clockServer is a malicious server speaking the Connect protocol by hand (the harness does not link the wire
// contract): CreateAccount hands out a session; GetAccountLog answers with a clock refusal carrying a time of its
// choice (lie != nil) under the given status, otherwise with an empty log; BeginAuthoritySignIn counts sign-ins and
// fails. It records the time of every request proof.
type clockServer struct {
	mu      stdsync.Mutex
	lie     *int64
	status  int
	proofs  []uint64
	signIns int
}

// set makes the server lie with the HTTP status of a Connect code and the time (nil: answer honestly).
func (s *clockServer) set(status int, lie *int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.lie = status, lie
}

// last returns the time of the last request proof and the number of sign-ins.
func (s *clockServer) last() (uint64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proofs[len(s.proofs)-1], s.signIns
}

// connectError writes a Connect unary error; detail, if not nil, is a ProofTimeRejected{server_time} (field 1,
// int64) in the JSON form of Connect error details.
func connectError(w http.ResponseWriter, status int, code string, detail *int64) {
	body := map[string]any{"code": code, "message": "refused"}
	if detail != nil {
		v := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(*detail)) // #nosec G115 -- int64 on the wire
		body["details"] = []map[string]string{{"type": "symbolon.v1.ProofTimeRejected",
			"value": base64.RawStdEncoding.EncodeToString(v)}}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (s *clockServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/symbolon.v1.AuthService/CreateAccount":
		// CreateAccountResponse{session_token: 1, expires_at: 2 (Timestamp{seconds: 1})}
		b := protowire.AppendTag(nil, 1, protowire.BytesType)
		b = protowire.AppendString(b, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
		ts := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(time.Now().Add(time.Hour).Unix())) // #nosec G115 -- after 1970
		b = protowire.AppendBytes(protowire.AppendTag(b, 2, protowire.BytesType), ts)
		w.Header().Set("Content-Type", "application/proto")
		_, _ = w.Write(b)
	case "/symbolon.v1.AuthService/BeginAuthoritySignIn":
		s.mu.Lock()
		s.signIns++
		s.mu.Unlock()
		connectError(w, http.StatusServiceUnavailable, "unavailable", nil)
	case "/symbolon.v1.AccountService/GetAccountLog":
		raw, err := base64.RawURLEncoding.DecodeString(r.Header.Get("Symbolon-Proof"))
		var h struct {
			Time  uint64 `cbor:"time"`
			Nonce []byte `cbor:"nonce"`
			Sig   []byte `cbor:"sig"`
		}
		if err != nil || cbor.Unmarshal(raw, &h) != nil {
			connectError(w, http.StatusBadRequest, "invalid_argument", nil)
			return
		}
		s.mu.Lock()
		s.proofs = append(s.proofs, h.Time)
		lie, status := s.lie, s.status
		s.mu.Unlock()
		if lie == nil {
			w.Header().Set("Content-Type", "application/proto")
			return // GetAccountLogResponse{}: empty
		}
		code := map[int]string{http.StatusUnauthorized: "unauthenticated", http.StatusForbidden: "permission_denied"}[status]
		connectError(w, status, code, lie)
	default:
		connectError(w, http.StatusNotFound, "unimplemented", nil)
	}
}

// TestRule_SV_ClockRefusal: the server claims any clock (an hour behind, far in the future, the extremes of int64)
// in a clock refusal → ErrClock with that difference for display, no sign-in, not ErrUnauthenticated; the next
// request is again signed with the device's own clock (the claimed time is adopted nowhere). The same detail under
// another code is not a clock refusal.
func TestRule_SV_ClockRefusal(t *testing.T) {
	srv := &clockServer{}
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	c, err := client.New(client.Config{Server: ts.URL, RootCAs: pool})
	noErr(t, err)
	_, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{0x42}, 32),
		Storage: logs.StorageSoftware, Name: "laptop"})
	noErr(t, err)
	s, err := c.CreateAccount(context.Background(), "invite", "alice", out.Account[0], crypto.GenerateAuthorityKeys())
	noErr(t, err)
	log := logs.LogID{Kind: logs.KindAccount, ID: out.Account[0].Log.ID}

	for _, lie := range []int64{time.Now().Add(-time.Hour).Unix(), time.Now().Add(1000 * 24 * time.Hour).Unix(),
		math.MaxInt64, math.MinInt64, 0} {
		srv.set(http.StatusUnauthorized, &lie)
		_, err := s.GetLog(context.Background(), log, 0)
		want(t, err, client.ErrClock)
		var ce *client.ClockError
		if !errors.As(err, &ce) || errors.Is(err, client.ErrUnauthenticated) {
			t.Fatalf("server time %d: %v", lie, err)
		}
		srv.set(http.StatusUnauthorized, nil)
		before := time.Now().Unix()
		_, err = s.GetLog(context.Background(), log, 0)
		noErr(t, err)
		proof, _ := srv.last()
		got := int64(proof) // #nosec G115 -- a time near now
		if got < before-1 || got > time.Now().Unix()+1 {
			t.Fatalf("after a claim of %d the proof time is %d, not the device's clock", lie, got)
		}
	}
	if _, n := srv.last(); n != 0 {
		t.Fatalf("%d sign-ins after clock refusals", n)
	}

	lie := time.Now().Add(-time.Hour).Unix()
	srv.set(http.StatusForbidden, &lie)
	_, err = s.GetLog(context.Background(), log, 0)
	want(t, err, sync.ErrForbidden)
	if errors.Is(err, client.ErrClock) {
		t.Fatal("the detail under another code reads as a clock refusal")
	}
}
