package harness_test

// Attack-matrix row of the clock refusal (spec/05 SV-11): a server may refuse a request because the time of its
// proof lies outside the window and then says what its clock reads. The client only shows the difference; it never
// signs with the server's time, never treats the refusal as a lost session and never renews in a loop.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	stdsync "sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// clockServer is a malicious server that answers GetAccountLog with a clock refusal carrying a time of its choice
// (lie != nil) and otherwise with an empty log; it records the time of every request proof and every sign-in.
type clockServer struct {
	symbolonv1connect.UnimplementedAuthServiceHandler
	symbolonv1connect.UnimplementedAccountServiceHandler
	mu      stdsync.Mutex
	lie     *int64
	code    connect.Code
	proofs  []uint64
	signIns int
}

// set makes the server lie with the code and time (nil: answer honestly).
func (s *clockServer) set(code connect.Code, lie *int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.code, s.lie = code, lie
}

// last returns the time of the last request proof and the number of sign-ins.
func (s *clockServer) last() (uint64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proofs[len(s.proofs)-1], s.signIns
}

func (s *clockServer) CreateAccount(context.Context, *connect.Request[symbolonv1.CreateAccountRequest]) (*connect.Response[symbolonv1.CreateAccountResponse], error) {
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	return connect.NewResponse(&symbolonv1.CreateAccountResponse{SessionToken: token,
		ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}), nil
}

func (s *clockServer) BeginAuthoritySignIn(context.Context, *connect.Request[symbolonv1.BeginAuthoritySignInRequest]) (*connect.Response[symbolonv1.BeginAuthoritySignInResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signIns++
	return nil, connect.NewError(connect.CodeUnavailable, errors.New("no"))
}

func (s *clockServer) GetAccountLog(_ context.Context, req *connect.Request[symbolonv1.GetAccountLogRequest]) (*connect.Response[symbolonv1.GetAccountLogResponse], error) {
	raw, err := base64.RawURLEncoding.DecodeString(req.Header().Get("Symbolon-Proof"))
	if err != nil {
		return nil, err
	}
	var h struct {
		Time  uint64 `cbor:"time"`
		Nonce []byte `cbor:"nonce"`
		Sig   []byte `cbor:"sig"`
	}
	if err := cbor.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proofs = append(s.proofs, h.Time)
	if s.lie == nil {
		return connect.NewResponse(&symbolonv1.GetAccountLogResponse{}), nil
	}
	e := connect.NewError(s.code, errors.New("request time outside the accepted window"))
	d, err := connect.NewErrorDetail(&symbolonv1.ProofTimeRejected{ServerTime: *s.lie})
	if err != nil {
		return nil, err
	}
	e.AddDetail(d)
	return nil, e
}

// TestRule_SV_ClockRefusal: the server claims any clock (an hour behind, far in the future, the extremes of int64)
// in a clock refusal → ErrClock with that difference for display, no sign-in, not ErrUnauthenticated; the next
// request is again signed with the device's own clock (the claimed time is adopted nowhere). The same detail under
// another code is not a clock refusal.
func TestRule_SV_ClockRefusal(t *testing.T) {
	srv := &clockServer{}
	mux := http.NewServeMux()
	mux.Handle(symbolonv1connect.NewAuthServiceHandler(srv))
	mux.Handle(symbolonv1connect.NewAccountServiceHandler(srv))
	ts := httptest.NewTLSServer(mux)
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
		srv.set(connect.CodeUnauthenticated, &lie)
		_, err := s.GetLog(context.Background(), log, 0)
		want(t, err, client.ErrClock)
		var ce *client.ClockError
		if !errors.As(err, &ce) || errors.Is(err, client.ErrUnauthenticated) {
			t.Fatalf("server time %d: %v", lie, err)
		}
		srv.set(connect.CodeUnauthenticated, nil)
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
	srv.set(connect.CodePermissionDenied, &lie)
	_, err = s.GetLog(context.Background(), log, 0)
	want(t, err, sync.ErrForbidden)
	if errors.Is(err, client.ErrClock) {
		t.Fatal("the detail under another code reads as a clock refusal")
	}
}
