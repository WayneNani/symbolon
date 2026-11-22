package api

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"

	"github.com/WayneNani/symbolon/server/internal/store"
)

func TestConversions(t *testing.T) {
	if int64Of(1<<63) != 1<<63-1 || int64Of(5) != 5 {
		t.Error("int64Of")
	}
	if uint64Of(-1) != 0 || uint64Of(5) != 5 {
		t.Error("uint64Of")
	}
	if pageSize(0, 7) != 7 || pageSize(3, 7) != 3 {
		t.Error("pageSize")
	}
	if optHash(nil) != nil || optHash([]byte{1}) == nil {
		t.Error("optHash")
	}
}

func TestToConnect(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		err  error
		want connect.Code
	}{
		{errUnauthenticated, connect.CodeUnauthenticated},
		{store.ErrForbidden, connect.CodePermissionDenied},
		{store.ErrInvalid, connect.CodeInvalidArgument},
		{store.ErrRateLimited, connect.CodeResourceExhausted},
		{errors.New("boom"), connect.CodeInternal},
	} {
		var ce *connect.Error
		if !errors.As(toConnect(ctx, tc.err), &ce) || ce.Code() != tc.want {
			t.Errorf("%v: %v", tc.err, ce)
		}
	}
	if signInErr(errors.New("x")).Error() != "x" {
		t.Error("signInErr changed another error")
	}
	if _, err := identity(ctx); !errors.Is(err, errUnauthenticated) {
		t.Error("identity without session")
	}
}

func TestValidatorWrappers(t *testing.T) {
	v := newValidator().(validator)
	if v.WrapStreamingHandler(nil) != nil || v.WrapStreamingClient(nil) != nil {
		t.Error("streaming wrappers changed the function")
	}
	if err := v.check("not a message"); err == nil {
		t.Error("non-proto message accepted")
	}
}

func TestHandlersWithoutSession(t *testing.T) {
	// The interceptor admits no anonymous caller to these; the handlers still refuse on their own.
	s := &server{}
	ctx := context.Background()
	if _, err := (accountServer{s}).GetAccountLog(ctx, nil); err == nil {
		t.Error("GetAccountLog")
	}
	if _, err := (accountServer{s}).GetEnvelopes(ctx, nil); err == nil {
		t.Error("GetEnvelopes")
	}
	if _, err := (accountServer{s}).AppendAccountLogEntry(ctx, nil); err == nil {
		t.Error("AppendAccountLogEntry")
	}
	if _, err := (accountServer{s}).PutEnvelope(ctx, nil); err == nil {
		t.Error("PutEnvelope")
	}
	if _, err := (vaultServer{s}).CreateVault(ctx, nil); err == nil {
		t.Error("CreateVault")
	}
	if _, err := (pairingServer{s}).request(ctx, store.Pairing, nil); err == nil {
		t.Error("request")
	}
	if err := (pairingServer{s}).complete(ctx, store.Pairing, nil, nil); err == nil {
		t.Error("complete")
	}
	if _, err := (pairingServer{s}).CreateConfirmation(ctx, nil); err == nil {
		t.Error("CreateConfirmation")
	}
	if _, err := (pairingServer{s}).TakeConfirmationResponse(ctx, nil); err == nil {
		t.Error("TakeConfirmationResponse")
	}
	a := authServer{s}
	if _, err := a.BeginWebAuthnRegistration(ctx, nil); err == nil {
		t.Error("BeginWebAuthnRegistration")
	}
	if _, err := a.FinishWebAuthnRegistration(ctx, nil); err == nil {
		t.Error("FinishWebAuthnRegistration")
	}
	if _, err := a.RegisterAuthority(ctx, nil); err == nil {
		t.Error("RegisterAuthority")
	}
	if _, err := a.RevokeAuthority(ctx, nil); err == nil {
		t.Error("RevokeAuthority")
	}
}
