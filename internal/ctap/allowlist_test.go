package ctap

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// TestAllowedHID: only INIT, CBOR and CANCEL leave the client (27 HB-7).
func TestAllowedHID(t *testing.T) {
	for cmd, want := range map[byte]bool{cmdInit: true, cmdCBOR: true, cmdCancel: true, cmdKeepalive: false,
		cmdError: false, 0x81 /* PING */ : false, 0x83 /* MSG */ : false, 0x84 /* LOCK */ : false,
		0x88 /* WINK */ : false, 0xc0 /* vendor */ : false} {
		if got := allowedHID(cmd); got != want {
			t.Errorf("0x%02x: %v", cmd, got)
		}
	}
}

// TestAllowedCBOR covers every branch of the CTAP2 allow-list.
func TestAllowedCBOR(t *testing.T) {
	pin := func(sub int) []byte {
		b, err := encMode.Marshal(clientPINReq{Protocol: 2, SubCommand: sub})
		invariant(err)
		return append([]byte{cmdClientPIN}, b...)
	}
	mgmt := func(cmd, sub byte) []byte {
		b, err := encMode.Marshal(credMgmtReq{SubCommand: sub})
		invariant(err)
		return append([]byte{cmd}, b...)
	}
	// Credential management: listing only; metadata, delete, update and what later versions add stay out (05 SK-6a).
	for _, cmd := range []byte{cmdCredMgmt, cmdCredMgmtPrototype} {
		for sub := range byte(255) {
			err := allowedCBOR(mgmt(cmd, sub))
			if lists := sub >= 2 && sub <= 5; lists != (err == nil) || !lists && !errors.Is(err, ErrCommand) {
				t.Errorf("credential management 0x%02x, subcommand %d: %v", cmd, sub, err)
			}
		}
	}
	for name, c := range map[string]struct {
		msg []byte
		ok  bool
	}{
		"empty":                  {nil, false},
		"getInfo":                {[]byte{cmdGetInfo}, true},
		"getInfo with params":    {[]byte{cmdGetInfo, 0xa0}, false},
		"makeCredential":         {[]byte{cmdMakeCredential, 0xa0}, true},
		"getAssertion":           {[]byte{cmdGetAssertion, 0xa0}, true},
		"getPINRetries":          {pin(pinGetRetries), true},
		"getKeyAgreement":        {pin(pinGetKeyAgreement), true},
		"getPinToken":            {pin(pinGetToken), true},
		"tokenWithPermissions":   {pin(pinGetTokenWithPerms), true},
		"setPIN":                 {pin(0x03), false},
		"changePIN":              {pin(0x04), false},
		"tokenUsingUv":           {pin(0x06), false},
		"getUVRetries":           {pin(0x07), false},
		"clientPIN malformed":    {[]byte{cmdClientPIN, 0xff}, false},
		"clientPIN no params":    {[]byte{cmdClientPIN}, false},
		"duplicate subCommand":   {[]byte{cmdClientPIN, 0xa2, 0x02, 0x01, 0x02, 0x03}, false},
		"reset":                  {[]byte{0x07}, false},
		"getNextAssertion":       {[]byte{0x08}, false},
		"bioEnrollment":          {[]byte{0x09, 0xa0}, false},
		"credentialManagement":   {[]byte{0x0a, 0xa0}, false},
		"selection":              {[]byte{0x0b}, false},
		"largeBlobs":             {[]byte{0x0c, 0xa0}, false},
		"config":                 {[]byte{0x0d, 0xa0}, false},
		"vendor":                 {[]byte{0x40}, false},
		"prototype credMgmt":     {[]byte{0x41, 0xa0}, false},
		"credMgmt malformed":     {[]byte{0x0a, 0xff}, false},
		"credMgmt twice":         {[]byte{0x0a, 0xa2, 0x01, 0x02, 0x01, 0x06}, false},
		"getInfo as 2nd byte ok": {[]byte{0x00, cmdGetInfo}, false},
	} {
		err := allowedCBOR(c.msg)
		if c.ok != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && !errors.Is(err, ErrCommand) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestRefusedBeforeFraming: a refused command never reaches the device, on the CTAP2 and on the CTAPHID layer.
func TestRefusedBeforeFraming(t *testing.T) {
	s := &script{}
	a := &Authenticator{ch: &channel{c: s, cid: 7, idle: idleTimeout}}
	if err := a.command(context.Background(), 0x07, nil, &struct{}{}, nil); !errors.Is(err, ErrCommand) {
		t.Fatalf("reset: %v", err)
	}
	if err := a.command(context.Background(), cmdClientPIN, clientPINReq{SubCommand: 0x04}, &clientPINResp{},
		nil); !errors.Is(err, ErrCommand) {
		t.Fatalf("changePIN: %v", err)
	}
	if err := a.ch.send(0x88, nil); !errors.Is(err, ErrCommand) {
		t.Fatalf("wink: %v", err)
	}
	if len(s.written) != 0 {
		t.Fatalf("%d packets written", len(s.written))
	}
}

type refusingPrompt struct{}

var errAsked = errors.New("PIN asked")

func (refusingPrompt) PIN(int) ([]byte, error) { return nil, errAsked }
func (refusingPrompt) Touch()                  {}

// TestPINTimer: the hash is wiped by its timer even if the session is not used again, a late timer of an older
// hash leaves the current one alone, and the clock is the wall clock (suspend counts, 07 KS-14e).
func TestPINTimer(t *testing.T) {
	s := &Session{now: wallClock}
	s.mu.Lock()
	s.keepPIN(crypto.Secret(make([]byte, pinHashSize)))
	first := s.pinGen
	s.wipePIN()
	s.keepPIN(crypto.Secret(make([]byte, pinHashSize)))
	timer := s.expiry
	s.mu.Unlock()
	if timer == nil {
		t.Fatal("no timer")
	}
	s.expire(first)
	if s.pinHash == nil {
		t.Fatal("a stale timer wiped the current hash")
	}
	s.expire(s.pinGen)
	if s.pinHash != nil || s.expiry != nil {
		t.Fatal("the timer did not wipe the hash")
	}
	if timer.Stop() {
		t.Fatal("timer still running after the wipe")
	}
	if c := wallClock(); strings.Contains(c.String(), "m=") || time.Since(c).Abs() > time.Minute {
		t.Fatalf("wall clock %v", c)
	}
	s.mu.Lock()
	s.keepPIN(crypto.Secret(make([]byte, pinHashSize)))
	timer = s.expiry
	s.mu.Unlock()
	s.Close()
	if s.pinHash != nil || s.expiry != nil || timer.Stop() {
		t.Fatal("Close kept the hash or its timer")
	}
}

// TestPINExpires: a session keeps the PIN hash for one setup ceremony of at most 5 minutes (07 KS-14e); after that
// it asks again.
func TestPINExpires(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	now := t0.Add(pinTTL)
	s := &Session{a: &Authenticator{ch: &channel{c: &script{eof: true}, cid: 7, idle: idleTimeout},
		info: Info{Options: map[string]bool{"clientPin": true}}}, p: refusingPrompt{},
		now: func() time.Time { return now }, pinHash: crypto.Secret(make([]byte, pinHashSize)), pinAt: t0}
	if _, err := s.pinToken(context.Background(), permGetAssertion); !errors.Is(err, io.EOF) || s.pinHash == nil {
		t.Fatalf("within 5 minutes: %v", err)
	}
	now = now.Add(time.Nanosecond)
	if _, err := s.pinToken(context.Background(), permGetAssertion); !errors.Is(err, errAsked) || s.pinHash != nil {
		t.Fatalf("after 5 minutes: %v", err)
	}
}
