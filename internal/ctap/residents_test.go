package ctap_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
)

const longRPID = "a-very-long-name-of-a-website.login.example.org"

func residents() []ctaptest.Resident {
	return []ctaptest.Resident{{RPID: "example.org", User: "alice"}, {RPID: "example.com", DisplayName: "Bob"},
		{RPID: "example.org", User: "carol", DisplayName: "Carol"}, {RPID: longRPID, ShownRPID: "a-very-…example.org"}}
}

// TestResidents (SK-6a): the passkeys of a key of either generation, with one PIN, without a touch and without any command
// that changes something.
func TestResidents(t *testing.T) {
	hash := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	want := []ctap.Resident{{RPID: "example.org", RPIDHash: hash("example.org"), User: "alice"},
		{RPID: "example.org", RPIDHash: hash("example.org"), User: "carol"},
		{RPID: "example.com", RPIDHash: hash("example.com"), User: "Bob"},
		{RPID: "a-very-…example.org", RPIDHash: hash(longRPID)}}
	for name, cfg := range map[string]ctaptest.Config{
		"CTAP 2.1":            {CredMgmt: 0x0a},
		"CTAP 2.1, protocol1": {CredMgmt: 0x0a, Protocols: []int{1}},
		"with fingerprint":    {CredMgmt: 0x0a, BuiltInUV: true},
		"before CTAP 2.1":     {CredMgmt: 0x41, NoPermissions: true, OmitProtocols: true, Protocols: []int{1}},
	} {
		cfg.PIN, cfg.Residents = "1234", residents()
		key := ctaptest.New(cfg)
		p := &prompt{pins: []string{"9999", "1234"}}
		got, err := ctap.Residents(context.Background(), open(t, key)[0], p)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %+v, %v", name, got, err)
		}
		if p.touches != 0 || key.Retries() != 8 {
			t.Errorf("%s: %d touches, %d retries", name, p.touches, key.Retries())
		}
		var subs []int
		for _, c := range key.Calls() {
			if c.Cmd == cfg.CredMgmt {
				subs = append(subs, c.SubCommand)
			}
			if c.Cmd == 0x06 && c.SubCommand == 0x09 && (c.Permissions != 0x04 || c.RPID != "") {
				t.Errorf("%s: token with permissions %d for %q", name, c.Permissions, c.RPID)
			}
		}
		if !slices.Equal(subs, []int{2, 3, 3, 4, 5, 4, 4}) {
			t.Errorf("%s: subcommands %v", name, subs)
		}
	}
	none := edit(0x0a, has(5), func(m map[int]any) { m[5] = 0 })
	for _, cfg := range []ctaptest.Config{{}, {Residents: residents(), Tamper: none}} {
		cfg.PIN, cfg.CredMgmt = "1234", 0x0a
		got, err := ctap.Residents(context.Background(), open(t, ctaptest.New(cfg))[0], &prompt{pins: []string{"1234"}})
		if err != nil || got != nil {
			t.Fatalf("empty key: %+v, %v", got, err)
		}
	}
}

// TestResidentsFaults: keys that cannot list, and answers outside the protocol.
func TestResidentsFaults(t *testing.T) {
	const mgmt = 0x0a
	set := func(match func(map[int]any) bool, k int, v any) func(byte, []byte) []byte {
		return edit(mgmt, match, func(m map[int]any) { m[k] = v })
	}
	cutName, _ := cbor.Marshal(map[int]any{6: map[string]any{"name": cbor.RawMessage{0x63, 'J', 'o', 0xc3}}, 9: 1})
	for name, c := range map[string]struct {
		cfg  ctaptest.Config
		pins []string
		want error
	}{
		"no credential management": {ctaptest.Config{PIN: "1234"}, nil, ctap.ErrNoCredMgmt},
		"no PIN":                   {ctaptest.Config{CredMgmt: mgmt, BuiltInUV: true}, nil, ctap.ErrNoUV},
		"PIN blocked":              {ctaptest.Config{CredMgmt: mgmt, PIN: "1234"}, []string{"1111", "2222", "3333"}, ctap.ErrPINAuthBlocked},
		"too many RPs": {ctaptest.Config{CredMgmt: mgmt, PIN: "1234", Tamper: set(has(5), 5, 1025)}, []string{"1234"},
			ctap.ErrResponse},
		"too many credentials": {ctaptest.Config{CredMgmt: mgmt, PIN: "1234", Tamper: set(has(9), 9, 1025)}, []string{"1234"},
			ctap.ErrResponse},
		"more than it holds": {ctaptest.Config{CredMgmt: mgmt, PIN: "1234", Tamper: set(has(5), 5, 4)}, []string{"1234"},
			ctap.StatusError(0x30)},
		"short hash": {ctaptest.Config{CredMgmt: mgmt, PIN: "1234", Tamper: set(has(4), 4, []byte{1})}, []string{"1234"},
			ctap.ErrResponse},
		"text that is none": {ctaptest.Config{CredMgmt: mgmt, PIN: "1234", Tamper: set(has(6), 6, map[string]any{"name": 1})},
			[]string{"1234"}, ctap.ErrResponse},
		"fails at a website": {ctaptest.Config{CredMgmt: mgmt, PIN: "1234", Tamper: failing(mgmt, has(9), 0x27)}, []string{"1234"},
			ctap.ErrDenied},
		"cut in a character": {ctaptest.Config{CredMgmt: mgmt, PIN: "1234", Tamper: func(cmd byte, resp []byte) []byte {
			var m map[int]any
			if cmd != mgmt || cbor.Unmarshal(resp[1:], &m) != nil || !has(6)(m) {
				return resp
			}
			return append([]byte{0}, cutName...)
		}}, []string{"1234"}, nil},
	} {
		c.cfg.Residents = residents()
		got, err := ctap.Residents(context.Background(), open(t, ctaptest.New(c.cfg))[0], &prompt{pins: c.pins})
		if !errors.Is(err, c.want) || c.want != nil && got != nil {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if c.want == nil && (len(got) != 3 || got[0].User != "Jo") {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// The number of all passkeys is bounded as well, not only that of one website.
	many := make([]ctaptest.Resident, 1025)
	for i := range many {
		many[i] = ctaptest.Resident{RPID: []string{"a.example", "b.example"}[i/1024], User: "u"}
	}
	for n, want := range map[int]error{1024: nil, 1025: ctap.ErrResponse} {
		key := ctaptest.New(ctaptest.Config{PIN: "1234", CredMgmt: mgmt, Residents: many[:n]})
		got, err := ctap.Residents(context.Background(), open(t, key)[0], &prompt{pins: []string{"1234"}})
		if !errors.Is(err, want) || want == nil && len(got) != n {
			t.Errorf("%d passkeys: %d, %v", n, len(got), err)
		}
	}
}
