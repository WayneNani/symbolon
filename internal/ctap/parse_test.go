package ctap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/rpid"
)

// authDataOf builds authenticator data: RP id hash, flags, counter, optional attested credential data (credential id
// and a COSE key) and optional extensions.
func authDataOf(rpID string, flags byte, cred []byte, ext map[string]any) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append(h[:], flags, 0, 0, 0, 1)
	if cred != nil {
		b = append(b, make([]byte, aaguidSize)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(cred)))
		b = append(b, cred...)
		key, _ := encMode.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: make([]byte, 32), -3: make([]byte, 32)})
		b = append(b, key...)
	}
	if ext != nil {
		e, _ := encMode.Marshal(ext)
		b = append(b, e...)
	}
	return b
}

func TestParseAuthData(t *testing.T) {
	cred := []byte("credential")
	reg := authDataOf(rpid.Default, FlagUP|FlagUV|FlagAT|FlagED, cred, map[string]any{"hmac-secret": true})
	copy(reg[authDataMin:], bytes.Repeat([]byte{0xaa}, aaguidSize))
	d, err := parseAuthData(reg)
	if err != nil || !bytes.Equal(d.credentialID, cred) || !d.hmacSecretCreated() {
		t.Fatalf("registration: %v", err)
	}
	if err := d.check(DefaultRP); err != nil {
		t.Fatal(err)
	}
	anon := d.anonymised()
	if !bytes.Equal(anon[authDataMin:authDataMin+aaguidSize], make([]byte, aaguidSize)) {
		t.Fatal("AAGUID kept")
	}
	if !bytes.Equal(anon[authDataMin+aaguidSize:], reg[authDataMin+aaguidSize:]) || reg[authDataMin] != 0xaa {
		t.Fatal("anonymised changed more than the AAGUID")
	}
	out := []byte("encrypted output")
	ga, err := parseAuthData(authDataOf(rpid.Default, FlagUP|FlagUV|FlagED, nil, map[string]any{"hmac-secret": out}))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ga.hmacSecretOutput(); err != nil || !bytes.Equal(got, out) {
		t.Fatalf("output %x %v", got, err)
	}
	if ga.hmacSecretCreated() {
		t.Fatal("bytes read as hmac-secret: true")
	}
	plain, _ := parseAuthData(authDataOf(rpid.Default, FlagUP|FlagUV, nil, nil))
	if _, err := plain.hmacSecretOutput(); !errors.Is(err, ErrNoHMACSecret) {
		t.Fatalf("missing output: %v", err)
	}
	if plain.hmacSecretCreated() {
		t.Fatal("hmac-secret without extensions")
	}
	wrong, _ := parseAuthData(authDataOf(rpid.Default, FlagUP|FlagUV|FlagED, nil, map[string]any{"hmac-secret": "text"}))
	if _, err := wrong.hmacSecretOutput(); !errors.Is(err, ErrResponse) {
		t.Fatalf("text output: %v", err)
	}
	if wrong.hmacSecretCreated() {
		t.Fatal("text read as true")
	}

	long := bytes.Repeat([]byte{1}, MaxCredentialID+1)
	trunc := authDataOf(rpid.Default, FlagUP|FlagAT, cred, nil)
	for _, c := range []struct {
		name string
		b    []byte
	}{
		{"short", make([]byte, authDataMin-1)},
		{"too long", make([]byte, maxAuthData+1)},
		{"attested data missing", authDataOf(rpid.Default, FlagAT, nil, nil)},
		{"zero credential id", authDataOf(rpid.Default, FlagAT, []byte{}, nil)},
		{"credential id too long", authDataOf(rpid.Default, FlagAT, long, nil)},
		{"credential id beyond the end", trunc[:authDataMin+aaguidSize+2+3]},
		{"no public key", trunc[:authDataMin+aaguidSize+2+len(cred)]},
		{"extensions flag without extensions", authDataOf(rpid.Default, FlagED, nil, nil)},
		{"trailing bytes", append(authDataOf(rpid.Default, FlagUP, nil, nil), 0)},
		{"extensions not a map", append(authDataOf(rpid.Default, FlagED, nil, nil), 0x01)},
	} {
		if _, err := parseAuthData(c.b); !errors.Is(err, ErrResponse) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for _, c := range []struct {
		name string
		b    []byte
	}{
		{"other rp", authDataOf("example.org", FlagUP|FlagUV, nil, nil)},
		{"no up", authDataOf(rpid.Default, FlagUV, nil, nil)},
		{"no uv", authDataOf(rpid.Default, FlagUP, nil, nil)},
	} {
		d, err := parseAuthData(c.b)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.check(DefaultRP); !errors.Is(err, ErrResponse) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func optionsJSON(pk map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"publicKey": pk})
	return b
}

func TestParseCreationOptions(t *testing.T) {
	ch := b64(bytes.Repeat([]byte{1}, 32))
	base := func() map[string]any {
		return map[string]any{
			"rp":        map[string]string{"id": rpid.Default},
			"user":      map[string]string{"id": b64([]byte{1, 2}), "name": "alice", "displayName": "Alice"},
			"challenge": ch, "pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": -257},
				{"type": "public-key", "alg": -8}, {"type": "other", "alg": -7}, {"type": "public-key", "alg": -7}},
			"excludeCredentials": []map[string]string{{"type": "public-key", "id": b64([]byte("x"))},
				{"type": "other", "id": "!!"}},
		}
	}
	o, err := ParseCreationOptions(optionsJSON(base()), DefaultRP)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Algorithms) != 2 || o.Algorithms[0] != algEdDSA || o.Algorithms[1] != algES256 {
		t.Fatalf("algorithms %v", o.Algorithms)
	}
	if len(o.Exclude) != 1 || o.UserName != "alice" || o.UserDisplayName != "Alice" {
		t.Fatalf("options %+v", o)
	}
	noRP := base()
	delete(noRP, "rp")
	padded := base()
	padded["challenge"] = ch + "="
	if _, err := ParseCreationOptions(optionsJSON(noRP), DefaultRP); err != nil {
		t.Fatalf("without rp: %v", err)
	}
	if _, err := ParseCreationOptions(optionsJSON(padded), DefaultRP); err != nil {
		t.Fatalf("padded: %v", err)
	}
	set := func(k string, v any) []byte {
		m := base()
		m[k] = v
		return optionsJSON(m)
	}
	many := make([]map[string]string, maxCredentials+1)
	for i := range many {
		many[i] = map[string]string{"type": "public-key", "id": "AA"}
	}
	for _, c := range []struct {
		name string
		b    []byte
		want error
	}{
		{"other rp", set("rp", map[string]string{"id": "example.org"}), ErrRPID},
		{"not json", []byte("{"), ErrOptions},
		{"too large", append(optionsJSON(base()), bytes.Repeat([]byte(" "), maxOptions)...), ErrOptions},
		{"short challenge", set("challenge", b64(make([]byte, 15))), ErrOptions},
		{"long challenge", set("challenge", b64(make([]byte, 65))), ErrOptions},
		{"challenge not base64url", set("challenge", "%%%"), ErrOptions},
		{"empty user id", set("user", map[string]string{"id": ""}), ErrOptions},
		{"long user name", set("user", map[string]string{"id": "AA", "name": strings.Repeat("n", maxUserName+1)}),
			ErrOptions},
		{"long display name", set("user", map[string]string{"id": "AA",
			"displayName": strings.Repeat("n", maxUserName+1)}), ErrOptions},
		{"no usable algorithm", set("pubKeyCredParams", []map[string]any{{"type": "public-key", "alg": -257}}),
			ErrOptions},
		{"too many exclusions", set("excludeCredentials", many), ErrOptions},
		{"bad exclusion", set("excludeCredentials", []map[string]string{{"type": "public-key", "id": ""}}), ErrOptions},
	} {
		if _, err := ParseCreationOptions(c.b, DefaultRP); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestParseRequestOptions(t *testing.T) {
	rp := rpid.Default
	base := func() map[string]any {
		return map[string]any{"challenge": b64(bytes.Repeat([]byte{2}, 32)), "rpId": rp,
			"allowCredentials": []map[string]string{{"type": "public-key", "id": b64([]byte("c1"))}}}
	}
	o, err := ParseRequestOptions(optionsJSON(base()), DefaultRP)
	if err != nil || len(o.Allow) != 1 || len(o.Challenge) != 32 {
		t.Fatalf("%+v %v", o, err)
	}
	noRP := base()
	delete(noRP, "rpId")
	if _, err := ParseRequestOptions(optionsJSON(noRP), DefaultRP); err != nil {
		t.Fatalf("without rpId: %v", err)
	}
	set := func(k string, v any) []byte {
		m := base()
		m[k] = v
		return optionsJSON(m)
	}
	for _, c := range []struct {
		name string
		b    []byte
		want error
	}{
		{"other rp", set("rpId", "example.org"), ErrRPID},
		{"not json", []byte("["), ErrOptions},
		{"short challenge", set("challenge", "AA"), ErrOptions},
		{"no credentials", set("allowCredentials", []map[string]string{}), ErrOptions},
		{"bad credential", set("allowCredentials", []map[string]string{{"type": "public-key", "id": "*"}}),
			ErrOptions},
	} {
		if _, err := ParseRequestOptions(c.b, DefaultRP); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestClientDataAndResponses(t *testing.T) {
	cd := clientData(typeGet, []byte{0xfb, 0xff}, DefaultRP)
	var parsed map[string]any
	if err := json.Unmarshal(cd, &parsed); err != nil {
		t.Fatal(err)
	}
	want := `{"type":"webauthn.get","challenge":"-_8","origin":"https://symbolon.space","crossOrigin":false}`
	if string(cd) != want {
		t.Fatalf("client data %s", cd)
	}
	if len(clientDataHash(cd)) != 32 {
		t.Fatal("hash")
	}
	var att map[string]any
	if err := decMode.Unmarshal(noneAttestation([]byte{1}), &att); err != nil || att["fmt"] != "none" {
		t.Fatalf("attestation %v %v", att, err)
	}
	if !strings.Contains(string(credentialResponse([]byte{1}, nil)), `"clientExtensionResults":{}`) {
		t.Fatal("extension results not empty")
	}
	if !equalID([]byte{1}, []byte{1}) || equalID([]byte{1}, []byte{2}) {
		t.Fatal("equalID")
	}
}

func TestStatusErrors(t *testing.T) {
	for s, want := range map[byte]error{
		statusCredentialExcluded: ErrExcluded, statusOperationDenied: ErrDenied,
		statusKeepaliveCancel: context.Canceled, statusNoCredentials: ErrNoCredential,
		statusActionTimeout: ErrTimeout, statusPINBlocked: ErrPINBlocked, statusPINAuthBlocked: ErrPINAuthBlocked,
		statusPINNotSet: ErrNoUV, statusPINPolicy: ErrPINPolicy, statusUVBlocked: ErrUVBlocked,
		statusPINInvalid: StatusError(statusPINInvalid), statusUVInvalid: StatusError(statusUVInvalid),
	} {
		if err := statusErr(s); !errors.Is(err, want) {
			t.Errorf("status %#x: %v, want %v", s, err, want)
		}
	}
	for _, err := range []error{ErrNoDevice, StatusError(0x3f), CTAPHIDError(6)} {
		if !strings.HasPrefix(err.Error(), "ctap: ") {
			t.Errorf("message %q", err)
		}
	}
}

func TestIsFIDO(t *testing.T) {
	// A YubiKey's FIDO interface: Usage Page (0xF1D0), Usage (0x01), Collection, ...
	yubikey := []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75,
		0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
		0xc0}
	keyboard := []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0xc0}
	for _, c := range []struct {
		name string
		desc []byte
		want bool
	}{
		{"fido", yubikey, true},
		{"keyboard", keyboard, false},
		{"usage 0x01 on another page", []byte{0x06, 0xd1, 0xf1, 0x09, 0x01}, false},
		{"other usage on the fido page", []byte{0x06, 0xd0, 0xf1, 0x09, 0x02}, false},
		{"extended usage", []byte{0x0b, 0x01, 0x00, 0xd0, 0xf1}, true},
		{"other extended usage", []byte{0x0b, 0x02, 0x00, 0xd0, 0xf1}, false},
		{"long item, then fido", append([]byte{0xfe, 0x02, 0x10, 0xaa, 0xbb}, yubikey...), true},
		{"truncated long item", []byte{0xfe}, false},
		{"truncated item", []byte{0x06, 0xd0}, false},
		{"empty", nil, false},
	} {
		if got := IsFIDO(c.desc); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestSmallHelpers(t *testing.T) {
	if upNeeded(nil) || upNeeded([]byte{1}) || !upNeeded([]byte{statusUPNeeded}) {
		t.Fatal("upNeeded")
	}
	for _, c := range []struct {
		proto, size int
		ok          bool
	}{{1, 16, true}, {1, 32, true}, {1, 24, false}, {2, 32, true}, {2, 16, false}} {
		if err := checkToken(c.proto, make([]byte, c.size)); (err == nil) != c.ok {
			t.Errorf("token %d/%d: %v", c.proto, c.size, err)
		}
	}
	if _, err := single([][]byte{{1}, {2}}); !errors.Is(err, ErrResponse) {
		t.Fatal("single of two")
	}
	if err := sameCredential(&credDescriptor{ID: []byte{2}}, []byte{1}); !errors.Is(err, ErrResponse) {
		t.Fatal("another credential")
	}
	for _, c := range []struct {
		pin  string
		want error
	}{
		{"123", ErrPINPolicy}, {"1234", nil}, {"ääää", nil}, {strings.Repeat("1", 63), nil},
		{strings.Repeat("1", 64), ErrPINPolicy}, {"äbc", ErrPINPolicy}, // NFC: ä b c are 3 code points
	} {
		h, err := pinHash([]byte(c.pin))
		if !errors.Is(err, c.want) {
			t.Errorf("pin %q: %v", c.pin, err)
		}
		if err == nil && len(h) != pinHashSize {
			t.Errorf("pin %q: hash of %d bytes", c.pin, len(h))
		}
	}
	// NFC: the composed and the decomposed PIN give the same hash.
	a, _ := pinHash([]byte("äbcd"))
	b, _ := pinHash([]byte("äbcd"))
	if !bytes.Equal(a, b) {
		t.Fatal("PIN not normalised")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("invariant did not panic")
		}
	}()
	invariant(crypto.ErrKeySize)
}

// FuzzParseAuthData: authenticator data from a key never panics and a parsed credential id has 1…1023 bytes.
func FuzzParseAuthData(f *testing.F) {
	f.Add(authDataOf(rpid.Default, FlagUP|FlagUV|FlagAT|FlagED, []byte("c"), map[string]any{"hmac-secret": true}))
	f.Add(authDataOf(rpid.Default, FlagUP|FlagUV|FlagED, nil, map[string]any{"hmac-secret": []byte{1}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := parseAuthData(b)
		if err != nil {
			return
		}
		if d.flags&FlagAT != 0 && (len(d.credentialID) == 0 || len(d.credentialID) > MaxCredentialID) {
			t.Fatalf("credential id of %d bytes", len(d.credentialID))
		}
		_, _ = d.hmacSecretOutput()
		_ = d.hmacSecretCreated()
		_ = d.check(DefaultRP)
	})
}

// FuzzResponses decodes arbitrary CBOR into every response type of the commands: it never panics.
func FuzzResponses(f *testing.F) {
	info, _ := encMode.Marshal(map[int]any{1: []string{"FIDO_2_1"}, 4: map[string]bool{"clientPin": true}})
	f.Add(info)
	f.Fuzz(func(t *testing.T, b []byte) {
		var i Info
		_ = decMode.Unmarshal(b, &i)
		_ = i.HMACSecret()
		_ = i.protocol()
		var mc makeCredentialResp
		_ = decMode.Unmarshal(b, &mc)
		var ga getAssertionResp
		_ = decMode.Unmarshal(b, &ga)
		var pin clientPINResp
		_ = decMode.Unmarshal(b, &pin)
	})
}

// FuzzOptions: the server's options never panic the parsers.
func FuzzOptions(f *testing.F) {
	f.Add([]byte(`{"publicKey":{"challenge":"AAAAAAAAAAAAAAAAAAAAAA","rpId":"symbolon.space","allowCredentials":[{"type":"public-key","id":"AA"}]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseCreationOptions(b, DefaultRP)
		_, _ = ParseRequestOptions(b, DefaultRP)
	})
}

// FuzzIsFIDO: report descriptors never panic the walk.
func FuzzIsFIDO(f *testing.F) {
	f.Add([]byte{0x06, 0xd0, 0xf1, 0x09, 0x01})
	f.Add([]byte{0xfe, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) { _ = IsFIDO(b) })
}

// TestCheckFlags: with UV the flag must be set (SK-3); without UV (07 KS-14c 2, KS-16) it must be clear, and a set
// flag means the key enforces verification.
func TestCheckFlags(t *testing.T) {
	rp := DefaultRP
	for _, c := range []struct {
		flags byte
		uv    bool
		want  error
	}{
		{FlagUP | FlagUV, true, nil},
		{FlagUP, true, ErrResponse},
		{FlagUP, false, nil},
		{FlagUP | FlagUV, false, ErrUVEnforced},
		{FlagUV, false, ErrResponse},
		{FlagUV, true, ErrResponse},
	} {
		d, err := parseAuthData(authDataOf(rp.id, c.flags, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := d.checkFlags(rp, c.uv); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("flags %02x uv %v: %v", c.flags, c.uv, err)
		}
	}
	d, _ := parseAuthData(authDataOf("evil.example.org", FlagUP, nil, nil))
	if err := d.checkFlags(rp, false); !errors.Is(err, ErrResponse) {
		t.Fatalf("other RP: %v", err)
	}
}
