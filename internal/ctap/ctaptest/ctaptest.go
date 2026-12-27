// Package ctaptest is a software CTAP2 authenticator for tests (spec/05 §2.1): it speaks CTAPHID over the same
// ctap.Conn interface as a hidraw device and implements the part of CTAP 2.1 that internal/ctap uses:
// authenticatorGetInfo, MakeCredential and GetAssertion with hmac-secret, ClientPIN with the PIN/UV auth protocols 1
// and 2 (getPINRetries, getKeyAgreement, getPinToken, getPinUvAuthTokenUsingPinWithPermissions), the token
// permissions and their reset after a ceremony with user presence, built-in user verification, CTAPHID_INIT, CBOR,
// CANCEL and KEEPALIVE. Faults are injected through Config.
//
// The PIN/UV protocol primitives and the hmac-secret output come from core/crypto (the vectors in
// spec/test-vectors/ctap.json pin them); credentials sign with ECDSA P-256 (ES256), so the assertions verify with
// go-webauthn on the real server. Production code MUST NOT import this package.
package ctaptest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	stdsync "sync"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/ctap"
)

// Config configures an Authenticator.
type Config struct {
	// PIN is the PIN of the key; "" means no PIN is set (clientPin: false).
	PIN string
	// BuiltInUV reports built-in user verification (uv: true); UVFails makes it fail.
	BuiltInUV bool
	UVFails   bool
	// Protocols are the PIN/UV auth protocols offered, in order (default [2, 1]); OmitProtocols leaves the field out
	// (CTAP 2.0 keys, protocol 1).
	Protocols     []int
	OmitProtocols bool
	// Versions overrides the reported versions (default FIDO_2_0, FIDO_2_1).
	Versions []string
	// NoHMACSecret removes the hmac-secret extension.
	NoHMACSecret bool
	// NoPermissions reports pinUvAuthToken: false (CTAP 2.0: getPinToken only).
	NoPermissions bool
	// MaxCredentialCount is maxCredentialCountInList (0: absent).
	MaxCredentialCount int
	// BackupEligible sets the BE flag.
	BackupEligible bool
	// Deny makes the user refuse the touch (CTAP2_ERR_OPERATION_DENIED).
	Deny bool
	// Hang makes the key wait for a touch forever (until CTAPHID_CANCEL).
	Hang bool
	// Tamper rewrites a CBOR response (status byte included) of command cmd before it is framed.
	Tamper func(cmd byte, resp []byte) []byte
	// Faults of the authenticator data and the hmac-secret output.
	WrongRPIDHash bool // sign over SHA-256 of another RP id
	NoUVFlag      bool // leave UV out of the flags
	NoUPFlag      bool // leave UP out of the flags
	NoHMACOutput  bool // omit the hmac-secret output of an assertion
	// TokenSize overrides the size of the pinUvAuthToken (default 32).
	TokenSize int
	// StrayInit sends answers with a wrong nonce and packets on another channel before the INIT answer.
	StrayInit bool
	// Faults and properties of user verification for hmac-secret (07 KS-14c 2, KS-16).
	SameOutputWithoutUV bool // a faulty key: the same output with and without UV
	AlwaysUV            bool // alwaysUv: true; an assertion without UV is CTAP2_ERR_PUAT_REQUIRED
	ForceUV             bool // built-in UV runs even when the platform does not ask (UV set)
	// AttestationKey and AttestationChain give full attestation (packed with x5c, ES256, 05 SK-4a): the key signs,
	// the chain (DER, leaf first) goes into x5c. Without them the attestation is self attestation.
	AttestationKey   *ecdsa.PrivateKey
	AttestationChain [][]byte
	// CredProtectDefault is the credProtect level the key applies when the platform asks for none (0: 1);
	// level 3 hides the credential from assertions without UV (CTAP2_ERR_NO_CREDENTIALS).
	CredProtectDefault int
	// NoCredProtect removes the credProtect extension from authenticatorGetInfo.
	NoCredProtect bool
	// IgnoreCredProtect: a faulty key that reports the level asked for but stores level 1.
	IgnoreCredProtect bool
	// CredProtectReport is the credProtect level a registration reports (0: the level asked for, as a real key
	// does; negative: none); the credential keeps the level asked for.
	CredProtectReport int
	// OneOutput answers two hmac-secret salts with the output of the first only.
	OneOutput bool
	// CredMgmt is the command byte with which the key lists its Residents: 0x0a, 0x41 (before CTAP 2.1) or 0 (it cannot).
	CredMgmt  byte
	Residents []Resident
	// UnstableUV: a faulty key whose output with UV changes from one evaluation to the next.
	UnstableUV bool
}

// Resident is a passkey stored on the key.
type Resident struct {
	RPID, User, DisplayName string
	// ShownRPID is what the key stored of a long RPID ("": all of it).
	ShownRPID string
}

// Call records one CTAP2 command the authenticator received.
type Call struct {
	Cmd         byte
	CredProtect int // requested credProtect level of a registration
	Exclude     int // entries of the exclusion list
	SubCommand  int
	Options     map[string]bool
	Allow       int
	PinUvParam  bool
	HMACSecret  bool
	Permissions int
	RPID        string
	ClientData  []byte // clientDataHash
}

// Authenticator is a software CTAP2 authenticator. It is safe for concurrent use; every Conn shares its state.
type Authenticator struct {
	mu       stdsync.Mutex
	cfg      Config
	kak      *crypto.CTAPKey
	pinHash  []byte
	retries  int
	failures int
	token    crypto.Secret
	perms    int
	tokenRP  string
	creds    map[string]*credential
	nextCID  uint32
	calls    []Call
	aaguid   []byte
	unstable byte
	next     []map[int]any // the rest of a running enumeration
	nextSub  byte
}

type credential struct {
	rpIDHash []byte
	key      *ecdsa.PrivateKey
	withUV   []byte
	withoutU []byte
	user     []byte
	count    uint32
	protect  int
}

// New returns an authenticator.
func New(cfg Config) *Authenticator {
	if cfg.Protocols == nil {
		cfg.Protocols = []int{2, 1}
	}
	if cfg.Versions == nil {
		cfg.Versions = []string{"FIDO_2_0", "FIDO_2_1"}
	}
	a := &Authenticator{cfg: cfg, kak: crypto.GenerateCTAPKey(), retries: 8, creds: map[string]*credential{},
		nextCID: 0x01020304, aaguid: bytes.Repeat([]byte{0xaa}, 16)}
	if cfg.PIN != "" {
		h := sha256.Sum256([]byte(cfg.PIN))
		a.pinHash = h[:16]
	}
	return a
}

// Opener returns an opener with one connection to this authenticator per call.
func (a *Authenticator) Opener() ctap.Opener {
	return func() ([]ctap.Conn, error) { return []ctap.Conn{a.Conn()}, nil }
}

// Conn returns a new HID connection to the authenticator.
func (a *Authenticator) Conn() *Conn {
	return &Conn{a: a, out: make(chan []byte, 4096), in: map[uint32]*partial{}}
}

// Calls returns the CTAP2 commands received so far.
func (a *Authenticator) Calls() []Call {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Call(nil), a.calls...)
}

// Credentials returns the number of credentials created.
func (a *Authenticator) Credentials() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.creds)
}

// Retries returns the PIN retries left.
func (a *Authenticator) Retries() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.retries
}

// Replug simulates removing and inserting the key: the count of consecutive wrong PINs starts again (CTAP 2.1
// §6.5.5.7, PIN_AUTH_BLOCKED until a power cycle).
func (a *Authenticator) Replug() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failures = 0
}

// ClearPIN removes the PIN (a key reset without losing the credentials, for tests of keys without user
// verification).
func (a *Authenticator) ClearPIN() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pinHash = nil
}

// SetConfig replaces the configuration (credentials, PIN state and keys stay).
func (a *Authenticator) SetConfig(cfg Config) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cfg.Protocols == nil {
		cfg.Protocols = []int{2, 1}
	}
	if cfg.Versions == nil {
		cfg.Versions = []string{"FIDO_2_0", "FIDO_2_1"}
	}
	a.cfg = cfg
}

// Conn is one CTAPHID connection (ctap.Conn).
type Conn struct {
	a      *Authenticator
	out    chan []byte
	in     map[uint32]*partial
	closed bool
	hang   bool
}

type partial struct {
	cmd  byte
	size int
	data []byte
	seq  byte
}

// WriteReport receives one packet from the platform.
func (c *Conn) WriteReport(p []byte) error {
	if len(p) != ctap.ReportSize {
		return errors.New("ctaptest: report of the wrong size")
	}
	cid := binary.BigEndian.Uint32(p)
	if p[4]&0x80 != 0 {
		size := int(binary.BigEndian.Uint16(p[5:]))
		m := &partial{cmd: p[4], size: size, data: append([]byte{}, p[7:7+min(size, 57)]...)}
		c.in[cid] = m
		return c.complete(cid, m)
	}
	m, ok := c.in[cid]
	if !ok || p[4] != m.seq {
		return errors.New("ctaptest: unexpected continuation packet")
	}
	m.seq++
	m.data = append(m.data, p[5:5+min(m.size-len(m.data), 59)]...)
	return c.complete(cid, m)
}

func (c *Conn) complete(cid uint32, m *partial) error {
	if len(m.data) < m.size {
		return nil
	}
	delete(c.in, cid)
	c.handle(cid, m.cmd, m.data)
	return nil
}

// ReadReport returns the next packet for the platform or ctx.Err().
func (c *Conn) ReadReport(ctx context.Context) ([]byte, error) {
	select {
	case p := <-c.out:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close closes the connection.
func (c *Conn) Close() error {
	c.closed = true
	return nil
}

// Closed reports whether Close was called.
func (c *Conn) Closed() bool { return c.closed }

const (
	hidInit      = 0x86
	hidCBOR      = 0x90
	hidCancel    = 0x91
	hidKeepalive = 0xbb
	hidError     = 0xbf
	broadcast    = 0xffffffff
)

func (c *Conn) handle(cid uint32, cmd byte, data []byte) {
	switch cmd {
	case hidInit:
		c.init(cid, data)
	case hidCancel:
		if c.hang {
			c.hang = false
			c.send(cid, hidCBOR, []byte{0x2d})
		}
	case hidCBOR:
		if len(data) == 0 {
			c.send(cid, hidError, []byte{0x01})
			return
		}
		c.cbor(cid, data)
	default:
		c.send(cid, hidError, []byte{0x01})
	}
}

func (c *Conn) init(cid uint32, nonce []byte) {
	c.a.mu.Lock()
	newCID := c.a.nextCID
	c.a.nextCID++
	stray := c.a.cfg.StrayInit
	c.a.mu.Unlock()
	resp := func(n []byte) []byte {
		b := append([]byte{}, n...)
		b = binary.BigEndian.AppendUint32(b, newCID)
		return append(b, 2, 5, 4, 0, 0x05)
	}
	if stray {
		c.send(0x0badcafe, hidCBOR, []byte{0})                 // another channel
		c.send(cid, hidKeepalive, []byte{1})                   // another command
		c.send(cid, hidInit, resp(bytes.Repeat([]byte{9}, 8))) // another client's nonce
	}
	c.send(cid, hidInit, resp(nonce))
}

// send frames a message into packets.
func (c *Conn) send(cid uint32, cmd byte, data []byte) {
	p := make([]byte, ctap.ReportSize)
	binary.BigEndian.PutUint32(p, cid)
	p[4] = cmd
	binary.BigEndian.PutUint16(p[5:], uint16(len(data))) //nolint:gosec // test data below 7609 bytes
	n := copy(p[7:], data)
	c.out <- p
	for seq := byte(0); n < len(data); seq++ {
		p = make([]byte, ctap.ReportSize)
		binary.BigEndian.PutUint32(p, cid)
		p[4] = seq
		n += copy(p[5:], data[n:])
		c.out <- p
	}
}

var (
	enc = must(cbor.CTAP2EncOptions().EncMode())
	dec = must(cbor.DecOptions{}.DecMode())
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// CTAP2 status codes the authenticator returns.
const (
	ok                 = 0x00
	errInvalidCommand  = 0x01
	errInvalidParam    = 0x02
	errInvalidCBOR     = 0x12
	errMissingParam    = 0x14
	errExcluded        = 0x19
	errUnsupportedAlg  = 0x26
	errDenied          = 0x27
	errNoCredentials   = 0x2e
	errInvalidOption   = 0x2c
	errNotAllowed      = 0x30
	errPINInvalid      = 0x31
	errPINBlocked      = 0x32
	errPINAuthInvalid  = 0x33
	errPINAuthBlocked  = 0x34
	errPINNotSet       = 0x35
	errPUATRequired    = 0x36
	errInvalidSubcmd   = 0x3e
	errUVInvalid       = 0x3f
	errUnauthorizedPrm = 0x40
)

func (c *Conn) cbor(cid uint32, data []byte) {
	c.a.mu.Lock()
	cmd := data[0]
	var resp []byte
	up := false
	switch cmd {
	case 0x04:
		resp = c.a.getInfo()
	case 0x01:
		resp, up = c.a.makeCredential(data[1:])
	case 0x02:
		resp, up = c.a.getAssertion(data[1:])
	case 0x06:
		resp = c.a.clientPIN(data[1:])
	case 0x0a, 0x41:
		resp = c.a.credMgmt(cmd, data[1:])
	default:
		resp = []byte{errInvalidCommand}
	}
	cfg := c.a.cfg
	c.a.mu.Unlock()
	if up {
		c.send(cid, hidKeepalive, []byte{1})
		c.send(cid, hidKeepalive, []byte{2})
		c.send(cid, hidKeepalive, []byte{2})
	}
	if up && cfg.Hang {
		c.hang = true
		return
	}
	if cfg.Tamper != nil {
		resp = cfg.Tamper(cmd, resp)
	}
	c.send(cid, hidCBOR, resp)
}

func status(s byte) []byte { return []byte{s} }

func reply(v any) []byte { return append([]byte{ok}, must(enc.Marshal(v))...) }

func (a *Authenticator) getInfo() []byte {
	opts := map[string]bool{"rk": true, "up": true, "plat": false, "clientPin": a.pinHash != nil}
	if !a.cfg.NoPermissions {
		opts["pinUvAuthToken"] = true
	}
	if a.cfg.BuiltInUV {
		opts["uv"] = true
	}
	switch a.cfg.CredMgmt {
	case 0x0a:
		opts["credMgmt"] = true
	case 0x41:
		opts["credentialMgmtPreview"] = true
	}
	info := map[int]any{1: a.cfg.Versions, 3: a.aaguid, 4: opts, 5: 1200, 8: 128}
	if a.cfg.AlwaysUV {
		opts["alwaysUv"] = true
	}
	switch {
	case a.cfg.NoHMACSecret:
	case a.cfg.NoCredProtect:
		info[2] = []string{"hmac-secret"}
	default:
		info[2] = []string{"credProtect", "hmac-secret"}
	}
	if !a.cfg.OmitProtocols {
		info[6] = a.cfg.Protocols
	}
	if a.cfg.MaxCredentialCount > 0 {
		info[7] = a.cfg.MaxCredentialCount
	}
	a.calls = append(a.calls, Call{Cmd: 0x04})
	return reply(info)
}

type cose struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type descriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

type hmacInput struct {
	KeyAgreement cose   `cbor:"1,keyasint"`
	SaltEnc      []byte `cbor:"2,keyasint"`
	SaltAuth     []byte `cbor:"3,keyasint"`
	Protocol     int    `cbor:"4,keyasint"`
}

type mcReq struct {
	ClientDataHash []byte `cbor:"1,keyasint"`
	RP             struct {
		ID string `cbor:"id"`
	} `cbor:"2,keyasint"`
	User struct {
		ID []byte `cbor:"id"`
	} `cbor:"3,keyasint"`
	Params []struct {
		Alg int `cbor:"alg"`
	} `cbor:"4,keyasint"`
	Exclude    []descriptor    `cbor:"5,keyasint"`
	Extensions map[string]any  `cbor:"6,keyasint"`
	Options    map[string]bool `cbor:"7,keyasint"`
	Param      []byte          `cbor:"8,keyasint"`
	Protocol   int             `cbor:"9,keyasint"`
}

type gaReq struct {
	RPID           string                     `cbor:"1,keyasint"`
	ClientDataHash []byte                     `cbor:"2,keyasint"`
	Allow          []descriptor               `cbor:"3,keyasint"`
	Extensions     map[string]cbor.RawMessage `cbor:"4,keyasint"`
	Options        map[string]bool            `cbor:"5,keyasint"`
	Param          []byte                     `cbor:"6,keyasint"`
	Protocol       int                        `cbor:"7,keyasint"`
}

type pinReq struct {
	Protocol     int    `cbor:"1,keyasint"`
	SubCommand   int    `cbor:"2,keyasint"`
	KeyAgreement *cose  `cbor:"3,keyasint"`
	PinHashEnc   []byte `cbor:"6,keyasint"`
	Permissions  int    `cbor:"9,keyasint"`
	RPID         string `cbor:"10,keyasint"`
}

// level returns a credProtect level of a request (0: none or malformed).
func level(v any) int {
	n, isInt := v.(uint64)
	if !isInt || n > 3 {
		return 0
	}
	return int(n)
}

func optionOr(opts map[string]bool, k string, def bool) bool {
	v, ok := opts[k]
	if !ok {
		return def
	}
	return v
}

// verify checks user verification of a command: a pinUvAuthParam over clientDataHash with a token of permission
// perm (and the RP id, if the token names one) or built-in UV. It returns the status and whether UV happened.
func (a *Authenticator) verify(param []byte, proto int, opts map[string]bool, cdh []byte, perm int,
	rp string) (byte, bool) {
	if param != nil {
		if a.token == nil {
			return errPINAuthInvalid, false
		}
		if err := crypto.CTAPVerify(proto, a.token, cdh, param); err != nil {
			return errPINAuthInvalid, false
		}
		if a.perms&perm == 0 {
			return errUnauthorizedPrm, false
		}
		if a.tokenRP != "" && a.tokenRP != rp {
			return errUnauthorizedPrm, false
		}
		return ok, true
	}
	if optionOr(opts, "uv", false) {
		if !a.cfg.BuiltInUV {
			return errInvalidOption, false
		}
		if a.cfg.UVFails {
			return errUVInvalid, false
		}
		return ok, true
	}
	return ok, false
}

// presence asks for the touch; with a token it then clears the token's permissions (CTAP 2.1).
func (a *Authenticator) presence() byte {
	if a.cfg.Deny {
		return errDenied
	}
	a.perms = 0
	return ok
}

func (a *Authenticator) makeCredential(data []byte) ([]byte, bool) {
	var r mcReq
	if err := dec.Unmarshal(data, &r); err != nil {
		return status(errInvalidCBOR), false
	}
	call := Call{Cmd: 0x01, Options: r.Options, PinUvParam: r.Param != nil, ClientData: r.ClientDataHash,
		HMACSecret: r.Extensions["hmac-secret"] == true, CredProtect: level(r.Extensions["credProtect"]),
		Exclude: len(r.Exclude)}
	a.calls = append(a.calls, call)
	if len(r.ClientDataHash) != 32 || r.RP.ID == "" || len(r.User.ID) == 0 {
		return status(errMissingParam), false
	}
	es256 := false
	for _, p := range r.Params {
		es256 = es256 || p.Alg == -7
	}
	if !es256 {
		return status(errUnsupportedAlg), false
	}
	rpHash := sha256.Sum256([]byte(r.RP.ID))
	for _, ex := range r.Exclude {
		if c, found := a.creds[string(ex.ID)]; found && bytes.Equal(c.rpIDHash, rpHash[:]) {
			return status(errExcluded), true
		}
	}
	st, uv := a.verify(r.Param, r.Protocol, r.Options, r.ClientDataHash, 0x01, r.RP.ID)
	if st != ok {
		return status(st), false
	}
	if !uv && a.pinHash != nil {
		return status(errPUATRequired), false
	}
	if st := a.presence(); st != ok {
		return status(st), true
	}
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	id := random(48)
	c := &credential{rpIDHash: rpHash[:], key: key, withUV: random(32), withoutU: random(32), user: r.User.ID,
		protect: max(a.cfg.CredProtectDefault, 1)}
	if call.CredProtect > 0 && !a.cfg.NoCredProtect && !a.cfg.IgnoreCredProtect {
		c.protect = call.CredProtect
	}
	if a.cfg.SameOutputWithoutUV {
		c.withoutU = c.withUV
	}
	a.creds[string(id)] = c
	hmac := call.HMACSecret && !a.cfg.NoHMACSecret
	flags := a.flags(true, uv) | 0x40
	if hmac || (call.CredProtect > 0 && !a.cfg.NoCredProtect) {
		flags |= 0x80
	}
	pub := must(key.PublicKey.ECDH()).Bytes()
	ad := append(a.rpHash(rpHash[:]), flags)
	ad = binary.BigEndian.AppendUint32(ad, c.count)
	ad = append(ad, a.aaguid...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(id))) //nolint:gosec // 48
	ad = append(ad, id...)
	ad = append(ad, must(enc.Marshal(cose{Kty: 2, Alg: -7, Crv: 1, X: pub[1:33], Y: pub[33:]}))...)
	ext := map[string]any{}
	if hmac {
		ext["hmac-secret"] = true
	}
	if call.CredProtect > 0 && !a.cfg.NoCredProtect {
		ext["credProtect"] = call.CredProtect // echoed like a real key does
		if a.cfg.CredProtectReport > 0 {
			ext["credProtect"] = a.cfg.CredProtectReport
		}
		if a.cfg.CredProtectReport < 0 {
			delete(ext, "credProtect")
		}
	}
	if len(ext) > 0 {
		ad = append(ad, must(enc.Marshal(ext))...)
	}
	if a.cfg.AttestationKey != nil {
		st := map[string]any{"alg": -7, "sig": sign(a.cfg.AttestationKey, ad, r.ClientDataHash), "x5c": a.cfg.AttestationChain}
		return reply(map[int]any{1: "packed", 2: ad, 3: st}), true
	}
	sig := sign(key, ad, r.ClientDataHash)
	return reply(map[int]any{1: "packed", 2: ad, 3: map[string]any{"alg": -7, "sig": sig}}), true
}

func (a *Authenticator) rpHash(h []byte) []byte {
	if a.cfg.WrongRPIDHash {
		o := sha256.Sum256([]byte("evil.example.org"))
		return o[:]
	}
	return append([]byte{}, h...)
}

func (a *Authenticator) flags(up, uv bool) byte {
	var f byte
	if up && !a.cfg.NoUPFlag {
		f |= 0x01
	}
	if uv && !a.cfg.NoUVFlag {
		f |= 0x04
	}
	if a.cfg.BackupEligible {
		f |= 0x08
	}
	return f
}

func sign(key *ecdsa.PrivateKey, ad, cdh []byte) []byte {
	h := sha256.Sum256(append(append([]byte{}, ad...), cdh...))
	return must(ecdsa.SignASN1(rand.Reader, key, h[:]))
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func (a *Authenticator) getAssertion(data []byte) ([]byte, bool) {
	var r gaReq
	if err := dec.Unmarshal(data, &r); err != nil {
		return status(errInvalidCBOR), false
	}
	_, hasHMAC := r.Extensions["hmac-secret"]
	a.calls = append(a.calls, Call{Cmd: 0x02, Options: r.Options, Allow: len(r.Allow), PinUvParam: r.Param != nil,
		HMACSecret: hasHMAC, ClientData: r.ClientDataHash, RPID: r.RPID})
	if len(r.ClientDataHash) != 32 || r.RPID == "" {
		return status(errMissingParam), false
	}
	rpHash := sha256.Sum256([]byte(r.RPID))
	var c *credential
	var id []byte
	for _, d := range r.Allow {
		if found, ok := a.creds[string(d.ID)]; ok && bytes.Equal(found.rpIDHash, rpHash[:]) {
			c, id = found, d.ID
			break
		}
	}
	if c == nil {
		return status(errNoCredentials), false
	}
	st, uv := a.verify(r.Param, r.Protocol, r.Options, r.ClientDataHash, 0x02, r.RPID)
	if st != ok {
		return status(st), false
	}
	if !uv && c.protect == 3 {
		return status(errNoCredentials), false
	}
	up := optionOr(r.Options, "up", true)
	if !uv && up && a.cfg.AlwaysUV {
		return status(errPUATRequired), false
	}
	if !uv && up && a.cfg.ForceUV && a.cfg.BuiltInUV {
		uv = true
	}
	if up {
		if st := a.presence(); st != ok {
			return status(st), true
		}
	}
	flags := a.flags(up, uv)
	var ext []byte
	if hasHMAC && !a.cfg.NoHMACSecret {
		out, st := a.hmacSecret(r.Extensions["hmac-secret"], c, uv)
		if st != ok {
			return status(st), up
		}
		if !a.cfg.NoHMACOutput {
			flags |= 0x80
			ext = must(enc.Marshal(map[string][]byte{"hmac-secret": out}))
		}
	}
	c.count++
	ad := append(a.rpHash(rpHash[:]), flags)
	ad = binary.BigEndian.AppendUint32(ad, c.count)
	ad = append(ad, ext...)
	sig := sign(c.key, ad, r.ClientDataHash)
	return reply(map[int]any{1: descriptor{ID: id, Type: "public-key"}, 2: ad, 3: sig}), up
}

func (a *Authenticator) hmacSecret(raw cbor.RawMessage, c *credential, uv bool) ([]byte, byte) {
	var in hmacInput
	if err := dec.Unmarshal(raw, &in); err != nil {
		return nil, errInvalidCBOR
	}
	proto := in.Protocol
	if proto == 0 {
		proto = 1
	}
	shared, err := a.kak.Shared(proto, in.KeyAgreement.X, in.KeyAgreement.Y)
	if err != nil {
		return nil, errInvalidParam
	}
	if err := crypto.CTAPVerify(proto, shared, in.SaltEnc, in.SaltAuth); err != nil {
		return nil, errPINAuthInvalid
	}
	salts, err := crypto.CTAPDecrypt(proto, shared, in.SaltEnc)
	if err != nil || (len(salts) != 32 && len(salts) != 64) {
		return nil, errInvalidParam
	}
	secret := c.withoutU
	if uv {
		secret = c.withUV
	}
	var out []byte
	for i := 0; i < len(salts); i += 32 {
		out = append(out, must(crypto.CTAPHMACSecret(secret, salts[i:i+32]))...)
	}
	if a.cfg.OneOutput {
		out = out[:32]
	}
	if a.cfg.UnstableUV && uv {
		a.unstable++
		out[0] ^= a.unstable
	}
	return must(crypto.CTAPEncrypt(proto, shared, out)), ok
}

func (a *Authenticator) clientPIN(data []byte) []byte {
	var r pinReq
	if err := dec.Unmarshal(data, &r); err != nil {
		return status(errInvalidCBOR)
	}
	a.calls = append(a.calls, Call{Cmd: 0x06, SubCommand: r.SubCommand, Permissions: r.Permissions, RPID: r.RPID})
	supported := false
	for _, p := range a.cfg.Protocols {
		supported = supported || p == r.Protocol
	}
	if !supported {
		return status(errInvalidParam)
	}
	switch r.SubCommand {
	case 0x01:
		return reply(map[int]any{3: a.retries})
	case 0x02:
		x, y := a.kak.Public()
		return reply(map[int]any{1: cose{Kty: 2, Alg: -25, Crv: 1, X: x, Y: y}})
	case 0x05:
		return a.pinToken(r, 0x03, "")
	case 0x09:
		if a.cfg.NoPermissions {
			return status(errInvalidSubcmd)
		}
		if r.Permissions == 0 {
			return status(errMissingParam)
		}
		return a.pinToken(r, r.Permissions, r.RPID)
	}
	return status(errInvalidSubcmd)
}

func (a *Authenticator) pinToken(r pinReq, perms int, rp string) []byte {
	if a.pinHash == nil {
		return status(errPINNotSet)
	}
	if a.retries == 0 {
		return status(errPINBlocked)
	}
	if r.KeyAgreement == nil || r.PinHashEnc == nil {
		return status(errMissingParam)
	}
	shared, err := a.kak.Shared(r.Protocol, r.KeyAgreement.X, r.KeyAgreement.Y)
	if err != nil {
		return status(errInvalidParam)
	}
	h, err := crypto.CTAPDecrypt(r.Protocol, shared, r.PinHashEnc)
	if err != nil {
		return status(errInvalidParam)
	}
	a.retries--
	if !bytes.Equal(h, a.pinHash) {
		a.kak = crypto.GenerateCTAPKey()
		a.failures++
		if a.retries == 0 {
			return status(errPINBlocked)
		}
		if a.failures >= 3 {
			return status(errPINAuthBlocked)
		}
		return status(errPINInvalid)
	}
	a.retries, a.failures = 8, 0
	size := 32
	if a.cfg.TokenSize > 0 {
		size = a.cfg.TokenSize
	}
	a.token, a.perms, a.tokenRP = random(size), perms, rp
	return reply(map[int]any{2: must(crypto.CTAPEncrypt(r.Protocol, shared, a.token))})
}

type mgmtReq struct {
	SubCommand byte            `cbor:"1,keyasint"`
	Params     cbor.RawMessage `cbor:"2,keyasint"`
	Protocol   int             `cbor:"3,keyasint"`
	Param      []byte          `cbor:"4,keyasint"`
}

// credMgmt lists the residents (CTAP 2.1 §6.8.3, §6.8.4). Another command than the next one ends an enumeration.
func (a *Authenticator) credMgmt(cmd byte, data []byte) []byte {
	var r mgmtReq
	if err := dec.Unmarshal(data, &r); err != nil {
		return status(errInvalidCBOR)
	}
	a.calls = append(a.calls, Call{Cmd: cmd, SubCommand: int(r.SubCommand), PinUvParam: r.Param != nil})
	if cmd != a.cfg.CredMgmt {
		return status(errInvalidCommand)
	}
	var list []map[int]any
	switch r.SubCommand {
	case 0x03, 0x05:
		if r.SubCommand != a.nextSub || len(a.next) == 0 {
			return status(errNotAllowed)
		}
		first := a.next[0]
		a.next = a.next[1:]
		return reply(first)
	case 0x02:
		if r.Params != nil {
			return status(errInvalidCBOR)
		}
		list = a.residentRPs()
	case 0x04:
		var p struct {
			RPIDHash []byte `cbor:"1,keyasint"`
		}
		if err := dec.Unmarshal(r.Params, &p); err != nil {
			return status(errInvalidCBOR)
		}
		list = a.residentCreds(p.RPIDHash)
	default:
		return status(errInvalidSubcmd)
	}
	a.next, a.nextSub = nil, r.SubCommand+1
	if r.Param == nil {
		return status(errPUATRequired)
	}
	if st, _ := a.verify(r.Param, r.Protocol, nil, append([]byte{r.SubCommand}, r.Params...), a.mgmtPerm(), ""); st != ok {
		return status(st)
	}
	if len(list) == 0 {
		return status(errNoCredentials)
	}
	list[0][map[byte]int{0x02: 5, 0x04: 9}[r.SubCommand]] = len(list)
	a.next = list[1:]
	return reply(list[0])
}

// mgmtPerm is the permission that a token needs: a token of getPinToken has none for credential management, but the keys before
// CTAP 2.1 that only know it accept it.
func (a *Authenticator) mgmtPerm() int {
	if a.cfg.NoPermissions {
		return 0x03
	}
	return 0x04
}

func (a *Authenticator) residentRPs() []map[int]any {
	var out []map[int]any
	seen := map[string]bool{}
	for _, r := range a.cfg.Residents {
		if seen[r.RPID] {
			continue
		}
		seen[r.RPID] = true
		id := r.RPID
		if r.ShownRPID != "" {
			id = r.ShownRPID
		}
		h := sha256.Sum256([]byte(r.RPID))
		out = append(out, map[int]any{3: map[string]any{"id": id}, 4: h[:]})
	}
	return out
}

func (a *Authenticator) residentCreds(rpIDHash []byte) []map[int]any {
	var out []map[int]any
	for _, r := range a.cfg.Residents {
		if h := sha256.Sum256([]byte(r.RPID)); !bytes.Equal(h[:], rpIDHash) {
			continue
		}
		user := map[string]any{"id": random(16)}
		if r.User != "" {
			user["name"] = r.User
		}
		if r.DisplayName != "" {
			user["displayName"] = r.DisplayName
		}
		out = append(out, map[int]any{6: user, 7: descriptor{ID: random(32), Type: "public-key"},
			8: cose{Kty: 2, Alg: -7, Crv: 1, X: random(32), Y: random(32)}, 10: 1})
	}
	return out
}
