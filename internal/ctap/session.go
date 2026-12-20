package ctap

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Prompt is how a ceremony asks the user.
type Prompt interface {
	// PIN returns the PIN of the security key; retries is the number of attempts the key has left (-1 if unknown).
	// The caller may wipe the returned slice; an error aborts the ceremony.
	PIN(retries int) ([]byte, error)
	// Touch asks the user to touch the security key (the key waits for user presence).
	Touch()
}

// PIN limits (SK-6, CTAP 2.1 §6.5.1).
const (
	minPINRunes = 4
	maxPINBytes = 63
	pinHashSize = 16
	// maxPINAttempts bounds the PIN prompts of one token request (a key blocks after 3 wrong PINs in a row anyway).
	maxPINAttempts = 8
	prfSize        = 32
	// maxSalts is the number of hmac-secret salts in one assertion (SK-8: salt1 and the optional salt2).
	maxSalts = 2
	// pinTTL bounds how long a session keeps the PIN hash (07 KS-14e: one setup ceremony, at most 5 minutes).
	pinTTL = 5 * time.Minute
	// credProtectOptional is credProtect level 1, userVerificationOptional (07 KS-9: the silent probe finds it).
	credProtectOptional = 1
	// credProtectRequired is credProtect level 3, userVerificationRequired (spec/16 PQ-1a).
	credProtectRequired = 3
)

// Session runs ceremonies on one authenticator. It asks for the PIN at most once and keeps only its 16-byte hash
// until Close or for at most 5 minutes (SK-6, 07 KS-14e): a registration needs two pinUvAuthTokens, because a token
// loses its permissions after a ceremony with user presence. The hash is bound to this session's connection; it is
// never sent to another authenticator.
type Session struct {
	a  *Authenticator
	rp RP
	p  Prompt
	// mu guards the PIN hash against the timer that wipes it after pinTTL.
	mu      sync.Mutex
	pinHash crypto.Secret
	pinAt   time.Time
	pinGen  uint64 // counts the hashes kept, so that a late timer wipes only its own
	expiry  *time.Timer
	now     func() time.Time
}

// NewSession returns a session on a for the relying party rp (the account's pinned RP ID, SK-1).
func NewSession(a *Authenticator, rp RP, p Prompt) *Session {
	return &Session{a: a, rp: rp, p: p, now: wallClock}
}

// wallClock is the time without Go's monotonic reading, which stops during suspend: a laptop closed in the middle
// of a setup ceremony counts the hours it slept (07 KS-14e).
func wallClock() time.Time { return time.Now().Round(0) }

// Close overwrites the PIN hash.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wipePIN()
}

// wipePIN overwrites the PIN hash and stops its timer (s.mu held).
func (s *Session) wipePIN() {
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	s.pinHash.Wipe()
	s.pinHash = nil
}

// keepPIN stores a new PIN hash and wipes it after pinTTL even if the session is not used again (s.mu held).
func (s *Session) keepPIN(h crypto.Secret) {
	s.pinGen++
	s.pinHash, s.pinAt = h, s.now()
	gen := s.pinGen
	s.expiry = time.AfterFunc(pinTTL, func() { s.expire(gen) })
}

// expire is the timer of keepPIN: it wipes the hash of generation gen if that is still the one kept.
func (s *Session) expire(gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pinGen == gen {
		s.wipePIN()
	}
}

// uvAuth is the user verification of one command: built-in (option uv) or a pinUvAuthToken.
type uvAuth struct {
	builtIn bool
	token   crypto.Secret
	proto   int
}

// verification returns the user verification for a command with permission perm (SK-5): built-in UV when the key
// reports uv: true, else a PIN token when a PIN is set, else ErrNoUV.
func (s *Session) verification(ctx context.Context, perm int) (*uvAuth, error) {
	if s.a.info.BuiltInUV() {
		return &uvAuth{builtIn: true}, nil
	}
	if !s.a.info.PINSet() {
		return nil, ErrNoUV
	}
	return s.pinToken(ctx, perm)
}

// options returns the command options and sets the pinUvAuthParam over clientDataHash.
func (u *uvAuth) apply(opts map[string]bool, cdh []byte) ([]byte, int) {
	if u.builtIn {
		opts["uv"] = true
		return nil, 0
	}
	param, err := crypto.CTAPAuthenticate(u.proto, u.token, cdh)
	invariant(err) // the token was checked by pinToken
	return param, u.proto
}

// pinToken asks for the PIN (once per session) and gets a pinUvAuthToken. A wrong PIN asks again; the key decides
// when to block (SK-6).
func (s *Session) pinToken(ctx context.Context, perm int) (*uvAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	proto := s.a.info.protocol()
	for range maxPINAttempts {
		if s.now().Sub(s.pinAt) > pinTTL {
			s.wipePIN() // a no-op without a hash
		}
		if s.pinHash == nil {
			h, err := s.askPIN(ctx, proto)
			if err != nil {
				return nil, err
			}
			s.keepPIN(h)
		}
		token, err := s.token(ctx, proto, perm)
		if errors.Is(err, StatusError(statusPINInvalid)) {
			s.wipePIN()
			continue
		}
		if err != nil {
			return nil, err
		}
		return &uvAuth{token: token, proto: proto}, nil
	}
	return nil, StatusError(statusPINInvalid)
}

// askPIN shows the remaining retries, reads the PIN and returns LEFT(SHA-256(NFC(PIN)), 16).
func (s *Session) askPIN(ctx context.Context, proto int) (crypto.Secret, error) {
	retries := -1
	var resp clientPINResp
	if err := s.a.command(ctx, cmdClientPIN, clientPINReq{Protocol: proto, SubCommand: pinGetRetries}, &resp,
		nil); err == nil {
		if resp.Retries != nil {
			retries = *resp.Retries
		}
	}
	pin, err := s.p.PIN(retries)
	if err != nil {
		return nil, err
	}
	defer clear(pin)
	return pinHash(pin)
}

// pinHash normalises the PIN to NFC, checks its length and returns LEFT(SHA-256(PIN), 16) (SK-6).
func pinHash(pin []byte) (crypto.Secret, error) {
	p := norm.NFC.Bytes(pin)
	defer clear(p)
	if utf8.RuneCount(p) < minPINRunes {
		return nil, ErrPINPolicy
	}
	if len(p) > maxPINBytes {
		return nil, ErrPINPolicy
	}
	h := sha256.Sum256(p)
	defer clear(h[:])
	return crypto.Secret(append([]byte{}, h[:pinHashSize]...)), nil
}

// token gets a pinUvAuthToken with the PIN hash under a fresh key agreement: with permissions and the RP id when the
// key supports them (pinUvAuthToken: true), else with getPinToken (CTAP 2.0).
func (s *Session) token(ctx context.Context, proto, perm int) (crypto.Secret, error) {
	k, shared, err := s.agree(ctx, proto)
	if err != nil {
		return nil, err
	}
	enc, err := crypto.CTAPEncrypt(proto, shared, s.pinHash)
	invariant(err) // a 16-byte hash under a checked shared secret
	req := clientPINReq{Protocol: proto, SubCommand: pinGetToken, KeyAgreement: coseOf(k), PinHashEnc: enc}
	if s.a.info.Options["pinUvAuthToken"] {
		req.SubCommand, req.Permissions, req.RPID = pinGetTokenWithPerms, perm, s.rp.id
	}
	var resp clientPINResp
	if err := s.a.command(ctx, cmdClientPIN, req, &resp, nil); err != nil {
		return nil, err
	}
	token, err := crypto.CTAPDecrypt(proto, shared, resp.Token)
	if err != nil {
		return nil, ErrResponse
	}
	if err := checkToken(proto, token); err != nil {
		return nil, err
	}
	return token, nil
}

// checkToken accepts a 16- or 32-byte token for protocol 1 and a 32-byte token for protocol 2.
func checkToken(proto int, token []byte) error {
	if len(token) == 32 {
		return nil
	}
	if proto == crypto.CTAPProtocol2 {
		return ErrResponse
	}
	if len(token) == 16 {
		return nil
	}
	return ErrResponse
}

// agree runs getKeyAgreement and returns a fresh platform key and the shared secret of protocol proto.
func (s *Session) agree(ctx context.Context, proto int) (*crypto.CTAPKey, crypto.Secret, error) {
	var resp clientPINResp
	if err := s.a.command(ctx, cmdClientPIN, clientPINReq{Protocol: proto, SubCommand: pinGetKeyAgreement}, &resp,
		nil); err != nil {
		return nil, nil, err
	}
	peer := resp.KeyAgreement
	if peer == nil {
		return nil, nil, ErrResponse
	}
	if peer.Kty != coseKtyEC2 {
		return nil, nil, ErrResponse
	}
	if peer.Crv != coseCrvP256 {
		return nil, nil, ErrResponse
	}
	k := crypto.GenerateCTAPKey()
	shared, err := k.Shared(proto, peer.X, peer.Y)
	if err != nil {
		return nil, nil, ErrResponse
	}
	return k, shared, nil
}

func coseOf(k *crypto.CTAPKey) *coseKey {
	x, y := k.Public()
	return &coseKey{Kty: coseKtyEC2, Alg: coseAlgECDH, Crv: coseCrvP256, X: x, Y: y}
}

// Registration is a new credential (SK-4 steps 2 and 3).
type Registration struct {
	// CredentialID is the id of the new credential.
	CredentialID []byte
	// Response is the PublicKeyCredential JSON with an attestation of format none, for FinishWebAuthnRegistration.
	Response []byte
	// BackupEligible is the BE flag (the authority's synced field, 02 §3).
	BackupEligible bool
	// AAGUID is the authenticator's model id from the attested credential data (16 bytes; zero for keys that hide
	// it). It is kept only in the device record (07 KS-9 check); the Response carries a zero AAGUID (SK-4 step 3).
	AAGUID []byte
	// Attestation is what the key attested, for the local check of SK-4a only; it never leaves the client.
	Attestation Attestation
	// CredProtect is the credProtect level the key reports for the credential (0: none).
	CredProtect int
}

// Attestation is the raw attestation of a registration (05 SK-4a): the statement's format, its CBOR, the
// authenticator data and the client data hash it signs.
type Attestation struct {
	Fmt            string
	Statement      []byte
	AuthData       []byte
	ClientDataHash []byte
}

// Register creates a non-discoverable credential with hmac-secret and user verification over the server's options
// (SK-4 steps 2 and 3).
func (s *Session) Register(ctx context.Context, o *CreationOptions) (*Registration, error) {
	if !s.a.info.HMACSecret() {
		return nil, ErrNoHMACSecret
	}
	uv, err := s.verification(ctx, permMakeCredential)
	if err != nil {
		return nil, err
	}
	cd := clientData(typeCreate, o.Challenge, s.rp)
	cdh := clientDataHash(cd)
	req := makeCredentialReq{ClientDataHash: cdh, RP: rpEntity{ID: s.rp.id, Name: "Symbolon"},
		User:       userEntity{ID: o.UserID, Name: o.UserName, DisplayName: o.UserDisplayName},
		Extensions: &mcExtensions{HMACSecret: true}, Options: map[string]bool{"rk": false}}
	if o.credProtect > 0 && s.a.info.CredProtect() {
		req.Extensions.CredProtect = o.credProtect
	}
	for _, alg := range o.Algorithms {
		req.Params = append(req.Params, credParam{Alg: alg, Type: credTypeName})
	}
	for _, id := range o.Exclude {
		req.Exclude = append(req.Exclude, credDescriptor{ID: id, Type: credTypeName})
	}
	req.PinUvAuthParam, req.Protocol = uv.apply(req.Options, cdh)
	uv.token.Wipe()
	var resp makeCredentialResp
	if err := s.a.command(ctx, cmdMakeCredential, req, &resp, s.p.Touch); err != nil {
		return nil, err
	}
	d, err := parseAuthData(resp.AuthData)
	if err != nil {
		return nil, err
	}
	if err := d.check(s.rp); err != nil {
		return nil, err
	}
	if d.flags&FlagAT == 0 {
		return nil, ErrResponse
	}
	if !d.hmacSecretCreated() {
		return nil, ErrNoHMACSecret
	}
	att := noneAttestation(d.anonymised())
	return &Registration{CredentialID: d.credentialID, BackupEligible: d.flags&FlagBE != 0,
		AAGUID: bytes.Clone(d.aaguid), CredProtect: d.credProtect(),
		Attestation: Attestation{Fmt: resp.Fmt, Statement: bytes.Clone(resp.AttStmt), AuthData: bytes.Clone(resp.AuthData),
			ClientDataHash: cdh},
		Response: credentialResponse(d.credentialID, attestationResponseJSON{ClientDataJSON: b64(cd),
			AttestationObject: b64(att), Transports: []string{"usb"}})}, nil
}

// Assertion is an assertion of one credential (SK-7 step 4).
type Assertion struct {
	// CredentialID is the credential that signed.
	CredentialID []byte
	// Response is the PublicKeyCredential JSON for FinishWebAuthnLogin (no PRF results).
	Response []byte
	// PRF is the 32-byte hmac-secret output for the salt, or nil without a salt. It never leaves the client.
	PRF crypto.Secret
	// PRF2 is the output for the second salt (AssertTwo), else nil.
	PRF2 crypto.Secret
}

// Assert gets an assertion of credential over challenge with user presence and verification. With a 32-byte salt
// it evaluates hmac-secret as well (SK-7 step 4, SK-8).
func (s *Session) Assert(ctx context.Context, challenge, credential, salt []byte) (*Assertion, error) {
	var salts [][]byte
	if salt != nil {
		salts = [][]byte{salt}
	}
	return s.assert(ctx, challenge, credential, salts, true)
}

// AssertTwo gets an assertion with user presence and verification that evaluates hmac-secret for two 32-byte salts
// at once (SK-8, 07 KS-13a: the authority's salt and the lock's salt with one touch).
func (s *Session) AssertTwo(ctx context.Context, challenge, credential, salt1, salt2 []byte) (*Assertion, error) {
	return s.assert(ctx, challenge, credential, [][]byte{salt1, salt2}, true)
}

// EvaluateWithoutUV evaluates hmac-secret for salt with user presence and without user verification: the
// exceptions of 05 SK-3 and SK-5 for the measurement of 07 KS-14c 2 and the touch-only unlock of KS-16. The output
// never derives an authority or a persistent key. ErrUVEnforced: the key reports alwaysUv, answers
// CTAP2_ERR_PUAT_REQUIRED or CTAP2_ERR_NO_CREDENTIALS (credProtect), or sets UV anyway. NO_CREDENTIALS cannot be
// told apart from a key that does not hold the credential (credProtect 3 hides it from the silent probe as well):
// callers run this only on the connection where an evaluation with UV just found the credential (KS-14c 2, KS-16
// creation), and at a touch-only unlock (KS-16 use) treat every error as "unlock with UV" (KS-10), never as a
// reason to turn KS-16 off.
func (s *Session) EvaluateWithoutUV(ctx context.Context, credential, salt []byte) (crypto.Secret, error) {
	if s.a.info.AlwaysUV() {
		return nil, ErrUVEnforced
	}
	a, err := s.assert(ctx, randomBytes(32), credential, [][]byte{salt}, false)
	if errors.Is(err, StatusError(statusPUATRequired)) {
		return nil, ErrUVEnforced
	}
	if errors.Is(err, ErrNoCredential) {
		return nil, ErrUVEnforced
	}
	if err != nil {
		return nil, err
	}
	return a.PRF, nil
}

// MeasureUV is the measurement of 07 KS-14c 2: right after the UV output uvOutput of credential for salt, one
// evaluation without UV. nil: the outputs differ (the key separates them; KS-16 is possible). ErrUVEnforced: the
// key enforces verification (passed; no KS-16). ErrNoUVSeparation: equal outputs (failed). Any other error fails as
// well. The output without UV is wiped before MeasureUV returns. It finds faulty keys, not malicious ones.
func (s *Session) MeasureUV(ctx context.Context, credential, salt []byte, uvOutput crypto.Secret) error {
	if len(uvOutput) != prfSize {
		return ErrOptions
	}
	out, err := s.EvaluateWithoutUV(ctx, credential, salt)
	if err != nil {
		return err
	}
	defer out.Wipe()
	if hmac.Equal(out, uvOutput) {
		return ErrNoUVSeparation
	}
	return nil
}

// assert gets an assertion of credential over challenge with user presence, with user verification if uv, and
// evaluates hmac-secret for 0, 1 or 2 salts.
func (s *Session) assert(ctx context.Context, challenge, credential []byte, salts [][]byte, uv bool) (*Assertion,
	error) {
	var u *uvAuth
	if uv {
		v, err := s.verification(ctx, permGetAssertion)
		if err != nil {
			return nil, err
		}
		u = v
	}
	cd := clientData(typeGet, challenge, s.rp)
	cdh := clientDataHash(cd)
	req := getAssertionReq{RPID: s.rp.id, ClientDataHash: cdh,
		Allow: []credDescriptor{{ID: credential, Type: credTypeName}}, Options: map[string]bool{"up": true}}
	proto := s.a.info.protocol()
	var shared crypto.Secret
	defer func() { shared.Wipe() }()
	if len(salts) > 0 {
		in, sh, err := s.hmacSecret(ctx, proto, salts)
		if err != nil {
			return nil, err
		}
		req.Extensions, shared = &gaExtensions{HMACSecret: in}, sh
	}
	if u != nil {
		req.PinUvAuthParam, req.Protocol = u.apply(req.Options, cdh)
		u.token.Wipe()
	}
	var resp getAssertionResp
	if err := s.a.command(ctx, cmdGetAssertion, req, &resp, s.p.Touch); err != nil {
		return nil, err
	}
	if err := sameCredential(resp.Credential, credential); err != nil {
		return nil, err
	}
	d, err := parseAuthData(resp.AuthData)
	if err != nil {
		return nil, err
	}
	if err := d.checkFlags(s.rp, uv); err != nil {
		return nil, err
	}
	if len(resp.Signature) == 0 {
		return nil, ErrResponse
	}
	a := &Assertion{CredentialID: credential}
	if len(salts) > 0 {
		outs, err := prfOutputs(d, proto, shared, len(salts))
		if err != nil {
			return nil, err
		}
		a.PRF = outs[0]
		if len(outs) == maxSalts {
			a.PRF2 = outs[1]
		}
	}
	r := assertionResponseJSON{ClientDataJSON: b64(cd), AuthenticatorData: b64(resp.AuthData),
		Signature: b64(resp.Signature)}
	if resp.User != nil {
		r.UserHandle = b64(resp.User.ID)
	}
	a.Response = credentialResponse(credential, r)
	return a, nil
}

// hmacSecret builds the hmac-secret input for one or two 32-byte salts under a fresh key agreement (SK-8:
// saltEnc = encrypt(shared, salt1 ‖ ?salt2)).
func (s *Session) hmacSecret(ctx context.Context, proto int, salts [][]byte) (*hmacSecretInput, crypto.Secret,
	error) {
	if !s.a.info.HMACSecret() {
		return nil, nil, ErrNoHMACSecret
	}
	plain := make(crypto.Secret, 0, maxSalts*prfSize)
	defer plain.Wipe()
	for _, salt := range salts {
		if len(salt) != prfSize {
			return nil, nil, ErrOptions
		}
		plain = append(plain, salt...)
	}
	k, shared, err := s.agree(ctx, proto)
	if err != nil {
		return nil, nil, err
	}
	enc, err := crypto.CTAPEncrypt(proto, shared, plain)
	invariant(err) // 32 or 64 bytes under a checked shared secret
	auth, err := crypto.CTAPAuthenticate(proto, shared, enc)
	invariant(err)
	in := &hmacSecretInput{KeyAgreement: *coseOf(k), SaltEnc: enc, SaltAuth: auth}
	if proto == crypto.CTAPProtocol2 {
		in.Protocol = proto
	}
	return in, shared, nil
}

// prfOutputs decrypts the hmac-secret output of an assertion: exactly 32 bytes per salt (SK-8), split per salt.
func prfOutputs(d *authData, proto int, shared crypto.Secret, n int) ([]crypto.Secret, error) {
	enc, err := d.hmacSecretOutput()
	if err != nil {
		return nil, err
	}
	out, err := crypto.CTAPDecrypt(proto, shared, enc)
	if err != nil {
		return nil, ErrResponse
	}
	if len(out) != n*prfSize {
		crypto.Secret(out).Wipe()
		return nil, ErrResponse
	}
	parts := make([]crypto.Secret, n)
	for i := range parts {
		parts[i] = crypto.Secret(out[i*prfSize : (i+1)*prfSize : (i+1)*prfSize])
	}
	return parts, nil
}

// sameCredential checks the credential of a response (absent is allowed for an allow list of one).
func sameCredential(c *credDescriptor, want []byte) error {
	if c == nil {
		return nil
	}
	if !equalID(c.ID, want) {
		return ErrResponse
	}
	return nil
}

// Find returns the first of ids that the authenticator holds for rp, found with silent probes: getAssertion with up:
// false, no user verification and no extension, in chunks of the key's maxCredentialCountInList (SK-7 step 3). The
// probe's signature is discarded. None held is ErrNoCredential.
func (a *Authenticator) Find(ctx context.Context, rp RP, ids [][]byte) ([]byte, error) {
	chunk := a.info.MaxCredentialCount
	if chunk < 1 {
		chunk = max(len(ids), 1)
	}
	for start := 0; start < len(ids); start += chunk {
		part := ids[start:min(start+chunk, len(ids))]
		id, err := a.probe(ctx, rp, part)
		if errors.Is(err, ErrNoCredential) {
			continue
		}
		return id, err
	}
	return nil, ErrNoCredential
}

func (a *Authenticator) probe(ctx context.Context, rp RP, part [][]byte) ([]byte, error) {
	req := getAssertionReq{RPID: rp.id, ClientDataHash: randomBytes(32), Options: map[string]bool{"up": false}}
	for _, id := range part {
		req.Allow = append(req.Allow, credDescriptor{ID: id, Type: credTypeName})
	}
	var resp getAssertionResp
	if err := a.command(ctx, cmdGetAssertion, req, &resp, nil); err != nil {
		return nil, err
	}
	if resp.Credential == nil {
		return single(part)
	}
	for _, id := range part {
		if equalID(id, resp.Credential.ID) {
			return id, nil
		}
	}
	return nil, ErrResponse
}

// single returns the only id of a list (a response without a credential is allowed only then).
func single(part [][]byte) ([]byte, error) {
	if len(part) != 1 {
		return nil, ErrResponse
	}
	return part[0], nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand never fails (Go >= 1.24)
	return b
}

// invariant panics on errors that checked inputs cannot produce.
func invariant(err error) {
	if err != nil {
		panic("ctap: internal invariant violated")
	}
}
