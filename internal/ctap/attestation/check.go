package attestation

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Statement is what a key returned at registration.
type Statement struct {
	Fmt            string // "packed", "none", "fido-u2f", ...
	AttStmt        []byte // raw CBOR of attStmt
	AuthData       []byte // raw authenticator data
	ClientDataHash []byte // 32 bytes
}

// Result of the check. Confirmed only when every step of SK-4a passed.
type Result struct {
	Confirmed bool
	Model     string // from the list, only when Confirmed
	Reason    string // short English reason when not confirmed (for tests and logs, never shown raw)
}

// Limits and constants of SK-4a.
const (
	fmtPacked          = "packed"
	maxAttStmt         = 16 << 10 // bytes
	maxCerts           = 4
	maxCertSize        = 4 << 10 // bytes
	maxRSABytes        = 4096 / 8
	clientDataHashSize = 32
	authDataMin        = 37 // rpIdHash(32) flags(1) signCount(4)
	aaguidSize         = 16
	flagAT             = 0x40
	leafOU             = "Authenticator Attestation"
)

// oidAAGUID is id-fido-gen-ce-aaguid (FIDO metadata, WebAuthn §8.2.1).
var oidAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// Reasons of a failed check (Result.Reason).
var (
	errFormat         = errors.New("format is not packed")
	errAttStmtSize    = errors.New("attStmt too large")
	errAttStmt        = errors.New("attStmt is not valid CBOR")
	errSelf           = errors.New("self attestation (no x5c)")
	errTooManyCerts   = errors.New("too many certificates")
	errNoAlg          = errors.New("attStmt has no alg")
	errAuthData       = errors.New("authData too short")
	errNoAT           = errors.New("authData has no attested credential data")
	errClientDataHash = errors.New("clientDataHash is not 32 bytes")
	errCertSize       = errors.New("certificate too large")
	errCert           = errors.New("certificate does not parse")
	errLeafVersion    = errors.New("leaf is not X.509v3")
	errLeafCA         = errors.New("leaf is not an end-entity certificate")
	errLeafOU         = errors.New("leaf OU is not Authenticator Attestation")
	errAAGUIDExt      = errors.New("leaf AAGUID extension is malformed")
	errAAGUIDMismatch = errors.New("leaf AAGUID differs from authData")
	errAlg            = errors.New("alg not accepted")
	errKey            = errors.New("leaf key does not fit alg")
	errSig            = errors.New("signature does not verify")
	errUnknownAAGUID  = errors.New("AAGUID not in the list")
	errChain          = errors.New("chain does not end in a listed root")
)

// algorithm is a COSE algorithm accepted for sig (05 SK-4a 4) with the leaf key it needs.
type algorithm struct {
	sig   x509.SignatureAlgorithm
	curve string // ECDSA only: the curve of the leaf key
}

var algorithms = map[int64]algorithm{
	-7:   {x509.ECDSAWithSHA256, "P-256"}, // ES256
	-35:  {x509.ECDSAWithSHA384, "P-384"}, // ES384
	-8:   {x509.PureEd25519, ""},          // EdDSA (Ed25519)
	-257: {x509.SHA256WithRSA, ""},        // RS256
}

// decMode decodes attStmt with the limits of SK-2 and SK-4a 4: duplicate map keys refused, unknown keys ignored.
var decMode = mustMode(cbor.DecOptions{
	DupMapKey:        cbor.DupMapKeyEnforcedAPF,
	IndefLength:      cbor.IndefLengthForbidden,
	TagsMd:           cbor.TagsForbidden,
	MaxNestedLevels:  8,
	MaxArrayElements: 16,
	MaxMapPairs:      16,
	UTF8:             cbor.UTF8RejectInvalid,
	NaN:              cbor.NaNDecodeForbidden,
	Inf:              cbor.InfDecodeForbidden,
}.DecMode())

func mustMode(m cbor.DecMode, err error) cbor.DecMode {
	if err != nil {
		panic(err) // constant options, caught by every test
	}
	return m
}

// attStmt is the packed attestation statement (WebAuthn §8.2).
type attStmt struct {
	Alg *int64   `cbor:"alg"`
	Sig []byte   `cbor:"sig"`
	X5c [][]byte `cbor:"x5c"`
}

// Check runs SK-4a 1–4 for s at time now (removed entries are the list's concern, see the package comment). It never
// panics and returns no error: every failure is Confirmed=false with a Reason. A nil List confirms nothing.
func (l *List) Check(s Statement, now time.Time) Result {
	model, err := l.check(s, now)
	if err != nil {
		return Result{Reason: err.Error()}
	}
	return Result{Confirmed: true, Model: model}
}

func (l *List) check(s Statement, now time.Time) (string, error) {
	st, err := parseStatement(s.Fmt, s.AttStmt)
	if err != nil {
		return "", err
	}
	aaguid, err := attestedAAGUID(s.AuthData)
	if err != nil {
		return "", err
	}
	if len(s.ClientDataHash) != clientDataHashSize {
		return "", errClientDataHash
	}
	chain, err := parseChain(st.X5c)
	if err != nil {
		return "", err
	}
	if err := checkLeaf(chain[0], aaguid); err != nil {
		return "", err
	}
	if err := checkSig(chain[0], *st.Alg, st.Sig, signedData(s.AuthData, s.ClientDataHash)); err != nil {
		return "", err
	}
	e, ok := l.lookup(aaguid)
	if !ok {
		return "", errUnknownAAGUID
	}
	if err := verifyChain(chain, e.roots, now); err != nil {
		return "", err
	}
	return e.model, nil
}

// parseStatement accepts only a packed statement with x5c and alg (SK-4a 1, 4).
func parseStatement(format string, raw []byte) (*attStmt, error) {
	if format != fmtPacked {
		return nil, errFormat
	}
	if len(raw) > maxAttStmt {
		return nil, errAttStmtSize
	}
	var st attStmt
	if err := decMode.Unmarshal(raw, &st); err != nil {
		return nil, errAttStmt
	}
	if len(st.X5c) == 0 {
		return nil, errSelf
	}
	if len(st.X5c) > maxCerts {
		return nil, errTooManyCerts
	}
	if st.Alg == nil {
		return nil, errNoAlg
	}
	return &st, nil
}

// attestedAAGUID returns the AAGUID of authenticator data with attested credential data (AT flag, WebAuthn §6.1);
// the rest is the caller's (SK-3) and covered by the signature.
func attestedAAGUID(ad []byte) ([]byte, error) {
	if len(ad) < authDataMin {
		return nil, errAuthData
	}
	if ad[32]&flagAT == 0 {
		return nil, errNoAT
	}
	if len(ad) < authDataMin+aaguidSize {
		return nil, errAuthData
	}
	return ad[authDataMin : authDataMin+aaguidSize], nil
}

// parseChain parses x5c, leaf first, each certificate at most 4 KiB (SK-4a 4).
func parseChain(x5c [][]byte) ([]*x509.Certificate, error) {
	chain := make([]*x509.Certificate, 0, len(x5c))
	for _, der := range x5c {
		if len(der) > maxCertSize {
			return nil, errCertSize
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errCert
		}
		chain = append(chain, c)
	}
	return chain, nil
}

// checkLeaf checks the attestation certificate requirements of SK-4a 2 (WebAuthn §8.2.1).
func checkLeaf(c *x509.Certificate, aaguid []byte) error {
	if c.Version != 3 {
		return errLeafVersion
	}
	if !c.BasicConstraintsValid || c.IsCA {
		return errLeafCA
	}
	ou := c.Subject.OrganizationalUnit
	if len(ou) != 1 || ou[0] != leafOU {
		return errLeafOU
	}
	for _, ext := range c.Extensions {
		if ext.Id.Equal(oidAAGUID) {
			return matchAAGUID(ext.Value, aaguid)
		}
	}
	return nil // the extension is optional
}

// matchAAGUID checks the value of id-fido-gen-ce-aaguid: an OCTET STRING of 16 bytes equal to the AAGUID.
func matchAAGUID(der, aaguid []byte) error {
	var v []byte
	rest, err := asn1.Unmarshal(der, &v)
	if err != nil || len(rest) != 0 || len(v) != aaguidSize {
		return errAAGUIDExt
	}
	if !bytes.Equal(v, aaguid) {
		return errAAGUIDMismatch
	}
	return nil
}

// signedData is authenticatorData ‖ clientDataHash in a new slice (the caller's arrays stay untouched).
func signedData(ad, cdh []byte) []byte {
	msg := make([]byte, 0, len(ad)+len(cdh))
	msg = append(msg, ad...)
	return append(msg, cdh...)
}

// checkSig verifies sig with the leaf key and alg (SK-4a 2, 4).
func checkSig(c *x509.Certificate, alg int64, sig, msg []byte) error {
	a, ok := algorithms[alg]
	if !ok {
		return errAlg
	}
	if !keyFits(c.PublicKey, a.curve) {
		return errKey
	}
	if c.CheckSignature(a.sig, msg, sig) != nil {
		return errSig
	}
	return nil
}

// keyFits checks what CheckSignature does not: the curve of an ECDSA key and the size of an RSA key (at most 4096
// bits). CheckSignature refuses a key of another type than the algorithm's.
func keyFits(pub any, curve string) bool {
	switch k := pub.(type) {
	case interface{ Params() *elliptic.CurveParams }: // ECDSA
		return k.Params().Name == curve
	case interface{ Size() int }: // RSA: modulus size in bytes
		return k.Size() <= maxRSABytes
	default: // Ed25519
		return true
	}
}

// lookup returns the list entry of an AAGUID.
func (l *List) lookup(aaguid []byte) (entry, bool) {
	if l == nil {
		return entry{}, false
	}
	e, ok := l.entries[[aaguidSize]byte(aaguid)]
	return e, ok
}

// verifyChain checks that the leaf chains to one of roots through x5c[1:] and that every certificate is valid at
// now (SK-4a 3). Roots come only from the list; a root in x5c is just another intermediate candidate.
func verifyChain(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if _, err := chain[0].Verify(opts); err != nil {
		return errChain
	}
	return nil
}
