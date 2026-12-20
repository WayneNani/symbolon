// Package tufpq derives the SLH-DSA halves of the hybrid TUF keys from a YubiKey (spec/16 §10.2): the hmac-secret
// salts (PQ-1, PQ-1b), the key derivation from the PRF output, the root password (PQ-1c) and the credentials file
// release/tuf/pq-credentials.json. It touches no device; internal/tufrepo runs the ceremonies.
package tufpq

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
)

// RPID is the relying party of the YubiKey credentials that derive the SLH-DSA halves (PQ-1).
const RPID = "tuf-pq.symbolon.space"

// Sizes (PQ-1, PQ-1b, PQ-1c).
const (
	// NonceSize is the size of the epoch nonce N_e.
	NonceSize = 32
	// PRFSize is the size of an hmac-secret output.
	PRFSize = 32
	// PasswordLength is the number of characters of the root password: 160 bits in base32.
	PasswordLength = 32
	passwordBytes  = 20
)

// Errors.
var (
	ErrRole           = errors.New("tufpq: the role is not root, targets or release")
	ErrNonce          = errors.New("tufpq: the epoch nonce is not 32 bytes")
	ErrPRF            = errors.New("tufpq: the hmac-secret output is not 32 bytes")
	ErrPasswordChar   = errors.New("tufpq: the root password contains a character outside a-z and 2-7")
	ErrPasswordLength = errors.New("tufpq: the root password does not have 32 characters")
	ErrPassword       = errors.New("tufpq: the root password belongs to the root salt only")
	ErrPasswordWrong  = errors.New("tufpq: wrong root password for this epoch")
	ErrNoPassword     = errors.New("tufpq: the epoch has no root password yet (pq-enroll -new-password)")
	ErrPasswordSet    = errors.New("tufpq: the epoch has a root password already")
)

// Roles whose keys have an SLH-DSA half derived from a YubiKey. The online role (snapshot, timestamp) has a
// generated one (spec/16 §10.2).
var Roles = []string{tuf.RoleRoot, tuf.RoleTargets, tuf.RoleRelease}

// The RFC 4648 base32 alphabet in lower case (PQ-1c) and with A-Z in upper case.
const (
	alphabet      = "abcdefghijklmnopqrstuvwxyz234567"
	upperAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// encoding is base32 with alphabet, without padding.
var encoding = base32.NewEncoding(alphabet).WithPadding(base32.NoPadding)

// Password is a root password: 32 characters of the lower-case base32 alphabet (PQ-1c). In salt_root it is these
// 32 ASCII bytes.
type Password []byte

// GeneratePassword returns a new root password of 160 bits from the CSPRNG.
func GeneratePassword() Password {
	b := make([]byte, passwordBytes)
	_, _ = rand.Read(b) // never fails since Go 1.24 (it crashes instead)
	p := make(Password, PasswordLength)
	encoding.Encode(p, b)
	clear(b)
	return p
}

// Groups returns the password in groups of 4 characters, as it is written on paper.
func (p Password) Groups() string {
	var parts []string
	for len(p) > 4 {
		parts = append(parts, string(p[:4]))
		p = p[4:]
	}
	return strings.Join(append(parts, string(p)), " ")
}

// Wipe overwrites the password.
func (p Password) Wipe() { clear(p) }

// ParsePassword reads a typed root password (PQ-1c): ASCII space and '-' are removed and A-Z lowercased; any other
// character outside a-z and 2-7 is ErrPasswordChar, a length other than 32 ErrPasswordLength.
func ParsePassword(s []byte) (Password, error) {
	p := make(Password, 0, len(s))
	for _, c := range s {
		if c == ' ' || c == '-' {
			continue
		}
		if i := strings.IndexByte(upperAlphabet, c); i >= 0 {
			c = alphabet[i]
		}
		if strings.IndexByte(alphabet, c) < 0 {
			p.Wipe()
			return nil, ErrPasswordChar
		}
		p = append(p, c)
	}
	if len(p) != PasswordLength {
		p.Wipe()
		return nil, ErrPasswordLength
	}
	return p, nil
}

// Salt returns the hmac-secret salt of role in epoch e with the epoch nonce (PQ-1):
// H(LABEL("tuf-pq-salt") ‖ len16(r) ‖ r ‖ u32be(e) ‖ N_e), for the root role followed by ‖ len16(P) ‖ P. The root
// role needs a password, the others none.
func Salt(role string, epoch uint32, nonce []byte, p Password) ([]byte, error) {
	if !slices.Contains(Roles, role) {
		return nil, ErrRole
	}
	if len(nonce) != NonceSize {
		return nil, ErrNonce
	}
	root := role == tuf.RoleRoot
	if root {
		if len(p) != PasswordLength {
			return nil, ErrPasswordLength
		}
	} else if p != nil {
		return nil, ErrPassword
	}
	return salt(role, epoch, nonce, p, root), nil
}

// salt is the formula of Salt for checked inputs; withPassword appends len16(P) ‖ P.
func salt(role string, epoch uint32, nonce, p []byte, withPassword bool) []byte {
	b := appendLen16(crypto.Label("tuf-pq-salt"), []byte(role))
	b = binary.BigEndian.AppendUint32(b, epoch)
	b = append(b, nonce...)
	if withPassword {
		b = appendLen16(b, p)
	}
	h := crypto.Hash(b)
	return h[:]
}

// PasswordCheck returns the check value of the root password P of epoch e stored in the credentials file (PQ-1c):
// H(LABEL("tuf-pq-password") ‖ u32be(e) ‖ N_e ‖ len16(P) ‖ P). P has 160 bits from the CSPRNG, so the value does
// not help to guess it; it lets the tools refuse a wrong P before the YubiKey is asked.
func PasswordCheck(epoch uint32, nonce []byte, p Password) []byte {
	b := binary.BigEndian.AppendUint32(crypto.Label("tuf-pq-password"), epoch)
	b = appendLen16(append(b, nonce...), p)
	defer clear(b)
	h := crypto.Hash(b)
	return h[:]
}

// DeriveKey derives the SLH-DSA key pair of role in epoch e from the hmac-secret output of its salt (PQ-1):
// SK.seed ‖ SK.prf ‖ PK.seed = HKDF(prf_out, "", LABEL("tuf-pq-key") ‖ len16(r) ‖ r ‖ u32be(e), 48). The caller
// wipes prf and the private key.
func DeriveKey(prf crypto.Secret, role string, epoch uint32) ([]byte, crypto.Secret, error) {
	if len(prf) != PRFSize {
		return nil, nil, ErrPRF
	}
	if !slices.Contains(Roles, role) {
		return nil, nil, ErrRole
	}
	info := binary.BigEndian.AppendUint32(appendLen16(crypto.Label("tuf-pq-key"), []byte(role)), epoch)
	// 48 is a valid HKDF length; a nil seed would fail in SLHKeyFromSeed anyway.
	seed, _ := crypto.HKDF(prf, nil, info, crypto.SLHSeedSize)
	defer seed.Wipe()
	return crypto.SLHKeyFromSeed(seed)
}

// appendLen16 appends len16(b) ‖ b. Roles and passwords are short.
func appendLen16(dst, b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(dst, uint16(len(b))), b...) //nolint:gosec // G115: a role or a 32-byte password
}

// lowerHex decodes lowercase hex; any other text (upper case, odd length, other characters) gives nil.
func lowerHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	if hex.EncodeToString(b) != s {
		return nil
	}
	return b
}
