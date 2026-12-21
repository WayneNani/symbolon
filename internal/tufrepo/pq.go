package tufrepo

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/core/tufpq"
	"github.com/WayneNani/symbolon/internal/ctap"
)

// The SLH-DSA halves of the offline roles come from the YubiKeys (spec/16 §10.2): hmac-secret of a credential with
// credProtect 3 for the RP ID tuf-pq.symbolon.space, evaluated with user verification for the salt of the role and
// epoch, then HKDF and the key generation of SLH-DSA (core/tufpq). The private key exists in memory during one
// signature only.

// Errors of the YubiKey ceremonies.
var (
	ErrUnstable = errors.New("tufrepo: the security key derived different keys from the same salt")
	ErrPQRole   = errors.New("tufrepo: the security key is not enrolled for this role")
)

// EnrollSpec describes the enrolment of one YubiKey (pq-enroll).
type EnrollSpec struct {
	// Name is the owner's name of the key (A, B, C).
	Name string
	// SSH maps each role the YubiKey signs to the SSH public key (wire encoding) of its Ed25519 half on the same
	// YubiKey (one SSH credential per role, docs/release.md).
	SSH map[string][]byte
	// Password is the root password; required if the YubiKey signs root.
	Password tufpq.Password
	// NewPassword: Password was generated for this epoch (the first root key); otherwise it must match the check
	// value of the epoch.
	NewPassword bool
}

// Enroll registers the derivation credential on the one connected YubiKey and derives the hybrid key of each role
// (spec/16 PQ-1, PQ-1a): the key must confirm credProtect 3, pass the measurement of 07 KS-14c 2, and give the same
// keys in two evaluations. It adds the credential to creds and returns the hybrid keys by role.
func Enroll(ctx context.Context, auths []*ctap.Authenticator, p ctap.Prompt, creds *tufpq.Credentials,
	spec EnrollSpec) (map[string]tuf.Key, error) {
	var roles []string
	// Placeholders until the keys are derived: the id of the SSH half with an empty SLH half (also checks the SSH
	// half), and credential id 00.
	entry := tufpq.Credential{Name: spec.Name, ID: "00", Roles: map[string]string{}}
	for _, role := range tufpq.Roles {
		ssh, ok := spec.SSH[role]
		if !ok {
			continue
		}
		k, err := tuf.HybridKey(ssh, make([]byte, crypto.SLHPublicKeySize))
		if err != nil {
			return nil, fmt.Errorf("%w: role %s: %w", tufpq.ErrCredentials, role, err)
		}
		roles = append(roles, role)
		entry.Roles[role] = k.ID()
	}
	salts, err := roleSalts(creds, roles, spec.Password)
	if err != nil {
		return nil, err
	}
	// Check the entry and the root password on a copy before the key is touched (the ids are placeholders): the
	// first root key of an epoch stores the check value of its generated password, later ones must match it.
	check := *creds
	check.Keys = slices.Clone(creds.Keys)
	if err := check.Put(entry); err != nil {
		return nil, err
	}
	if spec.SSH[tuf.RoleRoot] != nil {
		if spec.NewPassword {
			err = check.SetPassword(spec.Password)
		} else {
			err = check.CheckPassword(spec.Password)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(auths) != 1 {
		return nil, fmt.Errorf("%w: connect exactly one security key", ctap.ErrNoDevice)
	}
	s := ctap.NewSession(auths[0], pqRP(), p)
	defer s.Close()
	r, err := s.RegisterProtected(ctx, "symbolon-tuf "+spec.Name)
	if err != nil {
		return nil, err
	}
	first, err := evaluate(ctx, s, r.CredentialID, salts)
	if err != nil {
		return nil, err
	}
	defer wipeAll(first)
	if err := s.MeasureUV(ctx, r.CredentialID, salts[0], first[0]); err != nil && !errors.Is(err, ctap.ErrUVEnforced) {
		return nil, err
	}
	second, err := evaluate(ctx, s, r.CredentialID, salts)
	if err != nil {
		return nil, err
	}
	defer wipeAll(second)
	keys := map[string]tuf.Key{}
	entry.ID = hex.EncodeToString(r.CredentialID)
	for i, role := range roles {
		a, b := derivePublic(first[i], role, creds.Epoch), derivePublic(second[i], role, creds.Epoch)
		if !bytes.Equal(a, b) {
			return nil, ErrUnstable
		}
		// The SSH half was checked above; the SLH half has its size.
		keys[role], _ = tuf.HybridKey(spec.SSH[role], a)
		entry.Roles[role] = keys[role].ID()
	}
	if err := check.Put(entry); err != nil {
		return nil, err
	}
	*creds = check
	return keys, nil
}

// roleSalts returns the salts of roles in the current epoch of creds; root needs the password.
func roleSalts(creds *tufpq.Credentials, roles []string, p tufpq.Password) ([][]byte, error) {
	var out [][]byte
	for _, role := range roles {
		var pw tufpq.Password
		if role == tuf.RoleRoot {
			pw = p
		}
		s, err := tufpq.Salt(role, creds.Epoch, creds.NonceBytes(), pw)
		if err != nil {
			return nil, fmt.Errorf("role %s: %w", role, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// evaluate evaluates hmac-secret with user verification for each salt, two salts per touch.
func evaluate(ctx context.Context, s *ctap.Session, id []byte, salts [][]byte) ([]crypto.Secret, error) {
	var out []crypto.Secret
	for i := 0; i < len(salts); i += 2 {
		if i+1 == len(salts) {
			a, err := s.Assert(ctx, random32(), id, salts[i])
			if err != nil {
				wipeAll(out)
				return nil, err
			}
			out = append(out, a.PRF)
			continue
		}
		a, err := s.AssertTwo(ctx, random32(), id, salts[i], salts[i+1])
		if err != nil {
			wipeAll(out)
			return nil, err
		}
		out = append(out, a.PRF, a.PRF2)
	}
	return out, nil
}

// derivePublic derives the SLH-DSA public key of role from an hmac-secret output (32 bytes, a known role: it
// cannot fail) and wipes the private key.
func derivePublic(prf crypto.Secret, role string, epoch uint32) []byte {
	pub, priv, _ := tufpq.DeriveKey(prf, role, epoch)
	priv.Wipe()
	return pub
}

func wipeAll(s []crypto.Secret) {
	for _, x := range s {
		x.Wipe()
	}
}

// random32 returns 32 bytes from the CSPRNG: the client data challenge of a local ceremony (no server checks it)
// and the epoch nonce (PQ-1b).
func random32() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return b
}

// pqRP is the relying party of the derivation credentials (a valid RP ID, TestRegisterProtected).
func pqRP() ctap.RP {
	rp, _ := ctap.NewRP(tufpq.RPID)
	return rp
}

// YubiKeySLH makes the SLH-DSA half with the YubiKey that holds the key's credential (spec/16 PQ-1): it evaluates
// the salt of Role with user verification, derives the key, checks that it is the SLH half of the key it signs for,
// signs (crypto.SLHSign verifies the signature, PQ-8) and wipes the key.
type YubiKeySLH struct {
	Keys   ctap.Opener
	Prompt ctap.Prompt
	Creds  []*tufpq.Credentials // the current epoch and archived ones (tufpq.ArchiveFile)
	Role   string
	// Password returns the root password of an epoch (root only; each epoch has its own, PQ-1c). Across an epoch
	// change a root is signed with the keys of both epochs.
	Password func(epoch uint32) (tufpq.Password, error)
}

// SignSLH implements SLHSigner.
func (y YubiKeySLH) SignSLH(ctx context.Context, namespace string, data []byte, key tuf.Key) ([]byte, error) {
	var creds *tufpq.Credentials
	var cred tufpq.Credential
	role := ""
	for _, c := range y.Creds {
		if k, r, ok := c.Find(key.ID()); ok {
			creds, cred, role = c, k, r
			break
		}
	}
	if creds == nil {
		return nil, fmt.Errorf("%w: no credential in %s or an archived epoch for key %s", ErrSLHKey,
			tufpq.CredentialsFile, key.ID())
	}
	if role != y.Role {
		return nil, ErrPQRole
	}
	var pw tufpq.Password
	if y.Role == tuf.RoleRoot {
		if y.Password == nil {
			return nil, tufpq.ErrPasswordLength
		}
		p, err := y.Password(creds.Epoch)
		if err != nil {
			return nil, err
		}
		defer p.Wipe()
		if err := creds.CheckPassword(p); err != nil {
			return nil, err
		}
		pw = p
	}
	salts, err := roleSalts(creds, []string{y.Role}, pw)
	if err != nil {
		return nil, err
	}
	auths, err := ctap.OpenAll(ctx, y.Keys)
	if err != nil {
		return nil, err
	}
	defer ctap.CloseAll(auths)
	// credProtect 3 hides the credential from the silent probe that finds a key among several (PQ-1a), so exactly
	// one key is connected and asked with user verification.
	if len(auths) != 1 {
		return nil, fmt.Errorf("%w: connect exactly one security key", ctap.ErrNoDevice)
	}
	sess := ctap.NewSession(auths[0], pqRP(), y.Prompt)
	defer sess.Close()
	a, err := sess.Assert(ctx, random32(), cred.CredentialID(), salts[0])
	if err != nil {
		return nil, err
	}
	prf := a.PRF
	defer prf.Wipe()
	_, priv, _ := tufpq.DeriveKey(prf, y.Role, creds.Epoch) // a 32-byte output of a known role
	defer priv.Wipe()
	return signSLH(priv, namespace, data, key)
}
