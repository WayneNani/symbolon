package tpm2

import (
	"bytes"
	"encoding/binary"

	gotpm "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits of a sealed object (Part 2: MAX_SYM_DATA, the size of a SHA-256 authValue) and of what the client accepts
// from storage.
const (
	MaxData    = 128
	MaxAuth    = crypto.HashSize
	maxPrivate = 1024
	// nonceSize is the size of the caller's nonces (the digest size of the sessions' hash, SHA-256).
	nonceSize = crypto.HashSize
	// eccPoint is the size of the unique field of the storage key: two TPM2B coordinates of P-256.
	eccCoord = 32
	eccPoint = 2 * (2 + eccCoord)
)

// Sealed is a sealed object as the key store keeps it next to the device record (07 KS-18).
type Sealed struct {
	// Public is the TPMT_PUBLIC of the sealed object, Private the content of its TPM2B_PRIVATE (encrypted and
	// integrity-protected by the TPM under the storage key).
	Public, Private []byte
	// SRKName is the name of the storage primary key the object was sealed under (trust on first use, KS-20).
	SRKName []byte
}

// srkPublic returns the public area of the storage key if pub is the template with a P-256 point in place of the
// zero coordinates, or nil.
func srkPublic(pub []byte) *gotpm.TPMTPublic {
	tmpl := srkTemplate()
	prefix := tmpl[:len(tmpl)-eccPoint]
	if len(pub) != len(tmpl) || !bytes.HasPrefix(pub, prefix) {
		return nil
	}
	u := pub[len(prefix):]
	if binary.BigEndian.Uint16(u) != eccCoord || binary.BigEndian.Uint16(u[2+eccCoord:]) != eccCoord {
		return nil
	}
	p := gotpm.ECCSRKTemplate
	p.Unique = gotpm.NewTPMUPublicID(gotpm.TPMAlgECC, &gotpm.TPMSECCPoint{
		X: gotpm.TPM2BECCParameter{Buffer: clone(u[2 : 2+eccCoord])},
		Y: gotpm.TPM2BECCParameter{Buffer: clone(u[4+eccCoord:])},
	})
	return &p
}

// srkTemplate is the template of the storage primary key: the ECC P-256 storage key of the TCG provisioning
// guidance (go-tpm's ECCSRKTemplate), a restricted decryption key with AES-128-CFB and no DA protection for its
// empty authValue, x and y as 32 zero bytes. CreatePrimary derives the same key from the owner seed every time,
// until the TPM is cleared.
func srkTemplate() []byte { return gotpm.Marshal(gotpm.ECCSRKTemplate) }

// sealedPolicy is the authPolicy of a sealed object (KS-20): TPM2_PolicyAuthValue, then
// TPM2_PolicyCommandCode(TPM2_Unseal), so that the object is only usable by Unseal with an HMAC that proves the
// authValue. No PCRs (KS-20).
func sealedPolicy() []byte {
	var zero [crypto.HashSize]byte
	d := crypto.Hash(zero[:], u32(uint32(gotpm.TPMCCPolicyAuthValue)))
	d = crypto.Hash(d[:], u32(uint32(gotpm.TPMCCPolicyCommandCode)), u32(uint32(gotpm.TPMCCUnseal)))
	return d[:]
}

// sealedTemplate is the template of a sealed object: a keyed-hash object without a scheme (sealed data), fixed to
// this TPM and parent, userWithAuth clear (only the policy authorizes), noDA clear (every failed authorization counts
// against the dictionary-attack limit).
func sealedTemplate() gotpm.TPMTPublic {
	return gotpm.TPMTPublic{
		Type:             gotpm.TPMAlgKeyedHash,
		NameAlg:          gotpm.TPMAlgSHA256,
		ObjectAttributes: gotpm.TPMAObject{FixedTPM: true, FixedParent: true, AdminWithPolicy: true},
		AuthPolicy:       gotpm.TPM2BDigest{Buffer: sealedPolicy()},
		Parameters: gotpm.NewTPMUPublicParms(gotpm.TPMAlgKeyedHash, &gotpm.TPMSKeyedHashParms{
			Scheme: gotpm.TPMTKeyedHashScheme{Scheme: gotpm.TPMAlgNull}}),
		Unique: gotpm.NewTPMUPublicID(gotpm.TPMAlgKeyedHash, &gotpm.TPM2BDigest{}),
	}
}

// checkSealedPublic accepts only the public area of a sealed object of this package: the template with a unique
// field of 32 bytes (the TPM's digest of the sealed data).
func checkSealedPublic(public []byte) bool {
	prefix := gotpm.Marshal(sealedTemplate())
	prefix = prefix[:len(prefix)-2]
	return len(public) == len(prefix)+2+crypto.HashSize && bytes.HasPrefix(public, prefix) &&
		binary.BigEndian.Uint16(public[len(prefix):]) == crypto.HashSize
}

// name returns the name of an object: nameAlg ‖ H(public) (Part 1 §16).
func name(public []byte) []byte {
	h := crypto.Hash(public)
	return append(u32(uint32(gotpm.TPMAlgSHA256))[2:], h[:]...)
}

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// trimAuth removes trailing zero bytes of an authValue (Part 1 §19.6.4): the TPM does so when it stores the value,
// and the session's HMAC and parameter-encryption keys must use the same bytes.
func trimAuth(a []byte) []byte {
	return bytes.TrimRight(a, "\x00")
}

// checkAuth refuses an authValue that go-tpm v0.9.8 would cut short (ErrAuthValue) or that is too long.
func checkAuth(a []byte) error {
	if len(a) > MaxAuth {
		return ErrTooLarge
	}
	if bytes.IndexByte(trimAuth(a), 0) >= 0 {
		return ErrAuthValue
	}
	return nil
}

// Seal creates a sealed object holding data under the storage primary key, authorized by authValue through the
// policy of sealedPolicy (07 KS-18). The sensitive part travels encrypted in a session salted with the storage key
// (KS-20). Nothing stays in the TPM. Errors: ErrTooLarge, ErrAuthValue, ErrOwnerAuth, ErrMalformed, an *RCError or
// the transport's error.
func Seal(t Transport, authValue, data []byte) (*Sealed, error) {
	if len(data) > MaxData {
		return nil, ErrTooLarge
	}
	if err := checkAuth(authValue); err != nil {
		return nil, err
	}
	srk, err := createSRK(t)
	if err != nil {
		return nil, err
	}
	defer flush(t, srk.handle)
	auth, secret := trimAuth(authValue), clone(data)
	defer clear(secret)
	cmd := gotpm.Create{
		InSensitive: gotpm.TPM2BSensitiveCreate{Sensitive: &gotpm.TPMSSensitiveCreate{
			UserAuth: gotpm.TPM2BAuth{Buffer: auth},
			Data:     gotpm.NewTPMUSensitiveCreate(&gotpm.TPM2BSensitiveData{Buffer: secret}),
		}},
		InPublic: gotpm.New2B(sealedTemplate()),
	}
	r, err := do(cmd.Command(), func(c conn) (*gotpm.CreateResponse, error) {
		cmd.ParentHandle = gotpm.AuthHandle{Handle: srk.handle, Name: srk.name,
			Auth: srk.session(gotpm.AESEncryption(128, gotpm.EncryptIn))}
		return cmd.Execute(c)
	}, t)
	if err != nil {
		return nil, err
	}
	// The response is authenticated by the session's HMAC; the check guards against a TPM that ignored the template.
	// A private part longer than maxPrivate fails the key store's probe (Unseal refuses it).
	public := r.OutPublic.Bytes()
	if !checkSealedPublic(public) {
		return nil, ErrMalformed
	}
	return &Sealed{Public: clone(public), Private: clone(r.OutPrivate.Buffer), SRKName: srk.name.Buffer}, nil
}

// Unseal returns the data of a sealed object. Errors: ErrTooLarge, ErrAuthValue (authValue), ErrBadObject (the stored object is not a sealed object of
// this package or the TPM refuses it), ErrSRKChanged (the storage key is not the one of sealing: TPM cleared or
// another TPM), ErrAuthFail (wrong authValue; the TPM counted it), ErrLockout, ErrOwnerAuth, ErrMalformed, an
// *RCError or the transport's error.
func Unseal(t Transport, s *Sealed, authValue []byte) (crypto.Secret, error) {
	if !checkSealedPublic(s.Public) || len(s.Private) > maxPrivate {
		return nil, ErrBadObject
	}
	if err := checkAuth(authValue); err != nil {
		return nil, err
	}
	srk, err := createSRK(t)
	if err != nil {
		return nil, err
	}
	defer flush(t, srk.handle)
	if !bytes.Equal(srk.name.Buffer, s.SRKName) {
		return nil, ErrSRKChanged
	}
	load := gotpm.Load{
		ParentHandle: gotpm.AuthHandle{Handle: srk.handle, Name: srk.name, Auth: gotpm.PasswordAuth(nil)},
		InPrivate:    gotpm.TPM2BPrivate{Buffer: s.Private},
		InPublic:     gotpm.BytesAs2B[gotpm.TPMTPublic](s.Public),
	}
	l, err := do(load.Command(), func(c conn) (*gotpm.LoadResponse, error) { return load.Execute(c) }, t)
	if parameterError(err) {
		return nil, ErrBadObject
	}
	if err != nil {
		return nil, err
	}
	defer flush(t, l.ObjectHandle)
	want := name(s.Public)
	if !bytes.Equal(l.Name.Buffer, want) {
		return nil, ErrMalformed
	}
	auth := trimAuth(authValue)
	unseal := gotpm.Unseal{}
	r, err := do(unseal.Command(), func(c conn) (*gotpm.UnsealResponse, error) {
		// A one-time policy session, salted with the storage key, that runs the policy of sealedPolicy, proves the
		// authValue with its HMAC and returns the secret encrypted; the TPM flushes it after the command, go-tpm
		// after a failure.
		unseal.ItemHandle = gotpm.AuthHandle{Handle: l.ObjectHandle, Name: gotpm.TPM2BName{Buffer: want},
			Auth: gotpm.Policy(gotpm.TPMAlgSHA256, nonceSize, runPolicy, srk.salted(), gotpm.Auth(auth),
				gotpm.AESEncryption(128, gotpm.EncryptOut))}
		return unseal.Execute(c)
	}, t)
	if err != nil {
		return nil, err
	}
	defer clear(r.OutData.Buffer)
	return crypto.Secret(clone(r.OutData.Buffer)), nil
}

// runPolicy runs the commands of sealedPolicy in a fresh policy session.
func runPolicy(t transport.TPM, h gotpm.TPMISHPolicy, _ gotpm.TPM2BNonce) error {
	if _, err := (gotpm.PolicyAuthValue{PolicySession: h}).Execute(t); err != nil {
		return err
	}
	_, err := (gotpm.PolicyCommandCode{PolicySession: h, Code: gotpm.TPMCCUnseal}).Execute(t)
	return err
}

// srk is a loaded storage primary key.
type srk struct {
	handle gotpm.TPMHandle
	name   gotpm.TPM2BName
	public *gotpm.TPMTPublic
}

// salted is the session option that salts a session with the storage key (KS-20).
func (k *srk) salted() gotpm.AuthOption { return gotpm.Salted(k.handle, *k.public) }

// session returns a one-time HMAC session for the storage key's empty authValue, salted with the key, with SHA-256
// and the parameter encryption enc (AES-128-CFB in one direction).
func (k *srk) session(enc gotpm.AuthOption) gotpm.Session {
	return gotpm.HMAC(gotpm.TPMAlgSHA256, nonceSize, k.salted(), enc)
}

// createSRK checks that the owner hierarchy has no password and creates the storage primary key (07 KS-18). go-tpm
// does not check what the TPM returns: the public area must be the template with a P-256 point (the salt of the
// sessions is encrypted to it), and the name must be the one of that public area (the HMACs of the sessions cover
// it, and Unseal compares it with the name recorded at sealing).
func createSRK(t Transport) (*srk, error) {
	perm, err := property(t, ptPermanent)
	if err != nil {
		return nil, err
	}
	if perm&permOwnerAuthSet != 0 {
		return nil, ErrOwnerAuth
	}
	cmd := srkCommand()
	r, err := do(cmd.Command(), func(c conn) (*gotpm.CreatePrimaryResponse, error) { return cmd.Execute(c) }, t)
	if err != nil {
		return nil, err
	}
	k := &srk{handle: r.ObjectHandle, name: gotpm.TPM2BName{Buffer: clone(r.Name.Buffer)}}
	pub := r.OutPublic.Bytes()
	k.public = srkPublic(pub)
	if k.public == nil || !bytes.Equal(k.name.Buffer, name(pub)) {
		flush(t, k.handle)
		return nil, ErrMalformed
	}
	return k, nil
}

func srkCommand() gotpm.CreatePrimary {
	return gotpm.CreatePrimary{
		PrimaryHandle: gotpm.AuthHandle{Handle: gotpm.TPMRHOwner, Auth: gotpm.PasswordAuth(nil)},
		InPublic:      gotpm.New2B(gotpm.ECCSRKTemplate),
	}
}

// recorder keeps the command instead of sending it.
type recorder struct{ cmd []byte }

func (r *recorder) Send(cmd []byte) ([]byte, error) {
	r.cmd = clone(cmd)
	return nil, ErrNoDevice
}

// StorageKeyCommand is the one TPM2_CreatePrimary this package sends, byte for byte: the owner's empty password and the
// template of KS-18. The relay lets no other through (KS-25).
func StorageKeyCommand() []byte {
	var r recorder
	_, _ = srkCommand().Execute(&r)
	return r.cmd
}

// flush removes a transient object or session from the TPM; a failure is ignored (the resource manager flushes
// everything when the device is closed).
func flush(t Transport, h gotpm.TPMHandle) {
	_, _ = (gotpm.FlushContext{FlushHandle: h}).Execute(conn{t})
}

func clone(b []byte) []byte { return append([]byte{}, b...) }
