// Package tufrepo is the repository side of Symbolon's TUF updates (spec/16, docs/release.md): it writes the
// metadata of the offline roles (root, targets) for signing with ssh-keygen -Y sign (FIDO2 security keys),
// collects the signatures, and publishes the online roles (snapshot, timestamp) with the online key. Keys never
// pass through this package: signing is delegated to a Signer (ssh-keygen); only public keys are read.
//
// Layout of the repository directory (release/tuf/, committed, offline-signed files only):
//
//	<n>.root.json      every root version, 1 to the newest
//	<n>.targets.json   every targets version
//
// Layout of the published site (GitHub Pages, written by Publish): the same files plus <n>.snapshot.json and
// timestamp.json.
package tufrepo

import (
	"bytes"
	"context"
	"crypto/sha256"
	stdsha3 "crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
)

// Signer signs data in an SSHSIG namespace and returns the armored signature (the output of ssh-keygen -Y sign).
type Signer interface {
	Sign(ctx context.Context, namespace string, data []byte) ([]byte, error)
}

// SLHSigner makes the SLH-DSA half of a hybrid signature (spec/16 PQ-3): over data with the namespace as context, by
// the SLH half of key. It must verify the signature before it returns it (PQ-8). A Signer that also implements
// SLHSigner signs for hybrid keys.
type SLHSigner interface {
	SignSLH(ctx context.Context, namespace string, data []byte, key tuf.Key) ([]byte, error)
}

// Hybrid is a Signer for hybrid keys: SSH makes the SSHSIG half, SLH the SLH-DSA half.
type Hybrid struct {
	SSH Signer
	SLH SLHSigner
}

// Sign implements Signer.
func (h Hybrid) Sign(ctx context.Context, namespace string, data []byte) ([]byte, error) {
	return h.SSH.Sign(ctx, namespace, data)
}

// SignSLH implements SLHSigner.
func (h Hybrid) SignSLH(ctx context.Context, namespace string, data []byte, key tuf.Key) ([]byte, error) {
	return h.SLH.SignSLH(ctx, namespace, data, key)
}

// SignatureFile is a Signer that returns an armored SSHSIG made before (sign-release -sig: the SHA256SUMS.sig of the
// release). The caller verifies it like a new one.
type SignatureFile string

// Sign implements Signer.
func (f SignatureFile) Sign(context.Context, string, []byte) ([]byte, error) {
	return os.ReadFile(string(f)) //nolint:gosec // G304: a signature file named by the operator
}

// SLHKeyFile is the SLH-DSA private key of the online role (spec/16 §10.2: the CI secret of the environment
// tuf-online), the 64 bytes in hex in a file.
type SLHKeyFile string

// SignSLH implements SLHSigner. The key in the file must be the SLH half of key.
func (f SLHKeyFile) SignSLH(_ context.Context, namespace string, data []byte, key tuf.Key) ([]byte, error) {
	b, err := os.ReadFile(string(f)) //nolint:gosec // G703: the key file named by the operator
	if err != nil {
		return nil, err
	}
	defer clear(b)
	text := bytes.TrimSpace(b)
	priv := make(crypto.Secret, hex.DecodedLen(len(text)))
	defer priv.Wipe()
	if _, err := hex.Decode(priv, text); err != nil {
		return nil, fmt.Errorf("%w: %s is not an SLH-DSA private key in hex", ErrSLHKey, f)
	}
	return signSLH(priv, namespace, data, key)
}

// signSLH signs with an SLH-DSA private key (SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root) after checking that it has that
// size and its public half is the SLH half of key.
func signSLH(priv crypto.Secret, namespace string, data []byte, key tuf.Key) ([]byte, error) {
	if len(priv) != 2*crypto.SLHPublicKeySize || !bytes.Equal(priv[crypto.SLHPublicKeySize:], key.SLHPublic()) {
		return nil, fmt.Errorf("%w: the SLH-DSA key is not the one of the role's key", ErrSLHKey)
	}
	return crypto.SLHSign(priv, namespace, data)
}

// SSHKeygen signs with `ssh-keygen -Y sign -f KeyFile -n <namespace> FILE`: the data in a file of a private
// temporary directory, the signature in FILE.sig. The data must not go on stdin: ssh-keygen reads the PIN of a FIDO2
// key (sk-ssh-ed25519@openssh.com, verify-required) from stdin only if stdin is a terminal and otherwise runs
// ssh-askpass. So stdin stays the caller's terminal, ssh-keygen asks for the PIN there and waits for the touch.
type SSHKeygen struct {
	Program string // default "ssh-keygen"
	KeyFile string
}

// Sign implements Signer.
func (s SSHKeygen) Sign(ctx context.Context, namespace string, data []byte) ([]byte, error) {
	prog := cmp(s.Program, "ssh-keygen")
	dir, err := os.MkdirTemp("", "symbolon-tuf-sign-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	file := filepath.Join(dir, "payload")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, prog, "-Y", "sign", "-q", "-f", s.KeyFile, "-n", namespace, file) //nolint:gosec // G204: the owner's own key file and namespace
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("ssh-keygen -Y sign: %w", err)
	}
	return os.ReadFile(file + ".sig") //nolint:gosec // G304: a file of our own temporary directory
}

func cmp(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

// Errors of the tooling.
var (
	ErrNotAllowed = errors.New("tufrepo: the signing key is not a key of this role")
	ErrConflict   = errors.New("tufrepo: a target exists with other content")
	ErrRelease    = errors.New("tufrepo: release files do not match")
	ErrLayout     = errors.New("tufrepo: unexpected repository layout")
	ErrSLHKey     = errors.New("tufrepo: no SLH-DSA key for the hybrid key")
	ErrSHA3       = errors.New("tufrepo: targets under a hybrid root need sha3-256 for every target")
	ErrUntrusted  = errors.New("tufrepo: the repository does not verify from the built-in root")
)

// RootSpec describes a root version. Keys are SSH public keys in authorized_keys form or hybrid keys as JSON
// (spec/16 PQ-2, the files pq-enroll writes; ParseKey).
type RootSpec struct {
	Version          int64
	Expires          time.Time
	Root             []string
	RootThreshold    int
	Targets          []string
	TargetsThreshold int
	Online           []string // snapshot and timestamp (one key, in the CI)
	Release          []string // the keys of release/allowed_signers, or hybrid keys whose ssh halves those are
	ReleaseThreshold int      // 0: 1; above 1 only for hybrid keys (PQ-4)
}

// ParseKey reads a key: an SSH public key in authorized_keys form, or a key object as JSON (a hybrid key, PQ-2).
func ParseKey(text string) (tuf.Key, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "{") {
		return tuf.KeyFromSSH(text)
	}
	var k tuf.Key
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k); err != nil {
		return tuf.Key{}, fmt.Errorf("%w: %w", tuf.ErrFormat, err)
	}
	if dec.More() {
		return tuf.Key{}, tuf.ErrFormat
	}
	return k, k.Check()
}

// KeyJSON returns the file content of a key as ParseKey reads it.
func KeyJSON(k tuf.Key) []byte {
	b, _ := json.Marshal(k) // strings only
	return append(b, '\n')
}

// Root returns the signed part of a root.
func Root(spec RootSpec) (*tuf.Signed, error) {
	s := &tuf.Signed{Type: tuf.RoleRoot, SpecVersion: tuf.SpecVersion, Version: spec.Version,
		Expires: spec.Expires.UTC().Format(tuf.ExpiresLayout), ConsistentSnapshot: true,
		Keys: map[string]tuf.Key{}, Roles: map[string]tuf.Role{}}
	roles := []struct {
		name      string
		keys      []string
		threshold int
	}{
		{tuf.RoleRoot, spec.Root, spec.RootThreshold},
		{tuf.RoleTargets, spec.Targets, spec.TargetsThreshold},
		{tuf.RoleSnapshot, spec.Online, 1},
		{tuf.RoleTimestamp, spec.Online, 1},
		{tuf.RoleRelease, spec.Release, max(spec.ReleaseThreshold, 1)},
	}
	for _, r := range roles {
		role := tuf.Role{KeyIDs: []string{}, Threshold: r.threshold}
		for _, line := range r.keys {
			k, err := ParseKey(line)
			if err != nil {
				return nil, fmt.Errorf("tufrepo: key of role %s: %w", r.name, err)
			}
			id := k.ID()
			s.Keys[id] = k
			role.KeyIDs = append(role.KeyIDs, id)
		}
		s.Roles[r.name] = role
	}
	// SHA256SUMS.sigs holds one entry per release key and clients read at most tuf.MaxReleaseSignatures (PQ-4).
	if len(s.Roles[tuf.RoleRelease].KeyIDs) > tuf.MaxReleaseSignatures {
		return nil, fmt.Errorf("%w: more than %d release keys", ErrRelease, tuf.MaxReleaseSignatures)
	}
	// The same checks as a client: parse the result.
	if _, _, err := tuf.ParseUnverified(Unsigned(s), tuf.RoleRoot); err != nil {
		return nil, fmt.Errorf("tufrepo: invalid root: %w", err)
	}
	return s, nil
}

// Targets returns the signed part of a targets version.
func Targets(version int64, expires time.Time, targets map[string]tuf.TargetFile) *tuf.Signed {
	return &tuf.Signed{Type: tuf.RoleTargets, SpecVersion: tuf.SpecVersion, Version: version,
		Expires: expires.UTC().Format(tuf.ExpiresLayout), Targets: targets}
}

// Referencing returns the signed part of a snapshot (file targets.json) or timestamp (file snapshot.json) that
// references data, the file of the given version.
func Referencing(role string, version int64, expires time.Time, file string, refVersion int64, data []byte,
	sha3 bool) *tuf.Signed {
	f := FileInfo(data, sha3)
	return &tuf.Signed{Type: role, SpecVersion: tuf.SpecVersion, Version: version,
		Expires: expires.UTC().Format(tuf.ExpiresLayout),
		Meta:    map[string]tuf.MetaFile{file: {Version: refVersion, Length: f.Length, Hashes: f.Hashes}}}
}

// FileInfo returns the length and SHA-256 of data, and its SHA3-256 if sha3 is set. Clients before v0.1.2 refuse
// metadata with a second hash (spec/16 UP-4), so SHA3-256 is written only on request.
func FileInfo(data []byte, sha3 bool) tuf.TargetFile {
	sum := sha256.Sum256(data)
	h := map[string]string{tuf.HashSHA256: hex.EncodeToString(sum[:])}
	if sha3 {
		sum3 := stdsha3.Sum256(data)
		h[tuf.HashSHA3] = hex.EncodeToString(sum3[:])
	}
	return tuf.TargetFile{Length: int64(len(data)), Hashes: h}
}

// Unsigned returns the metadata file of s without signatures.
func Unsigned(s *tuf.Signed) []byte { return envelope(s, []tuf.Signature{}) }

func envelope(s *tuf.Signed, sigs []tuf.Signature) []byte {
	b, err := json.Marshal(tuf.Envelope{Signatures: sigs, Signed: s.Canonical()})
	if err != nil {
		panic("tufrepo: marshal envelope: " + err.Error())
	}
	return append(b, '\n')
}

// AddSignature adds an armored SSHSIG signature (namespace symbolon-tuf, over the canonical signed part) to a
// metadata file of role. The signing key must be one of allowed and classical (a hybrid key needs its SLH half:
// AddHybridSignature); a signature of the same key is replaced.
func AddSignature(file []byte, role string, armored []byte, allowed []tuf.Key) ([]byte, error) {
	return AddHybridSignature(file, role, armored, nil, allowed)
}

// AddHybridSignature adds the signature entries (spec/16 PQ-3) of an armored SSHSIG: one for each classical key of
// allowed with that SSH half, and with an SLH-DSA signature slh one for the hybrid key with that SSH half whose
// entry verifies (both halves). At the switch the classical key of the old root and the hybrid key of the new one
// share the SSH half, across an epoch change the hybrid keys of two epochs. With slh, a hybrid entry must result;
// without, a classical one.
func AddHybridSignature(file []byte, role string, armored, slh []byte, allowed []tuf.Key) ([]byte, error) {
	keys, blob, err := signingKeys(armored, allowed)
	if err != nil {
		return nil, err
	}
	err = ErrSLHKey
	added := map[bool]bool{} // by key.IsHybrid()
	for _, key := range keys {
		var half []byte
		if key.IsHybrid() {
			half = slh
		}
		if key.IsHybrid() && slh == nil {
			continue
		}
		// Of two hybrid keys (two epochs) only the one whose SLH half this is verifies.
		out, aerr := addEntry(file, role, key, blob, half)
		if aerr != nil {
			err = aerr
			continue
		}
		file = out
		added[key.IsHybrid()] = true
	}
	if !added[slh != nil] {
		return nil, err
	}
	return file, nil
}

// signingKeys returns the keys of allowed whose SSHSIG key made the armored signature (each key id once; more than
// one when the old and the new hybrid key of an epoch change share the SSH half), and the signature blob.
func signingKeys(armored []byte, allowed []tuf.Key) ([]tuf.Key, []byte, error) {
	blob, err := crypto.DecodeSSHSIGArmor(armored)
	if err != nil {
		return nil, nil, err
	}
	keyBlob, _ := crypto.SSHSIGPublicKey(blob) // DecodeSSHSIGArmor checked the blob
	var keys []tuf.Key
	for _, k := range allowed {
		if bytes.Equal(k.SSHBlob(), keyBlob) && !slices.ContainsFunc(keys, func(x tuf.Key) bool { return x.ID() == k.ID() }) {
			keys = append(keys, k)
		}
	}
	if keys == nil {
		return nil, nil, ErrNotAllowed
	}
	return keys, blob, nil
}

// addEntry verifies the entry of key over the file's signed part and adds it, replacing an entry of the same key.
func addEntry(file []byte, role string, key tuf.Key, blob, slh []byte) ([]byte, error) {
	s, sigs, err := tuf.ParseUnverified(file, role)
	if err != nil {
		return nil, err
	}
	sig := tuf.Signature{KeyID: key.ID(), Sig: hex.EncodeToString(blob)}
	if slh != nil {
		sig.SLH = hex.EncodeToString(slh)
	}
	if err := key.VerifySignature(tuf.NamespaceMetadata, s.Canonical(), sig); err != nil {
		return nil, err
	}
	sigs = slices.DeleteFunc(sigs, func(x tuf.Signature) bool { return x.KeyID == sig.KeyID })
	return envelope(s, append(sigs, sig)), nil
}

// Sign signs a metadata file of role with signer and adds the signature: for a hybrid key also the SLH-DSA half,
// which signer must then make (SLHSigner). When several allowed keys share the SSH half (a root of a new epoch,
// allowed with the keys of the previous root), the SSHSIG counts for each and each gets its own SLH half.
func Sign(ctx context.Context, file []byte, role string, signer Signer, allowed []tuf.Key) ([]byte, error) {
	s, _, err := tuf.ParseUnverified(file, role)
	if err != nil {
		return nil, err
	}
	data := s.Canonical()
	armored, err := signer.Sign(ctx, tuf.NamespaceMetadata, data)
	if err != nil {
		return nil, err
	}
	keys, blob, err := signingKeys(armored, allowed)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		slh, err := slhHalf(ctx, signer, tuf.NamespaceMetadata, data, key)
		if err != nil {
			return nil, err
		}
		if file, err = addEntry(file, role, key, blob, slh); err != nil {
			return nil, err
		}
	}
	return file, nil
}

// slhHalf returns the SLH-DSA signature of a hybrid key by signer, nil for a classical key.
func slhHalf(ctx context.Context, signer Signer, namespace string, data []byte, key tuf.Key) ([]byte, error) {
	if !key.IsHybrid() {
		return nil, nil
	}
	sl, ok := signer.(SLHSigner)
	if !ok {
		return nil, ErrSLHKey
	}
	return sl.SignSLH(ctx, namespace, data, key)
}

// SignRelease returns SHA256SUMS.sigs (spec/16 PQ-4): the hybrid signature of sums by signer, which must be one of
// the release keys of root, added to the entries of existing (nil: none) that verify for another release key of
// root (an entry of the same key is replaced; entries of keys of an earlier epoch and invalid ones are dropped).
// More than tuf.MaxReleaseSignatures entries are refused: clients would reject the file.
func SignRelease(ctx context.Context, root *tuf.Signed, sums, existing []byte, signer Signer) ([]byte, error) {
	var f tuf.ReleaseSignatures
	if existing != nil {
		f.Signatures = tuf.ParseReleaseSignatures(existing)
		if f.Signatures == nil {
			return nil, fmt.Errorf("%w: %s is malformed", ErrRelease, tuf.SigsName)
		}
	}
	armored, err := signer.Sign(ctx, tuf.NamespaceRelease, sums)
	if err != nil {
		return nil, err
	}
	keys, blob, err := signingKeys(armored, RoleKeys(root, tuf.RoleRelease))
	if err != nil {
		return nil, err
	}
	key := keys[0] // one root shares no SSH half between keys (PQ-2)
	if !key.IsHybrid() {
		return nil, fmt.Errorf("%w: %s needs a hybrid root", ErrRelease, tuf.SigsName)
	}
	slh, err := slhHalf(ctx, signer, tuf.NamespaceRelease, sums, key)
	if err != nil {
		return nil, err
	}
	sig := tuf.Signature{KeyID: key.ID(), Sig: hex.EncodeToString(blob), SLH: hex.EncodeToString(slh)}
	if err := key.VerifySignature(tuf.NamespaceRelease, sums, sig); err != nil {
		return nil, err
	}
	// One entry per release key, so at most tuf.MaxReleaseSignatures (Root bounds the release keys).
	sigs := slices.DeleteFunc(f.Signatures, func(x tuf.Signature) bool { return !keepReleaseSig(root, sums, x, sig.KeyID) })
	b, _ := json.Marshal(tuf.ReleaseSignatures{Signatures: append(sigs, sig)}) // strings only
	return append(b, '\n'), nil
}

// keepReleaseSig reports whether an existing entry of SHA256SUMS.sigs stays next to the new one of key id signer: it
// is of another release key of root and verifies.
func keepReleaseSig(root *tuf.Signed, sums []byte, x tuf.Signature, signer string) bool {
	if x.KeyID == signer {
		return false
	}
	if !slices.Contains(root.Roles[tuf.RoleRelease].KeyIDs, x.KeyID) {
		return false
	}
	return root.Keys[x.KeyID].VerifySignature(tuf.NamespaceRelease, sums, x) == nil
}

// RoleKeys returns the keys of a role of a root.
func RoleKeys(root *tuf.Signed, role string) []tuf.Key {
	var out []tuf.Key
	for _, id := range root.Roles[role].KeyIDs {
		out = append(out, root.Keys[id])
	}
	return out
}

// Repo is a repository directory (release/tuf/).
type Repo struct {
	Dir string
	// Trusted is the root file built into the program (internal/update/trust): the anchor of LatestRoot and of
	// everything written on top of a committed file (UP-17).
	Trusted []byte
	// SHA3: Publish also writes SHA3-256 into snapshot and timestamp (see FileInfo).
	SHA3 bool
}

// Versions returns the versions of the files <n>.<name> in the directory, ascending; they must be 1..n without gaps.
func (r Repo) Versions(name string) ([]int64, error) {
	entries, err := os.ReadDir(r.Dir)
	if err != nil {
		return nil, err
	}
	var vs []int64
	for _, e := range entries {
		n, ok := strings.CutSuffix(e.Name(), "."+name)
		if !ok {
			continue
		}
		v, err := strconv.ParseInt(n, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrLayout, e.Name())
		}
		vs = append(vs, v)
	}
	slices.Sort(vs)
	for i, v := range vs {
		if v != int64(i+1) {
			return nil, fmt.Errorf("%w: %s versions are not 1..%d", ErrLayout, name, len(vs))
		}
	}
	return vs, nil
}

// Path returns the path of version v of a role's file.
func (r Repo) Path(v int64, role string) string {
	return filepath.Join(r.Dir, strconv.FormatInt(v, 10)+"."+role+".json")
}

// Latest returns the newest version of a role's file and its content; version 0 and nil if there is none.
func (r Repo) Latest(role string) (int64, []byte, error) {
	vs, err := r.Versions(role + ".json")
	if err != nil {
		return 0, nil, err
	}
	if len(vs) == 0 {
		return 0, nil, nil
	}
	v := vs[len(vs)-1]
	b, err := os.ReadFile(r.Path(v, role))
	return v, b, err
}

// newest returns the newest version of a role's file, 0 if there is none.
func (r Repo) newest(role string) (int64, error) {
	vs, err := r.Versions(role + ".json")
	return int64(len(vs)), err // the versions are 1 to n
}

// WriteRoot writes the next root version (unsigned) and returns its path. Existing roots must verify (UP-17).
func (r Repo) WriteRoot(spec RootSpec) (string, error) {
	v, _, err := r.Latest(tuf.RoleRoot)
	if err != nil {
		return "", err
	}
	if v > 0 {
		if _, err := r.roots(v); err != nil {
			return "", err
		}
	}
	spec.Version = v + 1
	s, err := Root(spec)
	if err != nil {
		return "", err
	}
	return r.write(s)
}

// HybridRoot reports whether root is a hybrid root (spec/16 PQ-2: its keys are hybrid, all of them once it parses).
func HybridRoot(root *tuf.Signed) bool {
	for _, k := range root.Keys {
		return k.IsHybrid()
	}
	return false
}

// WriteTargets writes the next targets version (unsigned) with the targets of the newest version plus add (a
// path that exists must have the same length and hash, except SHA256SUMS.sigs) and returns its path. The newest version
// must be signed (UP-17). Under a hybrid root every target must list sha3-256 (spec/16 PQ-7); add the release files
// again with their sha3-256 (release) for old releases.
func (r Repo) WriteTargets(expires time.Time, add map[string]tuf.TargetFile) (string, error) {
	v, err := r.newest(tuf.RoleTargets)
	if err != nil {
		return "", err
	}
	targets := map[string]tuf.TargetFile{}
	if v > 0 {
		s, _, err := r.SignedTargets(v)
		if err != nil {
			return "", err
		}
		maps.Copy(targets, s.Targets) // nil for an empty targets role (omitted in the JSON)
	}
	for p, f := range add {
		old, ok := targets[p]
		switch {
		case !ok:
		case sameFile(old, f):
			// The same file: keep every hash either side lists.
			h := maps.Clone(old.Hashes)
			maps.Copy(h, f.Hashes)
			f.Hashes = h
		case path.Base(p) != tuf.SigsName:
			return "", fmt.Errorf("%w: %s", ErrConflict, p)
		}
		// SHA256SUMS.sigs may change: it holds the signatures of the release keys, which change with each epoch
		// (spec/16 PQ-1b), over the unchanged SHA256SUMS.
		targets[p] = f
	}
	if err := r.checkSHA3(targets); err != nil {
		return "", err
	}
	return r.write(Targets(v+1, expires, targets))
}

// checkSHA3 refuses targets without sha3-256 when the newest root is hybrid (PQ-7).
func (r Repo) checkSHA3(targets map[string]tuf.TargetFile) error {
	root, err := r.LatestRoot()
	if err != nil {
		return err
	}
	if !HybridRoot(root) {
		return nil
	}
	var missing []string
	for p, f := range targets {
		if _, ok := f.Hashes[tuf.HashSHA3]; !ok {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("%w; missing for %s", ErrSHA3, strings.Join(missing, ", "))
	}
	return nil
}

// sameFile reports whether a and b describe the same file: the same length and no algorithm both list with
// different hashes (both list sha256, which parsing requires).
func sameFile(a, b tuf.TargetFile) bool {
	if a.Length != b.Length {
		return false
	}
	for alg, h := range a.Hashes {
		if o, ok := b.Hashes[alg]; ok && o != h {
			return false
		}
	}
	return true
}

func (r Repo) write(s *tuf.Signed) (string, error) {
	p := r.Path(s.Version, s.Type)
	return p, os.WriteFile(p, Unsigned(s), 0o644) //nolint:gosec // G306: public metadata
}

// AllowedSigners returns the keys of an ssh-keygen ALLOWED SIGNERS file (release/allowed_signers) in
// authorized_keys form: per line principals, options, key type and key; comments and empty lines are skipped.
func AllowedSigners(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		if strings.HasPrefix(f[0], "#") {
			continue
		}
		// principals [options] keytype base64 [comment]: the key type is the first field that looks like one.
		for i := 1; i+1 < len(f); i++ {
			if _, err := tuf.KeyFromSSH(f[i] + " " + f[i+1]); err == nil {
				out = append(out, f[i]+" "+f[i+1])
				break
			}
		}
	}
	return out
}

// ReleaseTargets returns the targets of a release: every file listed in SHA256SUMS of assetsDir under
// v<version>/<name>, plus SHA256SUMS and its signature file. Each file must match SHA256SUMS, and the signature
// file must meet the release role of root (the check the publish job and scripts/release-verify.sh make): under a
// classical root SHA256SUMS.sig, under a hybrid root SHA256SUMS.sigs (spec/16 PQ-4; SHA256SUMS.sig, for operators,
// is listed as well if it is there) and every target gets sha3-256 (PQ-7).
func ReleaseTargets(tag, assetsDir string, root *tuf.Signed, sha3 bool) (map[string]tuf.TargetFile, error) {
	ver, ok := strings.CutPrefix(tag, "v")
	if !ok {
		return nil, fmt.Errorf("%w: tag %q is not v<version>", ErrRelease, tag)
	}
	if _, err := tuf.ParseVersion(ver); err != nil {
		return nil, fmt.Errorf("%w: tag %q is not v<major>.<minor>.<patch>", ErrRelease, tag)
	}
	sums, err := os.ReadFile(filepath.Join(assetsDir, tuf.SumsName)) //nolint:gosec // G304: the release assets directory named by the operator
	if err != nil {
		return nil, err
	}
	hybrid := HybridRoot(root)
	sha3 = sha3 || hybrid
	sigName := tuf.SigName
	if hybrid {
		sigName = tuf.SigsName
	}
	sig, err := os.ReadFile(filepath.Join(assetsDir, sigName)) //nolint:gosec // G304: the release assets directory named by the operator
	if err != nil {
		return nil, err
	}
	if err := verifyRelease(root, sums, sig); err != nil {
		return nil, err
	}
	list, err := tuf.ParseSums(sums)
	if err != nil {
		return nil, fmt.Errorf("%w: SHA256SUMS: %w", ErrRelease, err)
	}
	out := map[string]tuf.TargetFile{tag + "/" + tuf.SumsName: FileInfo(sums, sha3),
		tag + "/" + sigName: FileInfo(sig, sha3)}
	if hybrid {
		if old, err := os.ReadFile(filepath.Join(assetsDir, tuf.SigName)); err == nil { //nolint:gosec // G304: as above
			if err := verifySSHRelease(root, sums, old); err != nil {
				return nil, err
			}
			out[tag+"/"+tuf.SigName] = FileInfo(old, sha3)
		}
	}
	for name, sum := range list {
		data, err := os.ReadFile(filepath.Join(assetsDir, name)) //nolint:gosec // G304: an asset listed in the offline-signed SHA256SUMS
		if err != nil {
			return nil, err
		}
		if sha256.Sum256(data) != sum {
			return nil, fmt.Errorf("%w: %s differs from SHA256SUMS", ErrRelease, name)
		}
		out[tag+"/"+name] = FileInfo(data, sha3)
	}
	return out, nil
}

// verifyRelease checks the signature file of a release against the release role of root with the client's rules
// (tuf.VerifyReleaseSignatures).
func verifyRelease(root *tuf.Signed, sums, sig []byte) error {
	if tuf.VerifyReleaseSignatures(Unsigned(root), sums, sig) != nil {
		return fmt.Errorf("%w: the signature file does not meet the release role of the newest root", ErrRelease)
	}
	return nil
}

// verifySSHRelease checks SHA256SUMS.sig under a hybrid root: operators verify it with ssh-keygen against the SSH
// halves of the release keys (allowed_signers), so one of them must have made it.
func verifySSHRelease(root *tuf.Signed, sums, armored []byte) error {
	blob, err := crypto.DecodeSSHSIGArmor(armored)
	if err == nil {
		for _, k := range RoleKeys(root, tuf.RoleRelease) {
			ssh, _ := tuf.KeyFromBlob(k.SSHBlob()) // the SSH half of a parsed hybrid key
			if ssh.Verify(tuf.NamespaceRelease, sums, hex.EncodeToString(blob)) == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: %s is not signed by the SSH half of a release key", ErrRelease, tuf.SigName)
}

// writeAtomic writes a public file (0644) through a temporary file in the same directory and a rename, so a
// failure leaves the old file whole.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	err = errors.Join(werr, f.Chmod(0o644), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// AllowedKeys returns the keys that may sign the file at path: for root n the root keys of roots n-1 and n, for
// a targets version the targets keys of the newest root. The roots it relies on must verify (UP-17).
func (r Repo) AllowedKeys(path string, role string, file []byte) ([]tuf.Key, error) {
	if role == tuf.RoleTargets {
		root, err := r.LatestRoot()
		if err != nil {
			return nil, err
		}
		return RoleKeys(root, tuf.RoleTargets), nil
	}
	s, _, err := tuf.ParseUnverified(file, tuf.RoleRoot)
	if err != nil {
		return nil, err
	}
	keys := RoleKeys(s, tuf.RoleRoot)
	if s.Version == 1 {
		return keys, nil
	}
	roots, err := r.roots(s.Version - 1)
	if err != nil {
		return nil, err
	}
	return append(keys, RoleKeys(roots[len(roots)-1].signed, tuf.RoleRoot)...), nil
}

// RoleOf returns the role of a file name <n>.root.json or <n>.targets.json.
func RoleOf(path string) (string, error) {
	base := filepath.Base(path)
	for _, role := range []string{tuf.RoleRoot, tuf.RoleTargets} {
		n, ok := strings.CutSuffix(base, "."+role+".json")
		if !ok {
			continue
		}
		if _, err := strconv.ParseInt(n, 10, 64); err == nil {
			return role, nil
		}
	}
	return "", fmt.Errorf("%w: %s is not <n>.root.json or <n>.targets.json", ErrLayout, base)
}

// Lifetimes of the online roles (spec/16 §2), the defaults of `symbolon-tuf publish`. The workflow tuf re-signs
// every 6 hours, so a timestamp outlives three missed or late runs in a row (TestTimestampOutlivesCron).
const (
	SnapshotLifetime  = 7 * 24 * time.Hour
	TimestampLifetime = 24 * time.Hour
)

// Publish writes the site: every root, the newest targets, a new snapshot and timestamp signed by online
// (versions: the Unix time now, so they only grow), then verifies the site like a client would with the first
// root as the shipped one.
func Publish(ctx context.Context, r Repo, out string, online Signer, now time.Time, snapshotTTL,
	timestampTTL time.Duration) error {
	roots, err := r.Versions("root.json")
	if err != nil {
		return err
	}
	if len(roots) == 0 {
		return fmt.Errorf("%w: no root yet", ErrLayout)
	}
	files := map[string][]byte{}
	for _, v := range roots {
		b, err := os.ReadFile(r.Path(v, tuf.RoleRoot))
		if err != nil {
			return err
		}
		files[filepath.Base(r.Path(v, tuf.RoleRoot))] = b
	}
	root, err := r.LatestRoot() // verified from the built-in root (UP-17), like a client will
	if err != nil {
		return err
	}
	tv, targets, err := r.Latest(tuf.RoleTargets)
	if err != nil {
		return err
	}
	if tv == 0 {
		return fmt.Errorf("%w: no targets yet", ErrLayout)
	}
	files[filepath.Base(r.Path(tv, tuf.RoleTargets))] = targets
	version := now.Unix()
	snap := Referencing(tuf.RoleSnapshot, version, now.Add(snapshotTTL), tuf.TargetsFile, tv, targets, r.SHA3)
	snapFile, err := Sign(ctx, Unsigned(snap), tuf.RoleSnapshot, online, RoleKeys(root, tuf.RoleSnapshot))
	if err != nil {
		return err
	}
	files[strconv.FormatInt(version, 10)+"."+tuf.SnapshotFile] = snapFile
	ts := Referencing(tuf.RoleTimestamp, version, now.Add(timestampTTL), tuf.SnapshotFile, version, snapFile, r.SHA3)
	tsFile, err := Sign(ctx, Unsigned(ts), tuf.RoleTimestamp, online, RoleKeys(root, tuf.RoleTimestamp))
	if err != nil {
		return err
	}
	files[tuf.TimestampFile] = tsFile
	if err := os.MkdirAll(out, 0o755); err != nil { //nolint:gosec // G301: public site
		return err
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(out, name), b, 0o644); err != nil { //nolint:gosec // G306: public metadata
			return err
		}
	}
	_, err = Verify(ctx, out, files["1.root.json"], now)
	return err
}

// Verify runs the client workflow against a site directory with root as the shipped root and returns the
// verified repository.
func Verify(ctx context.Context, site string, root []byte, now time.Time) (*tuf.Repo, error) {
	c := &tuf.Client{Remote: DirRemote(site), Store: &MemStore{}, Root: root, Now: func() time.Time { return now }}
	return c.Refresh(ctx)
}

// DirRemote is a site directory as a tuf.Remote.
type DirRemote string

// Fetch implements tuf.Remote.
func (d DirRemote) Fetch(_ context.Context, name string, limit int64) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(string(d), filepath.Base(name)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, tuf.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("tufrepo: %s is larger than %d bytes", name, limit)
	}
	return b, nil
}

// MemStore is an in-memory tuf.Store.
type MemStore struct {
	files map[string][]byte
}

// Load implements tuf.Store.
func (m *MemStore) Load(name string) ([]byte, error) {
	b, ok := m.files[name]
	if !ok {
		return nil, tuf.ErrNotFound
	}
	return b, nil
}

// Save implements tuf.Store.
func (m *MemStore) Save(name string, data []byte) error {
	if m.files == nil {
		m.files = map[string][]byte{}
	}
	m.files[name] = data
	return nil
}
