package tuf

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Version is a release version MAJOR.MINOR.PATCH (spec/16 UP-10): decimal numbers without leading zeros, no
// pre-release or build suffix.
type Version struct {
	Major, Minor, Patch uint32
}

// ParseVersion parses a version without the "v" of the tag.
func ParseVersion(s string) (Version, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, ErrFormat
	}
	var n [3]uint32
	for i, p := range parts {
		v, err := versionPart(p)
		if err != nil {
			return Version{}, err
		}
		n[i] = v
	}
	return Version{n[0], n[1], n[2]}, nil
}

func versionPart(p string) (uint32, error) {
	if len(p) > 1 {
		if strings.HasPrefix(p, "0") {
			return 0, ErrFormat
		}
	}
	// ParseUint with base 10 accepts only the digits 0-9 (no sign, no underscore).
	v, err := strconv.ParseUint(p, 10, 32)
	if err != nil {
		return 0, ErrFormat
	}
	return uint32(v), nil
}

// String returns MAJOR.MINOR.PATCH.
func (v Version) String() string {
	return strconv.FormatUint(uint64(v.Major), 10) + "." + strconv.FormatUint(uint64(v.Minor), 10) + "." +
		strconv.FormatUint(uint64(v.Patch), 10)
}

// Less reports whether v is older than w.
func (v Version) Less(w Version) bool {
	return cmp.Or(cmp.Compare(v.Major, w.Major), cmp.Compare(v.Minor, w.Minor), cmp.Compare(v.Patch, w.Patch)) < 0
}

// Target is a target path with its verified description: length, SHA-256 and, if the targets list it, SHA3-256.
type Target struct {
	Path    string
	Length  int64
	SHA256  [sha256.Size]byte
	SHA3    [32]byte
	HasSHA3 bool
}

// Check verifies a downloaded file by its length, SHA-256 and SHA3-256 (UP-11); the caller computes both
// hashes, sum3 counts only if the target lists one.
func (t Target) Check(length int64, sum256 [sha256.Size]byte, sum3 [32]byte) error {
	if length != t.Length {
		return ErrTarget
	}
	if sum256 != t.SHA256 {
		return ErrTarget
	}
	if t.HasSHA3 && sum3 != t.SHA3 {
		return ErrTarget
	}
	return nil
}

// Release is a release of one asset: the asset and the release's SHA256SUMS and its signature file, SHA256SUMS.sig
// under a classical root (UP-10) and SHA256SUMS.sigs under a hybrid one (PQ-4).
type Release struct {
	Version Version
	Asset   Target
	Sums    Target
	Sig     Target
}

// Names of the release files next to the assets.
const (
	SumsName = "SHA256SUMS"
	SigName  = "SHA256SUMS.sig"
	SigsName = "SHA256SUMS.sigs"
)

// Latest returns the newest release that has the asset (target path v<version>/<asset>) together with
// v<version>/SHA256SUMS and its signature file (UP-10, PQ-4).
func (r *Repo) Latest(asset string) (Release, bool) {
	var best Release
	found := false
	for _, path := range slices.Sorted(maps.Keys(r.targets.Targets)) {
		rel, ok := r.release(path, asset)
		if !ok {
			continue
		}
		if found {
			if !best.Version.Less(rel.Version) {
				continue
			}
		}
		best, found = rel, true
	}
	return best, found
}

// release returns the release of path if path is v<version>/<asset> and the version's release files exist.
func (r *Repo) release(path, asset string) (Release, bool) {
	dir, name, _ := strings.Cut(path, "/")
	if name != asset {
		return Release{}, false
	}
	tag, ok := strings.CutPrefix(dir, "v")
	if !ok {
		return Release{}, false
	}
	v, err := ParseVersion(tag)
	if err != nil {
		return Release{}, false
	}
	sums, ok := r.Target(dir + "/" + SumsName)
	if !ok {
		return Release{}, false
	}
	sig, ok := r.Target(dir + "/" + r.sigName())
	if !ok {
		return Release{}, false
	}
	a, _ := r.Target(path)
	return Release{Version: v, Asset: a, Sums: sums, Sig: sig}, true
}

// sigName is the signature file of a release under the trusted root (PQ-4).
func (r *Repo) sigName() string {
	if r.root.hybrid {
		return SigsName
	}
	return SigName
}

// Target returns the target of a path.
func (r *Repo) Target(path string) (Target, bool) {
	t, ok := r.targets.Targets[path]
	if !ok {
		return Target{}, false
	}
	d := must(parseHashes(t.Hashes))
	return Target{Path: path, Length: t.Length, SHA256: d.sha256, SHA3: d.sha3, HasSHA3: d.hasSHA3}, true
}

// Versions returns the versions of the trusted metadata in use: root, timestamp, snapshot, targets.
func (r *Repo) Versions() [4]int64 {
	return [4]int64{r.root.Version, r.timestamp.Version, r.snapshot.Version, r.targets.Version}
}

// Expires returns the earliest expiry of the metadata in use (the timestamp's, normally).
func (r *Repo) Expires() time.Time {
	t := r.root.expires
	for _, m := range []*metadata{r.timestamp, r.snapshot, r.targets} {
		if m.expires.Before(t) {
			t = m.expires
		}
	}
	return t
}

// TargetsExpires returns the expiry of the targets in use (UP-15: the client warns when it is near).
func (r *Repo) TargetsExpires() time.Time { return r.targets.expires }

// VerifyRelease checks the release files of rel (UP-12, PQ-4): the signature file (SHA256SUMS.sig, an SSHSIG in the
// namespace symbolon-release, under a classical root; SHA256SUMS.sigs, hybrid entries, under a hybrid one) meets the
// threshold of the role release over SHA256SUMS, and SHA256SUMS is well-formed and lists the asset with the SHA-256
// of its target. sums and sig must already match their targets.
func (r *Repo) VerifyRelease(rel Release, sums, sig []byte) error {
	if err := r.verifySums(sums, sig); err != nil {
		return err
	}
	// A malformed SHA256SUMS gives no list, and an asset it does not list the zero hash, which no file has.
	list, _ := ParseSums(sums)
	_, name, _ := strings.Cut(rel.Asset.Path, "/")
	if list[name] != rel.Asset.SHA256 {
		return ErrRelease
	}
	return nil
}

// VerifyReleaseSignatures checks the signature file of a release over sums against the release role of root, a
// root file the caller trusts (its signatures are not checked): the check of the tools before they list a release
// (spec/16 §10.6), with the rules of VerifyRelease.
func VerifyReleaseSignatures(root, sums, sig []byte) error {
	m, err := parse(root, RoleRoot)
	if err != nil {
		return err
	}
	return (&Repo{root: m}).verifySums(sums, sig)
}

// verifySums checks that the signature file sig meets the threshold of the release role over sums (UP-12, PQ-4).
func (r *Repo) verifySums(sums, sig []byte) error {
	role := r.root.Roles[RoleRelease]
	if verifyRole(sums, r.releaseSignatures(role, sig), role, r.root.keys, NamespaceRelease) != nil {
		return ErrRelease
	}
	return nil
}

// releaseSignatures returns the signature entries of a release's signature file. SHA256SUMS.sigs is decoded strictly
// (UP-3: unknown fields and trailing data refused) with at most MaxReleaseSignatures entries; SHA256SUMS.sig, one
// armored SSHSIG without a key id, is tried as the signature of every key of the role. A file that does not decode
// gives no entries, which meet no threshold.
func (r *Repo) releaseSignatures(role Role, b []byte) []Signature {
	if r.root.hybrid {
		return ParseReleaseSignatures(b)
	}
	blob, _ := crypto.DecodeSSHSIGArmor(b)
	sigs := make([]Signature, 0, len(role.KeyIDs))
	for _, id := range role.KeyIDs {
		sigs = append(sigs, Signature{KeyID: id, Sig: hex.EncodeToString(blob)})
	}
	return sigs
}

// ParseReleaseSignatures decodes SHA256SUMS.sigs (PQ-4): at most MaxSigsSize bytes, strict JSON, at most
// MaxReleaseSignatures entries; nil for anything else.
func ParseReleaseSignatures(b []byte) []Signature {
	if len(b) > MaxSigsSize {
		return nil
	}
	var f ReleaseSignatures
	if DecodeStrict(b, &f) != nil {
		return nil
	}
	if len(f.Signatures) > MaxReleaseSignatures {
		return nil
	}
	return f.Signatures
}

// ParseSums parses SHA256SUMS as written by sha256sum: one line per file, "<64 hex>  <name>" (or " *<name>"),
// each name a valid target path of a single segment (segmentOK), no name twice, every line ended by a newline.
func ParseSums(b []byte) (map[string][sha256.Size]byte, error) {
	if len(b) > MaxSumsSize {
		return nil, ErrFormat
	}
	body, ok := bytes.CutSuffix(b, []byte("\n"))
	if !ok {
		return nil, ErrFormat
	}
	out := make(map[string][sha256.Size]byte)
	for _, line := range strings.Split(string(body), "\n") {
		name, sum, err := sumsLine(line)
		if err != nil {
			return nil, err
		}
		if _, dup := out[name]; dup {
			return nil, ErrFormat
		}
		out[name] = sum
	}
	return out, nil
}

func sumsLine(line string) (string, [sha256.Size]byte, error) {
	h, rest, _ := strings.Cut(line, " ")
	var sum [sha256.Size]byte
	if err := decodeHash(sum[:], h); err != nil {
		return "", sum, err
	}
	if rest == "" {
		return "", sum, ErrFormat
	}
	if strings.IndexByte(" *", rest[0]) < 0 {
		return "", sum, ErrFormat
	}
	name := rest[1:]
	if !segmentOK(name) {
		return "", sum, ErrFormat
	}
	return name, sum, nil
}
