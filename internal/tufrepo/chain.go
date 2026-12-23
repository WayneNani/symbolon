package tufrepo

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
)

// The committed files are input like any other: whoever can change the branch can change them. Before the tools build
// on one, the roots must verify from the root built into the program and the previous targets under them, and before
// a signature the owner sees what the new version changes (spec/16 UP-17).

// rootFile is a verified root of the repository.
type rootFile struct {
	file   []byte
	signed *tuf.Signed
}

// roots returns the roots 1 to n of the directory, verified as a client follows them (UP-6): every root is signed by
// the threshold of its predecessor and by its own. The root with the version of Trusted must be Trusted.
func (r Repo) roots(n int64) ([]rootFile, error) {
	have, err := r.newest(tuf.RoleRoot)
	if err != nil {
		return nil, err
	}
	if have == 0 {
		return nil, fmt.Errorf("%w: no root yet", ErrLayout)
	}
	anchor, _, err := tuf.ParseUnverified(r.Trusted, tuf.RoleRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: the built-in root: %w", ErrUntrusted, err)
	}
	if max(n, anchor.Version) > have {
		return nil, fmt.Errorf("%w: root %d is missing (the built-in root is version %d)", ErrUntrusted,
			max(n, anchor.Version), anchor.Version)
	}
	var out []rootFile
	// Up to the built-in root also when an earlier one is asked for: only then is the chain anchored.
	for v := int64(1); v <= max(n, anchor.Version); v++ {
		b, err := os.ReadFile(r.Path(v, tuf.RoleRoot))
		if err != nil {
			return nil, err
		}
		s, err := tuf.VerifyMetadata(b, b, tuf.RoleRoot)
		if err != nil {
			return nil, fmt.Errorf("%w: root %d: %w", ErrUntrusted, v, err)
		}
		if s.Version != v {
			return nil, fmt.Errorf("%w: %d.root.json has version %d", ErrUntrusted, v, s.Version)
		}
		if v > 1 {
			if _, err := tuf.VerifyMetadata(out[v-2].file, b, tuf.RoleRoot); err != nil {
				return nil, fmt.Errorf("%w: root %d under root %d: %w", ErrUntrusted, v, v-1, err)
			}
		}
		if v == anchor.Version && !bytes.Equal(s.Canonical(), anchor.Canonical()) {
			return nil, fmt.Errorf("%w: root %d is not the built-in one", ErrUntrusted, v)
		}
		out = append(out, rootFile{b, s})
	}
	return out[:n], nil
}

// LatestRoot returns the signed part of the newest root, verified from the built-in root (UP-17).
func (r Repo) LatestRoot() (*tuf.Signed, error) {
	n, err := r.newest(tuf.RoleRoot)
	if err != nil {
		return nil, err
	}
	roots, err := r.roots(max(n, 1))
	if err != nil {
		return nil, err
	}
	return roots[len(roots)-1].signed, nil
}

// SignedTargets returns the signed part of targets version v and the newest root whose targets role signed it.
// After a rotation of the targets keys the version before is signed under an earlier root only: the caller says so.
func (r Repo) SignedTargets(v int64) (*tuf.Signed, int64, error) {
	n, err := r.newest(tuf.RoleRoot)
	if err != nil {
		return nil, 0, err
	}
	roots, err := r.roots(max(n, 1))
	if err != nil {
		return nil, 0, err
	}
	b, err := os.ReadFile(r.Path(v, tuf.RoleTargets))
	if err != nil {
		return nil, 0, err
	}
	for _, root := range slices.Backward(roots) {
		var s *tuf.Signed
		if s, err = tuf.VerifyMetadata(root.file, b, tuf.RoleTargets); err != nil {
			continue
		}
		if s.Version != v {
			return nil, 0, fmt.Errorf("%w: %d.targets.json has version %d", ErrUntrusted, v, s.Version)
		}
		return s, root.signed.Version, nil
	}
	return nil, 0, fmt.Errorf("%w: targets %d: %w", ErrUntrusted, v, err)
}

// NewestSigned returns the newest targets version, which must be signed under the newest root.
func (r Repo) NewestSigned() (*tuf.Signed, error) {
	root, err := r.LatestRoot()
	if err != nil {
		return nil, err
	}
	v, err := r.newest(tuf.RoleTargets)
	if err != nil {
		return nil, err
	}
	if v == 0 {
		return nil, fmt.Errorf("%w: no targets yet", ErrLayout)
	}
	s, under, err := r.SignedTargets(v)
	if err != nil {
		return nil, err
	}
	if under != root.Version {
		return nil, fmt.Errorf("%w: targets %d is signed under root %d, not under the newest root %d; renew the targets "+
			"first (symbolon-tuf renew, sign)", ErrUntrusted, v, under, root.Version)
	}
	return s, nil
}

// showChanges writes what the metadata file of role at p changes against the version before it, which must verify.
func (r Repo) showChanges(w io.Writer, p, role string, file []byte) error {
	s, _, err := tuf.ParseUnverified(file, role)
	if err != nil {
		return err
	}
	if name := path.Base(r.Path(s.Version, role)); name != path.Base(p) {
		return fmt.Errorf("%w: %s contains version %d", ErrLayout, p, s.Version)
	}
	prev := &tuf.Signed{}
	if s.Version > 1 {
		if role == tuf.RoleRoot {
			roots, err := r.roots(s.Version - 1)
			if err != nil {
				return err
			}
			prev = roots[len(roots)-1].signed
		} else {
			var under int64
			if prev, under, err = r.SignedTargets(s.Version - 1); err != nil {
				return err
			}
			root, err := r.LatestRoot()
			if err != nil {
				return err
			}
			if under != root.Version {
				_, _ = fmt.Fprintf(w, "WARNING: %d.targets.json is signed only under root %d, not under the newest root %d. "+
					"If a key was replaced because it was lost or stolen, check every target below.\n", prev.Version, under,
					root.Version)
				prev = &tuf.Signed{Version: prev.Version, Expires: prev.Expires}
			}
		}
	}
	before := fmt.Sprintf("version %d", prev.Version)
	if prev.Version == 0 {
		before = "nothing (the first version)"
	}
	_, _ = fmt.Fprintf(w, "%s against %s:\n  expires %s (before: %s)\n", path.Base(p), before, s.Expires,
		cmp(prev.Expires, "-"))
	if role == tuf.RoleRoot {
		rootChanges(w, prev, s)
		return nil
	}
	targetChanges(w, prev.Targets, s.Targets)
	return nil
}

// rootChanges lists the thresholds and the keys of every role that differ.
func rootChanges(w io.Writer, prev, s *tuf.Signed) {
	for _, role := range slices.Sorted(maps.Keys(s.Roles)) {
		_, _ = fmt.Fprintf(w, "  %s: threshold %d (before: %d) of %d keys (before: %d)\n", role, s.Roles[role].Threshold,
			prev.Roles[role].Threshold, len(s.Roles[role].KeyIDs), len(prev.Roles[role].KeyIDs))
		keyChanges(w, "+", s, prev, role)
		keyChanges(w, "-", prev, s, role)
	}
}

// keyChanges lists the keys of role in a that are not in b.
func keyChanges(w io.Writer, sign string, a, b *tuf.Signed, role string) {
	for _, id := range a.Roles[role].KeyIDs {
		if !slices.Contains(b.Roles[role].KeyIDs, id) {
			fp, _ := crypto.SSHFingerprint(a.Keys[id].SSHBlob()) // a parsed key has a valid SSH half
			_, _ = fmt.Fprintf(w, "    %s key %s  ssh %s\n", sign, id, fp)
		}
	}
}

// targetChanges lists added targets by release, and every removed or changed one on a line of its own: a renewal or
// a release never removes or changes a target (SHA256SUMS.sigs excepted, see WriteTargets).
func targetChanges(w io.Writer, prev, next map[string]tuf.TargetFile) {
	added := map[string][]string{}
	same := 0
	for _, p := range slices.Sorted(maps.Keys(next)) {
		old, ok := prev[p]
		switch {
		case !ok:
			added[path.Dir(p)] = append(added[path.Dir(p)], path.Base(p))
		case sameFile(old, next[p]):
			same++
		default:
			_, _ = fmt.Fprintf(w, "  CHANGED %s\n", p)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(prev)) {
		if _, ok := next[p]; !ok {
			_, _ = fmt.Fprintf(w, "  REMOVED %s\n", p)
		}
	}
	for _, dir := range slices.Sorted(maps.Keys(added)) {
		_, _ = fmt.Fprintf(w, "  added %s: %d files: %s\n", dir, len(added[dir]), strings.Join(added[dir], " "))
	}
	_, _ = fmt.Fprintf(w, "  unchanged: %d targets\n", same)
}
