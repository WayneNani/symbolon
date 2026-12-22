package tuf

import (
	"context"
	"errors"
	"strconv"
	"time"
)

// Remote is a mirror of the repository. It is untrusted: everything it returns is verified (spec/16 UP-1).
type Remote interface {
	// Fetch returns the metadata file name (for example "3.root.json", "timestamp.json", "7.snapshot.json"),
	// reading at most limit bytes: a longer file is an error, a missing one ErrNotFound.
	Fetch(ctx context.Context, name string, limit int64) ([]byte, error)
}

// Store keeps the trusted metadata of this installation (root.json, timestamp.json, snapshot.json,
// targets.json). Load returns an error for a missing file; any error counts as missing.
type Store interface {
	Load(name string) ([]byte, error)
	Save(name string, data []byte) error
}

// Client runs the client workflow of spec/16 §5.
type Client struct {
	Remote Remote
	Store  Store
	// Root is the root shipped with the program (UP-5): the anchor when the Store holds no newer valid root.
	Root []byte
	// Now is the clock for expiry; it is read once per Refresh.
	Now func() time.Time
}

// Repo is the verified state of the repository after a Refresh.
type Repo struct {
	root      *metadata
	timestamp *metadata
	snapshot  *metadata
	targets   *metadata
}

// Refresh updates the trusted metadata from the Remote and returns the verified repository: root rotation
// (UP-6), timestamp, snapshot and targets with rollback (UP-7), freeze (UP-8) and mix-and-match (UP-9) checks.
// Each newly trusted file is saved before the next step. Any failure stops the refresh; the Store then holds
// only verified files.
func (c *Client) Refresh(ctx context.Context) (*Repo, error) {
	now := c.Now()
	root, err := c.trustedRoot()
	if err != nil {
		return nil, err
	}
	if root, err = c.updateRoot(ctx, root); err != nil {
		return nil, err
	}
	if expired(root, now) {
		return nil, ErrExpired
	}
	ts, err := c.updateTimestamp(ctx, root, now)
	if err != nil {
		return nil, err
	}
	snap, err := c.updateReferenced(ctx, root, ts, SnapshotFile, RoleSnapshot, now)
	if err != nil {
		return nil, err
	}
	targets, err := c.updateReferenced(ctx, root, snap, TargetsFile, RoleTargets, now)
	if err != nil {
		return nil, err
	}
	return &Repo{root: root, timestamp: ts, snapshot: snap, targets: targets}, nil
}

// trustedRoot returns the newer of the stored and the shipped root, each only if it is valid and signed by its
// own root role (UP-5). A classical stored root does not count next to a hybrid shipped one (PQ-6).
func (c *Client) trustedRoot() (*metadata, error) {
	stored := c.loadVerified(RootFile, RoleRoot, nil)
	shipped := selfSignedRoot(c.Root)
	if downgrade(shipped, stored) {
		stored = nil
	}
	best := newer(stored, shipped)
	if best == nil {
		return nil, ErrNoRoot
	}
	return best, nil
}

// downgrade reports whether next is a classical root while trusted is hybrid (PQ-6: no way back, with no state
// beyond the roots themselves). nil roots are no downgrade.
func downgrade(trusted, next *metadata) bool {
	return trusted != nil && next != nil && trusted.hybrid && !next.hybrid
}

// newer returns the root with the higher version (a over b when equal); nil only if both are nil.
func newer(a, b *metadata) *metadata {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if b.Version > a.Version {
		return b
	}
	return a
}

// selfSignedRoot returns b if it is a valid root signed by the threshold of its own root role, else nil.
func selfSignedRoot(b []byte) *metadata {
	r, err := parse(b, RoleRoot)
	if err != nil {
		return nil
	}
	if verifyRole(r.msg, r.sigs, r.Roles[RoleRoot], r.keys, NamespaceMetadata) != nil {
		return nil
	}
	return r
}

// updateRoot fetches N+1.root.json until there is none (UP-6): each new root must have exactly the next version
// and be signed by the threshold of the old and of its own root role.
func (c *Client) updateRoot(ctx context.Context, cur *metadata) (*metadata, error) {
	for range MaxRootRotations {
		next := cur.Version + 1
		b, err := c.Remote.Fetch(ctx, strconv.FormatInt(next, 10)+"."+RootFile, MaxRootSize)
		if errors.Is(err, ErrNotFound) {
			return cur, nil
		}
		if err != nil {
			return nil, err
		}
		r, err := parse(b, RoleRoot)
		if err != nil {
			return nil, err
		}
		if err := verifyRole(r.msg, r.sigs, cur.Roles[RoleRoot], cur.keys, NamespaceMetadata); err != nil {
			return nil, err
		}
		if err := verifyRole(r.msg, r.sigs, r.Roles[RoleRoot], r.keys, NamespaceMetadata); err != nil {
			return nil, err
		}
		if r.Version != next {
			return nil, ErrMismatch
		}
		if downgrade(cur, r) {
			return nil, ErrRollback
		}
		if err := c.Store.Save(RootFile, b); err != nil {
			return nil, err
		}
		cur = r
	}
	return cur, nil
}

// loadVerified returns a stored file of role, verified against root (nil: the stored root, self-signed). A file
// that is missing or does not verify (for example after a key rotation) counts as absent (nil, UP-7). A Store
// error means a missing file; whatever it returns with the error does not parse.
func (c *Client) loadVerified(name, role string, root *metadata) *metadata {
	b, _ := c.Store.Load(name)
	if root == nil {
		return selfSignedRoot(b)
	}
	m, err := parse(b, role)
	if err != nil {
		return nil
	}
	if verifyRole(m.msg, m.sigs, root.Roles[role], root.keys, NamespaceMetadata) != nil {
		return nil
	}
	return m
}

func (c *Client) updateTimestamp(ctx context.Context, root *metadata, now time.Time) (*metadata, error) {
	b, err := c.Remote.Fetch(ctx, TimestampFile, MaxTimestampSize)
	if err != nil {
		return nil, err
	}
	ts, err := parse(b, RoleTimestamp)
	if err != nil {
		return nil, err
	}
	if err := verifyRole(ts.msg, ts.sigs, root.Roles[RoleTimestamp], root.keys, NamespaceMetadata); err != nil {
		return nil, err
	}
	if old := c.loadVerified(TimestampFile, RoleTimestamp, root); old != nil {
		if ts.Version < old.Version {
			return nil, ErrRollback
		}
		if ts.Version == old.Version {
			ts = old
		}
		if ts.Meta[SnapshotFile].Version < old.Meta[SnapshotFile].Version {
			return nil, ErrRollback
		}
	}
	if expired(ts, now) {
		return nil, ErrExpired
	}
	if err := c.Store.Save(TimestampFile, ts.raw); err != nil {
		return nil, err
	}
	return ts, nil
}

// updateReferenced loads the file that parent references (snapshot from timestamp, targets from snapshot): the
// stored copy if it matches the reference, else <version>.<file> from the Remote, at most the referenced
// length. Length, hash and version must match the reference (UP-9), the role's threshold must sign, the version
// must not be older than the trusted one (UP-7) and it must not be expired (UP-8).
func (c *Client) updateReferenced(ctx context.Context, root, parent *metadata, file, role string,
	now time.Time) (*metadata, error) {
	ref := parent.Meta[file]
	b, _ := c.Store.Load(file) // an error: missing, and nothing returned with it matches ref
	if matchRef(b, ref) != nil {
		var err error
		b, err = c.Remote.Fetch(ctx, strconv.FormatInt(ref.Version, 10)+"."+file, ref.Length)
		if err != nil {
			return nil, err
		}
	}
	if err := matchRef(b, ref); err != nil {
		return nil, err
	}
	m, err := parse(b, role)
	if err != nil {
		return nil, err
	}
	if err := verifyRole(m.msg, m.sigs, root.Roles[role], root.keys, NamespaceMetadata); err != nil {
		return nil, err
	}
	if m.Version != ref.Version {
		return nil, ErrMismatch
	}
	if err := checkSHA3(m, root); err != nil {
		return nil, err
	}
	if err := c.checkNotOlder(m, file, role, root); err != nil {
		return nil, err
	}
	if expired(m, now) {
		return nil, ErrExpired
	}
	if err := c.Store.Save(file, b); err != nil {
		return nil, err
	}
	return m, nil
}

// checkNotOlder compares with the trusted copy: the version must not decrease, and a snapshot must keep listing
// targets.json at no older version.
func (c *Client) checkNotOlder(m *metadata, file, role string, root *metadata) error {
	old := c.loadVerified(file, role, root)
	if old == nil {
		return nil
	}
	if m.Version < old.Version {
		return ErrRollback
	}
	if m.Meta[TargetsFile].Version < old.Meta[TargetsFile].Version {
		return ErrRollback
	}
	return nil
}

// checkSHA3 requires sha3-256 for every target of targets signed under a hybrid root (PQ-7), so the binary is also
// bound by a hash outside SHA-2. Snapshot and timestamp have no targets.
func checkSHA3(m *metadata, root *metadata) error {
	if !root.hybrid {
		return nil
	}
	for _, t := range m.Targets {
		if _, ok := t.Hashes[HashSHA3]; !ok {
			return ErrFormat
		}
	}
	return nil
}

// matchRef checks a file against the hashes of its reference (the length bounds the fetch).
func matchRef(b []byte, ref MetaFile) error {
	if !must(parseHashes(ref.Hashes)).match(b) {
		return ErrMismatch
	}
	return nil
}

// expired reports whether m has expired at now (expiry is inclusive, as in TUF).
func expired(m *metadata, now time.Time) bool { return !now.Before(m.expires) }

// VerifyMetadata parses file as metadata of role and checks that it meets the threshold of that role in root, a root
// file the caller trusts (its own signatures are not checked): the check of the repository tools before they build on
// a committed file (UP-17). Expiry, versions and references are the caller's; a client uses Client.Refresh.
func VerifyMetadata(root, file []byte, role string) (*Signed, error) {
	r, err := parse(root, RoleRoot)
	if err != nil {
		return nil, err
	}
	m, err := parse(file, role)
	if err != nil {
		return nil, err
	}
	if err := verifyRole(m.msg, m.sigs, r.Roles[role], r.keys, NamespaceMetadata); err != nil {
		return nil, err
	}
	return &m.Signed, nil
}
