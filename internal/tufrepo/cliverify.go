package tufrepo

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
)

// cmdVerifyRelease is the operators' check of downloaded release files (spec/16 §10.6): SHA256SUMS against its
// signature file (SHA256SUMS.sigs under a hybrid root, SHA256SUMS.sig under a classical one) with the release role
// of a root from an independent source, then every file of SHA256SUMS that is in the directory against its hash.
// It prints the release keys of the root with the fingerprints of their SSH halves, to compare with the published
// ones. No network: the operator downloads the files.
func cmdVerifyRelease(_ context.Context, args []string, e Env) error {
	fs := newFlags("verify-release", e)
	rootFile := fs.String("root", "", "a root file from an independent source (not from the release)")
	dir := fs.String("assets", "", "directory with SHA256SUMS, its signature file and the downloaded files")
	if err := parse(fs, args, 0, "root", "assets"); err != nil {
		return err
	}
	rootBytes, err := os.ReadFile(*rootFile)
	if err != nil {
		return err
	}
	root, _, err := tuf.ParseUnverified(rootBytes, tuf.RoleRoot)
	if err != nil {
		return fmt.Errorf("%s: %w", *rootFile, err)
	}
	sigName := tuf.SigName
	if HybridRoot(root) {
		sigName = tuf.SigsName
	}
	sums, err := os.ReadFile(filepath.Join(*dir, tuf.SumsName))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(*dir, sigName)) //nolint:gosec // G304: the directory named by the operator
	if err != nil {
		return err
	}
	if tuf.VerifyReleaseSignatures(rootBytes, sums, sig) != nil {
		return fmt.Errorf("%w: %s does not meet the release role of root %d", ErrRelease, sigName, root.Version)
	}
	role := root.Roles[tuf.RoleRelease]
	fmt.Fprintf(e.Stdout, "%s: signed by the release role of root %d (threshold %d of %d)\n", sigName, root.Version,
		role.Threshold, len(role.KeyIDs))
	for _, id := range slices.Sorted(slices.Values(role.KeyIDs)) {
		fp, _ := crypto.SSHFingerprint(root.Keys[id].SSHBlob()) // a parsed key has a valid SSH half
		fmt.Fprintf(e.Stdout, "  release key %s  ssh %s\n", id, fp)
	}
	list, err := tuf.ParseSums(sums)
	if err != nil {
		return fmt.Errorf("%w: SHA256SUMS: %w", ErrRelease, err)
	}
	checked := 0
	for _, name := range slices.Sorted(maps.Keys(list)) {
		data, err := os.ReadFile(filepath.Join(*dir, name)) //nolint:gosec // G304: a name of the signed SHA256SUMS
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if sha256.Sum256(data) != list[name] {
			return fmt.Errorf("%w: %s differs from SHA256SUMS", ErrRelease, name)
		}
		fmt.Fprintf(e.Stdout, "ok  %s\n", name)
		checked++
	}
	if checked == 0 {
		return fmt.Errorf("%w: none of the files of SHA256SUMS is in %s", ErrRelease, *dir)
	}
	return nil
}
