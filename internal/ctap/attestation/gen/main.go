// Command gen generates the attestation root list roots.json of package attestation from the vendor sources in
// sources/ (spec/05 SK-4a 3, 6). It takes roots only from the vendor's signed root bundle, whose signature
// scripts/attestation-roots.sh checks before it runs gen, and the AAGUID → model table from the vendor's metadata.
//
//	go run ./internal/ctap/attestation/gen -sources internal/ctap/attestation/sources -out internal/ctap/attestation/roots.json
//
// With -check it compares instead of writing and fails on any difference (CI).
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// vendor is one vendor's sources: the signed root bundle (with its URL) and the table derived from its metadata.
type vendor struct {
	dir       string
	bundle    string
	bundleURL string
}

// vendors lists the vendor sources; a new vendor adds its directory here (SK-4a 3).
var vendors = []vendor{
	{dir: "yubico", bundle: "yubico-ca-certs.txt", bundleURL: "https://developers.yubico.com/PKI/yubico-ca-certs.txt"},
}

// table is aaguids.json of a vendor: the metadata it came from, the SHA-256 of the roots it names (DER) and the
// models.
type table struct {
	Source struct {
		URL     string `json:"url"`
		SHA256  string `json:"sha256"`
		Version int    `json:"version"`
	} `json:"source"`
	Roots  []string `json:"roots"`
	Models []struct {
		AAGUID string `json:"aaguid"`
		Model  string `json:"model"`
	} `json:"models"`
}

// listFile is the format of package attestation.
type listFile struct {
	Version int               `json:"version"`
	Sources []source          `json:"sources"`
	Roots   map[string]string `json:"roots"` // SHA-256 of the DER → base64 of the DER
	Entries []listEntry       `json:"entries"`
}

type source struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type listEntry struct {
	AAGUID string   `json:"aaguid"`
	Model  string   `json:"model"`
	Roots  []string `json:"roots"` // SHA-256 of the DER of each root
}

func main() {
	dir := flag.String("sources", "internal/ctap/attestation/sources", "directory of the vendor sources")
	out := flag.String("out", "internal/ctap/attestation/roots.json", "the list to write or check")
	check := flag.Bool("check", false, "compare with -out instead of writing it")
	flag.Parse()
	b, err := generate(*dir)
	if err == nil {
		err = emit(*out, b, *check)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

// emit writes b to path, or with check compares it.
func emit(path string, b []byte, check bool) error {
	if !check {
		return os.WriteFile(path, b, 0o644) //nolint:gosec // G306: a source file of the repository
	}
	cur, err := os.ReadFile(path) //nolint:gosec // G304: the path is the command's argument
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, b) {
		return fmt.Errorf("%s differs from the list generated from the sources", path)
	}
	return nil
}

// generate builds the list from the sources of every vendor.
func generate(dir string) ([]byte, error) {
	f := listFile{Version: 1, Sources: []source{}, Roots: map[string]string{}, Entries: []listEntry{}}
	seen := map[string]bool{}
	for _, v := range vendors {
		srcs, entries, err := v.load(filepath.Join(dir, v.dir), f.Roots)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v.dir, err)
		}
		for _, e := range entries {
			if seen[e.AAGUID] {
				return nil, fmt.Errorf("%s: aaguid %s of two vendors", v.dir, e.AAGUID)
			}
			seen[e.AAGUID] = true
		}
		f.Sources = append(f.Sources, srcs...)
		f.Entries = append(f.Entries, entries...)
	}
	slices.SortFunc(f.Entries, func(a, b listEntry) int { return strings.Compare(a.AAGUID, b.AAGUID) })
	b, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// load reads one vendor's bundle and table and returns its sources and entries.
func (v vendor) load(dir string, rootsOut map[string]string) ([]source, []listEntry, error) {
	bundle, err := os.ReadFile(filepath.Join(dir, v.bundle)) //nolint:gosec // G304: below the sources directory
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "aaguids.json")) //nolint:gosec // G304: below the sources directory
	if err != nil {
		return nil, nil, err
	}
	var t table
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, nil, fmt.Errorf("aaguids.json: %w", err)
	}
	roots, err := pickRoots(bundle, t.Roots, rootsOut)
	if err != nil {
		return nil, nil, err
	}
	srcs := []source{{URL: v.bundleURL, SHA256: sum(bundle)}, {URL: t.Source.URL, SHA256: t.Source.SHA256}}
	entries := make([]listEntry, 0, len(t.Models))
	for _, m := range t.Models {
		id, err := hex.DecodeString(m.AAGUID)
		if err != nil || len(id) != 16 || m.Model == "" {
			return nil, nil, fmt.Errorf("aaguids.json: bad model entry %q", m.AAGUID)
		}
		entries = append(entries, listEntry{AAGUID: hex.EncodeToString(id), Model: m.Model, Roots: roots})
	}
	return srcs, entries, nil
}

// pickRoots adds the certificates of the PEM bundle whose SHA-256 is listed to out (base64 of the DER) and returns
// their hashes in the order of the list; every listed root must be in the bundle and be a CA certificate.
func pickRoots(bundle []byte, want []string, out map[string]string) ([]string, error) {
	byHash := map[string][]byte{}
	for rest := bundle; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			byHash[sum(blk.Bytes)] = blk.Bytes
		}
	}
	if len(want) == 0 {
		return nil, errors.New("aaguids.json names no roots")
	}
	ids := make([]string, 0, len(want))
	for _, h := range want {
		der, ok := byHash[h]
		if !ok {
			return nil, fmt.Errorf("root %s is not in the signed bundle", h)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil || !c.IsCA {
			return nil, fmt.Errorf("root %s is not a CA certificate", h)
		}
		out[h] = base64.StdEncoding.EncodeToString(der)
		ids = append(ids, h)
	}
	return ids, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
