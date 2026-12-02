package vaultapp

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// The release log of the browser extension's pairings (spec/14 BX-42, 07 CS-14, OI-136): every login and TOTP code
// a pairing received, so that the user can notice a pairing that is used without them.

const (
	fileReleases = "browser-releases"
	// maxReleases is the number of records kept per pairing (the newest).
	maxReleases = 100
	// maxReleasesFile bounds the stored file before it is opened.
	maxReleasesFile = 2 << 20
	releasesVersion = 1
)

// releaseLog is the content of the file.
type releaseLog struct {
	V        uint64          `cbor:"v"`
	Since    uint64          `cbor:"since"`
	Releases []releaseRecord `cbor:"releases"`
}

// releaseRecord is one release.
type releaseRecord struct {
	Pairing []byte `cbor:"pairing"`
	At      uint64 `cbor:"at"`
	Origin  string `cbor:"origin"`
	Item    string `cbor:"item"`
	Title   string `cbor:"title"`
	Kind    string `cbor:"kind"`
}

// BrowserRelease is one release of the log as the UI shows it.
type BrowserRelease struct {
	At     string `json:"at"`
	Origin string `json:"origin"`
	ItemID string `json:"itemId"`
	Title  string `json:"title"`
	// Kind is "login" or "totp".
	Kind string `json:"kind"`
}

// BrowserReleaseLog is the log of one pairing, newest first.
type BrowserReleaseLog struct {
	// Since is null for a log kept from its start, else the time a log that did not open was replaced (BX-42).
	Since    *string          `json:"since"`
	Releases []BrowserRelease `json:"releases"`
}

func (s *session) releasesAD() []byte {
	ad, _ := cbor.Marshal(fileAD{Holder: s.rec.Authority, File: fileReleases, Counter: 0})
	return ad
}

// loadReleases opens the log; a missing file is an empty log from the start, a file that does not open, decode or
// validate is an empty log since now.
func (s *session) loadReleases() releaseLog {
	empty := releaseLog{V: releasesVersion, Releases: []releaseRecord{}}
	raw, err := s.app.files().Load(fileReleases)
	if errors.Is(err, sync.ErrNotFound) {
		return empty
	}
	empty.Since = s.app.now()
	if err != nil {
		return empty
	}
	if len(raw) > maxReleasesFile {
		return empty
	}
	pt, err := crypto.CAEADOpen(s.sk, "client-state", s.releasesAD(), raw)
	if err != nil {
		return empty
	}
	var l releaseLog
	if err := cbor.Unmarshal(pt, &l); err != nil {
		return empty
	}
	if l.V != releasesVersion {
		return empty
	}
	return l
}

// saveReleases writes the log.
func (s *session) saveReleases(l releaseLog) error {
	b, _ := cbor.Marshal(l) // fixed types always encode
	ct, err := crypto.CAEADSeal(s.sk, "client-state", s.releasesAD(), b)
	invariant(err) // a 32-byte K_state
	return s.app.files().Save(fileReleases, ct)
}

// logRelease appends a release of pairing pid and drops the pairing's oldest records beyond maxReleases.
func (s *session) logRelease(pid string, e *entry, origin, kind string, now time.Time) error {
	id, _ := hex.DecodeString(pid) // pid is the hex id of a looked-up pairing
	l := s.loadReleases()
	l.Releases = append(l.Releases, releaseRecord{Pairing: id, At: uint64(now.Unix()), Origin: origin, //nolint:gosec // G115: the clock is after 1970
		Item: itemID(e.key), Title: e.plain.Title, Kind: kind})
	n := 0
	for i := len(l.Releases) - 1; i >= 0; i-- {
		if string(l.Releases[i].Pairing) != string(id) {
			continue
		}
		n++
		if n > maxReleases {
			l.Releases = slices.Delete(l.Releases, i, i+1)
		}
	}
	return s.saveReleases(l)
}

// dropReleases removes the records of a removed pairing; the log is rewritten only when it held some.
func (s *session) dropReleases(id []byte) error {
	l := s.loadReleases()
	n := len(l.Releases)
	l.Releases = slices.DeleteFunc(l.Releases, func(r releaseRecord) bool { return string(r.Pairing) == string(id) })
	if len(l.Releases) == n {
		return nil
	}
	return s.saveReleases(l)
}

// browserReleases is ListBrowserReleases.
func (s *session) browserReleases(pid string) (BrowserReleaseLog, error) {
	id, err := hex.DecodeString(pid)
	if err != nil {
		return BrowserReleaseLog{}, CodeNotFound
	}
	p, err := s.pairings()
	if err != nil {
		return BrowserReleaseLog{}, CodeIntegrity
	}
	if !slices.ContainsFunc(p.Pairings, func(r browserRecord) bool { return string(r.ID) == string(id) }) {
		return BrowserReleaseLog{}, CodeNotFound
	}
	l := s.loadReleases()
	out := BrowserReleaseLog{Releases: []BrowserRelease{}}
	if l.Since != 0 {
		since := iso(time.Unix(int64(l.Since), 0)) //nolint:gosec // G115: clock seconds
		out.Since = &since
	}
	for i := len(l.Releases) - 1; i >= 0; i-- {
		r := l.Releases[i]
		if string(r.Pairing) != string(id) {
			continue
		}
		out.Releases = append(out.Releases, BrowserRelease{At: iso(time.Unix(int64(r.At), 0)), Origin: r.Origin, //nolint:gosec // G115: clock seconds
			ItemID: r.Item, Title: r.Title, Kind: r.Kind})
	}
	return out, nil
}

// ListBrowserReleases returns the release log of a pairing, newest first (spec/14 BX-42): every login and TOTP code
// it received, with the time, the origin, the item and its title then. No value.
func (b *Bindings) ListBrowserReleases(id string) (BrowserReleaseLog, error) {
	return on(b, func(_ context.Context, s *session) (BrowserReleaseLog, error) { return s.browserReleases(id) })
}
