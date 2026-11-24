package icons

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Icon file of IC-11 (07 CS-15): the device's switch with the icon service's origin and the cached icons, sealed
// under K_state like every local cache file, with counter 0.

const (
	// CacheFile is the file name of the icon file beside the client state.
	CacheFile = "icons"
	// IconTTL is how long a cached icon is fresh, in seconds.
	IconTTL = 30 * 86400
	// NoneTTL is how long a cached "no icon" is fresh, in seconds.
	NoneTTL = 7 * 86400
	// MaxCacheEntries bounds the cached hosts (512 icons of MaxPNG take about 10.5 MiB).
	MaxCacheEntries = 512
	// MaxCacheFile bounds a stored icon file before it is decoded (below cbor.MaxInput).
	MaxCacheFile = 12 << 20
	// MaxOrigin bounds the origin of the icon service.
	MaxOrigin = 512

	cacheVersion = 1
	labelState   = "client-state"
)

var (
	// ErrOrigin is an origin of the icon service that is not https://host[:port] (IC-5).
	ErrOrigin = errors.New("icons: the icon service must be given as https://host[:port]")
	// ErrInvalid is an invalid argument (a state key of the wrong size).
	ErrInvalid = errors.New("icons: invalid argument")
)

// iconsDoc is the decrypted content of the icon file.
type iconsDoc struct {
	V       uint64  `cbor:"v"`
	Service string  `cbor:"service"`
	Entries []entry `cbor:"entries"`
}

// entry is one cached host; an empty PNG is "no icon".
type entry struct {
	Host string `cbor:"host"`
	PNG  []byte `cbor:"png"`
	At   uint64 `cbor:"at"`
}

// sealedIcons is the stored file {v: 1, sealed}.
type sealedIcons struct {
	V      uint64 `cbor:"v"`
	Sealed []byte `cbor:"sealed"`
}

// fileAD is the associated data of a local file (07 CS-2).
type fileAD struct {
	Holder  items.ID `cbor:"holder"`
	File    string   `cbor:"file"`
	Counter uint64   `cbor:"counter"`
}

// Cache is the opened icon file of one holder.
type Cache struct {
	key     crypto.Secret
	holder  items.ID
	service string
	entries map[string]entry
}

// OpenCache opens a stored icon file (nil for none) under K_state. A file that does not decode, open or validate
// is discarded: icons are off and the cache is empty (IC-11). Only a state key of the wrong size is an error.
func OpenCache(key crypto.Secret, holder items.ID, stored []byte) (*Cache, error) {
	if len(key) != crypto.KeySize {
		return nil, ErrInvalid
	}
	c := &Cache{key: key, holder: holder, entries: map[string]entry{}}
	doc, ok := openIcons(key, holder, stored)
	if !ok {
		return c, nil
	}
	c.service = doc.Service
	for _, e := range doc.Entries {
		c.entries[e.Host] = e
	}
	return c, nil
}

func ad(holder items.ID) []byte {
	return mustMarshal(fileAD{Holder: holder, File: CacheFile})
}

func openIcons(key crypto.Secret, holder items.ID, stored []byte) (*iconsDoc, bool) {
	if len(stored) > MaxCacheFile {
		return nil, false
	}
	var f sealedIcons
	if err := cbor.Unmarshal(stored, &f); err != nil {
		return nil, false
	}
	if f.V != cacheVersion {
		return nil, false
	}
	pt, err := crypto.CAEADOpen(key, labelState, ad(holder), f.Sealed)
	if err != nil {
		return nil, false
	}
	var doc iconsDoc
	if err := cbor.Unmarshal(pt, &doc); err != nil {
		return nil, false
	}
	return &doc, doc.valid()
}

// valid checks the decoded content: version 1, an empty or valid origin, at most MaxCacheEntries entries of valid
// hosts in strictly ascending order with PNGs of at most MaxPNG bytes.
func (d *iconsDoc) valid() bool {
	if d.V != cacheVersion {
		return false
	}
	if !validService(d.Service) {
		return false
	}
	if len(d.Entries) > MaxCacheEntries {
		return false
	}
	prev := ""
	for _, e := range d.Entries {
		if e.Host <= prev {
			return false
		}
		prev = e.Host
		if !ValidHost(e.Host) {
			return false
		}
		if len(e.PNG) > MaxPNG {
			return false
		}
	}
	return true
}

// validService: "" (off) or a normalised origin. ParseOrigin returns "" with every error, which equals only "".
func validService(s string) bool {
	o, _ := ParseOrigin(s)
	return o == s
}

// ParseOrigin checks the origin of an icon service as the user enters it (IC-5) and returns it normalised:
// https, a host, an optional port, nothing else (an opaque URL such as "https:x" has no host) (a single trailing "/" is accepted and dropped). Internal names
// and addresses are allowed here: the operator's service may well run on one.
func ParseOrigin(s string) (string, error) {
	if len(s) > MaxOrigin {
		return "", ErrOrigin
	}
	u, err := url.Parse(strings.TrimSuffix(s, "/"))
	if err != nil {
		return "", ErrOrigin
	}
	if u.Scheme != "https" {
		return "", ErrOrigin
	}
	if u.User != nil {
		return "", ErrOrigin
	}
	if u.Hostname() == "" {
		return "", ErrOrigin
	}
	if u.Path != "" {
		return "", ErrOrigin
	}
	if strings.ContainsAny(s, "?#") {
		return "", ErrOrigin // also an empty query or fragment
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", ErrOrigin // an empty port
	}
	return "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443"), nil
}

// Service returns the origin of the icon service, or "" when icons are off on this device (IC-5).
func (c *Cache) Service() string { return c.service }

// SetService switches icons on with the origin of the icon service, or off with "" (IC-5). Switching off or to
// another service empties the cache.
func (c *Cache) SetService(origin string) error {
	if origin == "" {
		c.service = ""
		clear(c.entries)
		return nil
	}
	o, err := ParseOrigin(origin)
	if err != nil {
		return err
	}
	if o != c.service {
		clear(c.entries)
	}
	c.service = o
	return nil
}

// PNG returns the cached icon of host, fresh or stale (IC-11: a stale icon is shown until a refresh replaces it).
func (c *Cache) PNG(host string) ([]byte, bool) {
	e := c.entries[host]
	if len(e.PNG) == 0 {
		return nil, false
	}
	return e.PNG, true
}

// fresh reports whether an entry is fresh at now.
func fresh(e entry, now uint64) bool {
	ttl := uint64(NoneTTL)
	if len(e.PNG) > 0 {
		ttl = IconTTL
	}
	return now < e.At+ttl
}

// fresh reports whether host has an entry that is fresh at now.
func (c *Cache) fresh(host string, now uint64) bool {
	e, ok := c.entries[host]
	if !ok {
		return false
	}
	return fresh(e, now)
}

// Due returns the hosts of hosts that have no fresh entry at now, sorted and unique (IC-8). With icons off it
// returns none.
func (c *Cache) Due(hosts []string, now uint64) []string {
	if c.service == "" {
		return nil
	}
	var out []string
	for _, h := range hosts {
		if !c.fresh(h, now) {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Put records the result for host at now: its canonical PNG, or nil for "no icon". A full cache takes no new host.
func (c *Cache) Put(host string, png []byte, now uint64) {
	if _, ok := c.entries[host]; !ok {
		if len(c.entries) > MaxCacheEntries-1 {
			return
		}
	}
	c.entries[host] = entry{Host: host, PNG: append([]byte{}, png...), At: now}
}

// Seal returns the stored icon file with the entries of the hosts in keep (the icon hosts of the current items,
// IC-11: hosts of deleted items are dropped).
func (c *Cache) Seal(keep map[string]bool) []byte {
	doc := iconsDoc{V: cacheVersion, Service: c.service, Entries: []entry{}}
	for h, e := range c.entries {
		if keep[h] {
			doc.Entries = append(doc.Entries, e)
		}
	}
	slices.SortFunc(doc.Entries, func(a, b entry) int { return strings.Compare(a.Host, b.Host) })
	ct, _ := crypto.CAEADSeal(c.key, labelState, ad(c.holder), mustMarshal(doc)) // the key size is checked in OpenCache
	return mustMarshal(sealedIcons{V: cacheVersion, Sealed: ct})
}
