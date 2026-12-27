package machine

import (
	"bytes"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
)

// Cache TTL bounds (MS-3), in seconds.
const (
	DefaultTTL uint64 = 72 * 3600
	MaxTTL     uint64 = 30 * 24 * 3600
)

// MaxStateFile bounds a stored machine state before it is decoded.
const MaxStateFile = 4 << 20

// Labels of the stored files (spec 01 §13, 07 §3, §6).
const (
	labelState = "client-state"
	labelCache = "secrets-cache"
)

// State is the persistent machine state (07 §6 MachineState). Trust is set once by Init (MS-1) and never changed by
// the server. Logs and Heads are the high-water marks of the last successful live fetch, Cache indexes the cache
// entries (MS-2). Three local extensions: Grants holds the grants the admin handed over (phase 1 has no server-side
// delivery of machine envelopes), TTL the locally configured cache lifetime (MS-3). HintKey is the K_hint of an agent
// identity's last decision (23 AG-28), absent before one.
type State struct {
	V          uint64         `cbor:"v"`
	Holder     logs.ID        `cbor:"holder"`
	Server     string         `cbor:"server"`
	Trust      Trust          `cbor:"trust"`
	MinVersion uint64         `cbor:"min_version"`
	Logs       StateLogs      `cbor:"logs"`
	Heads      []sync.HeadRef `cbor:"heads"`
	Cache      []CacheRef     `cbor:"cache"`
	Grants     []Grant        `cbor:"grants"`
	TTL        uint64         `cbor:"ttl"`
	HintKey    crypto.Secret  `cbor:"hint_key,omitempty"`
	Counter    uint64         `cbor:"counter"`
}

// Trust is the machine's trust anchor (MS-1): the vault owner's account. Org owners (an OrgRef) are phase 2 and
// rejected by this version.
type Trust struct {
	Account *logs.AccountRef `cbor:"account,omitempty"`
	Org     *logs.OrgRef     `cbor:"org,omitempty"`
}

// StateLogs are the high-water marks of the account logs (the trusted owner's), org logs and vault logs.
type StateLogs struct {
	Accounts []sync.LogHWM `cbor:"accounts"`
	Orgs     []sync.LogHWM `cbor:"orgs"`
	Vaults   []sync.LogHWM `cbor:"vaults"`
}

// CacheRef is the index entry of one cached vault (07 §6): the head the cache holds, when it was fetched and the
// TTL it was written with.
type CacheRef struct {
	Vault   logs.ID   `cbor:"vault"`
	Head    logs.Hash `cbor:"head"`
	Fetched uint64    `cbor:"fetched"`
	TTL     uint64    `cbor:"ttl"`
}

// CheckTTL checks a cache TTL: 1 second … MaxTTL.
func CheckTTL(ttl uint64) error {
	if ttl == 0 {
		return ErrTTL
	}
	if ttl > MaxTTL {
		return ErrTTL
	}
	return nil
}

// Encode returns the canonical encoding of the state.
func (s *State) Encode() []byte { return must(cbor.Marshal(s)) }

// DecodeState decodes a machine state strictly: canonical CBOR without unknown keys, v = 1, an account trust anchor
// (no org), NFC server text, valid TTLs and grant names, and every list sorted by its first field without duplicates.
// Failures are ErrState.
func DecodeState(b []byte) (*State, error) {
	if len(b) > MaxStateFile {
		return nil, ErrState
	}
	var s State
	if err := cbor.Unmarshal(b, &s); err != nil {
		return nil, ErrState
	}
	if err := s.check(); err != nil {
		return nil, ErrState
	}
	return &s, nil
}

// check validates the content rules of a decoded state.
func (s *State) check() error {
	if s.V != formatVersion {
		return ErrState
	}
	if s.Trust.Account == nil {
		return ErrState
	}
	if s.Trust.Org != nil {
		return ErrState
	}
	if text.CheckNFC(s.Server) != nil {
		return ErrState
	}
	if CheckTTL(s.TTL) != nil {
		return ErrState
	}
	if !sortedIDs(s.Logs.Accounts, hwmKey) {
		return ErrState
	}
	if !sortedIDs(s.Logs.Orgs, hwmKey) {
		return ErrState
	}
	if !sortedIDs(s.Logs.Vaults, hwmKey) {
		return ErrState
	}
	if !sortedIDs(s.Heads, headKey) {
		return ErrState
	}
	if !sortedIDs(s.Cache, cacheKey) {
		return ErrState
	}
	if !sortedIDs(s.Grants, grantKey) {
		return ErrState
	}
	for _, c := range s.Cache {
		if CheckTTL(c.TTL) != nil {
			return ErrState
		}
	}
	for i := range s.Grants {
		if checkGrant(&s.Grants[i]) != nil {
			return ErrState
		}
	}
	return nil
}

func hwmKey(h sync.LogHWM) []byte   { return h.ID[:] }
func headKey(h sync.HeadRef) []byte { return h.Vault[:] }
func cacheKey(c CacheRef) []byte    { return c.Vault[:] }
func grantKey(g Grant) []byte       { return g.Vault[:] }

// sortedIDs reports whether list is sorted strictly by key.
func sortedIDs[T any](list []T, key func(T) []byte) bool {
	for i := 1; i < len(list); i++ {
		if bytes.Compare(key(list[i-1]), key(list[i])) >= 0 {
			return false
		}
	}
	return true
}

// upsert inserts or replaces v in a list sorted by key and returns the new list (the input is not modified).
func upsert[T any](list []T, v T, key func(T) []byte) []T {
	out := slices.Clone(list)
	i, found := slices.BinarySearchFunc(out, key(v), func(e T, k []byte) int { return bytes.Compare(key(e), k) })
	if found {
		out[i] = v
		return out
	}
	return slices.Insert(out, i, v)
}

// find returns the element with key k in a list sorted by key.
func find[T any](list []T, k []byte, key func(T) []byte) (T, bool) {
	i, found := slices.BinarySearchFunc(list, k, func(e T, k []byte) int { return bytes.Compare(key(e), k) })
	if !found {
		var zero T
		return zero, false
	}
	return list[i], true
}

// clone returns a copy of the state whose lists can be replaced independently.
func (s *State) clone() *State {
	c := *s
	return &c
}

// stateFile is the stored form of the state (07 CS-4): the counter travels in clear because it is part of the AD.
type stateFile struct {
	V       uint64 `cbor:"v"`
	Counter uint64 `cbor:"counter"`
	Sealed  []byte `cbor:"sealed"`
}

type stateAD struct {
	Holder  logs.ID `cbor:"holder"`
	File    string  `cbor:"file"`
	Counter uint64  `cbor:"counter"`
}

// sealState encrypts the state under K_state (CS-2) as file "machine-state", bound to holder and counter.
func sealState(key crypto.Secret, s *State) []byte {
	ad := must(cbor.Marshal(stateAD{Holder: s.Holder, File: fileState, Counter: s.Counter}))
	ct := must(crypto.CAEADSeal(key, labelState, ad, s.Encode()))
	return must(cbor.Marshal(stateFile{V: formatVersion, Counter: s.Counter, Sealed: ct}))
}

// openState decrypts and decodes a stored state of holder. Failures are ErrState.
func openState(key crypto.Secret, holder logs.ID, b []byte) (*State, error) {
	if len(b) > MaxStateFile {
		return nil, ErrState
	}
	var f stateFile
	if err := cbor.Unmarshal(b, &f); err != nil {
		return nil, ErrState
	}
	if f.V != formatVersion {
		return nil, ErrState
	}
	ad := must(cbor.Marshal(stateAD{Holder: holder, File: fileState, Counter: f.Counter}))
	pt, err := crypto.CAEADOpen(key, labelState, ad, f.Sealed)
	if err != nil {
		return nil, ErrState
	}
	s, err := DecodeState(pt)
	if err != nil {
		return nil, err
	}
	if s.Holder != holder {
		return nil, ErrState
	}
	if s.Counter != f.Counter {
		return nil, ErrState
	}
	return s, nil
}
