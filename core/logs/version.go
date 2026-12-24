package logs

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Entry format versions (03 §2.1, EV-1…EV-4, OI-154). An entry carries the lowest format version that defines its
// type and every key of its body, so that a client that predates a later type or key stops at that entry with
// ErrUnsupportedVersion ("update needed") instead of an integrity failure, and stops only at entries that use it.
const (
	// BaseVersion is the lowest entry format version this client accepts and writes (its built-in minimum, 07 CS-1).
	BaseVersion = 1
	// Version is the highest entry format version this client implements: the allow-list is BaseVersion…Version.
	Version = 3
	// HeadVersion is the version that added the key head (VL-11): no entry of an older one names a head.
	HeadVersion = 3
)

// addition is a type, or a key of a type's body, that a format version after BaseVersion added to a log kind (EV-3).
// An empty key names the type itself.
type addition struct {
	kind    Kind
	typ     string
	key     string
	version uint64
}

// additions lists every type and body key added after BaseVersion (EV-3). Version 2 is the temporary access of
// spec/15: the keys until and request of grant and the types breakglass and end-breakglass. Version 3 is the key head
// of the entries that end a right to write, start an epoch or release waiting heads (VL-11). Every later addition to a
// known log adds a row with a new version and raises Version.
var additions = []addition{
	{KindVault, TypeGrant, "until", 2},
	{KindVault, TypeGrant, "request", 2},
	{KindVault, TypeBreakGlass, "", 2},
	{KindVault, TypeEndBreakGlass, "", 2},
	{KindVault, TypeRevoke, "head", HeadVersion},
	{KindVault, TypeRotate, "head", HeadVersion},
	{KindVault, TypeSetRole, "head", HeadVersion},
	{KindVault, TypeResolveFork, "head", HeadVersion},
	{KindVault, TypeAnchor, "head", HeadVersion},
}

// requiredVersion returns the lowest format version that defines an entry of type typ in a log of kind k with a
// generically decoded body (EV-1): BaseVersion unless the type or one of the body's top-level keys is an addition.
func requiredVersion(k Kind, typ string, body any) uint64 {
	m, _ := body.(map[any]any) // a body that is not a map is rejected by its schema (LV-3)
	v := uint64(BaseVersion)
	for _, a := range additions {
		if a.kind != k || a.typ != typ {
			continue
		}
		if _, has := m[a.key]; a.key == "" || has {
			v = max(v, a.version)
		}
	}
	return v
}

// entryVersion returns the version a writer gives an entry with an encoded body (EV-1).
func entryVersion(k Kind, typ string, body []byte) uint64 {
	var generic any
	_ = cbor.Unmarshal(body, &generic) // an encoding of this package; a body that fails is refused by replay
	return requiredVersion(k, typ, generic)
}

// checkAllowed checks that v is in the allow-list (LV-1, EV-2): a version above Version is one this client does
// not implement (an update is needed), one below BaseVersion a retired format (G5).
func checkAllowed(v, seq uint64) error {
	if v < BaseVersion {
		return fail("LV-1", seq, ErrUnsupportedVersion)
	}
	if v > Version {
		return fail("LV-1", seq, ErrUnsupportedVersion)
	}
	return nil
}

// checkVersion checks EV-2 for an entry in a log with its generically decoded body: v in the allow-list, and not
// below the version that defines its type and keys. A known v whose format does not define the entry is an
// integrity failure (ErrMalformed), not a newer client: the writer claimed a version this client knows completely.
func checkVersion(e *Entry, body any) error {
	if err := checkAllowed(e.V, e.Seq); err != nil {
		return err
	}
	if e.V < requiredVersion(e.Log.Kind, e.Type, body) {
		return fail("EV-2", e.Seq, ErrMalformed)
	}
	return nil
}

// checkGeneration checks the generation part of LV-1 (01 GN-5): an entry of a generation this client does not
// implement needs an update, like an unknown format version (ErrUnsupportedVersion with crypto.ErrGeneration as the
// cause). Like the version it is checked before signatures, so it does not prove an entry authentic.
func checkGeneration(g, seq uint64) error {
	if err := crypto.CheckGeneration(g); err != nil {
		return &RuleError{Rule: "LV-1", Seq: seq, Err: ErrUnsupportedVersion, Cause: err}
	}
	return nil
}

// peekVersion returns the format version and the generation of an encoded entry before it is decoded strictly
// (EV-2, LV-1): a later version may add keys this client does not know, and a later generation other bundle and
// signature layouts, which the strict decoder would report as malformed.
func peekVersion(b []byte) (v, g uint64, err error) {
	var top map[string]RawCBOR
	if err := cbor.Unmarshal(b, &top); err != nil {
		return 0, 0, &RuleError{Rule: "LV-1", Err: ErrMalformed, Cause: err}
	}
	if err := cbor.Unmarshal(top["v"], &v); err != nil {
		return 0, 0, &RuleError{Rule: "LV-1", Err: ErrMalformed, Cause: err}
	}
	if err := cbor.Unmarshal(top["g"], &g); err != nil {
		return 0, 0, &RuleError{Rule: "LV-1", Err: ErrMalformed, Cause: err}
	}
	return v, g, nil
}
