package items

import "github.com/WayneNani/symbolon/core/cbor"

// checkShape tells a foreign or older format apart from a damaged v1 object before the strict decode. data must
// be canonical CBOR (else ErrIntegrity). Its top-level map must have exactly the given keys, and the map under key
// inner (the top-level map itself if inner is empty) must carry v = 1; otherwise the object is ErrUnknownFormat
// (BW10, BW11: "legacy" blobs without an item key, other versions, CBC-era layouts).
func checkShape(data []byte, keys []string, inner string) error {
	var x any
	if err := cbor.Unmarshal(data, &x); err != nil {
		return ErrIntegrity
	}
	top, _ := x.(map[any]any) // a non-map is the nil map, which has fewer keys than every caller asks for
	if len(top) != len(keys) {
		return ErrUnknownFormat
	}
	for _, k := range keys {
		if _, ok := top[k]; !ok {
			return ErrUnknownFormat
		}
	}
	versioned := any(top)
	if inner != "" {
		versioned = top[inner]
	}
	if !isVersion1(versioned) {
		return ErrUnknownFormat
	}
	return nil
}

// isVersion1 reports whether x is a map whose key "v" holds the unsigned integer 1.
// A non-map yields a nil map and a missing or non-integer v yields 0, so both fail the comparison.
func isVersion1(x any) bool {
	m, _ := x.(map[any]any)
	v, _ := m["v"].(uint64)
	return v == formatVersion
}
