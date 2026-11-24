package icons

import (
	"bytes"
	"errors"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/cbor"
)

// Sizes of the wire format (IC-7, IC-9).
const (
	// MaxHosts is the largest number of hosts in one request.
	MaxHosts = 32
	// RequestSize is the exact length of every encoded request.
	RequestSize = 16384
	// ResponseBlock is the block size to which every response is padded.
	ResponseBlock = 16384
	// MaxResponse bounds a response before it is decoded (32 icons of MaxPNG fit with room to spare).
	MaxResponse = 1 << 20

	wireVersion = 1
)

var (
	// ErrRequest is a request outside IC-7 (wrong size, encoding, version, host count, order or host).
	ErrRequest = errors.New("icons: invalid request")
	// ErrResponse is a response outside IC-9.
	ErrResponse = errors.New("icons: invalid response")
)

// request is the encoded IconRequest of IC-7.
type request struct {
	V     uint64   `cbor:"v"`
	Hosts []string `cbor:"hosts"`
	Pad   []byte   `cbor:"pad"`
}

// Icon is one icon of a response: the host and its PNG.
type Icon struct {
	Host string `cbor:"host"`
	PNG  []byte `cbor:"png"`
}

// response is the encoded IconResponse of IC-9.
type response struct {
	V     uint64 `cbor:"v"`
	Icons []Icon `cbor:"icons"`
	Pad   []byte `cbor:"pad"`
}

// EncodeRequest returns the request for hosts (IC-7): 1…MaxHosts valid icon hosts, encoded sorted and unique and
// padded to exactly RequestSize bytes.
func EncodeRequest(hosts []string) ([]byte, error) {
	hs := slices.Clone(hosts)
	slices.Sort(hs)
	hs = slices.Compact(hs)
	if err := checkHosts(hs); err != nil {
		return nil, err
	}
	b, _ := padTo(func(pad []byte) []byte { return mustMarshal(request{V: wireVersion, Hosts: hs, Pad: pad}) },
		RequestSize) // 32 hosts of 253 bytes take about 8 KiB, so RequestSize is always reachable
	return b, nil
}

// DecodeRequest checks a request body (IC-22) and returns its hosts.
func DecodeRequest(b []byte) ([]string, error) {
	if len(b) != RequestSize {
		return nil, ErrRequest
	}
	var r request
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, ErrRequest
	}
	if r.V != wireVersion {
		return nil, ErrRequest
	}
	if len(bytes.Trim(r.Pad, "\x00")) != 0 {
		return nil, ErrRequest // the padding is zero bytes (IC-7)
	}
	if !sortedUnique(r.Hosts) {
		return nil, ErrRequest
	}
	if err := checkHosts(r.Hosts); err != nil {
		return nil, err
	}
	return r.Hosts, nil
}

// checkHosts checks 1…MaxHosts valid icon hosts.
func checkHosts(hs []string) error {
	if len(hs) == 0 {
		return ErrRequest
	}
	if len(hs) > MaxHosts {
		return ErrRequest
	}
	for _, h := range hs {
		if !ValidHost(h) {
			return ErrRequest
		}
	}
	return nil
}

func sortedUnique(hs []string) bool {
	for i := 1; i < len(hs); i++ {
		if hs[i-1] >= hs[i] {
			return false
		}
	}
	return true
}

// EncodeResponse returns the response with icons (IC-29), sorted by host and padded to the smallest multiple of
// ResponseBlock that the encoding reaches. The icons' PNGs are the service's own encodings (Encode).
func EncodeResponse(icons []Icon) []byte {
	is := slices.Clone(icons)
	slices.SortFunc(is, func(a, b Icon) int { return strings.Compare(a.Host, b.Host) })
	if is == nil {
		is = []Icon{}
	}
	enc := func(pad []byte) []byte { return mustMarshal(response{V: wireVersion, Icons: is, Pad: pad}) }
	for target := roundUp(len(enc([]byte{}))); ; target += ResponseBlock {
		if b, ok := padTo(enc, target); ok {
			return b
		}
	}
}

func roundUp(n int) int { return (n + ResponseBlock - 1) / ResponseBlock * ResponseBlock }

// DecodeResponse checks a response to a request for asked (IC-9, IC-10) and returns the client's canonical PNG of
// every host that has an icon. Any violation discards the whole response.
func DecodeResponse(b []byte, asked []string) (map[string][]byte, error) {
	if len(b) > MaxResponse {
		return nil, ErrResponse
	}
	if len(b)%ResponseBlock != 0 {
		return nil, ErrResponse
	}
	var r response
	if err := cbor.Unmarshal(b, &r); err != nil {
		return nil, ErrResponse
	}
	if r.V != wireVersion {
		return nil, ErrResponse
	}
	if r.Icons == nil {
		return nil, ErrResponse // null instead of an array
	}
	out := map[string][]byte{}
	prev := ""
	for _, ic := range r.Icons {
		if ic.Host <= prev {
			return nil, ErrResponse // also the empty host
		}
		prev = ic.Host
		if !slices.Contains(asked, ic.Host) {
			return nil, ErrResponse
		}
		png, err := Canonical(ic.PNG)
		if err != nil {
			return nil, ErrResponse
		}
		out[ic.Host] = png
	}
	return out, nil
}

// padTo returns enc(pad) with a pad of zero bytes such that the encoding has exactly target bytes, if a pad length
// reaches it (the length of a byte string's CBOR header depends on its length, so some targets are skipped). The
// target is at least the length with an empty pad, so n is never negative.
func padTo(enc func(pad []byte) []byte, target int) ([]byte, bool) {
	base := len(enc([]byte{})) - 1 // the empty pad is one header byte
	for _, h := range []int{1, 2, 3, 5} {
		n := target - base - h
		if headerLen(n) != h {
			continue
		}
		return enc(make([]byte, n)), true
	}
	return nil, false
}

// headerLen is the length of the CBOR header of a byte string of n bytes (RFC 8949 §3).
func headerLen(n int) int {
	if n < 24 {
		return 1
	}
	if n < 256 {
		return 2
	}
	if n < 65536 {
		return 3
	}
	return 5
}

// mustMarshal encodes the fixed types of this package, which always encode.
func mustMarshal(v any) []byte {
	b, _ := cbor.Marshal(v)
	return b
}
