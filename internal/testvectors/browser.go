package testvectors

import (
	"strconv"

	"github.com/WayneNani/symbolon/core/crypto"
)

// genBrowserExt writes browser-ext.json: the pairing and session constructions of the browser extension (spec 14
// BX-10, BX-14), checked by core/crypto and by the extension's WebCrypto code (extension/src/protocol).
func genBrowserExt() (*File, error) {
	f := &File{Construction: "browser-ext", Spec: "14 BX-10, BX-14; MAC 01 §2; CAEAD-GCM 01 §4",
		Notes: "op pair: commit = H(LABEL(\"ext-pair-commit\") || e_pk || n_e); th = H(LABEL(\"ext-pair\") || len16(caller) || " +
			"caller || commit || a_pk || n_a || e_pk || n_e); s = HKDF(th, salt empty, LABEL(\"ext-pair-sas\"), 16); code_e = " +
			"u64be(s[0:8]) mod 10^8 (8 digits), code_a = u64be(s[8:16]) mod 10^6 (6 digits); key = HKDF(X25519(e, a_pk), th, " +
			"LABEL(\"ext-pair-key\"), 32); confirm = MAC(key, \"ext-pair-confirm\", id || th). op session: k_e2a || k_a2e = " +
			"HKDF(key, n_e || n_a, LABEL(\"ext-session\") || id || len16(caller) || caller, 64); request = CAEAD-GCM(k_e2a, " +
			"\"ext-request\", id || u64be(c), request_pt), response = CAEAD-GCM(k_a2e, \"ext-response\", id || u64be(c), " +
			"response_pt). Scalars are raw X25519 private keys (clamped by X25519)."}
	id := seq(0x90, crypto.ExtIDSize)
	for _, p := range []struct{ name, caller string }{
		{"pair chromium", "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"},
		{"pair firefox", "symbolon@symbolon.tools"},
	} {
		v, err := extPairVector(p.name, p.caller, id)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	sess, key, box, err := extSessionVector(id)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, sess)
	e, _ := crypto.ExtKeyFromSeed(seq(0x01, 32))
	_, err = e.Shared(make([]byte, 32))
	v, err := negative("pair: small-order app key", map[string]string{"op": "shared", "e": h(seq(0x01, 32)),
		"a_pk": h(make([]byte, 32))}, err)
	if err != nil {
		return nil, err
	}
	f.Vectors = append(f.Vectors, v)
	for _, n := range []struct {
		name string
		dir  crypto.ExtDirection
		id   []byte
		c    uint64
		box  []byte
	}{
		{"session: request under another counter", crypto.ExtRequest, id, 2, box},
		{"session: request opened as a response", crypto.ExtResponse, id, 1, box},
		{"session: request of another pairing id", crypto.ExtRequest, seq(0x91, crypto.ExtIDSize), 1, box},
		{"session: modified request", crypto.ExtRequest, id, 1, flip(box, 20)},
	} {
		dir := "request"
		if n.dir == crypto.ExtResponse {
			dir = "response"
		}
		_, err := crypto.ExtOpen(key, n.dir, n.id, n.c, n.box)
		v, err := negative(n.name, map[string]string{"op": "open", "key": h(key), "dir": dir, "id": h(n.id),
			"c": strconv.FormatUint(n.c, 10), "box": h(n.box)}, err)
		if err != nil {
			return nil, err
		}
		f.Vectors = append(f.Vectors, v)
	}
	return f, nil
}

func extPairVector(name, caller string, id []byte) (Vector, error) {
	es, as, ne, na := seq(0x01, 32), seq(0x21, 32), seq(0x41, 32), seq(0x61, 32)
	e, _ := crypto.ExtKeyFromSeed(es)
	a, _ := crypto.ExtKeyFromSeed(as)
	commit, err := crypto.ExtCommit(e.Public(), ne)
	if err != nil {
		return Vector{}, err
	}
	th, err := crypto.ExtTranscript(caller, commit, a.Public(), na, e.Public(), ne)
	if err != nil {
		return Vector{}, err
	}
	codeE, codeA, err := crypto.ExtCodes(th)
	if err != nil {
		return Vector{}, err
	}
	shared, err := e.Shared(a.Public())
	if err != nil {
		return Vector{}, err
	}
	key, err := crypto.ExtPairKey(shared, th)
	if err != nil {
		return Vector{}, err
	}
	confirm, err := crypto.ExtPairConfirm(key, id, th)
	if err != nil {
		return Vector{}, err
	}
	return Vector{Name: name, Valid: true,
		Input: map[string]string{"op": "pair", "caller": caller, "e": h(es), "a": h(as), "n_e": h(ne), "n_a": h(na),
			"id": h(id)},
		Output: map[string]string{"e_pk": h(e.Public()), "a_pk": h(a.Public()), "commit": h(commit), "th": h(th),
			"shared": h(shared), "code_e": codeE, "code_a": codeA, "key": h(key), "confirm": h(confirm)}}, nil
}

func extSessionVector(id []byte) (Vector, crypto.Secret, []byte, error) {
	key, ne, na, caller := seq(0xa0, 32), seq(0xc0, 32), seq(0xe0, 32), "symbolon@symbolon.tools"
	e2a, a2e, err := crypto.ExtSessionKeys(key, id, caller, ne, na)
	if err != nil {
		return Vector{}, nil, nil, err
	}
	reqPT := []byte(`{"op":"candidates","origin":"https://example.org"}`)
	resPT := []byte(`{"ok":{"items":[]}}`)
	req, err := crypto.ExtSeal(e2a, crypto.ExtRequest, id, 1, reqPT)
	if err != nil {
		return Vector{}, nil, nil, err
	}
	res, err := crypto.ExtSeal(a2e, crypto.ExtResponse, id, 1, resPT)
	if err != nil {
		return Vector{}, nil, nil, err
	}
	return Vector{Name: "session", Valid: true,
		Input: map[string]string{"op": "session", "key": h(key), "id": h(id), "caller": caller, "n_e": h(ne),
			"n_a": h(na), "c": "1", "request_pt": h(reqPT), "response_pt": h(resPT)},
		Output: map[string]string{"k_e2a": h(e2a), "k_a2e": h(a2e), "request": h(req), "response": h(res)}}, e2a, req, nil
}
