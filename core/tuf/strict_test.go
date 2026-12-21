package tuf

import (
	"strings"
	"testing"
)

func TestDecodeStrict(t *testing.T) {
	type doc struct {
		Keyid string `json:"keyid"`
		Sig   string `json:"sig"`
		List  []any  `json:"list"`
	}
	nested := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	for in, ok := range map[string]bool{
		`{"keyid":"a","sig":"b"}`:                       true,
		`{"keyid":"a","list":[{"x":1,"X":[]}]}`:         false, // case-folded names inside an array element
		`{"keyid":"a","list":[{"x":1},{"x":2}]}`:        true,  // the same name in two objects
		`{"keyid":"a","keyid":"b"}`:                     false,
		`{"list":[{"y":{"x":1,"x":2}}],"sig":"b"}`:      false, // a repeated name two objects deep
		`{"list":[{"x":1,"x":2},3]}`:                    false, // in an array element followed by another
		`{"list":[[{"x":1,"x":2}],[]]}`:                 false, // in an array in an array
		`{"list":[{"y":` + nested(maxJSONDepth) + `}]}`: false, // too deep below an object`
		`{"keyid":"a","KeyID":"b"}`:                     false,
		"{\"keyid\":\"a\",\"\u212aeyid\":\"b\"}":        false, // KELVIN SIGN folds to k
		`{"keyid":"a"} {}`:                              false,
		`{"keyid":"a"`:                                  false,
		`{"other":"a"}`:                                 false,
		`{"list":` + nested(maxJSONDepth) + `}`:         true,
		`{"list":` + nested(maxJSONDepth+1) + `}`:       false,
		``: false,
	} {
		var d doc
		if err := DecodeStrict([]byte(in), &d); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}
