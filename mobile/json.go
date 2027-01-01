package mobile

import (
	"encoding/json"
	"io"
	"reflect"
	"strings"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// asJSON returns the result of a call as JSON and its error as it is. A list is never null.
func asJSON[T any](v T, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if r := reflect.ValueOf(v); r.Kind() == reflect.Slice && r.IsNil() {
		return "[]", nil
	}
	b, _ := json.Marshal(v) // plain data, nothing in it fails
	return string(b), nil
}

// fromJSON decodes a draft of the app strictly. The error does not quote it: a draft carries values.
func fromJSON[T any](draft string) (T, error) {
	var v, none T
	d := json.NewDecoder(strings.NewReader(draft))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		return none, vaultapp.CodeInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return none, vaultapp.CodeInvalid
	}
	return v, nil
}
