package items

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// notInDiff lists the parts of a plaintext that Diff leaves out on purpose, with the reason. A new part of Plain is
// either in Diff or here.
var notInDiff = map[string]string{
	"PwChanged":             "changes only together with a password field, which the diff shows (IT-14)",
	"Unchecked":             "says nothing about the content (IT-18)",
	"Attachments.Name":      "an attachment id never changes its content (AT-4)",
	"Attachments.MediaType": "AT-4",
	"Attachments.Length":    "AT-4",
	"Attachments.Chunks":    "AT-4",
	"Attachments.Hashes":    "AT-4",
	"Attachments.Key":       "wrapped again for every revision (AT-4)",
}

// opaquePaths are compared as a whole and carry no values (HI-6).
var opaquePaths = map[string]string{"TOTP": "totp", "Passkey": "passkey", "SSH": "ssh", "Agent": "agent"}

// visitLeaves gives every pointer, slice and struct below v content and calls f for each value that can be changed on
// its own, with the names of the struct fields on the way.
func visitLeaves(t *testing.T, v reflect.Value, path string, f func(path string, leaf reflect.Value)) {
	t.Helper()
	switch v.Kind() { // the default names the kinds this test does not know
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		visitLeaves(t, v.Elem(), path, f)
	case reflect.Struct:
		for i := range v.NumField() {
			field := v.Type().Field(i)
			if !field.IsExported() {
				if field.Name != "redacted" {
					t.Fatalf("%s: unexported field %s", path, field.Name)
				}
				continue
			}
			visitLeaves(t, v.Field(i), strings.TrimPrefix(path+"."+field.Name, "."), f)
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			f(path, v.Index(0))
			return
		}
		visitLeaves(t, v.Index(0), path, f)
	case reflect.String, reflect.Bool, reflect.Uint64:
		f(path, v)
	default:
		t.Fatalf("%s: a %s is not covered by this test", path, v.Kind())
	}
}

const testValue = "s3cret"

// fullPlain returns a plaintext with content in every part. The leaf number changed differs from the other plaintexts;
// it returns the path of that leaf, "" if there is none with this number.
func fullPlain(t *testing.T, changed int) (*Plain, string) {
	t.Helper()
	p, n, found := &Plain{}, 0, ""
	visitLeaves(t, reflect.ValueOf(p).Elem(), "", func(path string, leaf reflect.Value) {
		differs := n == changed
		n++
		if differs {
			found = path
		}
		switch leaf.Kind() { // visitLeaves passes only these kinds
		case reflect.String:
			leaf.SetString(testValue)
			if differs {
				leaf.SetString(testValue + "2")
			}
		case reflect.Bool:
			leaf.SetBool(!differs)
		default:
			leaf.SetUint(7)
			if differs {
				leaf.SetUint(8)
			}
		}
	})
	return p, found
}

// TestDiffComplete (HI-6): a change of any part of a plaintext, down to every nested value, shows in the diff, unless
// notInDiff names it. What is compared as a whole shows no value.
func TestDiffComplete(t *testing.T) {
	base, _ := fullPlain(t, -1)
	if same, _ := fullPlain(t, -1); Diff(base, same) != nil {
		t.Fatalf("equal plaintexts differ: %+v", Diff(base, same))
	}
	seen := map[string]bool{}
	for i := 0; ; i++ {
		p, path := fullPlain(t, i)
		if path == "" {
			break
		}
		seen[path] = true
		got := Diff(base, p)
		if notInDiff[path] != "" {
			if got != nil {
				t.Errorf("%s is an exception, but in the diff", path)
			}
			continue
		}
		if len(got) == 0 {
			t.Errorf("a change of %s is missing in Diff: add it there or to notInDiff with the reason", path)
			continue
		}
		top, _, _ := strings.Cut(path, ".")
		want, opaque := opaquePaths[top]
		if !opaque {
			continue
		}
		if !reflect.DeepEqual(got, []Change{ch(want, Changed, true, "", "")}) {
			t.Errorf("%s: %s", path, fmt.Sprintf("%q %q %v", got[0].Path, got[0].Kind, got[0].Secret))
		}
	}
	for path := range notInDiff {
		if !seen[path] {
			t.Errorf("the exception %s does not exist", path)
		}
	}
	// Added and removed as a whole.
	for field, path := range opaquePaths {
		p, _ := fullPlain(t, -1)
		reflect.ValueOf(p).Elem().FieldByName(field).SetZero()
		if got := Diff(p, base); !reflect.DeepEqual(got, []Change{ch(path, Added, true, "", "")}) {
			t.Errorf("%s added: %d changes", path, len(got))
		}
		if got := Diff(base, p); !reflect.DeepEqual(got, []Change{ch(path, Removed, true, "", "")}) {
			t.Errorf("%s removed: %d changes", path, len(got))
		}
	}
}
