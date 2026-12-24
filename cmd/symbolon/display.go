package main

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Texts of other people on the terminal: titles and names from shared vaults, names that an organisation, an agent or the
// server chose, submissions of request links. A control character in them could rewrite what the user reads right before a
// question. What the CLI shows goes through displaySafe or oneLine; %q does the same. What it stores, exports, compares or
// resolves is the text as it is (storedVaultName, contactOf), and so is what a script asks for ('item get --field', 'read', 'run').

// displaySafe makes a text safe for the terminal: control characters (terminal escape sequences) and bidirectional
// formatting characters (which reorder what is shown) are printed as \uXXXX; line breaks and tabs stay.
func displaySafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unsafeRune(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// oneLine is displaySafe for a name or title within a line: a line break in it could look like a line of the CLI.
func oneLine(s string) string {
	return displaySafe(strings.NewReplacer("\n", `\n`, "\t", `\t`).Replace(s))
}

// unsafeRune reports a control character other than line break and tab, or a bidirectional formatting character.
func unsafeRune(r rune) bool {
	if r == '\n' {
		return false
	}
	if r == '\t' {
		return false
	}
	if unicode.IsControl(r) {
		return true
	}
	return unicode.Is(unicode.Bidi_Control, r)
}

// personName names an account in a question about security, in the list of what a release accepts and in a statement
// about what somebody did. A contact name says who it is only if the user compared the safety number (pin "verified");
// any other account carries its short id and the hint.
func (x *device) personName(id logs.ID) string {
	name := x.accountName(id)
	if x.compared(id) {
		return name
	}
	if name == shortID(id) {
		return name + " (not compared)"
	}
	return fmt.Sprintf("%s (not compared, %s)", name, shortID(id))
}

// compared reports whether an account is the own one or one whose safety number the user compared.
func (x *device) compared(id logs.ID) bool {
	if id == x.d.Log().Account() {
		return true
	}
	p, _ := x.eng.Pin(id)
	return p.State == sync.PinVerified
}

func (x *device) personNames(ids []logs.ID) string {
	if len(ids) == 0 {
		return "(none)"
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, x.personName(id))
	}
	return strings.Join(names, ", ")
}
