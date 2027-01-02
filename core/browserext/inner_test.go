package browserext

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseRequest(t *testing.T) {
	ok := []Request{
		{Op: OpStatus},
		{Op: OpCandidates, Origin: "https://example.org"},
		{Op: OpLogin, Origin: "http://192.0.2.1:8080", ID: "v:i"},
		{Op: OpTOTP, Origin: "https://xn--bcher-kva.example", ID: "v:i"},
		{Op: OpSave, Origin: "https://example.org", Title: "example.org", Username: "", Password: "pw"},
		{Op: OpUpdate, Origin: "https://example.org", ID: "v:i", Password: strings.Repeat("p", MaxSecret)},
		{Op: OpUnpair},
		{Op: OpPasskeyBegin, Origin: "https://example.org", Kind: PasskeyCreate, Options: `{"challenge":"AQ"}`},
		{Op: OpPasskeyBegin, Origin: "https://example.org", Kind: PasskeyGet, Options: "x"},
		{Op: OpPasskeyFinish},
	}
	for _, r := range ok {
		got, err := ParseRequest(r.Marshal())
		if err != nil {
			t.Errorf("%s: %v (%s)", r.Op, err, r.Marshal())
			continue
		}
		got.Target = r.Target
		if got != r {
			t.Errorf("%s: %+v", r.Op, got)
		}
	}
	r, _ := ParseRequest([]byte(`{"op":"candidates","origin":"https://Example.ORG"}`))
	if r.Target.Host() != "example.org" {
		t.Errorf("target %q", r.Target.Host())
	}
	bad := []string{
		`{}`, `{"op":"x"}`, `{"op":""}`, `{"op":"status","origin":"https://example.org"}`,
		`{"op":"candidates"}`, `{"op":"candidates","origin":"https://example.org/path"}`,
		`{"op":"candidates","origin":"ftp://example.org"}`, `{"op":"candidates","origin":"https://bücher.example"}`,
		`{"op":"candidates","origin":""}`, `{"op":"candidates","origin":"https://` + strings.Repeat("a", 300) + `"}`,
		`{"op":"candidates","origin":1}`, `{"op":"login","origin":"https://example.org","id":""}`,
		`{"op":"login","origin":"https://example.org","id":"` + strings.Repeat("i", maxItemID+1) + `"}`,
		`{"op":"save","origin":"https://example.org","title":"","username":"u","password":"p"}`,
		`{"op":"save","origin":"https://example.org","title":"` + strings.Repeat("t", MaxTitle+1) + `","username":"u","password":"p"}`,
		`{"op":"save","origin":"https://example.org","title":"t","username":"` + strings.Repeat("u", MaxSecret+1) + `","password":"p"}`,
		`{"op":"save","origin":"https://example.org","title":"t","username":"u","password":""}`,
		`{"op":"update","origin":"https://example.org","id":"i","password":"` + strings.Repeat("p", MaxSecret+1) + `"}`,
		`{"op":"update","origin":"https://example.org","id":"i"}`,
		`{"op":"passkey-begin","origin":"https://example.org","kind":"get"}`,
		`{"op":"passkey-begin","origin":"https://example.org","kind":"store","request":"x"}`,
		`{"op":"passkey-begin","origin":"https://example.org","kind":1,"request":"x"}`,
		`{"op":"passkey-begin","origin":"https://example.org","kind":"get","request":""}`,
		`{"op":"passkey-begin","origin":"https://example.org","kind":"get","request":{}}`,
		`{"op":"passkey-begin","origin":"null","kind":"get","request":"x"}`,
		`{"op":"passkey-finish","origin":"https://example.org"}`,
		`{"op":"status"} {}`, `{"op":"status"`, strings.Repeat(" ", MaxRequest+1),
	}
	for _, s := range bad {
		if _, err := ParseRequest([]byte(s)); !errors.Is(err, ErrMessage) {
			t.Errorf("%s accepted: %v", s, err)
		}
	}
}

func TestAnswers(t *testing.T) {
	if string(EmptyAnswer()) != `{"ok":{}}` {
		t.Error(string(EmptyAnswer()))
	}
	if string(ErrorAnswer(AnswerRate)) != `{"error":"rate"}` {
		t.Error("error answer")
	}
	if string(TOTPAnswer("123456", 17)) != `{"ok":{"code":"123456","validFor":17}}` {
		t.Error(string(TOTPAnswer("123456", 17)))
	}
	if string(SaveAnswer("v:i")) != `{"ok":{"id":"v:i"}}` {
		t.Error("save")
	}
	if string(UpdateAnswer(true)) != `{"ok":{"changed":true}}` {
		t.Error("update")
	}
	if b := CandidatesAnswer(nil, true, false); string(b) != `{"ok":{"items":[],"passkey":true,"verifies":false}}` {
		t.Errorf("candidates %s", b)
	}
	if b := CandidatesAnswer(nil, false, true); string(b) != `{"ok":{"items":[],"passkey":false,"verifies":true}}` {
		t.Errorf("candidates %s", b)
	}
	if b := PasskeyBeginAnswer(true, false); string(b) != `{"ok":{"accepted":true,"verifies":false}}` {
		t.Errorf("passkey-begin %s", b)
	}
	if b := PasskeyBeginAnswer(false, true); string(b) != `{"ok":{"accepted":false,"verifies":true}}` {
		t.Errorf("passkey-begin %s", b)
	}
	if b := PasskeyAnswer(PasskeyDone, `{"id":"AQ"}`); string(b) != `{"ok":{"result":"done","response":"{\"id\":\"AQ\"}"}}` {
		t.Errorf("passkey-finish %s", b)
	}
	b, err := LoginAnswer("u", "p")
	if err != nil || string(b) != `{"ok":{"username":"u","password":"p"}}` {
		t.Errorf("login %s %v", b, err)
	}
	if _, err := LoginAnswer("u", strings.Repeat("p", MaxAnswer)); !errors.Is(err, ErrMessage) {
		t.Errorf("large login: %v", err)
	}
}

func TestCandidatesAnswer(t *testing.T) {
	var many []Candidate
	for i := range MaxCandidates + 5 {
		many = append(many, Candidate{ID: "v:" + string(rune('a'+i%26)), Title: "T", Username: "u", TOTP: i%2 == 0})
	}
	var got struct {
		OK struct{ Items []Candidate }
	}
	if err := json.Unmarshal(CandidatesAnswer(many, false, false), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.OK.Items) != MaxCandidates || !got.OK.Items[0].TOTP {
		t.Fatalf("%d items", len(got.OK.Items))
	}
	// Long titles are cut at a character boundary; escaping that inflates the answer drops items.
	long := Candidate{ID: "v:x", Title: "x" + strings.Repeat("ä", MaxShown), Username: strings.Repeat("<", MaxShown+3)}
	b := CandidatesAnswer([]Candidate{long}, false, false)
	_ = json.Unmarshal(b, &got)
	if l := len(got.OK.Items[0].Title); l != MaxShown-1 || !utf8.ValidString(got.OK.Items[0].Title) {
		t.Fatalf("title cut to %d bytes", l)
	}
	if len(got.OK.Items[0].Username) != MaxShown {
		t.Fatal("user name not cut")
	}
	var big []Candidate
	for range MaxCandidates {
		big = append(big, Candidate{ID: strings.Repeat("i", 100), Title: strings.Repeat("<", MaxShown), Username: strings.Repeat(">", MaxShown)})
	}
	b = CandidatesAnswer(big, false, false)
	_ = json.Unmarshal(b, &got)
	if len(b) > MaxAnswer || len(got.OK.Items) == 0 || len(got.OK.Items) == MaxCandidates {
		t.Fatalf("answer of %d bytes with %d items", len(b), len(got.OK.Items))
	}
	if string(CandidatesAnswer(nil, false, false)) != `{"ok":{"items":[],"passkey":false,"verifies":false}}` {
		t.Error(string(CandidatesAnswer(nil, false, false)))
	}
}

func TestAnswerLimits(t *testing.T) {
	base := len(`{"ok":{"username":"u","password":""}}`)
	if _, err := LoginAnswer("u", strings.Repeat("p", MaxAnswer-base)); err != nil {
		t.Errorf("login answer of exactly MaxAnswer: %v", err)
	}
	// Candidates whose answer is exactly MaxAnswer bytes keep every item.
	item := func(title string) Candidate {
		return Candidate{ID: "i", Title: title, Username: strings.Repeat("<", MaxShown)}
	}
	size := func(c []Candidate) int {
		return len(marshal(okAnswer{struct {
			Items    []Candidate `json:"items"`
			Passkey  bool        `json:"passkey"`
			Verifies bool        `json:"verifies"`
		}{c, false, false}}))
	}
	var items []Candidate
	for size(append(items, item(strings.Repeat("<", MaxShown)))) <= MaxAnswer {
		items = append(items, item(strings.Repeat("<", MaxShown)))
	}
	// The last item gets a title and a user name whose escaped JSON fills the remaining gap exactly ('<' takes six
	// bytes, 'a' one).
	fill := func(g int) string {
		x := strings.Repeat("<", min(g/6, MaxShown))
		return x + strings.Repeat("a", min(MaxShown-len(x), g-6*len(x)))
	}
	gap := MaxAnswer - size(append(items, Candidate{ID: "i"}))
	if gap < 0 {
		items = items[:len(items)-1]
		gap = MaxAnswer - size(append(items, Candidate{ID: "i"}))
	}
	t1 := fill(gap / 2)
	items = append(items, Candidate{ID: "i", Title: t1, Username: fill(gap - (gap / 2))})
	if size(items) != MaxAnswer {
		t.Fatalf("could not build an answer of exactly %d bytes (%d)", MaxAnswer, size(items))
	}
	var got struct{ OK struct{ Items []Candidate } }
	_ = json.Unmarshal(CandidatesAnswer(items, false, false), &got)
	if len(got.OK.Items) != len(items) {
		t.Fatalf("answer of exactly MaxAnswer lost items: %d", len(got.OK.Items))
	}
}

// TestPasskeyLimits: the options may fill a request (BX-18).
func TestPasskeyLimits(t *testing.T) {
	r := Request{Op: OpPasskeyBegin, Origin: "https://example.org", Kind: PasskeyGet}
	r.Options = strings.Repeat("o", MaxRequest-len(r.Marshal()))
	if got, err := ParseRequest(r.Marshal()); err != nil || got.Options != r.Options {
		t.Errorf("a request of exactly MaxRequest: %v", err)
	}
	r.Options += "o"
	if _, err := ParseRequest(r.Marshal()); !errors.Is(err, ErrMessage) {
		t.Errorf("a larger request: %v", err)
	}
}
