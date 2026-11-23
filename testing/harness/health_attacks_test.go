package harness_test

// Password health (spec/10, AP 2.8): the check stays on the client (HE-1, HE-2) and a malicious range service
// (threat H4 of spec/10 §9, not the Symbolon server) can neither crash the client nor make an unchecked password
// look safe (HE-18…HE-23).

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
)

const module = "github.com/WayneNani/symbolon/"

// forbiddenImports are packages that would give the health check a way to the network, the file system or the
// Symbolon server.
var forbiddenImports = []string{"net", "net/http", "net/url", "os", "os/exec", "io/fs", "syscall", "unsafe",
	module + "core/client", module + "core/sync", module + "api", "connectrpc.com/connect"}

// moduleImports parses the non-test files of a package directory and returns its imports.
func moduleImports(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	noErr(t, err)
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		noErr(t, err)
		for _, im := range af.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			out = append(out, p)
		}
	}
	return out
}

// TestRule_HE_ServerLearnsNothing: core/health and every package of this module it depends on import no network,
// file-system or server package (static check); the analysis therefore cannot tell the server anything. The only
// network contact of the check is the injected fetcher, which receives nothing but 5-digit prefixes.
func TestRule_HE_ServerLearnsNothing(t *testing.T) {
	seen := map[string]bool{}
	queue := []string{module + "core/health"}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		for _, im := range moduleImports(t, filepath.Join("..", "..", strings.TrimPrefix(pkg, module))) {
			for _, bad := range forbiddenImports {
				if im == bad || strings.HasPrefix(im, bad+"/") {
					t.Errorf("%s imports %s", pkg, im)
				}
			}
			if strings.HasPrefix(im, module) {
				queue = append(queue, im)
			}
		}
	}
	if !seen[module+"core/items"] || !seen[module+"core/crypto"] {
		t.Fatalf("walk incomplete: %v", seen)
	}
	spy := &spyRange{}
	in := []health.Input{{Item: items.ID{1}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Router",
		URLs: []string{"https://web-01.example.org"}, Fields: []items.Field{{Kind: items.KindPassword, Value: "s3cret pw"}}}}}
	health.Check(context.Background(), in, health.Options{Now: 1, Fetcher: spy})
	if len(spy.asked) != 1 || spy.asked[0] != crypto.PwnedDigest([]byte("s3cret pw"))[:health.PrefixSize] {
		t.Fatalf("the fetcher was asked %v", spy.asked)
	}
}

// spyRange records the prefixes and answers with a fixed body or error.
type spyRange struct {
	asked []string
	body  string
	err   error
}

func (s *spyRange) Range(_ context.Context, prefix string) ([]byte, error) {
	s.asked = append(s.asked, prefix)
	if s.err != nil {
		return nil, s.err
	}
	return []byte(s.body), nil
}

// TestRule_HE_PwnedResponse: invalid, oversized, duplicated, empty and failing responses of the range service end
// the breach check as incomplete with health.ErrRange (or the transport error); the password is not reported as
// safe, and a valid response yields only its count.
func TestRule_HE_PwnedResponse(t *testing.T) {
	const pw = "correct horse battery staple"
	d := crypto.PwnedDigest([]byte(pw))
	line := d[health.PrefixSize:] + ":42\r\n"
	errDown := errors.New("connection reset")
	in := []health.Input{{Item: items.ID{1}, Plain: &items.Plain{Type: items.TypeLogin, Title: "Mail",
		Fields: []items.Field{{Kind: items.KindPassword, Value: pw}}}}}
	for _, tc := range []struct {
		name string
		spy  *spyRange
		want error
	}{
		{"empty", &spyRange{body: ""}, health.ErrRange},
		{"garbage", &spyRange{body: "<html>maintenance</html>"}, health.ErrRange},
		{"oversized", &spyRange{body: strings.Repeat(line, health.MaxRangeBytes/len(line)+1)}, health.ErrRange},
		{"duplicate", &spyRange{body: line + line}, health.ErrRange},
		{"lower-case", &spyRange{body: strings.ToLower(line)}, health.ErrRange},
		{"count too long", &spyRange{body: d[health.PrefixSize:] + ":12345678901\r\n"}, health.ErrRange},
		{"script in count", &spyRange{body: d[health.PrefixSize:] + ":1<script>\r\n"}, health.ErrRange},
		{"transport", &spyRange{err: errDown}, errDown},
	} {
		r := health.Check(context.Background(), in, health.Options{Now: 1, Fetcher: tc.spy})
		if r.Leak != health.LeakIncomplete || !errors.Is(r.LeakErr, tc.want) || r.Checked != 0 {
			t.Errorf("%s: %+v", tc.name, r)
		}
		for _, f := range r.Findings {
			if f.Exposed != 0 {
				t.Errorf("%s: a count from an invalid response", tc.name)
			}
		}
	}
	r := health.Check(context.Background(), in, health.Options{Now: 1, Fetcher: &spyRange{body: line}})
	if r.Leak != health.LeakChecked || r.Checked != 1 || len(r.Findings) != 1 || r.Findings[0].Exposed != 42 {
		t.Fatalf("valid response: %+v", r)
	}
}
