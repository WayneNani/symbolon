package translog

import (
	"errors"
	"net/url"
	"strings"

	"github.com/WayneNani/symbolon/core/tlog"
)

// Witness is a co-signer the operator allows (SYMBOLON_WITNESSES).
type Witness struct {
	tlog.Cosigner
	URL string // the submission prefix of a witness that speaks tlog-witness (WP-1), without a slash at the end; empty: it polls
}

// ErrWitnesses is a list of witnesses that ParseWitnesses refuses.
var ErrWitnesses = errors.New("each witness is \"<verifier key> [<verifier key>] [https://<push URL>]\" (at most 8, comma " +
	"separated, with different names and keys; spec/20 CO-1)")

// ParseWitnesses parses SYMBOLON_WITNESSES: comma-separated co-signers, each its verifier keys (CO-1: one name, at most
// one key of each type) and an optional push URL, separated by spaces.
func ParseWitnesses(v string) ([]Witness, error) {
	var out []Witness
	var cosigners []tlog.Cosigner
	for entry := range strings.SplitSeq(v, ",") {
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			continue
		}
		var w Witness
		if last := fields[len(fields)-1]; strings.HasPrefix(last, "https://") {
			if !pushURL(last) {
				return nil, ErrWitnesses
			}
			w.URL, fields = strings.TrimSuffix(last, "/"), fields[:len(fields)-1]
		}
		name, _, _ := strings.Cut(strings.Join(fields, " "), "+")
		c, err := tlog.NewCosigner(name, fields)
		if err != nil {
			return nil, ErrWitnesses
		}
		w.Cosigner = c
		out, cosigners = append(out, w), append(cosigners, c)
	}
	if tlog.CheckCosigners(cosigners) != nil {
		return nil, ErrWitnesses
	}
	return out, nil
}

// pushURL reports whether s, which begins with https://, is a URL to which a path can be appended.
func pushURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(s, "?#")
}
