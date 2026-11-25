// Package directory reads group memberships from a directory for membership suggestions (spec/24 §6, konzept 7.5):
// a minimal SCIM 2.0 read client (RFC 7643, RFC 7644: one group and its users) and a plain list of user names (LLDAP
// and other directories through an export). A directory only suggests: nothing read here changes a membership; an
// admin signs every change after the usual checks (DS-1).
//
// Everything a directory returns is untrusted input: HTTPS only, no redirects, bounded responses and member counts,
// strict JSON (no duplicate member names, bounded nesting), and only the members named in DS-3 are read.
package directory

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Limits of DS-3 and DS-4.
const (
	// MaxResponse bounds one SCIM response.
	MaxResponse = 1 << 20
	// MaxMembers bounds the members of a group and the names of a list.
	MaxMembers = 1000
	// MaxName bounds a user name and a member id.
	MaxName = 255
	// maxDepth bounds the nesting of a SCIM response.
	maxDepth = 16
	// requestTimeout bounds each SCIM request.
	requestTimeout = 15 * time.Second
)

// Errors of the package.
var (
	// ErrConfig: the SCIM base URL is not a plain https URL, or the group name cannot be expressed in a filter.
	ErrConfig = errors.New("directory: invalid configuration")
	// ErrHTTP: a SCIM request failed or answered with another status than 200.
	ErrHTTP = errors.New("directory: SCIM request failed")
	// ErrFormat: a response or a list is malformed, too large or names too many members.
	ErrFormat = errors.New("directory: malformed directory data")
	// ErrGroup: the directory has no group of that name, or more than one.
	ErrGroup = errors.New("directory: group not found or ambiguous")
)

// SCIM reads one group of a SCIM 2.0 service (DS-3).
type SCIM struct {
	// Base is the service's base URL (https, no user info, query or fragment), e.g. https://idp.example.org/scim/v2.
	Base string
	// Token is the bearer token (from SYMBOLON_SCIM_TOKEN; never logged).
	Token string
	// HTTP reaches the service; nil means a client with a timeout that follows no redirects.
	HTTP *http.Client
}

// Members returns the lower-cased user names of the active members of the group with that display name.
func (s SCIM) Members(ctx context.Context, group string) ([]string, error) {
	base, err := s.base()
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(group, "\"\\") {
		return nil, ErrConfig
	}
	q := url.Values{"filter": {`displayName eq "` + group + `"`}}
	var groups struct {
		Resources []struct {
			ID          string `json:"id"`
			DisplayName string `json:"displayName"`
			Members     []struct {
				Value string `json:"value"`
			} `json:"members"`
		} `json:"Resources"`
	}
	if err := s.get(ctx, base+"/Groups?"+q.Encode(), &groups); err != nil {
		return nil, err
	}
	var found []int
	for i, g := range groups.Resources {
		if g.DisplayName == group {
			found = append(found, i)
		}
	}
	if len(found) != 1 {
		return nil, ErrGroup
	}
	members := groups.Resources[found[0]].Members
	if len(members) > MaxMembers {
		return nil, ErrFormat
	}
	var out []string
	for _, m := range members {
		name, active, err := s.user(ctx, base, m.Value)
		if err != nil {
			return nil, err
		}
		if active {
			out = append(out, name)
		}
	}
	return normalize(out), nil
}

// base checks the base URL and returns it without a trailing "/".
func (s SCIM) base() (string, error) {
	u, err := url.Parse(s.Base)
	if err != nil {
		return "", ErrConfig
	}
	if u.Scheme != "https" {
		return "", ErrConfig
	}
	if u.Host == "" {
		return "", ErrConfig
	}
	if u.User != nil {
		return "", ErrConfig
	}
	if strings.ContainsAny(s.Base, "?#") {
		return "", ErrConfig
	}
	return strings.TrimSuffix(s.Base, "/"), nil
}

// user reads one user: its userName (lower-cased) and whether it is active (absent means active, RFC 7643 §4.1.1).
func (s SCIM) user(ctx context.Context, base, id string) (string, bool, error) {
	if id == "" {
		return "", false, ErrFormat
	}
	if len(id) > MaxName {
		return "", false, ErrFormat
	}
	var u struct {
		UserName string `json:"userName"`
		Active   *bool  `json:"active"`
	}
	if err := s.get(ctx, base+"/Users/"+url.PathEscape(id), &u); err != nil {
		return "", false, err
	}
	if u.UserName == "" {
		return "", false, ErrFormat
	}
	if len(u.UserName) > MaxName {
		return "", false, ErrFormat
	}
	active := true
	if u.Active != nil {
		active = *u.Active
	}
	return u.UserName, active, nil
}

// get fetches a SCIM resource and decodes it strictly (unknown members ignored).
func (s SCIM) get(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	req.Header.Set("Accept", "application/scim+json")
	req.Header.Set("Authorization", "Bearer "+s.Token)
	c := s.HTTP
	if c == nil {
		c = &http.Client{Timeout: requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	res, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered %d", ErrHTTP, req.URL.Host, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxResponse+1))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	if len(b) > MaxResponse {
		return ErrFormat
	}
	if err := checkJSON(b); err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return ErrFormat
	}
	return nil
}

// checkJSON rejects duplicate member names (also under case folding, as encoding/json matches them so), nesting
// deeper than maxDepth and trailing data.
func checkJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := walk(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrFormat
	}
	return nil
}

func walk(d *json.Decoder, depth int) error {
	if depth > maxDepth {
		return ErrFormat
	}
	t, err := d.Token()
	if err != nil {
		return ErrFormat
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, _ := d.Token() // a key: More excluded the end of the object
			name := strings.ToLower(fmt.Sprint(k))
			if seen[name] {
				return ErrFormat
			}
			seen[name] = true
			if err := walk(d, depth+1); err != nil {
				return err
			}
		}
		_, _ = d.Token()
	case json.Delim('['):
		for d.More() {
			if err := walk(d, depth+1); err != nil {
				return err
			}
		}
		_, _ = d.Token()
	}
	return nil
}

// ParseList parses a list of user names (DS-4): one per line, blank lines and lines starting with "#" skipped, at
// most MaxMembers names of at most MaxName bytes; names are lower-cased and de-duplicated.
func ParseList(b []byte) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > MaxName {
			return nil, ErrFormat
		}
		out = append(out, line)
		if len(out) > MaxMembers {
			return nil, ErrFormat
		}
	}
	if sc.Err() != nil {
		return nil, ErrFormat
	}
	return normalize(out), nil
}

// normalize lower-cases ASCII, sorts and removes duplicates.
func normalize(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, strings.ToLower(n))
	}
	slices.Sort(out)
	return slices.Compact(out)
}
