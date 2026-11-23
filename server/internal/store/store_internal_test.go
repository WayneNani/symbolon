package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestCheckTLSFallbacks: every fallback must verify the server as well; one plain-text or unverified fallback is
// enough to refuse the configuration.
func TestCheckTLSFallbacks(t *testing.T) {
	verified := &tls.Config{ServerName: "db.example.org"}
	unverified := &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- the configuration under test
	for _, tc := range []struct {
		name      string
		primary   *tls.Config
		fallbacks []*tls.Config
		ok        bool
	}{
		{"verified, no fallback", verified, nil, true},
		{"verified fallbacks", verified, []*tls.Config{verified, verified}, true},
		{"plain-text primary", nil, nil, false},
		{"unverified primary", unverified, nil, false},
		{"plain-text fallback", verified, []*tls.Config{verified, nil}, false},
		{"unverified fallback", verified, []*tls.Config{unverified}, false},
	} {
		c := pgconn.Config{TLSConfig: tc.primary}
		for _, fb := range tc.fallbacks {
			c.Fallbacks = append(c.Fallbacks, &pgconn.FallbackConfig{Host: "db2.example.org", Port: 5432, TLSConfig: fb})
		}
		if err := checkTLS(c); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// A URL with two verify-full hosts yields fallbacks that all verify.
	cfg, err := pgconn.ParseConfig("postgres://u@db1.example.org,db2.example.org/x?sslmode=verify-full")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Fallbacks) == 0 || checkTLS(*cfg) != nil {
		t.Errorf("multi-host verify-full: %d fallbacks, %v", len(cfg.Fallbacks), checkTLS(*cfg))
	}
}

func TestAffected(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		tag  pgconn.CommandTag
		err  error
		want error
	}{
		{pgconn.NewCommandTag("UPDATE 1"), nil, nil},
		{pgconn.NewCommandTag("UPDATE 0"), nil, ErrNotFound},
		{pgconn.CommandTag{}, boom, boom},
	} {
		if got := affected(tc.tag, tc.err); !errors.Is(got, tc.want) {
			t.Errorf("affected(%q, %v) = %v, want %v", tc.tag, tc.err, got, tc.want)
		}
	}
}

func TestCheckTLS(t *testing.T) {
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"postgres://u@db.example.org/x?sslmode=verify-full", true},
		{"postgres://u@db.example.org/x?sslmode=require", false},
		{"postgres://u@db.example.org/x?sslmode=prefer", false},
		{"postgres://u@db.example.org/x?sslmode=disable", false},
	} {
		cfg, err := pgconn.ParseConfig(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkTLS(*cfg); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.url, err)
		}
	}
	ctx := context.Background()
	insecure := "postgres://u@127.0.0.1:1/x?sslmode=disable"
	if _, err := Open(ctx, insecure, true); !errors.Is(err, errInsecureDB) {
		t.Errorf("Open: %v", err)
	}
	if _, err := Migrate(ctx, insecure, true); !errors.Is(err, errInsecureDB) {
		t.Errorf("Migrate: %v", err)
	}
	if _, err := OpenAdmin(ctx, insecure, true); !errors.Is(err, errInsecureDB) {
		t.Errorf("OpenAdmin: %v", err)
	}
	for _, bad := range []string{"::not a url", "postgres://u@127.0.0.1:1/x?sslmode=bogus"} {
		if _, err := Open(ctx, bad, false); err == nil {
			t.Errorf("Open(%q) succeeded", bad)
		}
		if _, err := MigrationVersion(ctx, bad, true); err == nil {
			t.Errorf("MigrationVersion(%q) succeeded", bad)
		}
		if _, err := OpenAdmin(ctx, bad, false); err == nil {
			t.Errorf("OpenAdmin(%q) succeeded", bad)
		}
	}
	if _, err := Open(ctx, insecure+"&connect_timeout=1", false); err == nil {
		t.Error("Open of an unreachable database succeeded")
	}
	if _, err := OpenAdmin(ctx, insecure+"&connect_timeout=1", false); err == nil {
		t.Error("OpenAdmin of an unreachable database succeeded")
	}
}

func TestMapErr(t *testing.T) {
	pg := func(code string) error { return fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: code}) }
	for _, tc := range []struct {
		err  error
		want error
	}{
		{nil, nil},
		{pgx.ErrNoRows, ErrNotFound},
		{pg("42501"), ErrForbidden},
		{pg("23505"), ErrConflict},
		{pg("23502"), ErrInvalid},
		{pg("23503"), ErrInvalid},
		{pg("23514"), ErrInvalid},
		{pg("22001"), ErrInvalid},
		{pg("22P02"), ErrInvalid},
		{pg("SY001"), ErrSequence},
		{pg("SY002"), ErrInvalid},
		{pg("SY003"), ErrInvite},
		{pg("SY004"), ErrNotFound},
		{pg("SY005"), ErrNotFound},
		{pg("SY010"), ErrRateLimited},
	} {
		if got := mapErr(tc.err); !errors.Is(got, tc.want) || (tc.want == nil && got != nil) {
			t.Errorf("%v: %v, want %v", tc.err, got, tc.want)
		}
	}
	for _, other := range []error{pg("XX000"), errors.New("connection reset")} {
		if got := mapErr(other); got != other {
			t.Errorf("unmapped error changed: %v -> %v", other, got)
		}
	}
}

func TestPage(t *testing.T) {
	size := func(n int) func(int) int { return func(int) int { return n } }
	for _, tc := range []struct{ total, limit, each, want int }{
		{0, 5, 1, 0},
		{3, 5, 1, 3},
		{6, 5, 1, 5},
		{4, 5, 5 << 20, 1},  // two rows exceed 8 MiB
		{2, 5, 16 << 20, 1}, // one oversized row still comes alone
	} {
		if got := page(tc.total, tc.limit, size(tc.each)); got != tc.want {
			t.Errorf("page(%d, %d, %d) = %d, want %d", tc.total, tc.limit, tc.each, got, tc.want)
		}
	}
	if optUID(ID{}).Valid || !optUID(ID{1}).Valid {
		t.Error("optUID")
	}
}
