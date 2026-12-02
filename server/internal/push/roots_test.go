package push

import (
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// certPEM is the PEM of the test server's certificate.
func certPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// TestParseRoots: only PEM certificates, at least one, nothing after them (NT-21).
func TestParseRoots(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	cert := certPEM(srv)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	for name, b := range map[string][]byte{
		"empty":           nil,
		"no PEM":          []byte("not a certificate\n"),
		"private key":     append(append([]byte{}, cert...), key...),
		"bad certificate": bad,
		"trailing junk":   append(append([]byte{}, cert...), "junk"...),
	} {
		if _, err := ParseRoots(b); !errors.Is(err, ErrRoots) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{
		"one":              cert,
		"two, whitespace":  append(append(append([]byte{}, cert...), cert...), "\n\n"...),
		"leading comments": append([]byte("# internal CA\n"), cert...),
	} {
		if pool, err := ParseRoots(b); err != nil || pool == nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestClientRoots: the push client trusts the system roots by default and only the operator's bundle when one is
// given (SYMBOLON_PUSH_CA, NT-21), so a push server behind an internal CA is reachable only with it.
func TestClientRoots(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	if _, err := NewClient(true, nil).Get(srv.URL); err == nil {
		t.Fatal("system roots trust the test certificate")
	}
	pool, err := ParseRoots(certPEM(srv))
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewClient(true, pool).Get(srv.URL)
	if err != nil {
		t.Fatalf("with the bundle: %v", err)
	}
	_ = res.Body.Close()
}
