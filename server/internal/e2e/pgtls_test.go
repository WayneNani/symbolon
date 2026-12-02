package e2e_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pgTLS runs server/deploy/pg-tls.sh with the arguments and returns its combined output and error.
func pgTLS(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(filepath.Join("..", "..", "deploy", "pg-tls.sh"), args...)
	cmd.Env = append(append(os.Environ(), "TMPDIR="+t.TempDir()), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func readPEM(t *testing.T, path, typ string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != typ || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("%s: not one %s block", path, typ)
	}
	return block.Bytes
}

// TestPgTLSScript (docs/betrieb.md "TLS für Postgres"): the helper writes a CA certificate constrained to the one
// database name, a P-256 server certificate for that name that verifies under it as pgx verifies with
// sslmode=verify-full, and a 0600 key; it prints no key, leaves no CA key behind, refuses bad names and days and
// never overwrites.
func TestPgTLSScript(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	const name = "db.symbolon.internal"
	dir := filepath.Join(t.TempDir(), "out")
	tmp := t.TempDir()
	cmd := exec.Command(filepath.Join("..", "..", "deploy", "pg-tls.sh"), name, dir)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp)
	raw, err := cmd.CombinedOutput()
	out := string(raw)
	if err != nil {
		t.Fatalf("pg-tls.sh: %v\n%s", err, out)
	}
	if strings.Contains(out, "PRIVATE") || strings.Contains(out, "BEGIN") {
		t.Fatalf("output shows key material:\n%s", out)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 3 {
		t.Fatalf("files: %v", files)
	}
	if fi, err := os.Stat(filepath.Join(dir, "server.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v %v", fi, err)
	}

	ca, err := x509.ParseCertificate(readPEM(t, filepath.Join(dir, "db-ca.crt"), "CERTIFICATE"))
	if err != nil {
		t.Fatal(err)
	}
	if !ca.IsCA || ca.MaxPathLen != 0 || !ca.PermittedDNSDomainsCritical ||
		len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != name {
		t.Fatalf("CA constraints: CA %v pathlen %d permitted %v", ca.IsCA, ca.MaxPathLen, ca.PermittedDNSDomains)
	}
	leaf, err := x509.ParseCertificate(readPEM(t, filepath.Join(dir, "server.crt"), "CERTIFICATE"))
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || leaf.IsCA {
		t.Fatalf("server key: %T CA %v", leaf.PublicKey, leaf.IsCA)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	opts := x509.VerifyOptions{Roots: roots, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatalf("verify-full for %s: %v", name, err)
	}
	opts.DNSName = "symbolon-db"
	if _, err := leaf.Verify(opts); err == nil {
		t.Fatal("the certificate verifies for another name")
	}
	key, err := x509.ParsePKCS8PrivateKey(readPEM(t, filepath.Join(dir, "server.key"), "PRIVATE KEY"))
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := key.(*ecdsa.PrivateKey); !ok || !k.PublicKey.Equal(pub) {
		t.Fatal("the key does not belong to the certificate")
	}

	// A second run into the same directory overwrites nothing.
	before, _ := os.ReadFile(filepath.Join(dir, "server.key"))
	if out, err := pgTLS(t, nil, name, dir); err == nil || !strings.Contains(out, "exists") {
		t.Fatalf("second run: %v %s", err, out)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "server.key")); !bytes.Equal(before, after) {
		t.Fatal("the key was overwritten")
	}
	for _, bad := range [][]string{
		{"Symbolon-DB", t.TempDir()}, {"db_host", t.TempDir()}, {"-db", t.TempDir()}, {"db.", t.TempDir()},
		{"db\nDNS:evil.example", t.TempDir()}, {"x"}, {},
	} {
		if out, err := pgTLS(t, nil, bad...); err == nil {
			t.Errorf("%q accepted: %s", bad, out)
		}
	}
	for _, days := range []string{"0", "3651", "07", "x", ""} {
		if out, err := pgTLS(t, []string{"PG_TLS_DAYS=" + days}, name, t.TempDir()); err == nil && days != "" {
			t.Errorf("PG_TLS_DAYS=%q accepted: %s", days, out)
		}
	}
}
