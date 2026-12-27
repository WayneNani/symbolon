package ctaptest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/internal/ctap/attestation"
)

// Attestation makes a root, a leaf for the AAGUID of the Authenticator (0xaa…) and a list with the root for that AAGUID,
// valid around now, for Config.AttestationKey and AttestationChain.
func Attestation(now time.Time) (*ecdsa.PrivateKey, [][]byte, *attestation.List) {
	rootKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Attestation Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	rootDER := must(x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey))
	root := must(x509.ParseCertificate(rootDER))
	leafKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	aaguid := must(asn1.Marshal(bytes.Repeat([]byte{0xaa}, 16)))
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject:   pkix.Name{CommonName: "Test Key", OrganizationalUnit: []string{"Authenticator Attestation"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}, Value: aaguid}}}
	leafDER := must(x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey))
	h := sha256.Sum256(rootDER)
	id := hex.EncodeToString(h[:])
	doc := must(json.Marshal(map[string]any{"version": 1,
		"sources": []map[string]string{{"url": "https://example.org/roots", "sha256": id}},
		"roots":   map[string]string{id: base64.StdEncoding.EncodeToString(rootDER)},
		"entries": []map[string]any{{"aaguid": strings.Repeat("aa", 16), "model": "Test Key", "roots": []string{id}}}}))
	list := must(attestation.Parse(doc))
	return leafKey, [][]byte{leafDER}, list
}
