package sshagent

import (
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// certBlob signs a certificate of type typ for key with a fresh CA and returns its blob.
func certBlob(t *testing.T, key []byte, typ string) []byte {
	t.Helper()
	ca, err := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	noErr(t, err)
	line, err := ca.SignSSHCertificate(key, crypto.SSHCertSpec{Type: typ, KeyID: "k", Serial: 1,
		Principals: []string{"deploy"}, ValidAfter: 1, ValidBefore: 4000})
	noErr(t, err)
	info, err := crypto.ParseSSHCertificate(line)
	noErr(t, err)
	return info.Blob
}

// certauth builds userauth sign data that offers a certificate blob with an algorithm name.
func certauth(sid []byte, alg string, blob, host []byte) []byte {
	b := str(nil, sid)
	b = append(b, 50)
	b = str(b, []byte("deploy"))
	b = str(b, []byte("ssh-connection"))
	b = str(b, []byte("publickey-hostbound-v00@openssh.com"))
	b = append(b, 1)
	b = str(b, []byte(alg))
	b = str(b, blob)
	return str(b, host)
}

func TestCertificateIdentity(t *testing.T) { // SA-26
	ed, ec, host := keys(t)["ed"], keys(t)["ec"], keys(t)["host"]
	cert := certBlob(t, ed.PublicBlob(), crypto.SSHCertUser)
	ta := newTestAgent(t, 0)
	n := ta.Load([]Key{
		{Blob: cert, Comment: "deploy@web-01", Signer: keySigner{k: ed},
			Policy: Policy{Restricted: true, Hosts: []items.SSHHostRule{{Key: host.PublicBlob()}}}},
		{Blob: certBlob(t, ed.PublicBlob(), crypto.SSHCertHost)},             // a host certificate
		{Blob: certBlob(t, ec.PublicBlob(), crypto.SSHCertUser)},             // an ECDSA certificate
		{Blob: append(str(nil, []byte(crypto.SSHTypeEd25519Cert)), 0, 1, 2)}, // not a certificate
	})
	if n != 1 {
		t.Fatalf("loaded %d", n)
	}
	s := &session{}
	if got := ta.run(t, s, bindFrame(t, host, sid(1), false)); got[0].typ != msgSuccess {
		t.Fatal("bind failed")
	}
	if got := identityList(t, ta.run(t, s, msg(msgRequestIdentities, nil))[0]); got[string(cert)] != "deploy@web-01" ||
		len(got) != 1 {
		t.Fatalf("identities %v", got)
	}
	sign := func(s *session, data []byte) []byte {
		a := ta.run(t, s, signReq(cert, data, 0))[0]
		if a.typ != msgSignResponse {
			return nil
		}
		return newReader(a.body).str()
	}
	sig := sign(s, certauth(sid(1), crypto.SSHTypeEd25519Cert, cert, host.PublicBlob()))
	if sig == nil || string(newReader(sig).str()) != crypto.SSHTypeEd25519 {
		t.Fatalf("certificate login: %x", sig)
	}
	if ev := ta.events[len(ta.events)-1]; ev.Fingerprint != ed.Fingerprint() || !ev.Allowed {
		t.Fatalf("event %+v", ev)
	}
	// The certificate offered under the plain key's algorithm, the plain key itself, another host, no binding.
	ta.refused(t, sign(s, certauth(sid(1), crypto.SSHTypeEd25519, cert, host.PublicBlob())), "key algorithm")
	ta.refused(t, sign(s, certauth(sid(1), crypto.SSHTypeRSA, cert, host.PublicBlob())), "key algorithm")
	ta.refused(t, sign(s, certauth(sid(1), crypto.SSHTypeEd25519Cert, ed.PublicBlob(), host.PublicBlob())), "key blob")
	ta.refused(t, sign(&session{}, certauth(sid(1), crypto.SSHTypeEd25519Cert, cert, host.PublicBlob())), "no binding")
	if a := ta.run(t, s, signReq(ed.PublicBlob(), certauth(sid(1), crypto.SSHTypeEd25519, ed.PublicBlob(),
		host.PublicBlob()), 0))[0]; a.typ != msgFailure {
		t.Fatal("the plain key signed although only its certificate is loaded")
	}
}

// TestPlainKeyAlgorithm: the algorithm check of SA-26 applies to certificates only; a plain RSA key logs in under
// rsa-sha2-256, a name other than its key type.
func TestPlainKeyAlgorithm(t *testing.T) {
	rsa, host := keys(t)["rsa"], keys(t)["host"]
	ta := newTestAgent(t, 0)
	ta.load(t, map[string]Policy{"rsa": {}})
	s := &session{}
	if got := ta.run(t, s, bindFrame(t, host, sid(1), false)); got[0].typ != msgSuccess {
		t.Fatal("bind failed")
	}
	a := ta.run(t, s, signReq(rsa.PublicBlob(), certauth(sid(1), crypto.SSHAlgRSASHA256, rsa.PublicBlob(),
		host.PublicBlob()), 2))[0]
	if a.typ != msgSignResponse || string(newReader(newReader(a.body).str()).str()) != crypto.SSHAlgRSASHA256 {
		t.Fatalf("rsa login: %d %s", a.typ, ta.lastReason(t))
	}
}
