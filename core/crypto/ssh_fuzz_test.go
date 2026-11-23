package crypto

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzParseSSHPrivateKey feeds arbitrary key text from a vault item to the parser (without passphrase: an encrypted
// key stops before bcrypt). It must never panic, and an accepted key must sign and present a valid public key.
func FuzzParseSSHPrivateKey(f *testing.F) {
	for _, name := range []string{"ed25519", "ed25519-enc", "ecdsa384", "ecdsa256-sec1.pem", "rsa3072-pkcs8.pem"} {
		f.Add(fixture(f, name))
	}
	f.Add([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := ParseSSHPrivateKey(data, nil)
		if err != nil {
			if len(data) > MaxSSHKeyData && !errors.Is(err, ErrSSHKeyLimit) {
				t.Fatalf("oversized input: %v", err)
			}
			return
		}
		if err := CheckSSHPublicKey(k.PublicBlob()); err != nil {
			t.Fatalf("accepted key with invalid public key: %v", err)
		}
		if _, err := k.Sign([]byte("x"), SSHSignatureAlgorithms(k.Type())[0]); err != nil {
			t.Fatal(err)
		}
	})
}

// FuzzClassifySSHSignData feeds arbitrary sign data (from any local process) to the classifier.
func FuzzClassifySSHSignData(f *testing.F) {
	hb := goodUserauth()
	hb.method, hb.withHost, hb.host = sshMethodHostPK, true, []byte("host")
	f.Add(goodUserauth().bytes())
	f.Add(hb.bytes())
	f.Add(sshsigData("git", nil, "sha512", make([]byte, 64)))
	f.Add([]byte("SSHSIG"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ClassifySSHSignData(data)
		if err != nil {
			return
		}
		switch d.Kind {
		case SSHSignSSHSIG:
			if !SSHNamespaceOK(d.Namespace) {
				t.Fatalf("namespace %q", d.Namespace)
			}
		case SSHSignUserauth:
			if len(d.SessionID) == 0 || len(d.SessionID) > MaxSSHSessionID {
				t.Fatalf("session id of %d bytes", len(d.SessionID))
			}
		default:
			t.Fatalf("kind %d", d.Kind)
		}
	})
}

// FuzzVerifySSHSessionBind feeds arbitrary session-bind fields (from any local process) to the verifier.
func FuzzVerifySSHSessionBind(f *testing.F) {
	k := generated(f)[SSHKindEd25519]
	sid := bytes.Repeat([]byte{1}, 32)
	sig, _ := k.Sign(sid, SSHTypeEd25519)
	f.Add(k.PublicBlob(), sid, sig)
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, host, sid, sig []byte) {
		h, err := VerifySSHSessionBind(host, sid, sig, 2000)
		if err != nil {
			return
		}
		if !bytes.Equal(h.Blob, host) {
			t.Fatal("host blob changed")
		}
	})
}
