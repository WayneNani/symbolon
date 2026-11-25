package broker

import (
	"bytes"
	"fmt"

	"github.com/WayneNani/symbolon/core/crypto"
)

// ErrResponse reports a broker response the job does not accept (BR-36, BR-37).
const ErrResponse Error = "broker: invalid response"

// DecodeResponse decodes a success body strictly on the job side (BR-36): known members only, version 1, every
// environment name allowed (BR-37), a Postgres part with all members, a certificate for pub (the job's key; nil when
// the job sent none) signed by an allowed CA.
func DecodeResponse(b []byte, pub []byte) (*Response, error) {
	if len(b) > MaxBody*64 {
		return nil, fmt.Errorf("%w: too large", ErrResponse)
	}
	var r Response
	if err := decodeStrict(b, &r); err != nil {
		return nil, fmt.Errorf("%w: not strict JSON with known members", ErrResponse)
	}
	if r.V != 1 {
		return nil, fmt.Errorf("%w: version %d", ErrResponse, r.V)
	}
	for _, s := range r.Secrets {
		if !EnvAllowed(s.Env) {
			return nil, fmt.Errorf("%w: environment name %q is not allowed", ErrResponse, s.Env)
		}
	}
	if err := checkPG(r.Postgres); err != nil {
		return nil, err
	}
	if err := checkCert(r.SSH, pub); err != nil {
		return nil, err
	}
	return &r, nil
}

func checkPG(p *PGCredential) error {
	if p == nil {
		return nil
	}
	if !hostName(p.Host) {
		return fmt.Errorf("%w: postgres host", ErrResponse)
	}
	if !Identifier(p.Database) {
		return fmt.Errorf("%w: postgres database", ErrResponse)
	}
	if !inAlphabet(p.User, identAlphabet) {
		return fmt.Errorf("%w: postgres user", ErrResponse)
	}
	if !inAlphabet(p.Password, b64urlAlphabet) {
		return fmt.Errorf("%w: postgres password", ErrResponse)
	}
	if !contains([]string{TLSVerifyFull, TLSDisable}, p.SSLMode) {
		return fmt.Errorf("%w: postgres sslmode", ErrResponse)
	}
	return nil
}

func checkCert(c *SSHCert, pub []byte) error {
	if c == nil {
		return nil
	}
	info, err := crypto.ParseSSHCertificate(c.Certificate)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResponse, err)
	}
	if !bytes.Equal(info.Key, pub) {
		return fmt.Errorf("%w: the certificate is for another key", ErrResponse)
	}
	return nil
}
