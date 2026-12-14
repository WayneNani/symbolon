package agent

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// TOTP codes (23 AG-23…AG-26). A secret with totp releases a one-time code of its item's TOTP configuration: the
// device computes the code with its own clock when the human approves and releases the code, never the TOTP key. The
// decision says so (totp), so the agent side can check that the value is a code; a code is released in plain mode
// only (it is far too short for symbolon-proxy, PX-12).

const (
	// ErrTOTPMode reports a request in mode proxy for a TOTP secret, or an approval with a code for one (AG-23,
	// AG-25): a code is released to the agent process only (symbolon agent request).
	ErrTOTPMode Error = "agent: a TOTP code is released only in plain mode (symbolon agent request)"

	// TOTPMinRest is the shortest time in seconds a released code still has in its period: with less left, the
	// device releases the code of the next period (AG-24), which would otherwise end before the agent can use it.
	TOTPMinRest = 10
	// totpPeriod is the period of a TOTP configuration without one (RFC 6238).
	totpPeriod = 30
)

// TOTPOf returns the TOTP configuration of a secret's item (AG-23): the item must be live and supported and have a
// TOTP configuration whose code can be computed. Anything else (also a nil plaintext, outside the schema) is
// ErrSecretItem.
func TOTPOf(p *items.Plain) (*items.TOTP, error) {
	if !live(p) {
		return nil, ErrSecretItem
	}
	t := p.TOTP
	if t == nil {
		return nil, ErrSecretItem
	}
	if _, _, err := TOTPCode(t, 0); err != nil {
		return nil, err // the code depends on the time only through the counter: one that computes now always does
	}
	return t, nil
}

// TOTPCode returns the code a device releases at its clock now and the seconds from now until the code's period
// ends (AG-24): the code of the current period, or of the next one when fewer than TOTPMinRest seconds of the
// current period are left. A configuration whose code cannot be computed (an empty key) is ErrSecretItem.
func TOTPCode(t *items.TOTP, now uint64) (string, uint64, error) {
	period := t.Period
	if period == 0 {
		period = totpPeriod
	}
	rest := period - now%period
	at := now
	if rest < TOTPMinRest {
		at += rest
		rest += period
	}
	code, err := crypto.TOTP(crypto.Secret(t.Secret), t.Algorithm, t.Digits, period, at)
	if err != nil {
		return "", 0, ErrSecretItem
	}
	return code, rest, nil
}

// ValidCode reports whether v is a TOTP code: crypto.TOTPMinDigits…crypto.TOTPMaxDigits ASCII digits (AG-25).
func ValidCode(v []byte) bool {
	if len(v) < crypto.TOTPMinDigits {
		return false
	}
	if len(v) > crypto.TOTPMaxDigits {
		return false
	}
	for _, c := range v {
		if c < '0' {
			return false
		}
		if c > '9' {
			return false
		}
	}
	return true
}

// DecideTOTP builds the approval of a request for a TOTP secret (AG-24): the code of t at the device's clock now
// (TOTPCode) as the value, totp set, and the window min(Granted(r, s), the seconds until the code's period ends),
// signcrypted from the account identity of the current epoch to the agent bundle. The TOTP key is not part of the
// decision. A secret without totp is ErrNotBroker, a request in mode proxy ErrTOTPMode (Check refuses both
// earlier), a configuration without a code ErrSecretItem. A denial is Decide's.
func DecideTOTP(identity *crypto.AuthorityKeys, agentBundle *crypto.Bundle, r *Request, s items.AgentSecret,
	t *items.TOTP, approver logs.ID, now uint64) ([]byte, error) {
	if !s.TOTP {
		return nil, ErrNotBroker
	}
	if r.Mode != ModePlain {
		return nil, ErrTOTPMode
	}
	code, rest, err := TOTPCode(t, now)
	if err != nil {
		return nil, err
	}
	d := Decision{V: Version, Decision: Approve, Value: []byte(code), Window: min(Granted(r, s), rest), TOTP: true,
		Approver: approver, At: now}
	return must(crypto.SCSeal(identity, agentBundle, decisionCtxBytes(r), pad(must(cbor.Marshal(d)), DecisionPayload))), nil
}

// code checks the release of an approval with totp (AG-25): it answers a request in mode plain (else ErrTOTPMode)
// without an SSH key (else ErrSSHKey), carries neither grant nor allow rules, and its value is a code (ValidCode).
func (d *Decision) code(r *Request) error {
	if r.Mode != ModePlain {
		return ErrTOTPMode
	}
	if r.SSHKey != nil {
		return ErrSSHKey
	}
	if len(d.Grant) != 0 {
		return ErrMalformed
	}
	if len(d.Allow) != 0 {
		return ErrMalformed
	}
	if !ValidCode(d.Value) {
		return ErrMalformed
	}
	return nil
}
