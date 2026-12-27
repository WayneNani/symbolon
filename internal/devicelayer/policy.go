package devicelayer

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// ErrPolicyValue: a value that the user gave for a key of an org policy is not one (13 PO-2).
var ErrPolicyValue = errors.New("invalid policy value")

// ParsePolicyValue encodes the value of a policy key as text (13 PO-2). The value of idp is "none", which removes the key (nil),
// or <issuer>,<client_id>[,<max_age>[,<group>]] with max_age in seconds or as a duration such as 12h, the default (24 IP-4).
func ParsePolicyValue(key, value string) ([]byte, error) {
	var v any
	var err error
	switch key {
	case logs.PolicyShareLinks, logs.PolicyDeviceStorage, logs.PolicyIcons:
		v = value
	case logs.PolicyShareLinkMaxDays, logs.PolicyShareLinkMaxViews, logs.PolicyMinClient:
		if v, err = strconv.ParseUint(value, 10, 64); err != nil {
			return nil, fmt.Errorf("%w: %s takes a number", ErrPolicyValue, key)
		}
	case logs.PolicySSHConfirm, logs.PolicyBreachCheck, logs.PolicyExport, logs.PolicyAdminAccess:
		if v, err = strconv.ParseBool(value); err != nil {
			return nil, fmt.Errorf("%w: %s takes true or false", ErrPolicyValue, key)
		}
	case logs.PolicyIdP:
		if value == "none" {
			return nil, nil
		}
		if v, err = parseIdPPolicy(value); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: unknown policy key %q", ErrPolicyValue, key)
	}
	return cbor.Marshal(v)
}

func parseIdPPolicy(value string) (logs.IdPPolicy, error) {
	parts := strings.SplitN(value, ",", 4)
	if len(parts) < 2 {
		return logs.IdPPolicy{}, fmt.Errorf("%w: idp takes none or <issuer>,<client_id>[,<max_age>[,<group>]]", ErrPolicyValue)
	}
	v := logs.IdPPolicy{Issuer: parts[0], ClientID: parts[1], MaxAge: 12 * 3600}
	if len(parts) > 2 {
		age, err := parseAge(parts[2])
		if err != nil {
			return logs.IdPPolicy{}, err
		}
		v.MaxAge = age
	}
	if len(parts) > 3 {
		v.Group = parts[3]
	}
	if v.Check() != nil {
		return logs.IdPPolicy{}, fmt.Errorf("%w: idp (24 IP-4: https issuer, client id, max_age 1h…168h, group)",
			ErrPolicyValue)
	}
	return v, nil
}

// parseAge parses a max_age in seconds or as a duration.
func parseAge(s string) (uint64, error) {
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return n, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%w: max_age is a number of seconds or a duration such as 12h", ErrPolicyValue)
	}
	return uint64(d / time.Second), nil
}

// PolicyWith returns the policy p with other values (13 PO-2): a key with a nil value is left out. A policy this client does
// not know in full is not rewritten by it (PO-4).
func PolicyWith(p *logs.Policy, values map[string]string) (*logs.Policy, error) {
	if err := p.Supported(); err != nil {
		return nil, err
	}
	body := p.Body()
	for k, v := range values {
		b, err := ParsePolicyValue(k, v)
		if err != nil {
			return nil, err
		}
		if b == nil {
			delete(body.Policy, k)
			continue
		}
		body.Policy[k] = b
	}
	raw, err := cbor.Marshal(body)
	if err != nil {
		return nil, err
	}
	out, err := logs.DecodePolicy(raw)
	if err != nil {
		return nil, fmt.Errorf("%w (13 PO-2): %w", ErrPolicyValue, err)
	}
	if err := out.Supported(); err != nil { // nobody with this version could use the org any more, or take it back (PO-4)
		return nil, fmt.Errorf("%w: %w", ErrPolicyValue, err)
	}
	return out, nil
}

// FollowIdPPolicy keeps the server's mirror in step after a policy change that this device appended (24 IP-15): with idp it is
// set, after link linked the org vaults this device administers; without idp it is dropped.
func FollowIdPPolicy(ctx context.Context, conn sync.IdPTransport, o *logs.OrgLog, link func()) error {
	if v := o.Policy().IdP; v != nil {
		link()
		return SetIdPMirror(ctx, conn, o, *v)
	}
	if err := conn.ClearOrgIdP(ctx, o.ID().ID); !errors.Is(err, sync.ErrNotFound) {
		return err
	}
	return nil
}
