package broker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// RolePrefix starts the name of every dynamic Postgres user (BR-24); it is reserved for the broker.
const RolePrefix = "symbolon_broker_"

// Parameters of BR-24 and BR-26.
const (
	scramIterations = crypto.MinSCRAMIterations
	scramSalt       = 16
	passwordBytes   = 32
	nameBytes       = 8
	// ReapInterval is the period of the reaper per target.
	ReapInterval = 30 * time.Second
)

// PGConn is how the broker reaches a target: the target, the admin credential and the CA bundle.
type PGConn struct {
	Target   *PGTarget
	User     string
	Password string
	CAPEM    []byte
}

// NewPGUser is a dynamic user to create (BR-24). Verifier is the SCRAM-SHA-256 verifier of the password.
type NewPGUser struct {
	Name      string
	Verifier  string
	Expires   time.Time
	ConnLimit int
	Roles     []string
	Comment   string
}

// DynamicDB manages dynamic users on a target (package pgroles). Implementations build every statement from
// validated identifiers and the broker's own values (BR-24).
type DynamicDB interface {
	// CheckTemplates checks the template roles and the owner of BR-27.
	CheckTemplates(ctx context.Context, c PGConn, roles []string) error
	// Live counts the dynamic users of the target that have not expired.
	Live(ctx context.Context, c PGConn) (int, error)
	// Create creates a dynamic user in one transaction.
	Create(ctx context.Context, c PGConn, u NewPGUser) error
	// Reap drops the expired dynamic users (BR-26) and returns their names.
	Reap(ctx context.Context, c PGConn) ([]string, error)
}

// newPGUser makes the name, the password and its verifier of a dynamic user (BR-24).
func newPGUser(spec *PGSpec, id string, now time.Time) (NewPGUser, string) {
	name := make([]byte, nameBytes)
	pw := make([]byte, passwordBytes)
	salt := make([]byte, scramSalt)
	_, _ = rand.Read(name) // crypto/rand never fails (Go >= 1.24)
	_, _ = rand.Read(pw)
	_, _ = rand.Read(salt)
	password := base64.RawURLEncoding.EncodeToString(pw)
	verifier, _ := crypto.SCRAMSHA256(password, salt, scramIterations) // fixed, valid parameters
	return NewPGUser{Name: RolePrefix + hex.EncodeToString(name), Verifier: verifier,
		Expires: now.Add(spec.TTL).UTC().Truncate(time.Second), ConnLimit: spec.ConnectionLimit, Roles: spec.Roles,
		Comment: "symbolon-broker " + id}, password
}
