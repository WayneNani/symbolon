package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// NewAccount is everything CreateAccount stores in one transaction (spec/05 §1 steps 1-2).
type NewAccount struct {
	InviteHash  []byte
	Account     ID
	Handle      string
	AuthorityID ID
	Kid         []byte
	Bundle      []byte
	Genesis     LogAppend
	Session     NewSession
}

// NewSession describes a session to create; the account comes from the context of the call.
type NewSession struct {
	TokenHash    []byte
	Method       string // "account", "authority" or "webauthn"
	AuthorityID  ID     // zero: none
	CredentialID []byte // nil: none
	SessionKey   []byte // Ed25519 session public key (32 bytes)
	Privileges   []string
	TTL          time.Duration
}

// Session is a valid session found by its token hash. Machine is set for machine sessions (Account is then the
// machine's owner account).
type Session struct {
	Account     ID
	AuthorityID ID
	Machine     ID
	SessionKey  []byte
	Privileges  []string
	ExpiresAt   time.Time
}

// CreateAccount consumes the invite, creates the account, its first device authority, the account-log genesis
// entry and the first session. It returns the session's expiry.
func (s *Store) CreateAccount(ctx context.Context, a NewAccount) (expires time.Time, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "select app.create_account($1, $2, $3)", a.InviteHash, uid(a.Account), a.Handle); err != nil {
			return err
		}
		who := settingsOf(&Identity{Account: a.Account, Privileges: AllPrivileges})
		if _, err := tx.Exec(ctx, setIdentity, who.args()...); err != nil {
			return err
		}
		if err := insertAuthority(ctx, tx, a.Account, a.AuthorityID, "device", a.Kid, a.Bundle); err != nil {
			return err
		}
		if err := appendLog(ctx, tx, "account", a.Account, a.Genesis); err != nil {
			return err
		}
		expires, err = createSession(ctx, tx, a.Account, a.Session)
		return err
	})
	return expires, err
}

// ResolveAccount returns the id of an active account by handle.
func (s *Store) ResolveAccount(ctx context.Context, handle string) (ID, error) {
	// An unknown handle yields null, filtered to no row: pgx.ErrNoRows, mapped to ErrNotFound.
	var id pgtype.UUID
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select a from app.resolve_account($1) a where a is not null", handle).Scan(&id)
	})
	return id.Bytes, err
}

// AccountHandle returns the caller's handle (the WebAuthn user name).
func (s *Store) AccountHandle(ctx context.Context, id Identity) (handle string, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select handle from app.accounts where id = app.current_account_id()").Scan(&handle)
	})
	return handle, err
}

// Challenge is a stored sign-in challenge.
type Challenge struct {
	ID          ID
	Kind        string // "authority", "webauthn-login" or "webauthn-register"
	Account     ID
	AuthorityID ID     // zero: none
	SessionKey  []byte // nil: none
	Challenge   []byte
	Data        []byte // go-webauthn session data
}

// CreateChallenge stores a single-use challenge for at most ttl (capped at 5 minutes by the database).
func (s *Store) CreateChallenge(ctx context.Context, c Challenge, ttl time.Duration) (expires time.Time, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.create_challenge($1, $2, $3, $4, $5, $6, $7, $8)",
			uid(c.ID), c.Kind, uid(c.Account), optUID(c.AuthorityID), c.SessionKey, c.Challenge, c.Data, ttl).Scan(&expires)
	})
	return expires, err
}

// TakeChallenge removes and returns an unexpired challenge of the given kind.
func (s *Store) TakeChallenge(ctx context.Context, id ID, kind string) (Challenge, error) {
	c := Challenge{ID: id, Kind: kind}
	var account, authority pgtype.UUID
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select * from app.take_challenge($1, $2)", uid(id), kind).
			Scan(&account, &authority, &c.SessionKey, &c.Challenge, &c.Data)
	})
	c.Account, c.AuthorityID = account.Bytes, authority.Bytes
	return c, err
}

// SigninAuthority returns kind and bundle of an active authority of an active account.
func (s *Store) SigninAuthority(ctx context.Context, account, authority ID) (kind string, bundle []byte, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select * from app.signin_authority($1, $2)", uid(account), uid(authority)).Scan(&kind, &bundle)
	})
	return kind, bundle, err
}

// Credential is a stored WebAuthn credential.
type Credential struct {
	CredentialID []byte
	AuthorityID  ID     // zero: login-only credential
	JSON         []byte // go-webauthn Credential
}

// LoginCredentials returns the active WebAuthn credentials of an active account (pre-authentication).
func (s *Store) LoginCredentials(ctx context.Context, account ID) ([]Credential, error) {
	var out []Credential
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.login_credentials($1)", uid(account))
		var err error
		out, err = pgx.CollectRows(rows, scanCredential)
		return err
	})
	return out, err
}

// AccountCredentials returns the caller's active credentials (registration excludes them).
func (s *Store) AccountCredentials(ctx context.Context, id Identity) ([]Credential, error) {
	var out []Credential
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select credential_id, authority_id, credential from app.webauthn_credentials
		                             where removed_at is null order by created_at, credential_id`)
		var err error
		out, err = pgx.CollectRows(rows, scanCredential)
		return err
	})
	return out, err
}

func scanCredential(row pgx.CollectableRow) (Credential, error) {
	var c Credential
	var authority pgtype.UUID
	err := row.Scan(&c.CredentialID, &authority, &c.JSON)
	c.AuthorityID = authority.Bytes
	return c, err
}

// AddCredential stores a newly registered WebAuthn credential of the caller.
func (s *Store) AddCredential(ctx context.Context, id Identity, c Credential) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into app.webauthn_credentials (credential_id, account_id, authority_id, credential)
		                        values ($1, $2, $3, $4)`, c.CredentialID, uid(id.Account), optUID(c.AuthorityID), c.JSON)
		return err
	})
}

// LoginSession records a successful assertion (counters, flags) and creates a session in one transaction.
func (s *Store) LoginSession(ctx context.Context, account ID, c Credential, n NewSession) (expires time.Time, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "select app.record_credential_use($1, $2, $3)", uid(account), c.CredentialID, c.JSON); err != nil {
			return err
		}
		expires, err = createSession(ctx, tx, account, n)
		return err
	})
	return expires, err
}

// CreateSession creates a session after a verified authority sign-in.
func (s *Store) CreateSession(ctx context.Context, account ID, n NewSession) (expires time.Time, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		expires, err = createSession(ctx, tx, account, n)
		return err
	})
	return expires, err
}

func createSession(ctx context.Context, tx pgx.Tx, account ID, n NewSession) (expires time.Time, err error) {
	err = tx.QueryRow(ctx, "select app.create_session($1, $2, $3, $4, $5, $6, $7, $8)",
		n.TokenHash, uid(account), n.Method, optUID(n.AuthorityID), n.CredentialID, n.SessionKey, n.Privileges, n.TTL).Scan(&expires)
	return expires, err
}

// SessionByToken returns the valid session behind a token hash.
func (s *Store) SessionByToken(ctx context.Context, tokenHash []byte) (Session, error) {
	var out Session
	var account, authority, machine pgtype.UUID
	err := mapErr(s.pool.QueryRow(ctx, "select * from app.session_by_token($1)", tokenHash).
		Scan(&account, &authority, &machine, &out.SessionKey, &out.Privileges, &out.ExpiresAt))
	out.Account, out.AuthorityID, out.Machine = account.Bytes, authority.Bytes, machine.Bytes
	return out, err
}

// UseNonce records the nonce of an accepted request proof until (capped at 2 minutes by the database) and reports
// whether it was new. The cache is shared by all server instances and survives server restarts.
func (s *Store) UseNonce(ctx context.Context, nonce []byte, until time.Time) (fresh bool, err error) {
	err = mapErr(s.pool.QueryRow(ctx, "select app.use_nonce($1, $2)", nonce, until).Scan(&fresh))
	return fresh, err
}

// ChallengeKey is a MAC key of the stateless sign-in challenges (spec/05 SV-2a).
type ChallengeKey struct {
	ID      int64
	Key     []byte
	Created time.Time
}

// ChallengeKeys returns the current challenge keys, newest first. candidate (32 random bytes) becomes the new key
// when no key is younger than a day; keys older than a day and 10 minutes are removed.
func (s *Store) ChallengeKeys(ctx context.Context, candidate []byte) ([]ChallengeKey, error) {
	var keys []ChallengeKey
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "select id, key, created_at from app.challenge_keys($1)", candidate)
		if err != nil {
			return err
		}
		keys, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ChallengeKey, error) {
			var k ChallengeKey
			return k, r.Scan(&k.ID, &k.Key, &k.Created)
		})
		return err
	})
	return keys, err
}

// UseChallenge records the tag of an accepted stateless challenge until it expires and reports whether it was new
// (a challenge signs in once).
func (s *Store) UseChallenge(ctx context.Context, tag []byte, until time.Time) (fresh bool, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.use_challenge($1, $2)", tag, until).Scan(&fresh)
	})
	return fresh, err
}

// RevokeSession ends the session with the given token hash (sign-out).
func (s *Store) RevokeSession(ctx context.Context, id Identity, tokenHash []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		return affected(tx.Exec(ctx, "update app.sessions set revoked_at = now() where token_hash = $1 and revoked_at is null", tokenHash))
	})
}

// RegisterAuthority records an authority of the caller's account. One that is recorded already is a repeated request and
// succeeds.
func (s *Store) RegisterAuthority(ctx context.Context, id Identity, authority ID, kind string, kid, bundle []byte) error {
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		return insertAuthority(ctx, tx, id.Account, authority, kind, kid, bundle)
	})
	return s.repeated(ctx, id, err, "select 1 from app.authorities where id = $1 and kind = $2 and bundle = $3",
		uid(authority), kind, bundle)
}

func insertAuthority(ctx context.Context, tx pgx.Tx, account, authority ID, kind string, kid, bundle []byte) error {
	_, err := tx.Exec(ctx, "insert into app.authorities (account_id, id, kind, kid, bundle) values ($1, $2, $3, $4, $5)",
		uid(account), uid(authority), kind, kid, bundle)
	return err
}

// RevokeAuthority marks an authority of the caller's account removed, removes the passkey credentials linked to
// it and ends the sessions it created. A credential whose authority was never registered (an enrolment that stopped
// halfway, spec/05 SK-4 step 5) goes the same way; ErrNotFound when there is neither.
func (s *Store) RevokeAuthority(ctx context.Context, id Identity, authority ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		a, err := tx.Exec(ctx, "update app.authorities set removed_at = now() where id = $1 and removed_at is null", uid(authority))
		if err != nil {
			return err
		}
		c, err := tx.Exec(ctx, "update app.webauthn_credentials set removed_at = now() where authority_id = $1 and removed_at is null",
			uid(authority))
		if err != nil {
			return err
		}
		if a.RowsAffected()+c.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, "update app.sessions set revoked_at = now() where authority_id = $1 and revoked_at is null", uid(authority))
		return err
	})
}

// RegisteredAuthority is an authority registered for an account.
type RegisteredAuthority struct {
	ID         ID
	Kind       string
	Kid        []byte
	Registered time.Time
}

// RegisteredCredential is a WebAuthn credential registered for an account.
type RegisteredCredential struct {
	ID         []byte
	Authority  ID // zero: login-only
	Registered time.Time
}

// ListAuthorities returns at most limit authorities and at most limit WebAuthn credentials of the caller's account
// that are not revoked, each list ordered by id and after the given id (the zero ID, nil: from the start), and whether
// either list goes on.
func (s *Store) ListAuthorities(ctx context.Context, id Identity, afterAuthority ID, afterCredential []byte,
	limit int) (as []RegisteredAuthority, cs []RegisteredCredential, more bool, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select id, kind, kid, created_at from app.authorities
		                           where removed_at is null and ($1::uuid is null or id > $1) order by id limit $2`,
			optUID(afterAuthority), limit+1)
		as, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RegisteredAuthority, error) {
			var a RegisteredAuthority
			var aid pgtype.UUID
			err := r.Scan(&aid, &a.Kind, &a.Kid, &a.Registered)
			a.ID = aid.Bytes
			return a, err
		})
		if err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `select credential_id, authority_id, created_at from app.webauthn_credentials
		                          where removed_at is null and ($1::bytea is null or credential_id > $1)
		                          order by credential_id limit $2`, afterCredential, limit+1)
		cs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RegisteredCredential, error) {
			var c RegisteredCredential
			var aid pgtype.UUID
			err := r.Scan(&c.ID, &aid, &c.Registered)
			c.Authority = aid.Bytes
			return c, err
		})
		return err
	})
	if err != nil {
		return nil, nil, false, err
	}
	more = max(len(as), len(cs)) > limit
	return as[:min(len(as), limit)], cs[:min(len(cs), limit)], more, nil
}

// RevokeCredential marks a login-only credential of the caller's account removed and ends the sessions it signed in
// (spec/05 RV-6). The credential of a passkey authority goes only with its authority (RevokeAuthority): for it, as for
// an unknown, removed or foreign credential, the answer is ErrNotFound.
func (s *Store) RevokeCredential(ctx context.Context, id Identity, credential []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		if err := affected(tx.Exec(ctx, `update app.webauthn_credentials set removed_at = now()
		                                  where credential_id = $1 and authority_id is null and removed_at is null`,
			credential)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "update app.sessions set revoked_at = now() where credential_id = $1 and revoked_at is null", credential)
		return err
	})
}
