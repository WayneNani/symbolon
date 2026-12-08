package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// IdP policy (spec/24 IP-9…IP-15): the issuers the operator configured, IdPService and the gate interceptor that
// gives refused requests an explicit error (the database enforces the gate itself in its role functions).

// MaxIdPIssuers bounds the issuers of SYMBOLON_IDP_ISSUERS (IP-13).
const MaxIdPIssuers = 8

// maxIdPConfig bounds the issuer file: eight key sets and their issuers.
const maxIdPConfig = MaxIdPIssuers * (oidc.MaxDocument + 1024)

// IdPIssuers are the issuers the operator accepts, each with its JWK set (IP-13). The server never fetches a key
// set itself (egress deny); the operator refreshes the file.
type IdPIssuers map[string]*oidc.KeySet

// ErrIdPConfig is a malformed issuer file.
var ErrIdPConfig = errors.New("SYMBOLON_IDP_ISSUERS: invalid issuer file")

// ParseIdPIssuers parses the issuer file of IP-13: {"issuers": [{"issuer": "https://…", "jwks": {…}} or
// {"issuer": …, "jwks_file": "/path"}]}, at most 8 issuers, each issuer once and valid (IP-4), each key set
// usable (core/oidc). readFile reads a jwks_file.
func ParseIdPIssuers(b []byte, readFile func(string) ([]byte, error)) (IdPIssuers, error) {
	if len(b) > maxIdPConfig {
		return nil, fmt.Errorf("%w: too large", ErrIdPConfig)
	}
	var doc struct {
		Issuers []struct {
			Issuer   string          `json:"issuer"`
			JWKS     json.RawMessage `json:"jwks"`
			JWKSFile string          `json:"jwks_file"`
		} `json:"issuers"`
	}
	if err := strictJSON(b, &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdPConfig, err)
	}
	if len(doc.Issuers) > MaxIdPIssuers {
		return nil, fmt.Errorf("%w: more than %d issuers", ErrIdPConfig, MaxIdPIssuers)
	}
	out := IdPIssuers{}
	for _, i := range doc.Issuers {
		if oidc.CheckIssuer(i.Issuer) != nil {
			return nil, fmt.Errorf("%w: issuer %q", ErrIdPConfig, i.Issuer)
		}
		if _, dup := out[i.Issuer]; dup {
			return nil, fmt.Errorf("%w: issuer %q listed twice", ErrIdPConfig, i.Issuer)
		}
		raw, err := keySetSource(i.JWKS, i.JWKSFile, readFile)
		if err != nil {
			return nil, fmt.Errorf("%w: issuer %q: %w", ErrIdPConfig, i.Issuer, err)
		}
		set, err := oidc.ParseKeySet(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: issuer %q: %w", ErrIdPConfig, i.Issuer, err)
		}
		out[i.Issuer] = set
	}
	return out, nil
}

// keySetSource returns the inline key set or the content of the key-set file; exactly one must be given.
func keySetSource(inline json.RawMessage, file string, readFile func(string) ([]byte, error)) ([]byte, error) {
	if len(inline) > 0 {
		if file != "" {
			return nil, errors.New("both jwks and jwks_file")
		}
		return inline, nil
	}
	if file == "" {
		return nil, errors.New("no jwks or jwks_file")
	}
	return readFile(file)
}

// strictJSON decodes a JSON document into v, rejecting unknown fields and trailing data.
func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// idpServer implements IdPService.
type idpServer struct{ *server }

var _ symbolonv1connect.IdPServiceHandler = idpServer{}

func (s idpServer) GetOrgIdP(ctx context.Context, req *connect.Request[symbolonv1.GetOrgIdPRequest]) (*connect.Response[symbolonv1.GetOrgIdPResponse], error) {
	id, err := identity(ctx)
	var v *store.OrgIdPView
	if err == nil {
		v, err = s.st.GetOrgIdP(ctx, id, id16(req.Msg.GetOrgId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.GetOrgIdPResponse{SubjectBound: v.SubjectBound}
	if v.IdP != nil {
		res.Idp = &symbolonv1.OrgIdP{Issuer: v.IdP.Issuer, ClientId: v.IdP.ClientID, MaxAge: uint32(v.IdP.MaxAge), //nolint:gosec // G115: 3600…604800 (database check)
			Group: v.IdP.Group}
		res.PolicySeq = uint64(v.IdP.PolicySeq) //nolint:gosec // G115: non-negative (database check)
	}
	if !v.ValidUntil.IsZero() {
		res.ValidUntil = ts(v.ValidUntil)
	}
	for _, vault := range v.Vaults {
		res.LinkedVaultIds = append(res.LinkedVaultIds, vault[:])
	}
	for _, m := range v.Members {
		res.Members = append(res.Members, &symbolonv1.IdPMemberLogin{AccountId: m.Account[:], ValidUntil: ts(m.ValidUntil)})
	}
	return connect.NewResponse(res), nil
}

func (s idpServer) SetOrgIdP(ctx context.Context, req *connect.Request[symbolonv1.SetOrgIdPRequest]) (*connect.Response[symbolonv1.SetOrgIdPResponse], error) {
	m := req.Msg.GetIdp()
	if err := s.checkMirror(m); err != nil {
		return nil, err
	}
	id, err := identity(ctx)
	if err == nil {
		err = s.st.SetOrgIdP(ctx, id, id16(req.Msg.GetOrgId()), store.OrgIdP{Issuer: m.GetIssuer(),
			ClientID: m.GetClientId(), MaxAge: int(m.GetMaxAge()), Group: m.GetGroup(),
			PolicySeq: int64(req.Msg.GetPolicySeq())}) //nolint:gosec // G115: at most 2^63-1 (validation)
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.SetOrgIdPResponse{}), nil
}

// checkMirror checks a mirror against IP-4 and the operator's issuers (FailedPrecondition for an issuer the
// operator did not configure).
func (s idpServer) checkMirror(m *symbolonv1.OrgIdP) error {
	err := errors.Join(oidc.CheckIssuer(m.GetIssuer()), oidc.CheckClientID(m.GetClientId()),
		oidc.CheckGroup(m.GetGroup()), oidc.CheckMaxAge(uint64(m.GetMaxAge())))
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("invalid IdP policy value"))
	}
	if _, ok := s.idp[m.GetIssuer()]; !ok {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("issuer not configured on this server"))
	}
	return nil
}

func (s idpServer) ClearOrgIdP(ctx context.Context, req *connect.Request[symbolonv1.ClearOrgIdPRequest]) (*connect.Response[symbolonv1.ClearOrgIdPResponse], error) {
	id, err := identity(ctx)
	if err == nil {
		err = s.st.ClearOrgIdP(ctx, id, id16(req.Msg.GetOrgId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ClearOrgIdPResponse{}), nil
}

func (s idpServer) LinkVaultOrg(ctx context.Context, req *connect.Request[symbolonv1.LinkVaultOrgRequest]) (*connect.Response[symbolonv1.LinkVaultOrgResponse], error) {
	id, err := identity(ctx)
	if err == nil {
		err = s.st.LinkVaultOrg(ctx, id, id16(req.Msg.GetVaultId()), id16(req.Msg.GetOrgId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.LinkVaultOrgResponse{}), nil
}

func (s idpServer) ResetIdPSubject(ctx context.Context, req *connect.Request[symbolonv1.ResetIdPSubjectRequest]) (*connect.Response[symbolonv1.ResetIdPSubjectResponse], error) {
	id, err := identity(ctx)
	if err == nil {
		err = s.st.ResetIdPSubject(ctx, id, id16(req.Msg.GetOrgId()), id16(req.Msg.GetAccountId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.ResetIdPSubjectResponse{}), nil
}

// errNoDeviceSession refuses a presentation from a session not created by a device authority (IP-9).
var errNoDeviceSession = connect.NewError(connect.CodePermissionDenied, errors.New("device sessions only"))

func (s idpServer) PresentIdPAssertion(ctx context.Context, req *connect.Request[symbolonv1.PresentIdPAssertionRequest]) (*connect.Response[symbolonv1.PresentIdPAssertionResponse], error) {
	sess, _ := auth.SessionFrom(ctx) // the privilege interceptor admitted only sessions with vault.read
	if sess.AuthorityID == (store.ID{}) {
		return nil, errNoDeviceSession
	}
	id, _ := identity(ctx)
	org := id16(req.Msg.GetOrgId())
	m, err := s.st.IdPMirror(ctx, id, org)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	keys, ok := s.idp[m.Issuer]
	if !ok {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("issuer not configured on this server"))
	}
	now := s.now()
	c, err := oidc.Verify(req.Msg.GetIdToken(), keys, oidc.Expect{Issuer: m.Issuer, ClientID: m.ClientID,
		Group: m.Group, Nonce: oidc.Nonce(sess.SessionKey), Now: uint64(now.Unix())}) //nolint:gosec // G115: after 1970
	if errors.Is(err, oidc.ErrUnknownKey) {
		slog.WarnContext(ctx, "IdP token signed with a key that is not configured; refresh the key set (IP-13)",
			"issuer", m.Issuer)
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("IdP key not configured on this server"))
	}
	if err != nil {
		slog.InfoContext(ctx, "IdP assertion refused", "reason", err.Error()) // fixed reasons, never token content
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("IdP assertion refused"))
	}
	from := min(c.IssuedAt, uint64(now.Unix())) //nolint:gosec // G115: after 1970
	// The record names the mirror the token was verified against: the database refuses it if the mirror changed in
	// between (an owner adding the group, IP-19), so a token is never recorded under values it was not checked for.
	until, err := s.st.PutIdPLogin(ctx, id, org, store.IdPLogin{Mirror: m, Subject: subjectOf(m.Issuer, c.Subject),
		ValidUntil: time.Unix(int64(from)+int64(m.MaxAge), 0)}) //nolint:gosec // G115: Unix seconds
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PresentIdPAssertionResponse{ValidUntil: ts(until)}), nil
}

func subjectOf(issuer, sub string) []byte {
	h := oidc.Subject(issuer, sub)
	return h[:]
}

// idpExempt are the procedures the gate does not apply to (IP-14): needed to log in, and the org log (the signed
// policy; the database does not gate org-log reads either).
var idpExempt = map[string]bool{
	symbolonv1connect.IdPServiceGetOrgIdPProcedure:           true,
	symbolonv1connect.IdPServicePresentIdPAssertionProcedure: true,
	symbolonv1connect.SharingServiceGetOrgLogProcedure:       true, // the signed policy names the issuer
}

// idpGate is the interceptor of IP-14: a request of an account session that names an org (org_id) or a vault
// (vault_id) is refused with PermissionDenied and the detail IdPLoginRequired when the gate of a mirrored org
// refuses the session. Machine sessions and the exempt procedures pass; the database enforces the gate anyway.
func (s *server) idpGate() connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if err := s.checkGate(ctx, req); err != nil {
				return nil, err
			}
			return next(ctx, req)
		}
	})
}

func (s *server) checkGate(ctx context.Context, req connect.AnyRequest) error {
	if idpExempt[req.Spec().Procedure] {
		return nil
	}
	sess, ok := auth.SessionFrom(ctx)
	if !ok {
		return nil
	}
	if sess.Machine != (store.ID{}) {
		return nil
	}
	msg, _ := req.Any().(proto.Message) // every Connect request of this API is a proto message
	org, vault := scope(msg)
	if org == (store.ID{}) {
		if vault == (store.ID{}) {
			return nil
		}
	}
	id, _ := identity(ctx)
	gated, refused, err := s.st.IdPGate(ctx, id, org, vault)
	if err != nil {
		return toConnect(ctx, err)
	}
	if !refused {
		return nil
	}
	return idpRequired(gated)
}

// idpRequired is the refusal of the gate with its detail (IP-14).
func idpRequired(org store.ID) error {
	ce := connect.NewError(connect.CodePermissionDenied, errors.New("IdP login required"))
	if d, err := connect.NewErrorDetail(&symbolonv1.IdPLoginRequired{OrgId: org[:]}); err == nil {
		ce.AddDetail(d)
	}
	return ce
}

// scope returns the org_id and vault_id fields of a request (zero when absent).
func scope(m proto.Message) (org, vault store.ID) {
	r := m.ProtoReflect()
	fields := r.Descriptor().Fields()
	return idField(r, fields.ByName("org_id")), idField(r, fields.ByName("vault_id"))
}

func idField(r protoreflect.Message, fd protoreflect.FieldDescriptor) store.ID {
	var id store.ID
	if fd == nil {
		return id
	}
	if fd.Kind() != protoreflect.BytesKind {
		return id
	}
	if fd.IsList() {
		return id
	}
	copy(id[:], r.Get(fd).Bytes())
	return id
}
