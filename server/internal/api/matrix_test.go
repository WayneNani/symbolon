package api_test

import (
	"bufio"
	"context"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

const matrixFile = "../../README.md"

// A call is one row of the matrix. method names the RPC it exercises; every RPC needs a row.
type call struct {
	method string
	do     func(ctx context.Context, p *client) error
}

// TestAccessMatrix runs the access matrix in server/README.md against the real stack.
//
// Personas: anonymous (no session); owner (full session of account A, owner and admin of vault V and owner of org
// O); readonly (a session of A that holds only account.read and vault.read); reader and writer (other accounts with
// role read and write in V, members of O); stranger (an account without any relation to A, V or O).
func TestAccessMatrix(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner := e.signUp("owner")
	reader, writer, stranger := e.signUp("reader"), e.signUp("writer"), e.signUp("stranger")
	personas := map[string]*client{
		"anonymous": e.anonymous(), "owner": owner, "readonly": owner.withPrivileges(store.AccountRead, store.VaultRead),
		"reader": reader, "writer": writer, "stranger": stranger,
	}
	vault := randID()
	must(owner.vault.CreateVault(ctx, &symbolonv1.CreateVaultRequest{VaultId: vault[:]}))
	g, _ := appendEntry(0, nil)
	must(owner.vault.AppendVaultLogEntry(ctx, &symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: g}))
	must(owner.vault.PutHead(ctx, &symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), HeadHash: randBytes(32), Head: []byte("h0")}))
	item := randID()
	must(owner.vault.PutItemBlobs(ctx, &symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: item[:], Blob: []byte("b")}}}))
	for c, role := range map[*client]string{reader: "read", writer: "write"} {
		if _, err := e.db.Admin.Exec(ctx, "insert into app.vault_members (vault_id, account_id, role) values ($1, $2, $3)",
			vault, c.account, role); err != nil {
			t.Fatal(err)
		}
	}
	key := newAuthenticator(t)
	b := must(owner.auth.BeginWebAuthnRegistration(ctx, &symbolonv1.BeginWebAuthnRegistrationRequest{}))
	must(owner.auth.FinishWebAuthnRegistration(ctx, &symbolonv1.FinishWebAuthnRegistrationRequest{
		ChallengeId: b.GetChallengeId(), AttestationJson: key.attest(b.GetOptionsJson(), nil)}))

	// The machine persona: registered by the owner, granted V with an envelope, signed in as a machine.
	mid, mkeys := owner.registerMachine()
	must(owner.machine.GrantMachine(ctx, &symbolonv1.GrantMachineRequest{VaultId: vault[:], MachineId: mid[:]}))
	must(owner.machine.PutMachineEnvelope(ctx, &symbolonv1.PutMachineEnvelopeRequest{VaultId: vault[:],
		MachineId: mid[:], EnvelopeId: randBytes(16), Payload: []byte("env")}))
	personas["machine"] = must(owner.machineSignIn(mid, mkeys))

	anon := personas["anonymous"]
	next := func(table, key string, id store.ID) (uint64, []byte) {
		var seq int64
		var hash []byte
		err := e.db.Admin.QueryRow(ctx, "select seq, "+key+" from app."+table+" where "+
			map[string]string{"log_entries": "log_id", "vault_heads": "vault_id"}[table]+" = $1 order by seq desc limit 1", id).Scan(&seq, &hash)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(seq + 1), hash
	}
	newPairing := func() (pid, poll []byte) {
		if _, err := e.db.Admin.Exec(ctx, "delete from app.pairing_sessions where kind = 'pairing'"); err != nil {
			t.Fatal(err)
		}
		pid = randBytes(16)
		must(owner.pairing.OpenPairingWindow(ctx, &symbolonv1.OpenPairingWindowRequest{}))
		res := must(anon.pairing.CreatePairing(ctx, &symbolonv1.CreatePairingRequest{PairingId: pid, AccountId: owner.account[:], Request: []byte("U")}))
		return pid, res.GetPollToken()
	}
	newConfirmation := func() (cid, poll []byte) {
		cid = randBytes(16)
		res := must(owner.pairing.CreateConfirmation(ctx, &symbolonv1.CreateConfirmationRequest{ConfirmationId: cid, Request: []byte("Q")}))
		return cid, res.GetPollToken()
	}

	calls := map[string]call{
		"CreateAccount with an invite": {"symbolon.v1.AuthService.CreateAccount", func(ctx context.Context, p *client) error {
			keys, session := crypto.GenerateAuthorityKeys(), crypto.GenerateSessionKey().Public().Bytes()
			account, authority, inv := randID(), randID(), e.invite()
			sig := must(keys.Sign(auth.LabelSignIn, auth.SignInMessage(origin, account[:], authority[:], auth.InviteHash(inv), session)))
			_, err := p.auth.CreateAccount(ctx, &symbolonv1.CreateAccountRequest{InviteToken: inv, AccountId: account[:],
				Handle: "new-" + strings.ToLower(uuidString(account)[:8]), AuthorityId: authority[:], Bundle: keys.Bundle().Bytes(),
				Signature: sig.Bytes(), SessionKey: session, Genesis: &symbolonv1.LogAppend{EntryHash: randBytes(32), Entry: []byte("g")}})
			return err
		}},
		"GetRelyingParty": {"symbolon.v1.AuthService.GetRelyingParty", func(ctx context.Context, p *client) error {
			_, err := p.auth.GetRelyingParty(ctx, &symbolonv1.GetRelyingPartyRequest{})
			return err
		}},
		"Write of several changes (each as its own RPC)": {"symbolon.v1.SyncService.Write", func(ctx context.Context, p *client) error {
			b := must(proto.Marshal(&symbolonv1.PutEnvelopeRequest{EnvelopeId: randBytes(16), Recipient: []byte("r"), Payload: []byte("p")}))
			_, err := p.sync.Write(ctx, &symbolonv1.WriteRequest{Commands: []*symbolonv1.Command{{Method: symbolonv1connect.AccountServicePutEnvelopeProcedure, Request: b}}})
			return err
		}},
		"Read of several answers (each as its own RPC)": {"symbolon.v1.SyncService.Read", func(ctx context.Context, p *client) error {
			_, err := p.sync.Read(ctx, &symbolonv1.ReadRequest{Queries: []*symbolonv1.Query{{Method: symbolonv1connect.SharingServiceListVaultsProcedure}}})
			return err
		}},
		"ResolveAccount of the owner": {"symbolon.v1.AuthService.ResolveAccount", func(ctx context.Context, p *client) error {
			_, err := p.auth.ResolveAccount(ctx, &symbolonv1.ResolveAccountRequest{Handle: "owner"})
			return err
		}},
		"BeginAuthoritySignIn": {"symbolon.v1.AuthService.BeginAuthoritySignIn", func(ctx context.Context, p *client) error {
			_, err := p.auth.BeginAuthoritySignIn(ctx, &symbolonv1.BeginAuthoritySignInRequest{AccountId: owner.account[:], AuthorityId: owner.authority[:]})
			return err
		}},
		"FinishAuthoritySignIn as the owner's device": {"symbolon.v1.AuthService.FinishAuthoritySignIn", func(ctx context.Context, p *client) error {
			begin, err := p.auth.BeginAuthoritySignIn(ctx, &symbolonv1.BeginAuthoritySignInRequest{AccountId: owner.account[:], AuthorityId: owner.authority[:]})
			if err != nil {
				return err
			}
			session := crypto.GenerateSessionKey().Public().Bytes()
			sig := must(owner.keys.Sign(auth.LabelSignIn, auth.SignInMessage(origin, owner.account[:], owner.authority[:], begin.GetChallenge(), session)))
			_, err = p.auth.FinishAuthoritySignIn(ctx, &symbolonv1.FinishAuthoritySignInRequest{ChallengeId: begin.GetChallengeId(),
				AuthoritySignature: sig.Bytes(), SessionKey: session})
			return err
		}},
		"BeginWebAuthnLogin to the owner's account": {"symbolon.v1.AuthService.BeginWebAuthnLogin", func(ctx context.Context, p *client) error {
			_, err := p.auth.BeginWebAuthnLogin(ctx, &symbolonv1.BeginWebAuthnLoginRequest{AccountId: owner.account[:], SessionKey: owner.session.Public().Bytes()})
			return err
		}},
		"FinishWebAuthnLogin to the owner's account": {"symbolon.v1.AuthService.FinishWebAuthnLogin", func(ctx context.Context, p *client) error {
			b, err := p.auth.BeginWebAuthnLogin(ctx, &symbolonv1.BeginWebAuthnLoginRequest{AccountId: owner.account[:],
				SessionKey: crypto.GenerateSessionKey().Public().Bytes()})
			if err != nil {
				return err
			}
			_, err = p.auth.FinishWebAuthnLogin(ctx, &symbolonv1.FinishWebAuthnLoginRequest{ChallengeId: b.GetChallengeId(),
				AssertionJson: key.assert(b.GetOptionsJson(), owner.account[:], nil)})
			return err
		}},
		"BeginWebAuthnRegistration for the own account": {"symbolon.v1.AuthService.BeginWebAuthnRegistration", func(ctx context.Context, p *client) error {
			_, err := p.auth.BeginWebAuthnRegistration(ctx, &symbolonv1.BeginWebAuthnRegistrationRequest{})
			return err
		}},
		"FinishWebAuthnRegistration for the own account": {"symbolon.v1.AuthService.FinishWebAuthnRegistration", func(ctx context.Context, p *client) error {
			challenge, options := randBytes(16), []byte(`{"publicKey":{"challenge":""}}`)
			if b, err := p.auth.BeginWebAuthnRegistration(ctx, &symbolonv1.BeginWebAuthnRegistrationRequest{}); err == nil {
				challenge, options = b.GetChallengeId(), b.GetOptionsJson()
			}
			_, err := p.auth.FinishWebAuthnRegistration(ctx, &symbolonv1.FinishWebAuthnRegistrationRequest{
				ChallengeId: challenge, AttestationJson: newAuthenticator(t).attest(options, nil)})
			return err
		}},
		"RegisterAuthority for the own account": {"symbolon.v1.AuthService.RegisterAuthority", func(ctx context.Context, p *client) error {
			_, err := p.auth.RegisterAuthority(ctx, &symbolonv1.RegisterAuthorityRequest{AuthorityId: randBytes(16),
				Kind: symbolonv1.AuthorityKind_AUTHORITY_KIND_DEVICE, Bundle: crypto.GenerateAuthorityKeys().Bundle().Bytes()})
			return err
		}},
		"RevokeAuthority of an own authority": {"symbolon.v1.AuthService.RevokeAuthority", func(ctx context.Context, p *client) error {
			id := randID()
			if p.account != (store.ID{}) {
				if _, err := e.db.Admin.Exec(ctx, "insert into app.authorities (account_id, id, kind, kid, bundle) values ($1, $2, 'device', $3, 'b')",
					p.account, id, randBytes(32)); err != nil {
					t.Fatal(err)
				}
			}
			_, err := p.auth.RevokeAuthority(ctx, &symbolonv1.RevokeAuthorityRequest{AuthorityId: id[:]})
			return err
		}},
		"RevokeCredential of an own login-only credential": {"symbolon.v1.AuthService.RevokeCredential", func(ctx context.Context, p *client) error {
			id := randBytes(16)
			if p.account != (store.ID{}) {
				if _, err := e.db.Admin.Exec(ctx, "insert into app.webauthn_credentials (credential_id, account_id, credential) values ($1, $2, '{}')",
					id, p.account); err != nil {
					t.Fatal(err)
				}
			}
			_, err := p.auth.RevokeCredential(ctx, &symbolonv1.RevokeCredentialRequest{CredentialId: id})
			return err
		}},
		"ListAuthorities of the own account": {"symbolon.v1.AuthService.ListAuthorities", func(ctx context.Context, p *client) error {
			_, err := p.auth.ListAuthorities(ctx, &symbolonv1.ListAuthoritiesRequest{})
			return err
		}},
		"SignOut": {"symbolon.v1.AuthService.SignOut", func(ctx context.Context, p *client) error {
			if p == personas["machine"] {
				p = must(owner.machineSignIn(mid, mkeys)) // a fresh machine session
			} else if p.token != "" {
				s, _ := e.st.SessionByToken(ctx, auth.TokenHash(must(auth.ParseToken(p.token))))
				p = p.withPrivileges(s.Privileges...) // a fresh session, so the persona keeps its own
			}
			_, err := p.auth.SignOut(ctx, &symbolonv1.SignOutRequest{})
			return err
		}},
		"AppendAccountLogEntry to the own log": {"symbolon.v1.AccountService.AppendAccountLogEntry", func(ctx context.Context, p *client) error {
			seq, prev := uint64(1), randBytes(32)
			if p.account != (store.ID{}) {
				seq, prev = next("log_entries", "entry_hash", p.account)
			}
			entry, _ := appendEntry(seq, prev)
			_, err := p.acct.AppendAccountLogEntry(ctx, &symbolonv1.AppendAccountLogEntryRequest{Entry: entry})
			return err
		}},
		"GetAccountLog of the own account": {"symbolon.v1.AccountService.GetAccountLog", func(ctx context.Context, p *client) error {
			_, err := p.acct.GetAccountLog(ctx, &symbolonv1.GetAccountLogRequest{})
			return err
		}},
		"PutEnvelope for the own account": {"symbolon.v1.AccountService.PutEnvelope", func(ctx context.Context, p *client) error {
			_, err := p.acct.PutEnvelope(ctx, &symbolonv1.PutEnvelopeRequest{EnvelopeId: randBytes(16), Recipient: []byte("r"), Payload: []byte("p")})
			return err
		}},
		"GetEnvelopes of the own account": {"symbolon.v1.AccountService.GetEnvelopes", func(ctx context.Context, p *client) error {
			_, err := p.acct.GetEnvelopes(ctx, &symbolonv1.GetEnvelopesRequest{Recipient: []byte("r")})
			return err
		}},
		"FetchRecoveryMaterial of the owner": {"symbolon.v1.AccountService.FetchRecoveryMaterial", func(ctx context.Context, p *client) error {
			_, err := p.acct.FetchRecoveryMaterial(ctx, &symbolonv1.FetchRecoveryMaterialRequest{Handle: "owner"})
			return err
		}},
		"PutGossip for an own authority": {"symbolon.v1.AccountService.PutGossip", func(ctx context.Context, p *client) error {
			authority := p.authority
			if authority == (store.ID{}) {
				authority = owner.authority
			}
			_, err := p.acct.PutGossip(ctx, &symbolonv1.PutGossipRequest{AuthorityId: authority[:], Record: []byte("g")})
			return err
		}},
		"GetGossip of the own account": {"symbolon.v1.AccountService.GetGossip", func(ctx context.Context, p *client) error {
			_, err := p.acct.GetGossip(ctx, &symbolonv1.GetGossipRequest{})
			return err
		}},
		"CreateVault": {"symbolon.v1.VaultService.CreateVault", func(ctx context.Context, p *client) error {
			_, err := p.vault.CreateVault(ctx, &symbolonv1.CreateVaultRequest{VaultId: randBytes(16)})
			return err
		}},
		"AppendVaultLogEntry to the owner's vault": {"symbolon.v1.VaultService.AppendVaultLogEntry", func(ctx context.Context, p *client) error {
			seq, prev := next("log_entries", "entry_hash", vault)
			entry, _ := appendEntry(seq, prev)
			_, err := p.vault.AppendVaultLogEntry(ctx, &symbolonv1.AppendVaultLogEntryRequest{VaultId: vault[:], Entry: entry})
			return err
		}},
		"GetVaultLog of the owner's vault": {"symbolon.v1.VaultService.GetVaultLog", func(ctx context.Context, p *client) error {
			_, err := p.vault.GetVaultLog(ctx, &symbolonv1.GetVaultLogRequest{VaultId: vault[:]})
			return err
		}},
		"PutHead to the owner's vault": {"symbolon.v1.VaultService.PutHead", func(ctx context.Context, p *client) error {
			seq, prev := next("vault_heads", "head_hash", vault)
			_, err := p.vault.PutHead(ctx, &symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), Seq: seq, PrevHash: prev, HeadHash: randBytes(32), Head: []byte("h")})
			return err
		}},
		"GetHeads of the owner's vault": {"symbolon.v1.VaultService.GetHeads", func(ctx context.Context, p *client) error {
			_, err := p.vault.GetHeads(ctx, &symbolonv1.GetHeadsRequest{VaultId: vault[:]})
			return err
		}},
		"PutItemBlobs to the owner's vault": {"symbolon.v1.VaultService.PutItemBlobs", func(ctx context.Context, p *client) error {
			_, err := p.vault.PutItemBlobs(ctx, &symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: randBytes(16), Blob: []byte("b")}}})
			return err
		}},
		"GetItemBlobs of the owner's vault": {"symbolon.v1.VaultService.GetItemBlobs", func(ctx context.Context, p *client) error {
			_, err := p.vault.GetItemBlobs(ctx, &symbolonv1.GetItemBlobsRequest{VaultId: vault[:], Refs: []*symbolonv1.ItemRef{{ItemId: item[:], BlobHash: blobHash("b")}}})
			return err
		}},
		"CreatePairing for the owner's account": {"symbolon.v1.PairingService.CreatePairing", func(ctx context.Context, p *client) error {
			if _, err := e.db.Admin.Exec(ctx, "delete from app.pairing_sessions where kind = 'pairing'"); err != nil {
				t.Fatal(err)
			}
			must(owner.pairing.OpenPairingWindow(ctx, &symbolonv1.OpenPairingWindowRequest{}))
			_, err := p.pairing.CreatePairing(ctx, &symbolonv1.CreatePairingRequest{PairingId: randBytes(16), AccountId: owner.account[:], Request: []byte("U")})
			return err
		}},
		"OpenPairingWindow of the own account": {"symbolon.v1.PairingService.OpenPairingWindow", func(ctx context.Context, p *client) error {
			_, err := p.pairing.OpenPairingWindow(ctx, &symbolonv1.OpenPairingWindowRequest{})
			return err
		}},
		"GetPairingRequest of the owner's pairing": {"symbolon.v1.PairingService.GetPairingRequest", func(ctx context.Context, p *client) error {
			pid, _ := newPairing()
			_, err := p.pairing.GetPairingRequest(ctx, &symbolonv1.GetPairingRequestRequest{PairingId: pid})
			return err
		}},
		"CompletePairing of the owner's pairing": {"symbolon.v1.PairingService.CompletePairing", func(ctx context.Context, p *client) error {
			pid, _ := newPairing()
			_, err := p.pairing.CompletePairing(ctx, &symbolonv1.CompletePairingRequest{PairingId: pid, Response: []byte("R")})
			return err
		}},
		"TakePairingResponse with the poll token": {"symbolon.v1.PairingService.TakePairingResponse", func(ctx context.Context, p *client) error {
			pid, poll := newPairing()
			must(owner.pairing.CompletePairing(ctx, &symbolonv1.CompletePairingRequest{PairingId: pid, Response: []byte("R")}))
			_, err := p.pairing.TakePairingResponse(ctx, &symbolonv1.TakePairingResponseRequest{PairingId: pid, PollToken: poll})
			return err
		}},
		"CreateConfirmation for the own account": {"symbolon.v1.PairingService.CreateConfirmation", func(ctx context.Context, p *client) error {
			_, err := p.pairing.CreateConfirmation(ctx, &symbolonv1.CreateConfirmationRequest{ConfirmationId: randBytes(16), Request: []byte("Q")})
			return err
		}},
		"GetConfirmationRequest of the owner's confirmation": {"symbolon.v1.PairingService.GetConfirmationRequest", func(ctx context.Context, p *client) error {
			cid, _ := newConfirmation()
			_, err := p.pairing.GetConfirmationRequest(ctx, &symbolonv1.GetConfirmationRequestRequest{ConfirmationId: cid})
			return err
		}},
		"CompleteConfirmation of the owner's confirmation": {"symbolon.v1.PairingService.CompleteConfirmation", func(ctx context.Context, p *client) error {
			cid, _ := newConfirmation()
			_, err := p.pairing.CompleteConfirmation(ctx, &symbolonv1.CompleteConfirmationRequest{ConfirmationId: cid, Response: []byte("C")})
			return err
		}},
		"TakeConfirmationResponse of the owner's confirmation": {"symbolon.v1.PairingService.TakeConfirmationResponse", func(ctx context.Context, p *client) error {
			cid, poll := newConfirmation()
			must(owner.pairing.CompleteConfirmation(ctx, &symbolonv1.CompleteConfirmationRequest{ConfirmationId: cid, Response: []byte("C")}))
			_, err := p.pairing.TakeConfirmationResponse(ctx, &symbolonv1.TakeConfirmationResponseRequest{ConfirmationId: cid, PollToken: poll})
			return err
		}},
	}

	newMachineRequest := func() (machine, poll []byte) {
		if _, err := e.db.Admin.Exec(ctx, "delete from app.pairing_sessions where kind = 'machine'"); err != nil {
			t.Fatal(err)
		}
		machine = randBytes(16)
		must(owner.machine.OpenMachineWindow(ctx, &symbolonv1.OpenMachineWindowRequest{}))
		res := must(anon.machine.CreateMachineRequest(ctx, &symbolonv1.CreateMachineRequestRequest{
			AccountId: owner.account[:], MachineId: machine, Request: []byte("R")}))
		return machine, res.GetPollToken()
	}
	machineCalls := map[string]call{
		"CreateMachineRequest for the owner's account": {"symbolon.v1.MachineService.CreateMachineRequest", func(ctx context.Context, p *client) error {
			if _, err := e.db.Admin.Exec(ctx, "delete from app.pairing_sessions where kind = 'machine'"); err != nil {
				t.Fatal(err)
			}
			must(owner.machine.OpenMachineWindow(ctx, &symbolonv1.OpenMachineWindowRequest{}))
			_, err := p.machine.CreateMachineRequest(ctx, &symbolonv1.CreateMachineRequestRequest{AccountId: owner.account[:],
				MachineId: randBytes(16), Request: []byte("R")})
			return err
		}},
		"OpenMachineWindow of the own account": {"symbolon.v1.MachineService.OpenMachineWindow", func(ctx context.Context, p *client) error {
			_, err := p.machine.OpenMachineWindow(ctx, &symbolonv1.OpenMachineWindowRequest{})
			return err
		}},
		"ListMachineRequests of the own account": {"symbolon.v1.MachineService.ListMachineRequests", func(ctx context.Context, p *client) error {
			_, err := p.machine.ListMachineRequests(ctx, &symbolonv1.ListMachineRequestsRequest{})
			return err
		}},
		"CompleteMachineRequest of the owner's request": {"symbolon.v1.MachineService.CompleteMachineRequest", func(ctx context.Context, p *client) error {
			m, _ := newMachineRequest()
			_, err := p.machine.CompleteMachineRequest(ctx, &symbolonv1.CompleteMachineRequestRequest{MachineId: m, Response: []byte("A")})
			return err
		}},
		"TakeMachineResponse with the poll token": {"symbolon.v1.MachineService.TakeMachineResponse", func(ctx context.Context, p *client) error {
			m, poll := newMachineRequest()
			must(owner.machine.CompleteMachineRequest(ctx, &symbolonv1.CompleteMachineRequestRequest{MachineId: m, Response: []byte("A")}))
			_, err := p.machine.TakeMachineResponse(ctx, &symbolonv1.TakeMachineResponseRequest{MachineId: m, PollToken: poll})
			return err
		}},
		"RegisterMachine for the own account": {"symbolon.v1.MachineService.RegisterMachine", func(ctx context.Context, p *client) error {
			_, err := p.machine.RegisterMachine(ctx, &symbolonv1.RegisterMachineRequest{MachineId: randBytes(16),
				Bundle: crypto.GenerateAuthorityKeys().Bundle().Bytes()})
			return err
		}},
		"ListMachines of the own account": {"symbolon.v1.MachineService.ListMachines", func(ctx context.Context, p *client) error {
			_, err := p.machine.ListMachines(ctx, &symbolonv1.ListMachinesRequest{})
			return err
		}},
		"RevokeMachine of an owner's machine": {"symbolon.v1.MachineService.RevokeMachine", func(ctx context.Context, p *client) error {
			m, _ := owner.registerMachine()
			_, err := p.machine.RevokeMachine(ctx, &symbolonv1.RevokeMachineRequest{MachineId: m[:]})
			return err
		}},
		"GrantMachine of an owner's machine to the owner's vault": {"symbolon.v1.MachineService.GrantMachine", func(ctx context.Context, p *client) error {
			m, _ := owner.registerMachine()
			_, err := p.machine.GrantMachine(ctx, &symbolonv1.GrantMachineRequest{VaultId: vault[:], MachineId: m[:]})
			return err
		}},
		"PutMachineEnvelope for a granted machine of the owner's vault": {"symbolon.v1.MachineService.PutMachineEnvelope", func(ctx context.Context, p *client) error {
			_, err := p.machine.PutMachineEnvelope(ctx, &symbolonv1.PutMachineEnvelopeRequest{VaultId: vault[:],
				MachineId: mid[:], EnvelopeId: randBytes(16), Payload: []byte("env")})
			return err
		}},
		"BeginMachineSignIn": {"symbolon.v1.MachineService.BeginMachineSignIn", func(ctx context.Context, p *client) error {
			_, err := p.machine.BeginMachineSignIn(ctx, &symbolonv1.BeginMachineSignInRequest{AccountId: owner.account[:], MachineId: mid[:]})
			return err
		}},
		"FinishMachineSignIn as the owner's machine": {"symbolon.v1.MachineService.FinishMachineSignIn", func(ctx context.Context, p *client) error {
			begin, err := p.machine.BeginMachineSignIn(ctx, &symbolonv1.BeginMachineSignInRequest{AccountId: owner.account[:], MachineId: mid[:]})
			if err != nil {
				return err
			}
			session := crypto.GenerateSessionKey().Public().Bytes()
			sig := must(mkeys.Sign(auth.LabelSignIn, auth.SignInMessage(origin, owner.account[:], mid[:], begin.GetChallenge(), session)))
			_, err = p.machine.FinishMachineSignIn(ctx, &symbolonv1.FinishMachineSignInRequest{ChallengeId: begin.GetChallengeId(),
				Signature: sig.Bytes(), SessionKey: session})
			return err
		}},
		"ListMachineGrants": {"symbolon.v1.MachineService.ListMachineGrants", func(ctx context.Context, p *client) error {
			_, err := p.machine.ListMachineGrants(ctx, &symbolonv1.ListMachineGrantsRequest{})
			return err
		}},
		"GetMachineEnvelopes of a granted vault": {"symbolon.v1.MachineService.GetMachineEnvelopes", func(ctx context.Context, p *client) error {
			_, err := p.machine.GetMachineEnvelopes(ctx, &symbolonv1.GetMachineEnvelopesRequest{VaultId: vault[:]})
			return err
		}},
		"GetOwnerLog": {"symbolon.v1.MachineService.GetOwnerLog", func(ctx context.Context, p *client) error {
			_, err := p.machine.GetOwnerLog(ctx, &symbolonv1.GetOwnerLogRequest{})
			return err
		}},
		"GetGrantedVaultLog of a granted vault": {"symbolon.v1.MachineService.GetGrantedVaultLog", func(ctx context.Context, p *client) error {
			_, err := p.machine.GetGrantedVaultLog(ctx, &symbolonv1.GetGrantedVaultLogRequest{VaultId: vault[:]})
			return err
		}},
		"GetGrantedHeads of a granted vault": {"symbolon.v1.MachineService.GetGrantedHeads", func(ctx context.Context, p *client) error {
			_, err := p.machine.GetGrantedHeads(ctx, &symbolonv1.GetGrantedHeadsRequest{VaultId: vault[:]})
			return err
		}},
		"GetGrantedItemBlobs of a granted vault": {"symbolon.v1.MachineService.GetGrantedItemBlobs", func(ctx context.Context, p *client) error {
			_, err := p.machine.GetGrantedItemBlobs(ctx, &symbolonv1.GetGrantedItemBlobsRequest{VaultId: vault[:],
				Refs: []*symbolonv1.ItemRef{{ItemId: item[:], BlobHash: blobHash("b")}}})
			return err
		}},
	}
	for k, v := range machineCalls {
		calls[k] = v
	}
	for k, v := range sharingCalls(t, e, owner, reader, writer, stranger, vault) {
		calls[k] = v
	}
	for k, v := range shareLinkCalls(t, owner) {
		calls[k] = v
	}
	for k, v := range requestLinkCalls(t, owner) {
		calls[k] = v
	}
	for k, v := range mailCalls(t, owner) {
		calls[k] = v
	}
	for k, v := range emergencyCalls(t, e, owner, reader, writer, stranger) {
		calls[k] = v
	}
	for k, v := range agentCalls(e, personas["machine"]) {
		calls[k] = v
	}
	for k, v := range pushCalls() {
		calls[k] = v
	}
	for k, v := range transparencyCalls(e) {
		calls[k] = v
	}
	for k, v := range privacyCalls(owner, vault) {
		calls[k] = v
	}
	for k, v := range attachmentCalls(t, owner, vault, item) {
		calls[k] = v
	}
	for k, v := range idpCalls(t, e, owner, reader, writer, vault) {
		calls[k] = v
	}

	columns, rows := readMatrix(t)
	covered := map[string]bool{}
	for _, r := range rows {
		c, found := calls[r.action]
		if !found {
			t.Fatalf("%s: row %q has no call in matrix_test.go", matrixFile, r.action)
		}
		covered[c.method] = true
	}
	for _, md := range appMethods(t) {
		if !covered[string(md.FullName())] {
			t.Errorf("%s has no row in %s", md.FullName(), matrixFile)
		}
	}
	answered, refused := map[string]bool{}, map[string]bool{}
	for i, persona := range columns {
		p, ok := personas[persona]
		if !ok {
			t.Fatalf("%s: unknown persona %q", matrixFile, persona)
		}
		t.Run(persona, func(t *testing.T) {
			compareReads(t, p, answered, refused)
			for _, r := range rows {
				expect(t, r.action, calls[r.action].do(ctx, p), parseCell(t, r.cells[i]))
			}
		})
		// The same calls give the same results in a Write (SY-12).
		t.Run(persona+" in a Write", func(t *testing.T) {
			p.reads, p.together = nil, map[string]bool{}
			defer func() { p.together = nil }()
			for _, m := range writeMethods() {
				p.together[m] = false
			}
			for _, r := range rows {
				if _, command := p.together["/"+strings.Replace(calls[r.action].method, "Service.", "Service/", 1)]; command {
					expect(t, r.action, calls[r.action].do(ctx, p), parseCell(t, r.cells[i]))
				}
			}
			for m, sent := range p.together {
				if !sent && p.token != "" {
					t.Errorf("no row sends %s", m)
				}
			}
		})
	}
	for _, m := range readMethods() {
		if !answered[m] || !refused[m] {
			t.Errorf("SyncService.Read of %s: answered %v, refused %v", m, answered[m], refused[m])
		}
	}
}

type matrixRow struct {
	action string
	cells  []string
}

// readMatrix parses the table whose header starts with "| Action".
func readMatrix(t *testing.T) (personas []string, rows []matrixRow) {
	t.Helper()
	f, err := os.Open(matrixFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	inTable := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "|") {
			inTable = false
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		switch {
		case cells[0] == "Action":
			personas, inTable = cells[1:], true
		case !inTable || strings.HasPrefix(cells[0], "---"):
		case len(cells) != len(personas)+1:
			t.Fatalf("%s: row %q has %d cells for %d personas", matrixFile, cells[0], len(cells)-1, len(personas))
		default:
			rows = append(rows, matrixRow{action: cells[0], cells: cells[1:]})
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatalf("%s: no matrix table found", matrixFile)
	}
	return personas, rows
}

func parseCell(t *testing.T, cell string) connect.Code {
	t.Helper()
	switch cell {
	case "allow":
		return 0
	case "deny":
		return connect.CodePermissionDenied
	case "sign-in":
		return connect.CodeUnauthenticated
	case "absent":
		return connect.CodeNotFound
	}
	t.Fatalf("%s: unknown cell %q (allow, deny, sign-in, absent)", matrixFile, cell)
	return 0
}
