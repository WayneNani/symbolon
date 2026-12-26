package client_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	coremachine "github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestMachine runs the machine flow of spec/05 §10 against the fake: request and response, registration, grant
// and envelope by the admin device, machine sign-in (SV-9), the machine's reads (MA-4) with several pages, the
// refused writes, renewal after the server ended the session, and revocation.
func TestMachine(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	ok(t, a.s.AppendLog(ctx, accountLog(a.id), appendOf(a.genesis)))
	vault := logs.NewID()
	ok(t, a.s.CreateVault(ctx, vault))
	vl := logs.LogID{Kind: logs.KindVault, ID: vault}
	var prev *logs.Hash
	for seq := range uint64(3) {
		b := []byte{byte(seq + 1)}
		h := logs.Hash(crypto.Hash(b))
		ok(t, a.s.AppendLog(ctx, vl, sync.Append{Seq: seq, Prev: prev, Hash: h, Bytes: b}))
		prev = &h
	}
	var hprev *logs.Hash
	for seq := range uint64(3) {
		h := logs.Hash{byte(seq + 1)}
		ok(t, a.s.PutHead(ctx, vault, sync.HeadAppend{Seq: seq, Prev: hprev, Hash: h, Record: []byte{byte(seq + 1)}}))
		hprev = &h
	}
	item := logs.NewID()
	ok(t, a.s.PutBlobs(ctx, vault, sync.BlobData{Item: item, Rev: 0, Bytes: []byte("blob")}))

	// 1: the machine's request (anonymous), 2: the admin lists, registers, grants, answers.
	machine, keys := logs.NewID(), crypto.GenerateAuthorityKeys()
	anon := c.Anonymous()
	_, err := anon.CreateMachineRequest(ctx, a.id, machine, []byte("request"))
	is(t, "request without a machine window (MA-7)", err, sync.ErrForbidden)
	is(t, "window without a session", anon.OpenMachineWindow(ctx), client.ErrUnauthenticated)
	ok(t, a.s.OpenMachineWindow(ctx))
	poll, err := anon.CreateMachineRequest(ctx, a.id, machine, []byte("request"))
	ok(t, err)
	ready, _, err := anon.TakeMachineResponse(ctx, machine, poll)
	ok(t, err)
	if ready {
		t.Fatal("ready before the answer")
	}
	reqs, err := a.s.ListMachineRequests(ctx)
	ok(t, err)
	if len(reqs) != 1 || reqs[0].Machine != machine || !bytes.Equal(reqs[0].Request, []byte("request")) {
		t.Fatalf("requests %+v", reqs)
	}
	ok(t, a.s.RegisterMachine(ctx, machine, keys.Bundle()))
	is(t, "nil bundle", a.s.RegisterMachine(ctx, machine, nil), sync.ErrInvalid)
	ok(t, a.s.GrantMachine(ctx, vault, machine))
	for i := range 3 {
		_, err := a.s.PutMachineEnvelope(ctx, vault, machine, 1, []byte{byte(i + 1)})
		ok(t, err)
	}
	_, err = a.s.PutMachineEnvelope(ctx, vault, machine, 1, nil)
	is(t, "empty envelope", err, sync.ErrInvalid)
	ok(t, a.s.CompleteMachineRequest(ctx, machine, []byte("answer")))
	is(t, "empty answer", a.s.CompleteMachineRequest(ctx, machine, nil), sync.ErrInvalid)
	ready, answer, err := anon.TakeMachineResponse(ctx, machine, poll)
	ok(t, err)
	if !ready || !bytes.Equal(answer, []byte("answer")) {
		t.Fatal("answer")
	}
	_, err = anon.CreateMachineRequest(ctx, a.id, machine, nil)
	is(t, "empty request", err, sync.ErrInvalid)
	for range 2 {
		m2, _ := logs.NewID(), 0
		ok(t, a.s.RegisterMachine(ctx, m2, crypto.GenerateAuthorityKeys().Bundle()))
	}
	list, err := a.s.ListMachines(ctx)
	ok(t, err)
	if len(list) != 3 {
		t.Fatalf("%d machines", len(list))
	}

	// 3: the machine signs in and reads (pages of two).
	m, err := c.SignInMachine(ctx, a.id, machine, keys)
	ok(t, err)
	if m.Account() != a.id {
		t.Fatal("owner account")
	}
	grants, err := m.Grants(ctx)
	ok(t, err)
	if len(grants) != 1 || grants[0] != vault {
		t.Fatalf("grants %v", grants)
	}
	envs, err := m.MachineEnvelopes(ctx, vault)
	ok(t, err)
	if len(envs) != 3 || *envs[0].LogSeq != 1 {
		t.Fatalf("envelopes %+v", envs)
	}
	own, err := m.GetLog(ctx, accountLog(a.id), 0)
	ok(t, err)
	vlog, err := m.GetLog(ctx, vl, 0)
	ok(t, err)
	heads, err := m.GetHeads(ctx, vault, 0)
	ok(t, err)
	blobs, err := m.GetBlobs(ctx, vault, []sync.BlobRef{{Item: item, Hash: crypto.Hash([]byte("blob"))}})
	ok(t, err)
	if len(own) != 1 || len(vlog) != 3 || len(heads.Records) != 3 || len(blobs) != 1 {
		t.Fatalf("reads %d %d %d %d", len(own), len(vlog), len(heads.Records), len(blobs))
	}
	_, err = m.GetLog(ctx, accountLog(logs.NewID()), 0)
	is(t, "other account", err, sync.ErrForbidden)
	_, err = m.GetLog(ctx, logs.LogID{Kind: logs.KindOrg, ID: vault}, 0)
	is(t, "org log", err, sync.ErrForbidden)
	_, err = m.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: logs.NewID()}, 0)
	is(t, "ungranted vault", err, sync.ErrForbidden)
	// The machine session cannot use device RPCs (the fake refuses like the server's privilege interceptor).
	_, err = a.s.ListMachineRequests(ctx)
	ok(t, err)

	// Writes and device reads are refused locally.
	for name, err := range map[string]error{
		"AppendLog":                m.AppendLog(ctx, vl, sync.Append{}),
		"CreateVault":              m.CreateVault(ctx, vault),
		"PutHead":                  m.PutHead(ctx, vault, sync.HeadAppend{}),
		"PutBlobs":                 m.PutBlobs(ctx, vault, sync.BlobData{}),
		"PutEnvelope":              second(m.PutEnvelope(ctx, sync.Envelope{})),
		"GetEnvelopes":             second(m.GetEnvelopes(ctx, []byte("x"), 0)),
		"FetchRecovery":            second(m.FetchRecovery(ctx, "alice")),
		"OpenPairingWindow":        m.OpenPairingWindow(ctx),
		"CreatePairing":            second(m.CreatePairing(ctx, logs.ID{}, logs.ID{}, nil)),
		"GetPairingRequest":        second(m.GetPairingRequest(ctx, logs.ID{})),
		"CompletePairing":          m.CompletePairing(ctx, logs.ID{}, nil),
		"TakePairingResponse":      third(m.TakePairingResponse(ctx, logs.ID{}, nil)),
		"CreateConfirmation":       second(m.CreateConfirmation(ctx, logs.ID{}, nil)),
		"GetConfirmationRequest":   second(m.GetConfirmationRequest(ctx, logs.ID{})),
		"CompleteConfirmation":     m.CompleteConfirmation(ctx, logs.ID{}, nil),
		"TakeConfirmationResponse": third(m.TakeConfirmationResponse(ctx, logs.ID{}, nil)),
		"PutGossip":                m.PutGossip(ctx, nil),
		"GetGossip":                second(m.GetGossip(ctx)),
		"ListVaults":               second(m.ListVaults(ctx)),
		"ListVaultMembers":         second(m.ListVaultMembers(ctx, vault)),
		"SetVaultMember":           m.SetVaultMember(ctx, vault, vault, "", 0),
		"PutVaultEnvelope":         second(m.PutVaultEnvelope(ctx, vault, vault, 0, nil)),
		"PutMachineEnvelope":       second(m.PutMachineEnvelope(ctx, vault, vault, 0, nil)),
		"CreateOrg":                m.CreateOrg(ctx, vault),
		"ListOrgs":                 second(m.ListOrgs(ctx)),
		"SetOrgMember":             m.SetOrgMember(ctx, vault, vault, ""),
		"CreateOrgInvite":          m.CreateOrgInvite(ctx, vault, vault, logs.Hash{}),
		"RedeemOrgInvite":          m.RedeemOrgInvite(ctx, vault, nil),
		"ListOrgInvites":           second(m.ListOrgInvites(ctx, vault)),
		"PutOrgProposal":           m.PutOrgProposal(ctx, vault, vault, nil, 0),
		"PutOrgApproval":           m.PutOrgApproval(ctx, vault, vault, nil),
		"ListOrgProposals":         second(m.ListOrgProposals(ctx, vault)),
		"DeleteOrgProposal":        m.DeleteOrgProposal(ctx, vault, vault),
	} {
		is(t, name, err, sync.ErrForbidden)
	}

	// The server ends the session: the machine signs in again with its keys.
	f.expire()
	_, err = m.Grants(ctx)
	ok(t, err)

	// Malformed answers of the server.
	for _, tc := range []struct {
		proc string
		res  connect.AnyResponse
		call func() error
	}{
		{"/symbolon.v1.MachineService/ListMachineGrants", connect.NewResponse(&symbolonv1.ListMachineGrantsResponse{VaultIds: [][]byte{{1}}}),
			func() error { _, err := m.Grants(ctx); return err }},
		{"/symbolon.v1.MachineService/GetMachineEnvelopes", connect.NewResponse(&symbolonv1.GetMachineEnvelopesResponse{
			Envelopes: []*symbolonv1.MachineEnvelope{{EnvelopeId: []byte{1}}}}),
			func() error { _, err := m.MachineEnvelopes(ctx, vault); return err }},
		{"/symbolon.v1.MachineService/GetMachineEnvelopes", connect.NewResponse(&symbolonv1.GetMachineEnvelopesResponse{HasMore: true}),
			func() error { _, err := m.MachineEnvelopes(ctx, vault); return err }},
		{"/symbolon.v1.MachineService/ListMachineRequests", connect.NewResponse(&symbolonv1.ListMachineRequestsResponse{
			Requests: []*symbolonv1.MachineRequest{{MachineId: []byte{1}}}}),
			func() error { _, err := a.s.ListMachineRequests(ctx); return err }},
		{"/symbolon.v1.MachineService/ListMachines", connect.NewResponse(&symbolonv1.ListMachinesResponse{
			Machines: []*symbolonv1.Machine{{MachineId: []byte{1}}}}),
			func() error { _, err := a.s.ListMachines(ctx); return err }},
		{"/symbolon.v1.MachineService/ListMachines", connect.NewResponse(&symbolonv1.ListMachinesResponse{
			Machines: []*symbolonv1.Machine{{MachineId: machine[:], Bundle: []byte("x")}}}),
			func() error { _, err := a.s.ListMachines(ctx); return err }},
		{"/symbolon.v1.MachineService/ListMachines", connect.NewResponse(&symbolonv1.ListMachinesResponse{HasMore: true}),
			func() error { _, err := a.s.ListMachines(ctx); return err }},
		{"/symbolon.v1.MachineService/CreateMachineRequest", connect.NewResponse(&symbolonv1.CreateMachineRequestResponse{PollToken: []byte{1}}),
			func() error { _, err := anon.CreateMachineRequest(ctx, a.id, machine, []byte("r")); return err }},
	} {
		res := tc.res
		f.hook(tc.proc, func(connect.AnyRequest) (connect.AnyResponse, error) { return res, nil })
		is(t, tc.proc, tc.call(), client.ErrProtocol)
		f.hook(tc.proc, nil)
	}
	f.hook("/symbolon.v1.MachineService/GetMachineEnvelopes", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.GetMachineEnvelopesResponse{Envelopes: []*symbolonv1.MachineEnvelope{
			{EnvelopeId: machine[:], Payload: make([]byte, 600), Cursor: 1}}, HasMore: true}), nil
	})
	small := f.client(func(cfg *client.Config) { cfg.MaxTotal = 1000 })
	ms, err := small.SignInMachine(ctx, a.id, machine, keys)
	ok(t, err)
	_, err = ms.MachineEnvelopes(ctx, vault)
	is(t, "size limit", err, client.ErrLimit)
	f.hook("/symbolon.v1.MachineService/GetMachineEnvelopes", nil)
	ok(t, ms.SignOut(ctx))

	// Transport failures of the RPCs are returned. An unreachable server matches machine.ErrUnreachable exactly in the
	// calls of a machine (07 MS-3), any other failure never.
	ofMachine := map[string]bool{"/symbolon.v1.MachineService/ListMachineGrants": true,
		"/symbolon.v1.MachineService/GetMachineEnvelopes": true, "/symbolon.v1.MachineService/BeginMachineSignIn": true,
		"/symbolon.v1.MachineService/FinishMachineSignIn": true}
	for proc, call := range map[string]func() error{
		"/symbolon.v1.MachineService/TakeMachineResponse":    func() error { return third(anon.TakeMachineResponse(ctx, machine, poll)) },
		"/symbolon.v1.MachineService/CompleteMachineRequest": func() error { return a.s.CompleteMachineRequest(ctx, machine, []byte("x")) },
		"/symbolon.v1.MachineService/CreateMachineRequest":   func() error { return second(anon.CreateMachineRequest(ctx, a.id, machine, []byte("r"))) },
		"/symbolon.v1.MachineService/ListMachineRequests":    func() error { return second(a.s.ListMachineRequests(ctx)) },
		"/symbolon.v1.MachineService/ListMachines":           func() error { return second(a.s.ListMachines(ctx)) },
		"/symbolon.v1.MachineService/PutMachineEnvelope":     func() error { return second(a.s.PutMachineEnvelope(ctx, vault, machine, 1, []byte("e"))) },
		"/symbolon.v1.MachineService/ListMachineGrants":      func() error { return second(m.Grants(ctx)) },
		"/symbolon.v1.MachineService/GetMachineEnvelopes":    func() error { return second(m.MachineEnvelopes(ctx, vault)) },
		"/symbolon.v1.MachineService/BeginMachineSignIn":     func() error { return second(c.SignInMachine(ctx, a.id, machine, keys)) },
		"/symbolon.v1.MachineService/FinishMachineSignIn":    func() error { return second(c.SignInMachine(ctx, a.id, machine, keys)) },
	} {
		for code, want := range map[connect.Code]error{connect.CodeInternal: client.ErrServer,
			connect.CodeUnavailable: client.ErrUnavailable} {
			f.hook(proc, func(connect.AnyRequest) (connect.AnyResponse, error) {
				return nil, connect.NewError(code, errors.New("boom"))
			})
			err := call()
			is(t, proc, err, want)
			if got := errors.Is(err, coremachine.ErrUnreachable); got != (code == connect.CodeUnavailable && ofMachine[proc]) {
				t.Errorf("%s, %s: unreachable %v", proc, code, got)
			}
		}
		f.hook(proc, nil)
	}
	_, err = c.SignInMachine(ctx, a.id, machine, failing{})
	is(t, "failing signer", err, errSigner)

	// Revocation ends the machine's sessions; it cannot sign in again.
	ok(t, a.s.RevokeMachine(ctx, machine))
	_, err = m.Grants(ctx)
	is(t, "revoked", err, client.ErrUnauthenticated)
	_, err = c.SignInMachine(ctx, a.id, machine, keys)
	is(t, "revoked sign-in", err, client.ErrUnauthenticated)
	is(t, "revoke again", a.s.RevokeMachine(ctx, logs.NewID()), sync.ErrNotFound)
}

func third[A, B any](_ A, _ B, err error) error { return err }

// TestDialMachine: only a server that does not answer is unreachable; a refused origin fails closed (07 MS-3).
func TestDialMachine(t *testing.T) {
	p, err := coremachine.Prepare(make(crypto.Secret, 32))
	ok(t, err)
	for server, want := range map[string]error{"http://vault.example.org": client.ErrInsecure,
		"https://127.0.0.1:1": coremachine.ErrUnreachable} {
		_, err := client.DialMachine(context.Background(), server, nil, logs.NewID(), p.Identity())
		is(t, server, err, want)
		if errors.Is(err, coremachine.ErrUnreachable) != errors.Is(err, client.ErrUnavailable) {
			t.Errorf("%s: %v", server, err)
		}
	}
}
