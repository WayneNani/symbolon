package harness

import (
	"context"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// RequestLinks are the request-link calls of a named client (spec/18 §7). Create, Revoke, Inbox and Delete act for
// account; Open and Submit are the anonymous calls of the submitter. Payloads: Create [terms, blob, verifier, state]
// (an empty payload drops the call, the client sees success), Open's response [terms, blob], Submit's request
// [enc, ct] (dropped when emptied), Inbox's response [state, enc₁, ct₁, enc₂, ct₂, …] (a submission is a pair;
// an odd tail is ignored, a response without the state is withheld).
type RequestLinks struct{ c *client }

// requestLinkStore is what memserver sessions (and routed branches) offer for request links.
type requestLinkStore interface {
	CreateRequestLink(ctx context.Context, id logs.ID, terms, blob, verifier, state, mail []byte) error
	RevokeRequestLink(ctx context.Context, id logs.ID) error
	OpenRequestLink(ctx context.Context, id logs.ID, access []byte, code string) (terms, blob []byte, err error)
	SubmitRequestLink(ctx context.Context, id logs.ID, access []byte, code string, enc, ct []byte) error
	SendRequestLinkCode(ctx context.Context, id logs.ID, access, mailKey []byte) error
	RequestInbox(ctx context.Context, id logs.ID) ([]byte, []memserver.RequestSubmission, error)
	DeleteRequestSubmission(ctx context.Context, id logs.ID, seq int) error
}

// InboxEntry is one submission as the inbox reports it after the mutations: its position (seq as served, or 0 for
// one the mutations added) and the two objects.
type InboxEntry struct {
	Seq int
	Enc []byte
	Ct  []byte
}

// RequestLinks returns the request-link calls of a named client with a session of account (zero for a submitter).
func (s *Server) RequestLinks(name string, account logs.ID) *RequestLinks {
	return &RequestLinks{c: &client{s: s, name: name, account: account}}
}

func (l *RequestLinks) store(op Op, id logs.ID) (Call, requestLinkStore) {
	call, t := l.c.begin(op, "", id)
	return call, t.(requestLinkStore)
}

// Create stores a request.
func (l *RequestLinks) Create(ctx context.Context, id logs.ID, terms, blob, verifier, state []byte) error {
	call, t := l.store(OpCreateRequestLink, id)
	p := &Payload{Bytes: [][]byte{terms, blob, verifier, state}}
	l.c.edit(call, p)
	if len(p.Bytes) != 4 {
		return nil
	}
	return t.CreateRequestLink(ctx, id, p.Bytes[0], p.Bytes[1], p.Bytes[2], p.Bytes[3], nil)
}

// CreateWithMail stores a request with email (spec/18 §10); the payload is [terms, blob, verifier, state, mail].
func (l *RequestLinks) CreateWithMail(ctx context.Context, id logs.ID, terms, blob, verifier, state, mail []byte) error {
	call, t := l.store(OpCreateRequestLink, id)
	p := &Payload{Bytes: [][]byte{terms, blob, verifier, state, mail}}
	l.c.edit(call, p)
	if len(p.Bytes) != 5 {
		return nil
	}
	return t.CreateRequestLink(ctx, id, p.Bytes[0], p.Bytes[1], p.Bytes[2], p.Bytes[3], p.Bytes[4])
}

// SendCode is the submitter's code request (spec/18 MC-5); a mutation that empties the payload [mail_key] drops it.
func (l *RequestLinks) SendCode(ctx context.Context, id logs.ID, access, mailKey []byte) error {
	call, t := l.store(OpSendRequestLinkCode, id)
	k, ok := l.c.one(call, mailKey)
	if !ok {
		return nil
	}
	return t.SendRequestLinkCode(ctx, id, access, k)
}

// Revoke ends a request; a mutation that empties the payload makes the server ignore the revocation.
func (l *RequestLinks) Revoke(ctx context.Context, id logs.ID) error {
	call, t := l.store(OpRevokeRequestLink, id)
	if _, ok := l.c.one(call, id[:]); !ok {
		return nil
	}
	return t.RevokeRequestLink(ctx, id)
}

// Open is the submitter's fetch through the mutations.
func (l *RequestLinks) Open(ctx context.Context, id logs.ID, access []byte) (terms, blob []byte, err error) {
	return l.OpenWithCode(ctx, id, access, "")
}

// OpenWithCode is the fetch of a request with email, with the mailed code (spec/18 MC-6).
func (l *RequestLinks) OpenWithCode(ctx context.Context, id logs.ID, access []byte, code string) (terms, blob []byte, err error) {
	call, t := l.store(OpOpenRequestLink, id)
	tm, b, err := t.OpenRequestLink(ctx, id, access, code)
	if err != nil {
		return nil, nil, err
	}
	out, _ := l.c.bytesOut(call, [][]byte{tm, b}, nil)
	if len(out) < 2 {
		return nil, nil, nil
	}
	return out[0], out[1], nil
}

// Submit sends a submission through the mutations; an emptied payload is dropped (the submitter sees success).
func (l *RequestLinks) Submit(ctx context.Context, id logs.ID, access, enc, ct []byte) error {
	return l.SubmitWithCode(ctx, id, access, "", enc, ct)
}

// SubmitWithCode is the submission of a request with email, with the mailed code (spec/18 MC-6, MC-7).
func (l *RequestLinks) SubmitWithCode(ctx context.Context, id logs.ID, access []byte, code string, enc, ct []byte) error {
	call, t := l.store(OpSubmitRequestLink, id)
	p := &Payload{Bytes: [][]byte{enc, ct}}
	l.c.edit(call, p)
	if len(p.Bytes) != 2 {
		return nil
	}
	return t.SubmitRequestLink(ctx, id, access, code, p.Bytes[0], p.Bytes[1])
}

// Inbox is the requester's read of the stored state and the pending submissions through the mutations.
func (l *RequestLinks) Inbox(ctx context.Context, id logs.ID) ([]byte, []InboxEntry, error) {
	call, t := l.store(OpRequestInbox, id)
	state, subs, err := t.RequestInbox(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	objs := [][]byte{state}
	for _, x := range subs {
		objs = append(objs, x.Enc, x.Ct)
	}
	out, _ := l.c.bytesOut(call, objs, nil)
	if len(out) == 0 {
		return nil, nil, nil
	}
	var entries []InboxEntry
	for i := 1; i+1 < len(out); i += 2 {
		seq := 0
		if (i-1)/2 < len(subs) {
			seq = subs[(i-1)/2].Seq
		}
		entries = append(entries, InboxEntry{Seq: seq, Enc: out[i], Ct: out[i+1]})
	}
	return out[0], entries, nil
}

// Delete removes a submission; a mutation that empties the payload makes the server ignore it.
func (l *RequestLinks) Delete(ctx context.Context, id logs.ID, seq int) error {
	call, t := l.store(OpDeleteRequestSubmission, id)
	if _, ok := l.c.one(call, id[:]); !ok {
		return nil
	}
	return t.DeleteRequestSubmission(ctx, id, seq)
}
