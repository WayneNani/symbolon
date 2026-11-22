package client_test

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// FuzzServerResponse feeds arbitrary bytes as the body of every server response to the operations that read lists
// and identifiers: the client must fail or succeed, never panic or loop.
func FuzzServerResponse(f *testing.F) {
	id := make([]byte, 16)
	for _, m := range []proto.Message{
		&symbolonv1.GetAccountLogResponse{Entries: []*symbolonv1.LogEntry{{Seq: 3, Entry: []byte{1}}}, HasMore: true},
		&symbolonv1.FetchRecoveryMaterialResponse{AccountId: id, Envelopes: []*symbolonv1.Envelope{{EnvelopeId: id, Cursor: 1}}},
		&symbolonv1.GetEnvelopesResponse{Envelopes: []*symbolonv1.Envelope{{EnvelopeId: id, Cursor: 2}}, HasMore: true},
		&symbolonv1.GetGossipResponse{Records: []*symbolonv1.Gossip{{AuthorityId: id, Record: []byte{1}}}, HasMore: true},
		&symbolonv1.GetItemBlobsResponse{Blobs: []*symbolonv1.ItemBlob{{ItemId: id, Blob: []byte{1}}}},
		&symbolonv1.CreatePairingResponse{PollToken: make([]byte, 32)},
	} {
		b, err := proto.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		c, err := client.New(client.Config{Server: "https://vault.example.org", MaxTotal: 1 << 16,
			RoundTripper: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/proto"}},
					Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
			})})
		if err != nil {
			t.Fatal(err)
		}
		s := c.Anonymous()
		v := logs.ID{1}
		_, _ = s.GetLog(ctx, logs.LogID{Kind: logs.KindAccount}, 0)
		_, _ = s.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: v}, 0)
		_, _ = s.GetHeads(ctx, v, 0)
		_, _ = s.GetBlobs(ctx, v, []sync.BlobRef{{Item: v}})
		_, _ = s.GetEnvelopes(ctx, []byte("r"), 0)
		_, _ = s.GetGossip(ctx)
		_, _ = s.FetchRecovery(ctx, "alice")
		_, _ = s.CreatePairing(ctx, v, v, []byte{1})
		_, _, _ = s.TakePairingResponse(ctx, v, make([]byte, 32))
		_, _ = c.ResolveAccount(ctx, "alice")
		_, _ = c.SignIn(ctx, v, v, failing{})
	})
}
