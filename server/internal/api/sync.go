package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
)

// maxAnswers ends a Read once its answers hold this many bytes. The last one may exceed it by a whole response, which
// ends at pageBytes (8 MiB): together they stay below sendMaxBytes.
const maxAnswers = 4 << 20

// syncServer answers the queries of a Read with the handlers of their own methods (next, NewHandler), so none is checked
// less than a request of its own.
type syncServer struct {
	*server
	next http.Handler
}

func (s syncServer) Read(ctx context.Context, m *symbolonv1.ReadRequest) (*symbolonv1.ReadResponse, error) {
	// The request itself took one token.
	if !s.requests.AllowN(ratelimit.ClientIPFrom(ctx), len(m.GetQueries())-1) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests"))
	}
	res := &symbolonv1.ReadResponse{}
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	err = s.st.Snapshot(ctx, id, func(ctx context.Context) error {
		size := 0
		for _, q := range m.GetQueries() {
			if size >= maxAnswers {
				break
			}
			a := &symbolonv1.Answer{Response: s.answer(ctx, q)}
			size += len(a.Response)
			res.Answers = append(res.Answers, a)
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// answer returns the encoded response to q, nil if its method refused it. The session of ctx is that of the Read: its
// proof covers every query.
func (s syncServer) answer(ctx context.Context, q *symbolonv1.Query) []byte {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, q.GetMethod(), bytes.NewReader(q.GetRequest()))
	if err != nil {
		return nil // no path: the contract allows none
	}
	r.Header.Set("Content-Type", "application/proto")
	w := &answerWriter{header: http.Header{}, code: http.StatusOK}
	s.next.ServeHTTP(w, r)
	if w.code != http.StatusOK {
		return nil
	}
	return append([]byte{}, w.body.Bytes()...) // not nil: an empty response is one
}

// answerWriter keeps a response in memory.
type answerWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (w *answerWriter) Header() http.Header         { return w.header }
func (w *answerWriter) WriteHeader(code int)        { w.code = code }
func (w *answerWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

// services routes the Connect paths /<package>.<Service>/<Method>; paths of no service answer 404.
type services map[string]http.Handler

func (m services) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if svc, _, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/"); ok {
		if h, found := m["/"+svc+"/"]; found {
			h.ServeHTTP(w, r)
			return
		}
	}
	http.NotFound(w, r)
}
