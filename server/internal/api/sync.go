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
	"github.com/WayneNani/symbolon/server/internal/store"
)

// maxAnswers ends the answers of a Read or Write once they hold this many bytes. The last one may exceed it by a whole
// response, which ends at pageBytes (8 MiB): together they stay below sendMaxBytes.
const maxAnswers = 4 << 20

// syncServer runs the parts of a Read or Write through the handlers of their own methods (next, NewHandler), so none is
// checked less than a request of its own.
type syncServer struct {
	*server
	next http.Handler
}

func (s syncServer) Read(ctx context.Context, m *symbolonv1.ReadRequest) (*symbolonv1.ReadResponse, error) {
	id, err := s.admit(ctx, len(m.GetQueries()))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ReadResponse{}
	err = s.st.Snapshot(ctx, id, func(ctx context.Context) error {
		res.Answers = s.answers(ctx, m.GetQueries())
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (s syncServer) Write(ctx context.Context, m *symbolonv1.WriteRequest) (*symbolonv1.WriteResponse, error) {
	id, err := s.admit(ctx, len(m.GetCommands())+len(m.GetQueries()))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.WriteResponse{}
	err = s.st.Together(ctx, id, func(ctx context.Context) error {
		for _, c := range m.GetCommands() {
			b, err := s.do(ctx, c.GetMethod(), c.GetRequest())
			if err != nil {
				return err
			}
			res.Responses = append(res.Responses, b)
		}
		res.Answers = s.answers(ctx, m.GetQueries())
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// admit takes n requests from the limit per client address (the request itself took one) and returns the caller.
func (s syncServer) admit(ctx context.Context, n int) (store.Identity, error) {
	if !s.requests.AllowN(ratelimit.ClientIPFrom(ctx), n-1) {
		return store.Identity{}, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests"))
	}
	return identity(ctx)
}

func (s syncServer) answers(ctx context.Context, queries []*symbolonv1.Query) (out []*symbolonv1.Answer) {
	size := 0
	for _, q := range queries {
		if size >= maxAnswers {
			break
		}
		a := &symbolonv1.Answer{}
		if b, err := s.do(ctx, q.GetMethod(), q.GetRequest()); err == nil {
			a.Response = b
		}
		size += len(a.Response)
		out = append(out, a)
	}
	return out
}

type refusalKey struct{}

// keepRefusal hands the error of a request that do sends to it.
func keepRefusal() connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			res, err := next(ctx, req)
			if p, ok := ctx.Value(refusalKey{}).(*error); ok {
				*p = err
			}
			return res, err
		}
	})
}

// do sends an encoded request to its method and returns the encoded response. The session of ctx is that of the Read or
// Write: its proof covers every part.
func (s syncServer) do(ctx context.Context, method string, request []byte) ([]byte, error) {
	refusal := invalid("invalid request") // of one that does not get as far as an interceptor
	r, err := http.NewRequestWithContext(context.WithValue(ctx, refusalKey{}, &refusal), http.MethodPost, method,
		bytes.NewReader(request))
	if err != nil {
		return nil, err // no path: the contract allows none
	}
	r.Header.Set("Content-Type", "application/proto")
	w := &answerWriter{header: http.Header{}, code: http.StatusOK}
	s.next.ServeHTTP(w, r)
	if w.code != http.StatusOK {
		return nil, refusal
	}
	return append([]byte{}, w.body.Bytes()...), nil // not nil: an empty response is one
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
