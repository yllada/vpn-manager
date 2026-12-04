package daemon

import (
	"context"
	"io"
	"log"
	"strings"
	"testing"

	"github.com/yllada/vpn-manager/pkg/protocol"
)

// newPanicTestServer builds a minimal Server carrying only the logger that
// invokeHandler needs, so a handler panic can be exercised without a socket.
func newPanicTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{
		logger: log.New(io.Discard, "", 0),
	}
}

// TestInvokeHandlerRecoversPanic pins M2: a handler that panics must not take
// the daemon down. invokeHandler must return a wrapped error (and nil result)
// rather than propagating the panic.
func TestInvokeHandlerRecoversPanic(t *testing.T) {
	s := newPanicTestServer(t)
	req, _ := protocol.NewRequest(7, "test.panic", nil)
	client := &clientConn{uid: 1000, pid: 4242}
	hctx := &HandlerContext{Context: context.Background(), Request: req}

	handler := HandlerFunc(func(ctx *HandlerContext) (any, error) {
		panic("boom")
	})

	result, err := s.invokeHandler(req, client, hctx, handler)
	if err == nil {
		t.Fatal("invokeHandler returned nil error for a panicking handler; want wrapped panic")
	}
	if result != nil {
		t.Errorf("invokeHandler result = %v, want nil after panic", result)
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("error %q does not carry the panic value", err.Error())
	}
}

// TestInvokeHandlerPassesThrough pins the happy and error paths around the M2
// recovery: a normal result comes back untouched, and a handler error is
// propagated (not swallowed or wrapped as a panic).
func TestInvokeHandlerPassesThrough(t *testing.T) {
	s := newPanicTestServer(t)
	client := &clientConn{uid: 1000, pid: 4242}

	t.Run("success", func(t *testing.T) {
		req, _ := protocol.NewRequest(1, "test.ok", nil)
		hctx := &HandlerContext{Context: context.Background(), Request: req}
		result, err := s.invokeHandler(req, client, hctx, func(ctx *HandlerContext) (any, error) {
			return map[string]any{"v": 1}, nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if m, ok := result.(map[string]any); !ok || m["v"] != 1 {
			t.Errorf("result = %v, want {v:1}", result)
		}
	})

	t.Run("handler error", func(t *testing.T) {
		req, _ := protocol.NewRequest(2, "test.err", nil)
		hctx := &HandlerContext{Context: context.Background(), Request: req}
		wantErr := context.DeadlineExceeded
		result, err := s.invokeHandler(req, client, hctx, func(ctx *HandlerContext) (any, error) {
			return nil, wantErr
		})
		if err != wantErr {
			t.Errorf("err = %v, want the handler's own error %v (must not be wrapped)", err, wantErr)
		}
		if result != nil {
			t.Errorf("result = %v, want nil on handler error", result)
		}
	})
}
