package worker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

// request.go implements the split-sdk-candidate/2 request stream: the worker
// receives an "open" frame for a tool request, executes it, and streams the
// response back as accepted -> headers -> chunk* -> end (or error/cancel_ack).
//
// The flow-control contract is mirrored from split-sdk.cjs relay-core.mjs:
//
//   - The peer seeds every open with `credit` bytes (FRAME_BYTES = 16 KiB) and
//     replenishes credit via "credit" frames as it drains the response stream,
//     up to WINDOW_BYTES (64 KiB) outstanding.
//   - Each "chunk" frame carries `seq` (strictly increasing from 1) and `data`
//     (base64). The peer rejects any chunk whose decoded length exceeds the
//     remaining credit or whose seq is not the next expected value.
//   - The worker must NOT send more than its available credit. Apply backpressure
//     to the producer rather than reading ahead into an unbounded queue.
//
// The actual tool execution is delegated to a Runner. The default runner reports
// the sandbox as not provisioned, which is the correct behaviour until the
// rootfs/WSL execution environment is wired up (see internal/claudeinject).
type requestState struct {
	id     string
	credit int
	seq    int
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
}

// session is the per-worker request stream state shared across handle calls.
type session struct {
	mu     sync.Mutex
	reqs   map[string]*requestState
	active sync.WaitGroup
	// Runner executes tool requests; nil means "sandbox not provisioned".
	runner Runner
}

func newSession(runner Runner) *session {
	return &session{reqs: make(map[string]*requestState), runner: runner}
}

// Runner executes a tool request and streams its response. The worker calls
// emit(headers) exactly once before any body chunk, then write(chunk) zero or
// more times, and finally the returned error (nil = success) terminates the
// stream. An error before emit produces an "error" frame; after emit it aborts
// the in-flight stream.
type Runner interface {
	Run(op string, http Frame, body []byte, emit func(headers Frame), write func(chunk []byte)) error
}

type contextRunner interface {
	RunContext(context.Context, string, Frame, []byte, func(Frame), func([]byte)) error
}

// handle processes one inbound frame with full request-stream state.
func (s *session) handle(f Frame, w *Writer, g *Grant) error {
	typ, _ := f["type"].(string)
	id, _ := f["id"].(string)

	switch typ {
	case "auth.bind", "auth.install":
		return w.SendAuthAck(id, true)
	case "probe":
		return w.SendProbe(id, Frame{
			"observations": []any{},
			"workerId":     g.LaunchID,
		})
	case "auth.revoke":
		return w.SendAuthAck(id, true)
	case "close":
		return io.EOF
	case "open":
		return s.open(f, w)
	case "cancel":
		return s.cancel(id, w)
	case "credit":
		return s.credit(f, w)
	default:
		if id != "" {
			return w.SendAuthAck(id, true)
		}
		return nil
	}
}

// Only the producer waits for credit. The input loop must remain available to
// receive cancels, credits and shutdown even when the upstream is blocked.
func (s *session) open(f Frame, w *Writer) error {
	id, _ := f["id"].(string)
	if id == "" {
		return errors.New("open missing id")
	}

	// Initial credit seeded by the peer (default FRAME_BYTES if absent).
	credit := frameBytes
	if c, ok := f["credit"].(float64); ok && c >= 0 {
		credit = int(min(c, windowBytes))
	}

	s.mu.Lock()
	if _, exists := s.reqs[id]; exists {
		s.mu.Unlock()
		return w.Write(Frame{"type": "error", "id": id, "code": "duplicate_request"})
	}
	if len(s.reqs) >= defaultCapacity {
		s.mu.Unlock()
		return w.Write(Frame{"type": "error", "id": id, "code": "worker_busy"})
	}
	ctx, cancel := context.WithCancel(context.Background())
	rs := &requestState{id: id, credit: credit, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1)}
	s.reqs[id] = rs
	s.mu.Unlock()

	// Admit the request.
	if err := w.Write(Frame{"type": "accepted", "id": id}); err != nil {
		s.remove(id)
		return err
	}

	op, _ := f["operation"].(string)
	http, _ := f["http"].(Frame)
	body, _ := f["body"].([]byte)
	if body == nil {
		// body may arrive as a JSON string for some operations.
		if bs, ok := f["body"].(string); ok {
			body = []byte(bs)
		}
	}

	runner := s.runner
	if runner == nil {
		runner = notProvisionedRunner{}
	}

	s.active.Go(func() {
		defer cancel()
		if ctx.Err() != nil {
			return
		}
		headersSent := false
		var sendErr error
		emit := func(h Frame) {
			if !headersSent && sendErr == nil {
				headersSent = true
				if sendErr = s.emitHeaders(w, rs, h); sendErr != nil {
					cancel()
				}
			}
		}
		write := func(chunk []byte) {
			if sendErr == nil {
				if sendErr = s.emitChunk(w, rs, chunk); sendErr != nil {
					cancel()
				}
			}
		}
		var err error
		if r, ok := runner.(contextRunner); ok {
			err = r.RunContext(ctx, op, http, body, emit, write)
		} else {
			err = runner.Run(op, http, body, emit, write)
		}
		if sendErr != nil {
			err = sendErr
		}
		last := Frame{"type": "end", "id": id, "outcome": "completed"}
		if err != nil {
			last = Frame{"type": "error", "id": id, "code": sanitizeCode(err.Error())}
		}
		_ = w.writeWhen(last, func() bool { return s.current(rs, true) })
	})
	return nil
}

// Called only when the frame is at the front of the serialized stream.
// No output operation runs under the session mutex. A cancellation can
// remove the ID immediately, and no old frame can follow its cancel_ack.
func (s *session) current(rs *requestState, final bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reqs[rs.id] != rs {
		return false
	}
	if final {
		delete(s.reqs, rs.id)
	}
	return true
}

func (s *session) close() {
	s.mu.Lock()
	for id, rs := range s.reqs {
		delete(s.reqs, id)
		rs.cancel()
	}
	s.mu.Unlock()
}

// emitHeaders sends the response headers frame.
func (s *session) emitHeaders(w *Writer, rs *requestState, h Frame) error {
	out := Frame{"type": "headers", "id": rs.id}
	if h != nil {
		if status, ok := h["status"]; ok {
			out["status"] = status
		}
		if headers, ok := h["headers"]; ok {
			out["headers"] = headers
		}
	}
	if _, ok := out["status"]; !ok {
		out["status"] = 200
	}
	return w.writeWhen(out, func() bool { return s.current(rs, false) })
}

// Hold only the producer's current read buffer until it has been consumed.
// RelayRunner reuses this buffer on its next Read.
func (s *session) emitChunk(w *Writer, rs *requestState, chunk []byte) error {
	for len(chunk) > 0 {
		s.mu.Lock()
		if s.reqs[rs.id] != rs {
			s.mu.Unlock()
			return context.Canceled
		}
		n := min(rs.credit, frameBytes, len(chunk))
		if n == 0 {
			s.mu.Unlock()
			select {
			case <-rs.ctx.Done():
				return rs.ctx.Err()
			case <-time.After(30 * time.Second):
				return errors.New("credit_timeout")
			case <-rs.wake:
				continue
			}
		}
		rs.credit -= n
		rs.seq++
		seq := rs.seq
		s.mu.Unlock()
		err := w.writeWhen(Frame{
			"type": "chunk",
			"id":   rs.id,
			"seq":  seq,
			"data": base64.StdEncoding.EncodeToString(chunk[:n]),
		}, func() bool { return s.current(rs, false) })
		if err != nil {
			return err
		}
		chunk = chunk[n:]
	}
	return nil
}

// credit handles an inbound credit frame replenishing the outstanding window.
func (s *session) credit(f Frame, w *Writer) error {
	id, _ := f["id"].(string)
	b, ok := f["bytes"].(float64)
	if !ok || b < 1 {
		return nil
	}
	s.mu.Lock()
	rs := s.reqs[id]
	if rs == nil {
		s.mu.Unlock()
		return nil
	}
	rs.credit = min(rs.credit+int(min(b, windowBytes)), windowBytes)
	select {
	case rs.wake <- struct{}{}:
	default:
	}
	s.mu.Unlock()
	return nil
}

func (s *session) remove(id string) {
	s.mu.Lock()
	rs := s.reqs[id]
	if rs != nil {
		delete(s.reqs, id)
		rs.cancel()
	}
	s.mu.Unlock()
}

// cancel handles an inbound cancel frame and acknowledges it.
func (s *session) cancel(id string, w *Writer) error {
	s.remove(id)
	if id != "" {
		return w.Write(Frame{"type": "cancel_ack", "id": id})
	}
	return nil
}

// sanitizeCode maps an arbitrary runner error string onto the peer's
// terminalCode() whitelist (/^[a-z0-9_]{1,64}$/).
func sanitizeCode(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(out) < 64; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == ' ' || c == '-' || c == '_':
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "upstream_failed"
	}
	return string(out)
}

// notProvisionedRunner reports the sandbox as not yet provisioned, the correct
// behaviour until the rootfs/WSL execution environment is wired up.
type notProvisionedRunner struct{}

func (notProvisionedRunner) Run(op string, http Frame, body []byte, emit func(Frame), write func([]byte)) error {
	// Emit an SSE/JSON error body so the peer gets a well-formed response rather
	// than a bare protocol error.
	emit(Frame{
		"status":  503,
		"headers": Frame{"content-type": "application/json"},
	})
	payload, _ := json.Marshal(Frame{
		"type": "error",
		"error": Frame{
			"type":    "api_error",
			"code":    "sandbox_not_provisioned",
			"message": "sandbox execution environment is not provisioned",
		},
	})
	write(payload)
	return nil
}
