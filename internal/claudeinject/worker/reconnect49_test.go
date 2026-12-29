package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type stalledOutput49 struct {
	bytes.Buffer
	entered chan struct{}
	release chan struct{}
	closed  bool
}

func (w *stalledOutput49) Write(data []byte) (int, error) {
	if bytes.Contains(data, []byte(`"type":"chunk"`)) {
		close(w.entered)
		<-w.release
	}
	return w.Buffer.Write(data)
}

func (w *stalledOutput49) Close() error { w.closed = true; return nil }

func TestWorker49CancelBlockedFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dst := &stalledOutput49{entered: make(chan struct{}), release: make(chan struct{})}
		out := newSessionOutput(strings.NewReader(""), dst)
		w := &Writer{output: out}
		s := newSession(echoRunner{})
		if err := s.open(Frame{"id": "local", "credit": float64(2)}, w); err != nil {
			t.Fatal(err)
		}
		<-dst.entered
		s.mu.Lock()
		rs := s.reqs["local"]
		s.mu.Unlock()
		done := make(chan error, 1)
		go func() { done <- s.cancel("local", w) }()
		synctest.Wait()
		if rs.ctx.Err() == nil {
			t.Error("blocked frame prevented request cancellation")
		}
		close(dst.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		s.active.Wait()
		out.stop(nil)
		<-out.done
		if dst.closed {
			t.Fatal("worker closed a borrowed output")
		}
		r := NewReader(dst)
		for _, kind := range []string{"accepted", "headers", "chunk", "cancel_ack"} {
			f, err := r.Next()
			if err != nil || f["type"] != kind {
				t.Fatalf("expected ordered %s frame", kind)
			}
		}
		if _, err := r.Next(); !errors.Is(err, io.EOF) {
			t.Fatal("old response arrived after cancel_ack")
		}
	})
}

type shortOutput49 struct{ closed bool }

func (w *shortOutput49) Write(data []byte) (int, error) { return len(data) - 1, nil }
func (w *shortOutput49) Close() error                   { w.closed = true; return nil }

func TestWorker49ShortWrite(t *testing.T) {
	w := &shortOutput49{}
	if err := serve(&Grant{}, echoRunner{}, strings.NewReader(""), w); !errors.Is(err, io.ErrShortWrite) || w.closed {
		t.Fatal("short write lost or borrowed writer closed")
	}
}

func TestWorker49NoCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		s := newSession(echoRunner{})
		defer s.close()
		w := NewWriter(&out)
		open := func(id string) {
			if err := s.open(Frame{"id": id, "credit": float64(0)}, w); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		for i := range defaultCapacity {
			open(fmt.Sprint(i))
		}
		open("overflow")
		synctest.Wait()
		if len(s.reqs) != defaultCapacity || strings.Contains(out.String(), "\"chunk\"") ||
			strings.Contains(out.String(), "\"end\"") || !strings.Contains(out.String(), "\"worker_busy\"") {
			t.Fatal("uncredited data, false completion or ignored request capacity")
		}
		if err := s.cancel("0", w); err != nil {
			t.Fatal(err)
		}
		open("0")
		if err := s.credit(Frame{"id": "0", "bytes": float64(11)}, w); err != nil {
			t.Fatal(err)
		}
		s.active.Wait()
		if time.Since(start) != 30*time.Second || len(s.reqs) != 0 {
			t.Fatal("expired requests were not released")
		}
		count := map[string]int{}
		for _, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte{'\n'}) {
			var f Frame
			if err := json.Unmarshal(line, &f); err != nil {
				t.Fatal("interleaved protocol frames")
			}
			count[fmt.Sprint(f["type"])]++
			if f["code"] == "credit_timeout" {
				count["timeout"]++
			}
		}
		if count["timeout"] != defaultCapacity-1 || count["end"] != 1 || count["chunk"] != 1 || count["cancel_ack"] != 1 {
			t.Fatalf("unexpected terminal frames: %v", count)
		}
	})
}
