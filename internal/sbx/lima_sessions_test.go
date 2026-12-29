package sbx

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestLimaTerminalMultiSession(t *testing.T) {
	s := new(Service)
	a, b := NewSandbox("one"), NewSandbox("two")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	add := func(box *Sandbox, pid int) clientWindowID {
		id := clientWindowID{box: box.ID, created: box.CreatedAt, kind: "terminal", pid: pid, born: int64(pid) * 1000}
		server, peer := net.Pipe()
		t.Cleanup(func() { server.Close(); peer.Close() })
		if err := s.registerLimaTerminal(id, server); err != nil {
			t.Fatal(err)
		}
		go func() {
			defer peer.Close()
			var request [1]byte
			if _, err := io.ReadFull(peer, request[:]); err == nil && request[0] != 'q' {
				t.Error("unexpected terminal control")
			}
		}()
		return id
	}
	first := add(a, 101)
	second := add(a, 102)
	other := add(b, 103)
	rows := s.limaTerminalWindows(a)
	if len(rows) != 2 || rows[0].id != first || rows[1].id != second || len(s.limaTerminalWindows(b)) != 1 {
		t.Fatal("session scope")
	}
	stale := first
	stale.born++
	if err := s.controlLimaTerminal(ctx, stale, true); !errors.Is(err, errClientWindowChanged) {
		t.Fatal("accepted stale token")
	}
	if err := s.controlLimaTerminal(ctx, first, false); !errors.Is(err, errClientWindowChanged) {
		t.Fatal("unsupported action")
	}
	if err := s.controlLimaTerminal(ctx, first, true); err != nil {
		t.Fatal(err)
	}
	if rows = s.limaTerminalWindows(a); len(rows) != 1 || rows[0].id != second {
		t.Fatal("wrong tab closed")
	}
	if err := s.stopLimaTerminals(ctx, a.ID, false); err == nil {
		t.Fatal("missed open terminal")
	}
	if err := s.stopLimaTerminals(ctx, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.stopLimaTerminals(ctx, a.ID, false); err != nil {
		t.Fatal(err)
	}
	if rows = s.limaTerminalWindows(b); len(rows) != 1 || rows[0].id != other {
		t.Fatal("closed another VM's session")
	}
	if err := s.stopLimaTerminals(ctx, b.ID, true); err != nil {
		t.Fatal(err)
	}
}

func TestLimaTerminalCloseRequiresExit(t *testing.T) {
	s := new(Service)
	id := clientWindowID{box: "test", created: "first", kind: "terminal", pid: 101, born: 100}
	server, peer := net.Pipe()
	defer server.Close()
	defer peer.Close()
	if err := s.registerLimaTerminal(id, server); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() { var request [1]byte; _, _ = io.ReadFull(peer, request[:]); cancel() }()
	if err := s.controlLimaTerminal(ctx, id, true); err == nil {
		t.Fatal("reported closure before helper exit")
	}
	peer.Close()
	if err := s.stopLimaTerminals(t.Context(), id.box, true); err != nil {
		t.Fatal(err)
	}
}
