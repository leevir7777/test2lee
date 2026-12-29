package sbx

import (
	"context"
	"errors"
	"io"
	"net"
	"sort"
	"sync"
	"time"
)

// The connection is acquired at launch. Closing a session never looks up a
// process by name, a terminal title, a reused PID or a user-supplied path.
type limaTerminalSession struct {
	conn net.Conn
	done chan struct{}
	stop sync.Once
}

func (s *Service) registerLimaTerminal(id clientWindowID, conn net.Conn) error {
	if id.kind != "terminal" || id.box == "" || id.created == "" || id.pid <= 1 || id.born <= 0 {
		return ErrInvalid
	}
	session := &limaTerminalSession{conn: conn, done: make(chan struct{})}
	if _, exists := s.limaTerminals.LoadOrStore(id, session); exists {
		return errClientWindowChanged
	}
	go func() {
		var b [1]byte
		_, _ = conn.Read(b[:]) // The helper closes only after it has reaped its child.
		_ = conn.Close()
		s.limaTerminals.CompareAndDelete(id, session)
		close(session.done)
	}()
	return nil
}

func (s *Service) limaTerminalWindows(sb *Sandbox) []clientWindow {
	rows := []clientWindow{}
	s.limaTerminals.Range(func(k, v any) bool {
		id := k.(clientWindowID)
		if id.box == sb.ID && id.created == sb.CreatedAt {
			rows = append(rows, clientWindow{id: id, State: "running"})
		}
		return true
	})
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].id, rows[j].id
		return a.born < b.born || a.born == b.born && a.pid < b.pid
	})
	return rows
}

func (session *limaTerminalSession) requestStop() {
	session.stop.Do(func() {
		_ = session.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(session.conn, "q"); err != nil {
			if unix, ok := session.conn.(*net.UnixConn); ok {
				_ = unix.CloseWrite()
			}
		}
	})
}

func waitLimaTerminal(ctx context.Context, session *limaTerminalSession) error {
	select {
	case <-session.done:
		return nil
	case <-ctx.Done():
		return errors.New("终端会话尚未退出，请刷新后重试")
	}
}

func (s *Service) controlLimaTerminal(ctx context.Context, id clientWindowID, closing bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !closing || id.kind != "terminal" {
		return errClientWindowChanged
	}
	row, ok := s.limaTerminals.Load(id)
	if !ok {
		return errClientWindowChanged
	}
	session := row.(*limaTerminalSession)
	session.requestStop()
	check, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return waitLimaTerminal(check, session)
}

func (s *Service) stopLimaTerminals(ctx context.Context, box string, closeSessions bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if box == "" {
		return ErrInvalid
	}
	// Stop and launch are serialized by the existing per-sandbox operation lock.
	var sessions []*limaTerminalSession
	s.limaTerminals.Range(func(k, v any) bool {
		if k.(clientWindowID).box == box {
			sessions = append(sessions, v.(*limaTerminalSession))
		}
		return true
	})
	if !closeSessions && len(sessions) > 0 {
		return errors.New("沙箱内仍有终端会话")
	}
	check, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for _, session := range sessions {
		session.requestStop()
	}
	for _, session := range sessions {
		if err := waitLimaTerminal(check, session); err != nil {
			return err
		}
	}
	return ctx.Err()
}
