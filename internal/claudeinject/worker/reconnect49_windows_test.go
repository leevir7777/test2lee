package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Exercise the Windows launcher contract in a disposable child. No HTTP client,
// account, workstation profile or installed application is used.
type stream49 struct{}

func (stream49) Run(op string, _ Frame, _ []byte, emit func(Frame), write func([]byte)) error {
	emit(Frame{"status": 200})
	if op == "exit" {
		write([]byte("partial"))
		os.Exit(49)
	}
	if op == "stalled" {
		if err := os.WriteFile("writing", nil, 0600); err != nil {
			return err
		}
		write(bytes.Repeat([]byte("x"), windowBytes))
		return nil
	}
	// The actual relay reuses its read buffer for successive calls to write.
	buf := []byte("aaaaaaaa")
	write(buf)
	copy(buf, "bbbbbbbb")
	write(buf)
	copy(buf, "cccccccc")
	return nil
}

func TestWorker49Child(t *testing.T) {
	if os.Getenv("LEE_QA_WORKER49") != "local-stream" {
		t.Skip("private fixture process")
	}
	err := RunWithGrant(0, os.Stdin, os.Stdout, stream49{})
	if errors.Is(err, errOutputBlocked) {
		os.Exit(51)
	}
	if err != nil {
		os.Exit(50)
	}
	os.Exit(0)
}

type peer49 struct {
	in   io.WriteCloser
	out  *Reader
	cmd  *exec.Cmd
	t    *testing.T
	pipe io.ReadCloser
}

func newPeer49(t *testing.T) *peer49 {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestWorker49Child$")
	cmd.Dir = t.TempDir()
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var data [48]byte
	if _, err := rand.Read(data[:]); err != nil {
		t.Fatal(err)
	}
	grant := Grant{LaunchID: hex.EncodeToString(data[:16]), Key: base64.RawURLEncoding.EncodeToString(data[16:])}
	raw, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = []string{"LEE_QA_WORKER49=local-stream", "CS_WORKER_GRANT=" + string(raw), "SystemRoot=" + os.Getenv("SystemRoot"), "TEMP=" + cmd.Dir, "TMP=" + cmd.Dir}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = in.Close()
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	})
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &peer49{in, NewReader(out), cmd, t, out}
	if p.next("ready", "")["protocol"] != Protocol {
		t.Fatal("worker protocol mismatch")
	}
	p.send(Frame{"type": "probe", "id": "probe"})
	if p.next("probe", "probe")["workerId"] != grant.LaunchID {
		t.Fatal("wrong worker identity")
	}
	return p
}

func stalledWorker49(t *testing.T) *peer49 {
	t.Helper()
	p := newPeer49(t)
	p.start("stalled", windowBytes)
	for until := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(p.cmd.Dir, "writing")); err == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal("child did not begin the pipe write")
		}
	}
	// Stop reading stdout but keep the OS pipe open. A single 16 KiB chunk
	// exceeds the default Windows anonymous pipe capacity.
	time.Sleep(150 * time.Millisecond)
	return p
}

func TestWorker49BlockedWindowsPipe(t *testing.T) {
	p := stalledWorker49(t)
	_ = p.in.Close()
	wait := make(chan error, 1)
	go func() { wait <- p.cmd.Wait() }()
	select {
	case err := <-wait:
		if err != nil {
			t.Fatal("worker did not exit cleanly on input EOF:", err)
		}
		t.Log("child exited on EOF with the unread output pipe left open")
	case <-time.After(2 * time.Second):
		_ = p.pipe.Close()
		<-wait
		t.Fatal("input EOF hung until the parent also closed its output reader")
	}
}

func TestWorker49WindowsOutputFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
	}{{"reader_closed", 50}, {"both_pipes_open", 51}} {
		t.Run(tc.name, func(t *testing.T) {
			p := stalledWorker49(t)
			if tc.code == 50 {
				_ = p.pipe.Close()
			}
			if err := p.cmd.Wait(); err == nil || p.cmd.ProcessState.ExitCode() != tc.code {
				t.Fatalf("expected worker output failure %d with open stdin, got %v", tc.code, err)
			}
		})
	}
}

func (p *peer49) send(f Frame) {
	p.t.Helper()
	if err := NewWriter(p.in).Write(f); err != nil {
		p.t.Fatal(err)
	}
}

func (p *peer49) next(kind, id string) Frame {
	p.t.Helper()
	f, err := p.out.Next()
	if err != nil {
		p.t.Fatal(err)
	}
	if f["type"] != kind || id != "" && f["id"] != id {
		p.t.Fatalf("expected %s, got %v or wrong request", kind, f["type"])
	}
	return f
}

func (p *peer49) start(op string, credit int) {
	p.t.Helper()
	p.send(Frame{"type": "open", "id": "local", "credit": credit, "operation": op})
	p.next("accepted", "local")
	p.next("headers", "local")
}

func (p *peer49) chunk(seq int, want string) {
	p.t.Helper()
	f := p.next("chunk", "local")
	encoded, _ := f["data"].(string)
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || f["seq"] != float64(seq) || !bytes.Equal(b, []byte(want)) {
		p.t.Fatal("wrong chunk sequence, byte credit or response data")
	}
}

func (p *peer49) finish(code int) {
	p.t.Helper()
	_ = p.in.Close()
	if _, err := p.out.Next(); !errors.Is(err, io.EOF) {
		p.t.Fatal("unexpected output on EOF")
	}
	_ = p.cmd.Wait()
	if p.cmd.ProcessState.ExitCode() != code {
		p.t.Fatal("unexpected worker exit")
	}
}

func TestWorker49Reconnect(t *testing.T) {
	aborted := newPeer49(t)
	aborted.start("exit", 16)
	aborted.chunk(1, "partial")
	aborted.finish(49)
	t.Log("child exited mid-stream without reporting completion")
	next := newPeer49(t)
	// A fresh worker must not replay the interrupted request on stale credit.
	next.send(Frame{"type": "credit", "id": "local", "bytes": 16})
	next.send(Frame{"type": "probe", "id": "idle"})
	next.next("probe", "idle")
	next.start("data", 8)
	next.chunk(1, "aaaaaaaa")
	next.send(Frame{"type": "credit", "id": "local", "bytes": 3})
	next.chunk(2, "bbb")
	next.send(Frame{"type": "credit", "id": "local", "bytes": 5})
	next.chunk(3, "bbbbb")
	if next.next("end", "local")["outcome"] != "completed" {
		t.Fatal("incomplete stream")
	}
	t.Log("new grant and reused request ID accepted only after explicit open, all bytes verified")
	next.start("data", 8)
	next.chunk(1, "aaaaaaaa")
	next.send(Frame{"type": "cancel", "id": "local"})
	next.next("cancel_ack", "local")
	next.send(Frame{"type": "credit", "id": "local", "bytes": 8})
	next.send(Frame{"type": "probe", "id": "idle"})
	next.next("probe", "idle")
	next.start("data", 8)
	next.chunk(1, "aaaaaaaa")
	next.finish(0)
	t.Log("cancel and parent EOF both discarded pending bytes without a false completion")
}
