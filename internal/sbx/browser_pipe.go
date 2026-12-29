package sbx

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Chromium's JSON pipe protocol uses NUL-terminated UTF-8 messages. Only the
// child gets the read end for requests and the write end for responses.
type browserPipe struct {
	reader  *bufio.Scanner
	in, out *os.File
	once    sync.Once
	handles string
}

func startBrowserPipe(cmd *exec.Cmd, workDir string) (*browserPipe, error) {
	childRead, requests, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer childRead.Close()
	responses, childWrite, err := os.Pipe()
	if err != nil {
		requests.Close()
		return nil, err
	}
	defer childWrite.Close()
	p := &browserPipe{in: responses, out: requests, reader: bufio.NewScanner(responses)}
	p.reader.Buffer(make([]byte, 64<<10), 32<<20)
	p.reader.Split(splitBrowserMessage)
	if p.handles, err = inheritBrowserPipe(cmd, childRead, childWrite); err != nil {
		p.Close()
		return nil, err
	}
	if err = startManagedClient(cmd, workDir); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func splitBrowserMessage(data []byte, eof bool) (int, []byte, error) {
	if end := bytes.IndexByte(data, 0); end >= 0 {
		return end + 1, data[:end], nil
	}
	if eof && len(data) > 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return 0, nil, nil
}

func (p *browserPipe) ReadMessage() (int, []byte, error) {
	if p.reader.Scan() {
		return 1, p.reader.Bytes(), nil
	}
	if err := p.reader.Err(); err != nil {
		return 0, nil, err
	}
	return 0, nil, io.EOF
}

func (p *browserPipe) WriteJSON(msg any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	// Anonymous Windows pipes have no write deadline. Bound backpressure even
	// if Chromium stops reading. The session owns this pair exclusively.
	done := make(chan error, 1)
	go func() { _, e := p.out.Write(append(data, 0)); done <- e }()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case err = <-done:
		return err
	case <-timer.C:
		go p.Close()
		return errors.New("browser pipe write timeout")
	}
}

func (p *browserPipe) Close() error {
	p.once.Do(func() { p.out.Close(); p.in.Close() })
	return nil
}

// Only this process can hold a live session. PID, file records, flags and
// legacy port numbers alone confer no authority to attach or navigate.
type browserControl struct {
	req     browserLocaleRequest
	handles string
	session *tzCDP
	ready   atomic.Bool
}

var browserControls sync.Map // browser PID -> *browserControl

func bindBrowserControl(req browserLocaleRequest, p *browserPipe) *browserControl {
	s := &tzCDP{ws: p, done: make(chan struct{}), pages: map[string]*tzPage{}, pending: map[int]chan tzReply{}, tz: req.Want.Timezone, locale: req.Want.Lang}
	req.Pages = nil
	c := &browserControl{req: req, handles: p.handles, session: s}
	browserControls.Store(req.PID, c)
	go func() { s.readLoop(); browserControls.CompareAndDelete(req.PID, c) }()
	return c
}

func browserControlFor(dir string, pid, debug int) *browserControl {
	v, ok := browserControls.Load(pid)
	if !ok {
		return nil
	}
	c := v.(*browserControl)
	if c.req.Debug != debug || !sameBrowserProfilePath(c.req.Want.ProfileDir, filepath.Join(dir, "fingerprint-profile")) ||
		c.req.Created <= 0 || processCreationMS(pid) != c.req.Created || c.session.isClosed() {
		return nil
	}
	return c
}

func (r browserLocaleRequest) control() *browserControl {
	c := browserControlFor(filepath.Dir(r.Want.ProfileDir), r.PID, r.Debug)
	if c == nil || r.Created != c.req.Created || r.Want != c.req.Want || !sameBrowserProfilePath(r.Exe, c.req.Exe) {
		return nil
	}
	return c
}

func browserLocaleReady(dir string, pid, debug int) bool {
	c := browserControlFor(dir, pid, debug)
	return c != nil && c.ready.Load()
}
