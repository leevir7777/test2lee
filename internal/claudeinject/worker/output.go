package worker

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// The split SDK allows 5s for a control reply. A blocked OS write must
// not retain the subprocess indefinitely even if stdin stays open.
const outputTimeout = 4 * time.Second

var errOutputBlocked = errors.New("worker output stalled")

type outgoingFrame struct {
	data  []byte
	valid func() bool
	reply chan error
}

// One writer, no output backlog. Each of the at most 16 admitted producers
// and the control loop can hold just one pending frame until it is written.
type sessionOutput struct {
	queue         chan outgoingFrame
	stopped       chan struct{}
	done          chan struct{}
	once          sync.Once
	err           error // published by closing stopped
	stdin, stdout *os.File
	writing       atomic.Bool
}

func newSessionOutput(in io.Reader, out io.Writer) *sessionOutput {
	p := &sessionOutput{queue: make(chan outgoingFrame), stopped: make(chan struct{}), done: make(chan struct{})}
	// Only a dedicated worker using both of its process pipes owns them.
	// Never close a caller's files, custom streams or console handles.
	if r, ok := in.(*os.File); ok && r != nil && r == os.Stdin {
		if w, ok := out.(*os.File); ok && w != nil && w == os.Stdout {
			ri, re := r.Stat()
			wi, we := w.Stat()
			if re == nil && we == nil && ri.Mode()&os.ModeNamedPipe != 0 && wi.Mode()&os.ModeNamedPipe != 0 {
				p.stdin, p.stdout = r, w
			}
		}
	}
	go p.run(out)
	return p
}

func (p *sessionOutput) stop(cause error) {
	p.once.Do(func() {
		p.err = cause
		close(p.stopped)
		if p.stdout != nil && p.writing.Load() {
			_ = p.stdout.Close()
		}
		if cause != nil && p.stdin != nil {
			// Wake an input loop waiting for the next credit or command.
			_ = p.stdin.Close()
		}
	})
}

func (p *sessionOutput) run(out io.Writer) {
	defer close(p.done)
	for {
		select {
		case <-p.stopped:
			return
		case f := <-p.queue:
			if f.valid != nil && !f.valid() {
				f.reply <- io.ErrClosedPipe
				continue
			}
			p.writing.Store(true)
			select {
			case <-p.stopped:
				return
			default:
			}
			watch := time.AfterFunc(outputTimeout, func() { p.stop(errOutputBlocked) })
			n, err := out.Write(f.data)
			watch.Stop()
			p.writing.Store(false)
			if err == nil && n != len(f.data) {
				err = io.ErrShortWrite
			}
			if err != nil {
				p.stop(err)
				return
			}
			f.reply <- nil
		}
	}
}

func (p *sessionOutput) send(data []byte, valid func() bool) error {
	if len(data) > maxFrameBytes+1 {
		err := errors.New("outgoing worker frame exceeds limit")
		p.stop(err)
		return err
	}
	f := outgoingFrame{data: data, valid: valid, reply: make(chan error, 1)}
	select {
	case p.queue <- f:
		select {
		case err := <-f.reply:
			return err
		case <-p.stopped:
		}
	case <-p.stopped:
	}
	if p.err != nil {
		return p.err
	}
	return io.ErrClosedPipe
}
