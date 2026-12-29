package sbx

import (
	"bytes"
	"strconv"
	"sync"
	"time"
)

// Only for a disposable Xray process reading the fixed diagnostic services.
// Keep normal runtime logs unchanged. Never publish text from the process.
// Session numbers are ephemeral and only used to separate an internal
// redial from a request to a different provider.
type xrayProbeEvents struct {
	mu            sync.Mutex
	warnings      proxyDiagnosticBuffer
	pending       []byte
	skip          bool
	start         time.Time
	firstRedialMS int64
	firstTCPMS    int64
	flows         map[uint64]xrayProbeFlow
}

type xrayProbeFlow struct {
	dials     int
	forwarded bool
	forwardMS int64
}

func (l *xrayProbeEvents) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	size := len(p)
	for len(p) > 0 {
		part, rest, ended := bytes.Cut(p, []byte{'\n'})
		p = rest
		if !l.skip && len(l.pending)+len(part) <= 4096 {
			l.pending = append(l.pending, part...)
		} else {
			l.skip = true
		}
		if ended {
			if !l.skip {
				l.observe(l.pending)
			}
			clear(l.pending)
			l.pending = l.pending[:0]
			l.skip = false
		}
	}
	return size, nil
}

func (l *xrayProbeEvents) observe(line []byte) {
	_, body, ok := bytes.Cut(line, []byte("[Info] ["))
	if !ok {
		if !bytes.Contains(line, []byte("[Info]")) {
			// Preserve the existing bounded warning classifier, excluding
			// informational lines so a target name cannot affect it.
			_, _ = l.warnings.Write(line)
			_, _ = l.warnings.Write([]byte{'\n'})
		}
		return
	}
	raw, event, ok := bytes.Cut(body, []byte("] "))
	if !ok || len(raw) > 20 {
		return
	}
	id, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || id == 0 {
		return
	}
	f, exists := l.flows[id]
	if bytes.HasPrefix(event, []byte("proxy/socks: TCP Connect request")) {
		if !exists && len(l.flows) < 8 {
			if l.flows == nil {
				l.flows = make(map[uint64]xrayProbeFlow)
			}
			l.flows[id] = f
		}
		return
	}
	if !exists || f.forwarded {
		return
	}
	switch {
	case bytes.HasPrefix(event, []byte("transport/internet/tcp: dialing TCP ")):
		f.dials++
		if f.dials == 2 && l.firstRedialMS == 0 && !l.start.IsZero() {
			l.firstRedialMS = max(1, time.Since(l.start).Milliseconds())
		}
	case bytes.HasPrefix(event, []byte("proxy/vless/outbound: tunneling request ")):
		if f.dials == 0 {
			return
		}
		f.forwarded = true
		if !l.start.IsZero() {
			f.forwardMS = time.Since(l.start).Milliseconds()
		}
	default:
		return
	}
	l.flows[id] = f
}

// The table sampler sees all requests made by this temporary core. An
// observation is scoped to the whole check, never to an individual request.
func (l *xrayProbeEvents) sampleTCP(sample func() bool) func() bool {
	if sample == nil {
		return nil
	}
	return func() bool {
		if !sample() {
			return false
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.firstTCPMS == 0 && !l.start.IsZero() {
			l.firstTCPMS = max(1, time.Since(l.start).Milliseconds())
		}
		return true
	}
}

func (l *xrayProbeEvents) annotate(d *NodeDiagnostics) {
	if d == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	d.CoreDials, d.CoreRedials, d.CoreForwards, d.FirstForwardMS = 0, 0, 0, 0
	d.FirstRedialMS = l.firstRedialMS
	if d.NodeTCP {
		d.FirstNodeTCPMS = l.firstTCPMS
	}
	for _, f := range l.flows {
		d.CoreDials += f.dials
		d.CoreRedials += max(0, f.dials-1)
		if f.forwarded {
			if d.CoreForwards == 0 || d.FirstForwardMS > f.forwardMS {
				d.FirstForwardMS = f.forwardMS
			}
			d.CoreForwards++
		}
	}
}
