package sbx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// The macOS app speaks HTTP CONNECT. Its upstream is always the already
// selected sandbox SOCKS socket. This adapter has no system/direct transport,
// performs no DNS lookup on the host and never terminates TLS.
type desktopTunnel struct {
	listener                                                                                  net.Listener
	server                                                                                    *http.Server
	ctx                                                                                       context.Context
	cancel                                                                                    context.CancelFunc
	dial                                                                                      proxy.ContextDialer
	peer                                                                                      func(context.Context, string, string) bool
	current                                                                                   func(context.Context) bool
	accepted, vendor, received                                                                atomic.Int64
	applicationStreams, applicationReceived                                                   atomic.Int64
	rejectedTarget, rejectedPeer, rejectedMethod, failedUpstream                              atomic.Int64
	abandonedPeer, peerLookupFailed, peerTupleMissing, peerAncestryFailed, peerIdentityFailed atomic.Int64
}

func newDesktopTunnel(socks int) (*desktopTunnel, error) {
	if socks <= 0 || socks > 65535 {
		return nil, errDesktopRouteChanged
	}
	d, err := proxy.SOCKS5("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(socks)), nil, &net.Dialer{Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errDesktopRouteChanged
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &desktopTunnel{ctx: ctx, cancel: cancel, dial: cd, listener: l}
	r.server = &http.Server{
		Handler: r, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	return r, nil
}

func (r *desktopTunnel) endpoint() string { return "http://" + r.listener.Addr().String() }
func (r *desktopTunnel) start(peer func(context.Context, string, string) bool, current func(context.Context) bool) {
	r.peer, r.current = peer, current
	go func() {
		if e := r.server.Serve(r.listener); e != nil && !errors.Is(e, http.ErrServerClosed) {
			r.cancel()
		}
	}()
}
func (r *desktopTunnel) Close() error {
	r.cancel() // also terminates every already-hijacked TCP stream
	_ = r.listener.Close()
	return r.server.Close()
}

func desktopConnectHost(q *http.Request) (string, bool) {
	if q.Method != http.MethodConnect || q.RequestURI != q.Host || q.ContentLength != 0 || len(q.TransferEncoding) != 0 || q.Header.Get("Proxy-Authorization") != "" {
		return "", false
	}
	host, port, e := net.SplitHostPort(q.Host)
	host = strings.ToLower(host)
	if e != nil || port != "443" || len(host) > 253 || strings.HasSuffix(host, ".") {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	if desktopVendorName(host) || host == "claudeusercontent.com" || strings.HasSuffix(host, ".claudeusercontent.com") {
		return host, true
	}
	return "", false
}

func (r *desktopTunnel) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.forwardDesktop(w, q, limaARMGuest)
}

// Update checks and static asset downloads must never establish app readiness.
// This narrows proof only. It does not change which destinations may be used.
func desktopApplicationHost(host string) bool {
	switch host {
	case "claude.ai", "www.claude.ai", "api.claude.ai", "api.anthropic.com":
		return true
	}
	return false
}

func (r *desktopTunnel) observedBytes() int64 {
	if limaARMGuest {
		return r.applicationReceived.Load()
	}
	return r.received.Load()
}

func (r *desktopTunnel) forwardDesktop(w http.ResponseWriter, q *http.Request, applicationProof bool) {
	if r.ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	host, ok := desktopConnectHost(q)
	if !ok {
		if q.Method != http.MethodConnect {
			r.rejectedMethod.Add(1)
		} else {
			r.rejectedTarget.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.peer == nil || r.current == nil || !r.peer(q.Context(), q.RemoteAddr, r.listener.Addr().String()) {
		// A client may cancel a speculative CONNECT while macOS is still
		// determining its owner. Keep denying the request in either case.
		if applicationProof && q.Context().Err() == context.Canceled {
			r.abandonedPeer.Add(1)
		} else {
			r.rejectedPeer.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(q.Context(), 15*time.Second)
	defer cancel()
	if ctx.Err() != nil || !r.current(ctx) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	up, e := r.dial.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if e != nil {
		r.failedUpstream.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer up.Close()
	if ctx.Err() != nil || !r.current(ctx) || r.ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	client, buf, e := http.NewResponseController(w).Hijack()
	if e != nil {
		return
	}
	defer client.Close()
	stop := context.AfterFunc(r.ctx, func() { client.Close(); up.Close() })
	defer stop()
	if _, e = fmt.Fprint(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	r.accepted.Add(1)
	vendor := desktopVendorName(host)
	if vendor {
		r.vendor.Add(1)
	}
	toServer, toApp := io.Writer(up), io.Writer(client)
	if vendor {
		toApp = desktopByteCounter{client, &r.received}
		if applicationProof && desktopApplicationHost(host) {
			flow := &desktopTLSFlow{relay: r}
			toServer = &desktopTLSWriter{dst: toServer, flow: flow}
			toApp = &desktopTLSWriter{dst: toApp, flow: flow, downstream: true}
		}
	}
	go func() {
		_, _ = io.Copy(toServer, buf.Reader)
		if stream, ok := up.(interface{ CloseWrite() error }); ok {
			_ = stream.CloseWrite()
		} else {
			up.Close()
		}
	}()
	_, _ = io.Copy(toApp, up)
}

type desktopByteCounter struct {
	dst   io.Writer
	total *atomic.Int64
}

func (c desktopByteCounter) Write(b []byte) (int, error) {
	n, e := c.dst.Write(b)
	c.total.Add(int64(n))
	return n, e
}

// Track TLS framing on this CONNECT stream alone. Never decrypt, persist or
// log payloads. A successful observation says nothing about the HTTP status,
// account, or the contents of any window. Unknown framing is still forwarded.
const (
	desktopTLSStart uint32 = iota
	desktopTLSClientHello
	desktopTLSServerHello
	desktopTLSFinished
	desktopTLSRequest
)

type desktopTLSFlow struct {
	relay *desktopTunnel
	phase atomic.Uint32
}

// Each direction has one writer. Only the handshake progress is shared.
type desktopTLSWriter struct {
	dst        io.Writer
	flow       *desktopTLSFlow
	downstream bool
	header     [5]byte
	offset     int
	before     uint32
	hello      byte
	changed    bool
	counted    bool
	pending    int
}

func (w *desktopTLSWriter) Write(p []byte) (int, error) {
	// A loopback peer may reply before Write returns. Advance framing
	// before forwarding, then publish only complete, delivered records.
	w.pending = 0
	if w.offset >= 0 {
		w.observe(p)
	}
	n, err := w.dst.Write(p)
	if n == len(p) && w.pending > 0 {
		if !w.counted {
			w.flow.relay.applicationStreams.Add(1)
			w.counted = true
		}
		w.flow.relay.applicationReceived.Add(int64(w.pending))
	}
	return n, err
}

func (w *desktopTLSWriter) observe(p []byte) {
	for len(p) > 0 {
		if w.offset == 0 {
			w.before, w.hello = w.flow.phase.Load(), 0
		}
		if w.offset < len(w.header) {
			n := copy(w.header[w.offset:], p)
			w.offset += n
			p = p[n:]
			if w.offset < len(w.header) {
				return
			}
		}
		kind, size := w.header[0], int(binary.BigEndian.Uint16(w.header[3:]))
		if (kind != 20 && kind != 22 && kind != 23) || w.header[1] != 3 ||
			w.header[2] < 1 || w.header[2] > 3 || size == 0 || size > 16384+2048 {
			w.offset = -1
			return
		}
		// The message type octet is read only for a cleartext hello.
		if kind == 22 && w.before < desktopTLSServerHello && w.offset == len(w.header) && len(p) > 0 {
			w.hello = p[0]
		}
		total := len(w.header) + size
		n := min(len(p), total-w.offset)
		w.offset += n
		p = p[n:]
		if w.offset == total {
			w.complete(kind, size)
			w.offset = 0
		}
	}
}

func (w *desktopTLSWriter) complete(kind byte, size int) {
	switch {
	case !w.downstream && w.before == desktopTLSStart && w.hello == 1 && size >= 38:
		w.flow.phase.Store(desktopTLSClientHello)
	case w.downstream && w.before == desktopTLSClientHello && w.hello == 2 && size >= 38:
		w.flow.phase.Store(desktopTLSServerHello)
	case !w.downstream && w.before == desktopTLSServerHello && kind == 20 && size == 1:
		w.changed = true
	case !w.downstream && w.before == desktopTLSServerHello && size >= 17 &&
		(kind == 23 || kind == 22 && w.changed):
		// TLS 1.3 wraps Finished as application data. TLS 1.2 sends it
		// as a protected handshake record following ChangeCipherSpec.
		w.flow.phase.Store(desktopTLSFinished)
	case !w.downstream && w.before == desktopTLSFinished && kind == 23 && size >= 17:
		w.flow.phase.Store(desktopTLSRequest)
	case w.downstream && w.before == desktopTLSRequest && kind == 23 && size > 19:
		// A TLS 1.3 close_notify can fit in a 19-byte ciphertext.
		w.pending += len(w.header) + size
	}
}
