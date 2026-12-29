package sbx

import (
	"context"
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
	listener                                                     net.Listener
	server                                                       *http.Server
	ctx                                                          context.Context
	cancel                                                       context.CancelFunc
	dial                                                         proxy.ContextDialer
	peer                                                         func(context.Context, string, string) bool
	current                                                      func(context.Context) bool
	accepted, vendor, received                                   atomic.Int64
	rejectedTarget, rejectedPeer, rejectedMethod, failedUpstream atomic.Int64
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
		r.rejectedPeer.Add(1)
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
	go func() {
		_, _ = io.Copy(up, buf.Reader)
		if stream, ok := up.(interface{ CloseWrite() error }); ok {
			_ = stream.CloseWrite()
		} else {
			up.Close()
		}
	}()
	dst := io.Writer(client)
	if vendor {
		dst = desktopByteCounter{client, &r.received}
	}
	_, _ = io.Copy(dst, up)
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
