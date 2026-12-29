package sbx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject/worker"
	"golang.org/x/net/proxy"
)

// DefaultAPIBase is where Claude Code's requests go when the split SDK hands
// the worker only a path.
const DefaultAPIBase = "https://api.anthropic.com"

// RelayRunner is the worker's tool Runner: it sends each request the split SDK
// opens through the sandbox's proxy, so the Claude session egresses with the
// sandbox's identity, DNS and telemetry blocks, and streams the answer back.
type RelayRunner struct {
	Proxy              string // host:port of the sandbox's guest SOCKS inbound
	Username, Password string
	APIBase            string // scheme://host the request paths hang under
}

// relayChunk is the largest piece the response body is streamed in; it fits
// the peer's frame credit.
const relayChunk = 16 * 1024

func (r *RelayRunner) client() (*http.Client, error) {
	auth := &proxy.Auth{User: r.Username, Password: r.Password}
	dialer, err := proxy.SOCKS5("tcp", r.Proxy, auth, proxy.Direct)
	if err != nil {
		return nil, err
	}
	ctxDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("sbx: socks dialer cannot dial with a context")
	}
	transport := &http.Transport{
		DialContext:        ctxDialer.DialContext,
		DisableCompression: true, // the body is streamed as it arrives
		ForceAttemptHTTP2:  true,
	}
	return &http.Client{Transport: transport}, nil
}

// Run performs one request. It emits the status and headers once the answer
// starts, then writes the body as it is read, and returns nil when the body
// ended.
func (r *RelayRunner) Run(op string, req worker.Frame, body []byte, emit func(worker.Frame), write func([]byte)) error {
	return r.RunContext(context.Background(), op, req, body, emit, write)
}

// Keep the request tied to the worker session, including while waiting for
// the upstream's first bytes. Disconnecting must not replay an operation.
func (r *RelayRunner) RunContext(parent context.Context, op string, req worker.Frame, body []byte, emit func(worker.Frame), write func([]byte)) error {
	method, _ := req["method"].(string)
	if method == "" {
		method = http.MethodPost
	}
	target := r.target(req)
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("invalid_request: %w", err)
	}
	if len(body) > 0 && request.Header.Get("content-type") == "" {
		request.Header.Set("content-type", "application/json")
	}
	if headers, ok := req["headers"].(worker.Frame); ok {
		for name, value := range headers {
			request.Header.Set(name, headerValue(value))
		}
	}
	request.Header.Set("accept-encoding", "identity") // chunks go back uncompressed

	client, err := r.client()
	if err != nil {
		return err
	}
	resp, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("upstream_unreachable: %v", err)
	}
	defer resp.Body.Close()

	headers := worker.Frame{}
	for name, values := range resp.Header {
		if strings.EqualFold(name, "content-length") || strings.EqualFold(name, "content-encoding") {
			continue
		}
		headers[strings.ToLower(name)] = strings.Join(values, ", ")
	}
	emit(worker.Frame{"status": resp.StatusCode, "headers": headers})

	buf := make([]byte, relayChunk)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("upstream_interrupted: %v", err)
		}
	}
}

// target resolves the request's address: an absolute URL as given, otherwise
// the path under the API base, or under the host the request names.
func (r *RelayRunner) target(req worker.Frame) string {
	path, _ := req["path"].(string)
	if u, err := url.Parse(path); err == nil && u.Scheme != "" && u.Host != "" {
		return path
	}
	base := r.APIBase
	if base == "" {
		base = DefaultAPIBase
	}
	if host, _ := req["host"].(string); host != "" {
		base = "https://" + host
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return strings.TrimRight(base, "/") + path
}

// headerValue renders a request header as the split SDK packed it: a string,
// or a list joined with commas.
func headerValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	case []string:
		return strings.Join(value, ", ")
	case []any:
		parts := make([]string, len(value))
		for i, p := range value {
			parts[i] = fmt.Sprint(p)
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprint(v)
}
