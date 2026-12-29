package sbx

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSetupDownloadRequest(t *testing.T) {
	s := NewServer(newV030Service(t))
	for _, tc := range []struct {
		body string
		host bool
	}{
		{"", true}, {"{}", true}, {`{"egress_id":""}`, true},
		{`{"egress_id":"removed"}`, false}, {`{"egress_id":null}`, false},
		{`{"egress_id":" "}`, false}, {"null", false}, {`{} {}`, false},
		{`{"url":"https://invalid.example"}`, false}, {`{"egress_id":"","proxy":"untrusted"}`, false},
	} {
		r := httptest.NewRequest("POST", "/api/setup/rootfs/download", strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		called := false
		s.runSetupDownload(w, r, func(ctx context.Context, p Paths, c *http.Client, log func(string)) (EnvStatus, error) {
			called = true
			if c.Timeout != 0 || c.Transport.(*http.Transport).Proxy == nil {
				t.Fatal("host transport missing or fixed total timeout")
			}
			return EnvStatus{}, nil
		})
		if tc.host != called || (w.Code == 200) != tc.host {
			t.Errorf("body %q status=%d transfer=%v", tc.body, w.Code, called)
		}
	}
}

func TestSetupDownloadNoDirectFallback(t *testing.T) {
	var hit atomic.Bool
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Store(true) }))
	defer dst.Close()
	proc := &egressProcess{pid: os.Getpid(), done: make(chan struct{})}
	close(proc.done)
	c := setupNodeClient(proc, 12345)
	defer c.CloseIdleConnections()
	resp, err := c.Get(dst.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || hit.Load() {
		t.Fatal("stopped node fell back to a host request")
	}
}

func TestSetupDownloadResumeProgress(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"fixture"`)
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "8")
			io.WriteString(w, "abcd")
			return
		}
		if r.Header.Get("Range") != "bytes=4-" || r.Header.Get("If-Range") != `"fixture"` {
			t.Error("wrong range")
		}
		w.Header().Set("Content-Range", "bytes 4-7/8")
		w.WriteHeader(206)
		io.WriteString(w, "efgh")
	}))
	defer origin.Close()
	path := filepath.Join(t.TempDir(), "out")
	s := NewServer(newFakeBackend(t))
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/setup/browser/download", nil)
	s.runSetupDownload(w, r, func(ctx context.Context, p Paths, c *http.Client, log func(string)) (EnvStatus, error) {
		return EnvStatus{}, downloadFile(ctx, origin.Client(), origin.URL, path, log)
	})
	dec := json.NewDecoder(w.Body)
	var second, resumed, complete, done bool
	for {
		var rec struct {
			Progress *setupProgress
			OK       *bool
		}
		if err := dec.Decode(&rec); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if pg := rec.Progress; pg != nil {
			if done {
				t.Fatal("progress after completion")
			}
			if pg.Phase == "connecting" && pg.Attempt == 2 {
				second = true
			}
			if second && pg.Written == 4 && pg.Total == 8 {
				resumed = true
			}
			if resumed && pg.Written == 8 && pg.Total == 8 {
				complete = true
			}
		}
		if rec.OK != nil {
			done = *rec.OK && complete
		}
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "abcdefgh" || calls.Load() != 2 || !done || !w.Flushed {
		t.Fatalf("invalid result: calls=%d done=%v err=%v", calls.Load(), done, err)
	}
}

func TestSetupDownloadUnknownLength(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		io.WriteString(w, "payload")
	}))
	defer srv.Close()
	var last setupProgress
	ctx := context.WithValue(t.Context(), setupProgressKey{}, func(p setupProgress) { last = p })
	if err := downloadFile(ctx, srv.Client(), srv.URL, filepath.Join(t.TempDir(), "file"), nil); err != nil {
		t.Fatal(err)
	}
	if last.Written != 7 || last.Total >= 0 {
		t.Fatalf("fabricated total: %+v", last)
	}
}

func TestSetupDownloadErrorPrivacy(t *testing.T) {
	for _, tc := range []struct {
		cause error
		hint  string
	}{
		{&net.DNSError{Name: "secret"}, "DNS"}, {&tls.CertificateVerificationError{Err: errors.New("secret")}, "证书"},
		{context.DeadlineExceeded, "超时"}, {&net.OpError{Op: "socks connect", Err: errors.New("secret")}, "代理"}, {io.EOF, "关闭"}, {errors.New("secret"), "线路"},
	} {
		err := downloadConnectionError(&url.Error{Op: "Get", URL: "https://hidden.invalid/a?token=secret", Err: tc.cause})
		if !strings.Contains(err.Error(), tc.hint) || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "hidden.invalid") {
			t.Errorf("unsafe or misleading download error %q", err)
		}
	}
}
