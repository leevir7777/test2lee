package sbx

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject/worker"
)

// Run the production worker and RelayRunner together. The SOCKS fixture
// forwards only to its own loopback HTTP server, never to a request URL.
func TestDesktopWorkerReconnect49(t *testing.T) {
	for _, reason := range []string{"cancel", "owner_eof"} {
		t.Run(reason, func(t *testing.T) {
			started, stopped := make(chan struct{}), make(chan struct{})
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-r.Context().Done():
					close(stopped)
				case <-ctx.Done():
				}
			}))
			defer up.Close()
			proxy := startSOCKS5(t, "local", "fixture", strings.TrimPrefix(up.URL, "http://"))
			r := &RelayRunner{Proxy: proxy.listener.Addr().String(), Username: "local", Password: "fixture", APIBase: up.URL}
			key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			t.Setenv("CS_WORKER_GRANT", jsonText(worker.Grant{LaunchID: strings.Repeat("b", 32), Key: key}))
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			defer inR.Close()
			defer inW.Close()
			defer outR.Close()
			defer outW.Close()
			stop := context.AfterFunc(ctx, func() { _ = inW.Close(); _ = outR.Close() })
			defer stop()
			done := make(chan error, 1)
			go func() {
				defer outW.Close()
				done <- worker.RunWithGrant(0, inR, outW, r)
			}()
			msg := worker.NewWriter(inW)
			recv := worker.NewReader(outR)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			want := func(kind string) {
				t.Helper()
				frame, err := recv.Next()
				if err != nil || frame["type"] != kind {
					t.Fatalf("missing %s frame", kind)
				}
			}
			want("ready")
			must(msg.Write(worker.Frame{"type": "open", "id": "local49", "credit": 8}))
			want("accepted")
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("local upstream not reached")
			}
			if reason == "cancel" {
				must(msg.Write(worker.Frame{"type": "cancel", "id": "local49"}))
				want("cancel_ack")
			} else {
				must(inW.Close())
			}
			select {
			case <-stopped:
			case <-ctx.Done():
				t.Fatal("unfinished HTTP request remained after cancellation")
			}
			if reason == "cancel" {
				must(msg.Write(worker.Frame{"type": "probe", "id": "still-alive"}))
				want("probe")
				must(inW.Close())
			}
			select {
			case err := <-done:
				must(err)
			case <-ctx.Done():
				t.Fatal("worker did not finish")
			}
			if _, err := recv.Next(); err != io.EOF {
				t.Fatal("received a terminal response after cancellation")
			}
		})
	}
}
