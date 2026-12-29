package sbx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestPoolDelay21(t *testing.T) {
	var extra atomic.Int32
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { extra.Add(1) }))
	defer redirect.Close()
	for _, tc := range []struct {
		name        string
		status      int
		body, state string
		value       int
	}{
		{"success", 200, `{"delay":1742}`, "ok", 1742},
		{"invalid", 200, `{"delay":0}`, "failed", -1},
		{"malformed", 200, `{"delay":45}x`, "failed", -1},
		{"redirect", 302, "", "failed", -1},
		{"gateway", 504, "", "timeout", -1},
		{"denied", 403, "", "failed", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer local-test" || r.URL.Path != "/proxies/pool / name (2)/delay" || r.URL.Query().Get("expected") != "204" || r.URL.Query().Get("timeout") != "10000" || r.URL.Query().Get("url") != "https://www.gstatic.com/generate_204" {
					t.Error("wrong request")
				}
				w.Header().Set("Location", redirect.URL)
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			d, state := clashDelayContext(t.Context(), Ports{ClashAPI: srv.Listener.Addr().(*net.TCPAddr).Port}, "local-test", "pool / name (2)", 10*time.Second)
			if d != tc.value || state != tc.state {
				t.Errorf("delay=%d state=%s", d, state)
			}
		})
	}
	if extra.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

func TestPoolProgress21(t *testing.T) {
	nodes := make([]Node, 11)
	nodes[1].Name = "second"
	var active, peak atomic.Int32
	if err := measurePool(t.Context(), nodes, func(_ context.Context, n Node) (int, string) {
		a := active.Add(1)
		defer active.Add(-1)
		for p := peak.Load(); a > p && !peak.CompareAndSwap(p, a); p = peak.Load() {
		}
		if n.Name == "second" {
			return -1, "unavailable"
		}
		time.Sleep(25 * time.Millisecond)
		return 25, "ok"
	}); err != nil || peak.Load() > 3 || peak.Load() < 2 || active.Load() != 0 || nodes[1].ProbeState != "unavailable" || nodes[10].Delay != 25 {
		t.Fatal("concurrency or ordering")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := measurePool(ctx, nodes, func(ctx context.Context, _ Node) (int, string) { cancel(); <-ctx.Done(); return -1, "cancelled" })
	if !errors.Is(err, context.Canceled) {
		t.Fatal("reported cancelled batch as complete")
	}
}
