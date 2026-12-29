package sbx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Deliberately do not schedule the receipt worker until both settings are on
// the wire. A new direct URL must not depend on the worker getting CPU time.
func TestDirectTabLocaleDispatch41(t *testing.T) {
	for _, mode := range []string{"ready", "denied", "timeout", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			type command struct {
				ID                int
				Method, SessionID string
			}
			sock := make(chan *websocket.Conn, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				up := websocket.Upgrader{}
				if c, err := up.Upgrade(w, r, nil); err == nil {
					sock <- c
				}
			}))
			defer server.Close()
			s, err := dialTZCDP("ws"+strings.TrimPrefix(server.URL, "http"), "", "Asia/Tokyo", "ja-JP")
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			c := <-sock
			defer c.Close()
			read := func(want string) int {
				t.Helper()
				var cmd command
				_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
				if err := c.ReadJSON(&cmd); err != nil || cmd.Method != want || cmd.SessionID != "fresh" {
					t.Fatalf("expected %s on new page, received %+v, err=%v", want, cmd, err)
				}
				return cmd.ID
			}
			ack := func(id int) {
				t.Helper()
				if err := c.WriteJSON(map[string]any{"id": id, "result": struct{}{}}); err != nil {
					t.Fatal(err)
				}
			}
			page := &tzPage{kind: "page", targetID: "new", initialURL: "https://example.invalid/"}
			complete := s.beginPageAttach("fresh", page, true)
			lang := read("Emulation.setLocaleOverride")
			zone := read("Emulation.setTimezoneOverride")
			if page.mu.TryLock() {
				page.mu.Unlock()
				t.Fatal("unacknowledged settings were published as ready")
			}
			done := make(chan struct{})
			go func() {
				complete()
				close(done)
			}()
			switch mode {
			case "ready":
				ack(zone)
				ack(lang)
			case "denied":
				ack(lang)
				if err := c.WriteJSON(map[string]any{"id": zone, "error": map[string]int{"code": -32000}}); err != nil {
					t.Fatal(err)
				}
			case "timeout":
				// Leave both replies outstanding. Their deadline must be shared.
			case "disconnect":
				_ = c.Close()
			}
			if mode != "disconnect" {
				ack(read("Runtime.runIfWaitingForDebugger"))
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("settings waiter remained blocked")
			}
			if (page.timezone == "Asia/Tokyo") != (mode == "ready") || (page.locale == "ja-JP") != (mode == "ready" || mode == "denied") {
				t.Fatal("page settings did not reflect the acknowledgements")
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if len(s.pending) != 0 {
				t.Fatal("orphaned request after callback")
			}
		})
	}
}
