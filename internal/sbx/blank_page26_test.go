package sbx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// A renderer may wait for its debugger before it acknowledges queued
// emulation commands. Navigation must still wait for both acknowledgements.
func TestBlankRenderer26(t *testing.T) {
	for _, mode := range []string{"paused", "delayed", "denied", "detached", "closed"} {
		t.Run(mode, func(t *testing.T) {
			type command struct {
				ID                int
				Method, SessionID string
			}
			events := make(chan string, 32)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				up := websocket.Upgrader{}
				conn, e := up.Upgrade(w, r, nil)
				if e != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(9 * time.Second))
				var pending []int
				resumed := false
				ack := func(id int, res any) { _ = conn.WriteJSON(map[string]any{"id": id, "result": res}) }
				for {
					var cmd command
					if conn.ReadJSON(&cmd) != nil {
						return
					}
					events <- cmd.Method
					switch cmd.Method {
					case "Target.setAutoAttach":
						ack(cmd.ID, struct{}{})
						_ = conn.WriteJSON(map[string]any{"method": "Target.attachedToTarget", "params": map[string]any{"sessionId": "s", "waitingForDebugger": true, "targetInfo": map[string]string{"targetId": "t", "type": "page", "url": "about:blank"}}})
					case "Runtime.runIfWaitingForDebugger":
						resumed = true
						ack(cmd.ID, struct{}{})
						if mode == "delayed" {
							time.Sleep(3050 * time.Millisecond)
						}
						for _, id := range pending {
							ack(id, struct{}{})
						}
						pending = nil
					case "Emulation.setLocaleOverride", "Emulation.setTimezoneOverride":
						if mode == "denied" && strings.Contains(cmd.Method, "Timezone") {
							_ = conn.WriteJSON(map[string]any{"id": cmd.ID, "error": map[string]any{"code": -32000, "message": "unavailable"}})
						} else if !resumed && (mode == "paused" || mode == "delayed") {
							pending = append(pending, cmd.ID)
						} else {
							ack(cmd.ID, struct{}{})
						}
					case "Target.getTargetInfo":
						if mode == "closed" {
							return
						}
						if mode == "detached" {
							_ = conn.WriteJSON(json.RawMessage(`{"method":"Target.detachedFromTarget","params":{"sessionId":"s"}}`))
						}
						ack(cmd.ID, map[string]any{"targetInfo": map[string]string{"targetId": "t", "url": "about:blank"}})
					default:
						ack(cmd.ID, struct{}{})
					}
				}
			}))
			defer server.Close()
			session, e := dialTZCDP("ws"+strings.TrimPrefix(server.URL, "http"), "", "Asia/Tokyo", "ja-JP")
			if e != nil {
				t.Fatal(e)
			}
			defer session.close()
			start := time.Now()
			if e = session.applyInitial(); e == nil {
				e = session.openStartPages([]string{"https://example.invalid/"})
			}
			if mode == "delayed" {
				if e != nil || time.Since(start) < 3*time.Second {
					t.Fatalf("missing late ack %v", e)
				}
			} else if mode == "paused" {
				if e != nil || time.Since(start) > 2*time.Second {
					t.Fatalf("paused renderer did not resume promptly: %v, %v", time.Since(start), e)
				}
			} else if e == nil {
				t.Fatalf("unverified navigation accepted in %s", mode)
			}
			if e == nil {
				time.Sleep(50 * time.Millisecond)
			}
			session.close()
			<-session.done
			var log []string
			for len(events) > 0 {
				log = append(log, <-events)
			}
			list := strings.Join(log, ",")
			t.Log(list)
			if mode == "paused" || mode == "delayed" {
				if !strings.Contains(list, "Emulation.setLocaleOverride,Emulation.setTimezoneOverride,Runtime.runIfWaitingForDebugger") || !strings.Contains(list, "Target.getTargetInfo,Page.navigate") {
					t.Fatal("invalid ordering")
				}
			} else if strings.Contains(list, "Page.navigate") {
				t.Fatal("navigation while unverified")
			}
		})
	}
}
