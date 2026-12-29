package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

type recoveryBackend50 struct {
	*fakeBackend
	started bool
	failure error
}

func (s *recoveryBackend50) Start(_ context.Context, _ string, _ func(string)) error { return nil }
func (s *recoveryBackend50) OpenBrowser(_ context.Context, _ string, log func(string)) (Ports, error) {
	if s.started {
		log("checked")
	}
	return Ports{}, s.failure
}
func TestBrowserUpdateRecovery50(t *testing.T) {
	sb := NewSandbox("qa")
	base := newFakeBackend(t)
	base.sandboxes = []*Sandbox{sb}
	for _, route := range []string{"start", "browser"} {
		for _, stream := range []bool{false, true} {
			for _, tagged := range []bool{false, true} {
				name := fmt.Sprintf("%s/stream=%t/typed=%t", route, stream, tagged)
				t.Run(name, func(t *testing.T) {
					e := errors.New(errBrowserExtensionUpdate.Error())
					if tagged {
						e = fmt.Errorf("open: %w", errBrowserExtensionUpdate)
					}
					server := &Server{backend: &recoveryBackend50{base, stream, e}}
					w := httptest.NewRecorder()
					r := httptest.NewRequest("POST", "/api/sandboxes/qa/"+route, nil)
					r.SetPathValue("action", route)
					r.SetPathValue("id", sb.ID)
					server.sandboxAction(w, r)
					lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
					var payload map[string]any
					if err := json.Unmarshal([]byte(lines[len(lines)-1]), &payload); err != nil {
						t.Fatal(err)
					}
					want := 200
					if route == "browser" && !stream {
						want = 400
					}
					if w.Code != want || (payload["browser_recovery"] == "update_extensions") != tagged || (payload["ok"] == true) != (route == "start") {
						t.Fatalf("HTTP %d, wrong update hint or sandbox state %v", w.Code, payload)
					}
				})
			}
		}
	}
}
func TestEnglishBrowserUpdate50(t *testing.T) {
	b, e := workspaceAsset("app.js", "en-US")
	if e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{"Browser extensions need updating", "Old windows closed, open again", "update_extensions"} {
		if !strings.Contains(string(b), want) {
			t.Fatal("missing", want)
		}
	}
}
