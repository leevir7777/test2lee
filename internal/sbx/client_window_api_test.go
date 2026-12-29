package sbx

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWindowReceiptIsolation(t *testing.T) {
	srv := NewServer(newFeatureService(t))
	reg := &srv.clientWindows
	row := func(instance string, cookie uintptr) clientWindow {
		return clientWindow{id: clientWindowID{box: "A", created: instance, kind: "browser", pid: 123456, born: 654321, view: browserUpdateWindow{Handle: 777888, Thread: 55}, cookie: cookie}, State: "visible"}
	}
	old := reg.publish("A", []clientWindow{row("one", 11), row("one", 22)})
	if len(old) != 2 || old[0].Token == old[1].Token || old[1].Number != 2 {
		t.Fatal("missing unique IDs")
	}
	body, _ := json.Marshal(old)
	for _, private := range []string{"123456", "654321", "777888", "one"} {
		if strings.Contains(string(body), private) {
			t.Fatal("native identity disclosed")
		}
	}
	remaining := reg.publish("A", []clientWindow{row("one", 22)})
	if remaining[0].Number != 2 || remaining[0].Token != old[1].Token {
		t.Fatal("renumbered surviving window")
	}
	changed := reg.publish("A", []clientWindow{row("one", 33)})
	if changed[0].Token == remaining[0].Token {
		t.Fatal("HWND reuse")
	}
	current := reg.publish("A", []clientWindow{row("two", 33)})
	if current[0].Token == changed[0].Token {
		t.Fatal("sandbox reuse")
	}
	srv.desktop = &desktopGate{}
	for _, tc := range []struct {
		id, body string
		status   int
	}{
		{"B", `{"token":"` + current[0].Token + `"}`, 409},
		{"A", `{"token":"` + old[0].Token + `"}`, 409},
		{"A", `{"token":"` + current[0].Token + `","force":true}`, 400},
		{"A", `{"token":"` + current[0].Token + `"}{}`, 400},
	} {
		w := httptest.NewRecorder()
		srv.clientWindowRequest(w, httptest.NewRequest("POST", "/", strings.NewReader(tc.body)), tc.id, "window-close")
		if w.Code != tc.status {
			t.Fatalf("got %d, want %d", w.Code, tc.status)
		}
	}
}
