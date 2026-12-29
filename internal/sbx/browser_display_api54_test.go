package sbx

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

type displayEndpoint54 struct {
	*fakeBackend
	calls []string
	fail  bool
}

func (b *displayEndpoint54) ShowBrowser(_ context.Context, id string) error {
	b.calls = append(b.calls, id)
	if b.fail {
		return ErrInvalid
	}
	return nil
}
func TestShowBrowser54Route(t *testing.T) {
	b := &displayEndpoint54{fakeBackend: newFakeBackend(t)}
	sb := NewSandbox("show")
	b.sandboxes = []*Sandbox{sb}
	s := NewServer(b)
	s.port = 42554
	handler := s.buildHandler()
	run := func(id, body, token, origin string, want int) {
		t.Helper()
		path := "http://127.0.0.1:42554/api/sandboxes/" + id + "/browser/show"
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(apiTokenHeader, token)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		handler.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), `"shown":true`) != (want == 200) {
			t.Fatalf("expected %d, got %d", want, w.Code)
		}
	}
	run(sb.ID, "{}", "", "", 401)
	run(sb.ID, "{}", s.Token(), "https://other.invalid", 403)
	run("unknown", "{}", s.Token(), "", 404)
	for _, body := range []string{"", "null", "[]", "{}{}", `{"close":true}`, `{"id":"b"}`, "{}" + strings.Repeat(" ", 256)} {
		run(sb.ID, body, s.Token(), "", 400)
	}
	if len(b.calls) != 0 {
		t.Fatal("show dispatched before validation")
	}
	run(sb.ID, "{}", s.Token(), "", 200)
	b.fail = true
	run(sb.ID, "{}", s.Token(), "", 400)
	if len(b.calls) != 2 || b.calls[0] != sb.ID || b.calls[1] != sb.ID {
		t.Fatal("incorrect target")
	}
}
func TestShowBrowser54Text(t *testing.T) {
	for _, check := range []struct{ file, text string }{{"app.js", "Could not confirm that the browser window is visible"}, {"index.html", "Show old window"}, {"detail.js", "Show an existing window without opening or closing any windows."}} {
		b, err := workspaceAsset(check.file, "en-US")
		if err != nil || !strings.Contains(string(b), check.text) {
			t.Fatalf("wrong %s translation: %v", check.file, err)
		}
	}
}
