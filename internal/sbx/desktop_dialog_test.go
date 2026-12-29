package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

type dialogBackend struct {
	*fakeBackend
	AdminBackend
	en     bool
	called int
}

func (b *dialogBackend) Prefs() Prefs {
	if b.en {
		return Prefs{Language: "en-US"}
	}
	return Prefs{}
}
func (b *dialogBackend) BatchAction(context.Context, []string, string) []BatchResult {
	b.called++
	return nil
}
func (b *dialogBackend) DeleteWithOptions(context.Context, string, DeleteOptions, func(string)) error {
	b.called++
	return nil
}
func (b *dialogBackend) Stop(context.Context, string, func(string)) error   { b.called++; return nil }
func (b *dialogBackend) Delete(context.Context, string, func(string)) error { b.called++; return nil }

func TestDesktopDialogConsent(t *testing.T) {
	for _, tc := range []struct {
		action, body, zh, en string
		rounds               int
	}{
		{"stop", "{}", "终端", "terminals", 1},
		{"delete", "{}", "保留持久化数据", "Persistent data", 1},
		{"delete-options", `{"backup_first":true,"confirm":true}`, "持久化数据和沙箱记录", "persistent data", 1},
		{"delete-options", `{"permanent":true,"confirm":true}`, "不备份工作区", "No new backup", 2},
		{"batch", `{"action":"delete","ids":["a","b"]}`, "保留持久化数据", "Persistent data", 1},
		{"batch", `{"action":"stop","ids":["a","b"]}`, "文件将保留", "Files will be kept", 1},
	} {
		for _, mode := range []string{"unavailable", "cancel", "error", "replaced", "accept", "accept-en"} {
			t.Run(tc.action+"-"+mode, func(t *testing.T) {
				b := &dialogBackend{fakeBackend: &fakeBackend{sandboxes: []*Sandbox{{ID: "a", Name: "Alpha"}, {ID: "b", Name: "Beta"}}}, en: mode == "accept-en"}
				s, _ := NewDesktopServer(b)
				n := 0
				if mode != "unavailable" {
					s.SetDialogHandler(func(ctx context.Context, d Dialog) (DialogResult, error) {
						n++
						if d.Kind != "confirm" || d.Action == "" || d.Title == "" || d.English != b.en || !strings.Contains(d.Text, "Alpha  [a]") || (tc.action == "batch") != strings.Contains(d.Text, "Beta  [b]") {
							t.Fatal("wrong scope or language", d)
						}
						if n == 1 && (b.en && !strings.Contains(d.Text, tc.en) || !b.en && !strings.Contains(d.Text, tc.zh)) {
							t.Fatal("wrong consequences", d)
						}
						if mode == "cancel" && n == tc.rounds {
							return DialogResult{}, nil
						}
						if mode == "error" {
							return DialogResult{Accepted: true}, errors.New("mock failure")
						}
						if mode == "replaced" {
							b.sandboxes[0].CreatedAt = "different"
						}
						return DialogResult{Accepted: true}, nil
					})
				}
				r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
				r.SetPathValue("id", "a")
				r.SetPathValue("action", tc.action)
				w := httptest.NewRecorder()
				switch tc.action {
				case "delete", "stop":
					s.sandboxAction(w, r)
				case "delete-options":
					s.deleteWithOptions(w, r)
				case "batch":
					s.adminBatch(w, r)
				}
				if strings.HasPrefix(mode, "accept") {
					if n != tc.rounds || b.called != 1 || w.Code != 200 {
						t.Fatalf("consent %d, calls %d, status %d", n, b.called, w.Code)
					}
				} else if b.called != 0 || w.Code < 400 {
					t.Fatalf("failed open, %d calls, status %d", b.called, w.Code)
				}
				if mode == "cancel" && (n != tc.rounds || !strings.Contains(w.Body.String(), `"cancelled":true`)) {
					t.Fatal("lost cancellation")
				}
			})
		}
	}
}

func TestDesktopDialogPrivacy(t *testing.T) {
	s := NewServer(&fakeBackend{})
	s.SetDialogHandler(func(ctx context.Context, d Dialog) (DialogResult, error) {
		if strings.Contains(d.Text, "test-secret") {
			t.Fatal("credentials shown")
		}
		if _, err := s.askDialog(ctx, d); err == nil {
			t.Fatal("accepted nested prompt")
		}
		return DialogResult{Accepted: d.Kind != "secret", Value: "test-answer"}, nil
	})
	for _, kind := range []string{"secret", "input", "notice", "confirm", "unknown"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"kind":"`+kind+`","text":"vless://test-secret@example.invalid"}`))
		s.desktopDialog(w, r)
		if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "test-secret") || strings.Contains(w.Body.String(), "test-answer") != (kind == "input") || (w.Code == 200) == (kind == "unknown") {
			t.Fatal(kind, w.Code)
		}
	}
}

func TestDesktopDialogAssets(t *testing.T) {
	forbidden := regexp.MustCompile(`\b(alert|confirm|prompt)\s*\(`)
	for _, lang := range []string{"zh-CN", "en-US"} {
		for _, name := range []string{"app.js", "detail.js", "admin.js"} {
			data, err := workspaceAsset(name, lang)
			if err != nil || forbidden.Match(data) {
				t.Fatal(name, lang, err)
			}
		}
	}
}
