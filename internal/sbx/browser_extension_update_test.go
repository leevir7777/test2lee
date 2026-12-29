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

type browserUpdate53Backend struct {
	*recoveryBackend50
	id, gen string
	calls   int
}

func (b *browserUpdate53Backend) UpdateBrowserExtensions(_ context.Context, id, gen string, log func(string)) (Ports, error) {
	b.id = id
	b.gen = gen
	b.calls++
	log("ok")
	return Ports{Debug: 123}, nil
}
func TestBrowserUpdate53Consent(t *testing.T) {
	sb := NewSandbox("qa")
	base := newFakeBackend(t)
	base.sandboxes = []*Sandbox{sb}
	gen := strings.Repeat("ab", 32)
	b := &browserUpdate53Backend{recoveryBackend50: &recoveryBackend50{base, false, &browserExtensionPrompt{gen, 2}}}
	server := &Server{backend: b}
	call := func(action, body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/sandboxes/qa/"+action, strings.NewReader(body))
		r.SetPathValue("action", action)
		r.SetPathValue("id", sb.ID)
		server.sandboxAction(w, r)
		lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
		var got map[string]any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil {
			t.Fatal(err)
		}
		return w.Code, got
	}
	consent := fmt.Sprintf(`{"confirm":true,"generation":%q}`, gen)
	for _, route := range []string{"browser", "start"} {
		for _, stream := range []bool{false, true} {
			b.started = stream
			_, body := call(route, consent)
			if body["browser_generation"] != gen || body["browser_windows"] != float64(2) || body["browser_recovery"] != "update_extensions" || b.calls != 0 {
				t.Fatalf("unexpected %s response", route)
			}
		}
	}
	for i, body := range []string{"", "{}", "null", consent + "{}", consent[0 : len(consent)-1], consent + strings.Repeat(" ", 512),
		strings.Replace(consent, gen, "", 1), strings.Replace(consent, gen, strings.ToUpper(gen), 1), strings.Replace(consent, gen, gen+"0", 1),
		strings.Replace(consent, "confirm", "Confirm", 1), strings.Replace(consent, "true", "false", 1), strings.Replace(consent, "true", "1", 1),
		strings.Replace(consent, "true", `"true"`, 1), strings.Replace(consent, "true", `true,"confirm":true`, 1),
		strings.Replace(consent, "true", `true,"force":true`, 1), strings.Replace(consent, "true", `true,"generation":"`+gen+`"`, 1),
		strings.Replace(consent, `"confirm":true,`, "", 1), `{"confirm":true}`} {
		if status, _ := call("browser-update", body); status != 400 || b.calls != 0 {
			t.Fatalf("input %d dispatched or wrong code %d", i, status)
		}
	}
	if code, result := call("browser-update", consent); code != 200 || result["browser_opened"] != true || result["debug_port"] != nil || b.calls != 1 || b.id != sb.ID || b.gen != gen {
		t.Fatal("wrong consent dispatch")
	}
}
func TestBrowserUpdate53Binding(t *testing.T) {
	sb := NewSandbox("qa")
	req := browserLocaleRequest{PID: 12, Created: 34, Debug: 56}
	views := []browserUpdateWindow{{1, 2}, {3, 4}}
	hash := func() string { return browserUpdateGeneration(sb, req, "old", views) }
	first := hash()
	if !validBrowserGeneration(first) || first != hash() {
		t.Fatal("unstable generation")
	}
	for _, mutate := range []func(){func() { sb.ID += "a" }, func() { sb.CustomEgressID += "e" }, func() { req.Want.Seed += "s" }, func() { req.Created++ }, func() { req.PID++ }, func() { req.Debug++ }, func() { views[0].Thread++ }, func() { views[0].Handle++ }, func() { views = views[:1] }} {
		prev := hash()
		mutate()
		if hash() == prev {
			t.Fatal("request still valid after change")
		}
	}
	for _, err := range []error{errBrowserExtensionUpdate, errUpdateWindowsOpen, errUpdateWindowsChanged, errors.New(errBrowserExtensionUpdate.Error()), &browserExtensionPrompt{first, 0}, &browserExtensionPrompt{first, 4097}, &browserExtensionPrompt{"x", 1}} {
		dst := map[string]any{}
		browserRecoveryData(dst, err)
		if dst["browser_generation"] != nil || dst["browser_windows"] != nil {
			t.Fatal("unexpected close option")
		}
	}
}
