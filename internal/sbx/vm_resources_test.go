package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLimaVMResourceValidation(t *testing.T) {
	limit := limaResources{6, 12}
	for _, raw := range []string{
		`{}`, `null`, `[]`, `{"cpus":2}`, `{"memory_gib":4}`,
		`{"cpus":0,"memory_gib":1}`, `{"cpus":1,"memory_gib":-1}`,
		`{"cpus":1,"cpus":2,"memory_gib":3}`, `{"cpus":1,"memory_gib":2.0}`,
		`{"cpus":"2","memory_gib":4}`, `{"cpus":1,"memory_gib":null}`,
		`{"cpus":1,"memory_gib":2}{}`, `{"cpus":1,"memory_gib":2,"disk":50}`,
		`{"schema":1,"cpus":1,"memory_gib":2}`, `{"CPUS":1,"memory_gib":2}`,
	} {
		if _, _, err := readLimaResources(strings.NewReader(raw), false); !errors.Is(err, ErrInvalid) {
			t.Errorf("ambiguous resource request accepted: %s", raw)
		}
	}
	got, marked, err := readLimaResources(strings.NewReader(`{"memory_gib":12,"cpus":6}`), false)
	if err != nil || marked || got != limit || got.validate(limit) != nil {
		t.Fatal(got, marked, err)
	}
	for _, bad := range []limaResources{{0, 4}, {1, 0}, {7, 1}, {1, 13}} {
		if !errors.Is(bad.validate(limit), ErrInvalid) {
			t.Errorf("accepted %+v", bad)
		}
	}
	if !errors.Is(got.validate(limaResources{}), errLimaLimits) {
		t.Fatal("missing host limit interpreted as unlimited")
	}
}

func TestLimaVMResourceLegacyAndEffective(t *testing.T) {
	limit := limaResources{8, 16}
	for _, raw := range []string{"", "{}", NewSandbox("old").LimaResourcesJSON} {
		got, set, err := configuredLimaResources(raw, limit)
		if err != nil || set || got != (limaResources{2, 4}) {
			t.Fatal(raw, got, set, err)
		}
	}
	got, set, err := configuredLimaResources("", limaResources{1, 3})
	if err != nil || set || got != (limaResources{1, 3}) {
		t.Fatal(got, set, err)
	}
	if _, _, err := configuredLimaResources(`{"schema":2,"cpus":2,"memory_gib":4}`, limit); err == nil {
		t.Fatal("accepted an unknown storage schema")
	}
	view := vmResourcesView{ActiveCPUs: 2, ActiveMemoryGiB: 4, MaxCPUs: 8, MaxMemoryGiB: 16, Editable: true}
	view.withTarget(limaResources{4, 8})
	var fields map[string]any
	if err := json.Unmarshal([]byte(jsonText(view)), &fields); err != nil || fields["cpus"] != float64(4) ||
		fields["memory_gib"] != float64(8) || fields["active_cpus"] != float64(2) || fields["pending"] != true {
		t.Fatalf("confused requested and effective allocation: %+v", fields)
	}
	view.withTarget(limaResources{2, 4})
	if view.Pending {
		t.Fatal("identical allocation requires a restart")
	}
}

func TestLimaVMResourceStore(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("cold")
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	want, limit := limaResources{1, 3}, limaResources{4, 8}
	ctx := t.Context()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Store.saveVMTarget(cancelled, sb, want, limit); err == nil {
		t.Fatal("accepted cancelled change")
	}
	for _, status := range []Status{StatusRunning, StatusCreating, StatusUnknown, StatusError} {
		bad := *sb
		bad.Status = status
		if err := s.Store.saveVMTarget(ctx, &bad, want, limit); err == nil {
			t.Fatal(status)
		}
	}
	web := *sb
	web.Mode = ModeWebOnly
	if err := s.Store.saveVMTarget(ctx, &web, want, limit); err == nil {
		t.Fatal("web only")
	}
	if err := s.Store.saveVMTarget(ctx, sb, want, limit); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.saveVMTarget(ctx, sb, limit, limit); err == nil {
		t.Fatal("stale replacement accepted")
	}
	if usesLima {
		if err := s.Store.SaveSandbox(sb); err == nil {
			t.Fatal("old row erased new target")
		}
	}
	cur, err := s.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, mark, err := configuredLimaResources(cur.LimaResourcesJSON, limit)
	if err != nil || !mark || got != want || cur.Status != StatusStopped || cur.CreatedAt != sb.CreatedAt {
		t.Fatal(got, mark, err)
	}
	if _, err := s.Store.db.Exec("UPDATE sandboxes SET status=? WHERE id=?", StatusRunning, cur.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.saveVMTarget(ctx, cur, limit, limit); err == nil {
		t.Fatal("newly running VM accepted an edit")
	}
}

func TestLimaVMNativeLimits(t *testing.T) {
	limit := nativeLimaLimits()
	if !vzSupported() {
		if limit != (limaResources{}) {
			t.Fatal("VM resources offered without VZ")
		}
		return
	}
	if limit.CPUs < 1 || limit.MemoryGiB < 1 {
		t.Fatal("VZ capability present without usable limits")
	}
}

func TestLimaVMResourceAPI(t *testing.T) {
	s := newV030Service(t)
	s.runtime = &Runtime{Paths: s.Paths, limaService: s}
	sb := NewSandbox("no guest")
	sb.Mode = ModeWebOnly
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewServer(s).registerAdminRoutes(mux)
	for _, req := range []struct{ method, ct, body string }{
		{"GET", "", ""},
		{"PUT", "text/plain", `{"cpus":1,"memory_gib":2}`},
		{"PUT", "application/json", `{"cpus":1,"cpus":2,"memory_gib":2}`},
		{"PUT", "application/json", `{"cpus":1,"memory_gib":2}`},
	} {
		r := httptest.NewRequest(req.method, "/api/sandboxes/"+sb.ID+"/vm-resources", strings.NewReader(req.body))
		r.Header.Set("Content-Type", req.ct)
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, r)
		if !usesLima && out.Code != http.StatusNotFound && out.Code != http.StatusMethodNotAllowed {
			t.Fatalf("exposed Mac resource endpoint on a different platform: %d", out.Code)
		}
		if usesLima && (out.Code < 400 || out.Code >= 500 || out.Code == http.StatusNotFound) {
			t.Fatalf("browser-only resource endpoint returned %d for %s", out.Code, req.method)
		}
	}
	got, err := s.Store.GetSandbox(sb.ID)
	if err != nil || got.LimaResourcesJSON != sb.LimaResourcesJSON || !got.webOnly() {
		t.Fatal("rejected request changed the browser profile", err)
	}
}
