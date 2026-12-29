package sbx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type browserViewBackend44 struct {
	*Service
	fullReads int
}

func (b *browserViewBackend44) BrowserStatusFor(id string) (BrowserStatus, error) {
	b.fullReads++
	return b.Service.BrowserStatusFor(id)
}

// Run the handler directly with a temporary store. No browser, guest, live
// server, external connection or profile belonging to the operator is used.
func TestBrowserProcessView44(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	backend := &browserViewBackend44{Service: svc}
	server := &Server{backend: backend}
	read := func(id, query string, wantStatus int) map[string]json.RawMessage {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/sandboxes/"+id+"/browser"+query, nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		server.getBrowserStatus(w, r)
		if w.Code != wantStatus {
			t.Fatalf("unexpected GET status: %d %s", w.Code, w.Body)
		}
		if wantStatus != http.StatusOK {
			return nil
		}
		var result struct {
			Browser map[string]json.RawMessage `json:"browser"`
		}
		if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result.Browser
	}
	const process = "?view=process"
	read("unknown", process, http.StatusNotFound)
	profile := browserProfileDir(svc.Paths, sb.ID)
	cache := filepath.Join(profile, "Default", "Cache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "item"), []byte("cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profile, "Default", "Bookmarks"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := &BrowserCloseState{SandboxID: sb.ID, ProfileDir: profile, OperationID: "qa-close", Phase: BrowserPhasePending, Revision: 3}
	if err := saveBrowserCloseState(svc.Paths.BrowserDir(sb.ID), state); err != nil {
		t.Fatal(err)
	}
	quick := read(sb.ID, process, http.StatusOK)
	if backend.fullReads != 0 || quick["profile_bytes"] != nil || quick["cache_bytes"] != nil {
		t.Fatal("process view used the full scan or returned unmeasured sizes")
	}
	if string(quick["pending"]) != "true" || string(quick["revision"]) != "3" || string(quick["profile_exists"]) != "true" {
		t.Fatal("process view lost profile or pending-close evidence")
	}
	after, err := svc.Store.GetSandbox(sb.ID)
	if err != nil || after.FingerprintSeed != sb.FingerprintSeed {
		t.Fatal("process view changed the sandbox identity", err)
	}
	full := read(sb.ID, "", http.StatusOK)
	if backend.fullReads != 1 || string(full["profile_bytes"]) != "7" || string(full["cache_bytes"]) != "5" {
		t.Fatal("full view did not preserve measured byte counts")
	}
	delete(full, "profile_bytes")
	delete(full, "cache_bytes")
	if !reflect.DeepEqual(quick, full) {
		t.Fatal("process and full views must agree on process ownership, close state and capabilities")
	}
	if err := os.Remove(filepath.Join(cache, "item")); err != nil {
		t.Fatal(err)
	}
	if got := read(sb.ID, "", http.StatusOK); string(got["cache_bytes"]) != "0" {
		t.Fatal("the full view must include a measured zero")
	}
}
