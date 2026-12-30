package sbx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestLimaArmDesktopModeLocalOnly(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	sb, clone := NewSandbox("first"), NewSandbox("clone")
	check := func(paths Paths, box *Sandbox, want string, damaged bool) {
		t.Helper()
		got, err := readDesktopMode(paths, box)
		if got != want || (err != nil) != damaged {
			t.Fatalf("mode %q, error %v", got, err)
		}
	}
	check(p, sb, desktopModeStrict, false)
	if err := saveDesktopMode(p, sb, desktopModeOfficialProxy); err != nil {
		t.Fatal(err)
	}
	check(p, sb, desktopModeOfficialProxy, false)
	check(p, clone, desktopModeStrict, false)
	check(Paths{Local: t.TempDir()}, sb, desktopModeStrict, false)
	legacy := *sb
	legacy.CreatedAt += "-different"
	check(p, &legacy, desktopModeStrict, true)
	legacy.ID = "../invalid"
	check(p, &legacy, desktopModeStrict, true)
	s := &Service{Paths: p}
	got, err := s.desktopMode(sb)
	if err != nil || (got == desktopModeOfficialProxy) != limaARMGuest {
		t.Fatal("unexpected platform mode", got, err)
	}
	limited := *sb
	limited.Mode = ModeWebOnly
	if got, err := s.desktopMode(&limited); err != nil || got != desktopModeStrict || saveDesktopMode(p, &limited, desktopModeOfficialProxy) == nil {
		t.Fatal("web-only sandbox inherited desktop access")
	}
	path, err := desktopConsentPath(p, sb)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"mode":"official_proxy"}`), 0600); err != nil {
		t.Fatal(err)
	}
	check(p, sb, desktopModeStrict, true)
	if err := saveDesktopMode(p, sb, desktopModeStrict); err != nil {
		t.Fatal(err)
	}
	check(p, sb, desktopModeStrict, false)
}

func TestLimaArmDesktopModeRequests(t *testing.T) {
	for _, raw := range []string{`{"mode":"official_proxy"}`, `{"mode":"official_proxy","confirm":false}`,
		`{"mode":"official_proxy","confirm":1}`, `{"mode":"other","confirm":true}`,
		`{"mode":"strict","confirm":true,"mode":"official_proxy"}`, `{"mode":"strict","confirm":true}{}`} {
		if _, ok := desktopModeInput([]byte(raw)); ok {
			t.Fatal("invalid mode request accepted", raw)
		}
	}
	if mode, ok := desktopModeInput([]byte(`{"mode":"official_proxy","confirm":true}`)); !ok || mode != desktopModeOfficialProxy {
		t.Fatal("valid request rejected")
	}
	for _, query := range []string{"sandbox_id=../bad", "sandbox_id=x&sandbox_id=y", "sandbox_id=x&desktop_mode=official_proxy", "sandbox_id="} {
		if _, err := desktopStatusID(query); err == nil {
			t.Fatal("invalid status request accepted", query)
		}
	}
	for _, tc := range []struct {
		raw, id, egress string
		valid           bool
	}{
		{`{}`, "", "", true}, {`{"egress_id":"line"}`, "", "line", true},
		{`{"sandbox_id":"abc"}`, "abc", "", true},
		{`{"sandbox_id":"abc","egress_id":"line"}`, "abc", "line", true},
		{`{"sandbox_id":"abc","mode":"official_proxy"}`, "", "", false},
		{`{"sandbox_id":"abc","sandbox_id":"other"}`, "", "", false},
		{`{"sandbox_id":"abc","egress_id":null}`, "", "", false},
		{`{"sandbox_id":"../bad"}`, "", "", false},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/setup/desktop/download", strings.NewReader(tc.raw))
		egress, id, err := desktopDownloadIDs(req)
		if (err == nil) != tc.valid || id != tc.id || egress != tc.egress {
			t.Fatalf("download %s: %q %q %v", tc.raw, id, egress, err)
		}
	}
}

func TestLimaArmDesktopModeAPI(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("one")
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetSetting(sandboxFeaturesPrefix+sb.ID, `["terminal"]`); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(s)
	srv.desktop, srv.port = &desktopGate{}, 49219 // no listener
	confirm, dialogs := false, 0
	srv.SetDialogHandler(func(_ context.Context, d Dialog) (DialogResult, error) {
		dialogs++
		if d.Kind != "confirm" || !strings.Contains(d.Text, sb.Name) || !strings.Contains(d.Text, "直连") && !strings.Contains(d.Text, "directly") {
			t.Fatal("missing native disclosure", d)
		}
		return DialogResult{Accepted: confirm}, nil
	})
	t.Cleanup(func() { srv.SetDialogHandler(nil) })
	post := func(mode, origin string) int {
		t.Helper()
		body := `{"mode":"` + mode + `","confirm":true}`
		r := httptest.NewRequest(http.MethodPost, srv.URL()+"/api/sandboxes/"+sb.ID+"/desktop-mode", strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.SetPathValue("id", sb.ID)
		w := httptest.NewRecorder()
		srv.desktopModeAPI(w, r)
		if w.Code == 200 {
			var data map[string]string
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || data["desktop_mode"] != mode || data["sandbox_id"] != sb.ID {
				t.Fatal("incomplete response", w.Body.String())
			}
		}
		return w.Code
	}
	if post(desktopModeOfficialProxy, "") != 403 || dialogs != 0 {
		t.Fatal("non-native origin")
	}
	if !limaARMGuest {
		if post(desktopModeOfficialProxy, srv.URL()) != 403 || dialogs != 0 {
			t.Fatal("enabled outside Apple Silicon")
		}
		return
	}
	if post(desktopModeOfficialProxy, srv.URL()) != 409 || dialogs != 1 {
		t.Fatal("cancelled approval succeeded")
	}
	if mode, err := s.desktopMode(sb); err != nil || mode != desktopModeStrict {
		t.Fatal("cancellation changed mode", mode, err)
	}
	confirm = true
	if post(desktopModeOfficialProxy, srv.URL()) != 200 || dialogs != 2 {
		t.Fatal("native approval failed")
	}
	if _, _, err := s.updateSandboxFeatures(t.Context(), sb.ID, []string{"desktop"}, false); err != nil {
		t.Fatal("approved sandbox cannot add desktop", err)
	}
	scope, err := srv.desktopScope(t.Context(), sb.ID)
	if err != nil || !officialDesktopScope(scope) || officialDesktopScope(t.Context()) {
		t.Fatal("incorrect scoped status")
	}
	if !srv.desktopScopeCurrent(scope) {
		t.Fatal("current confirmation was lost")
	}
	st := s.desktopStatusContext(scope)
	if st.Issue != "not_installed" || st.packageReady() {
		t.Fatal("approval cannot replace package verification", st.Issue)
	}
	s.desktops = map[string]*DesktopSession{sb.ID: {SandboxID: sb.ID, State: DesktopStateStarting}}
	if post(desktopModeStrict, srv.URL()) != 409 {
		t.Fatal("mode changed with live or unverified session")
	}
	delete(s.desktops, sb.ID)
	if post(desktopModeStrict, srv.URL()) != 200 {
		t.Fatal("failed to revoke")
	}
	if srv.desktopScopeCurrent(scope) {
		t.Fatal("stale package check survived revocation")
	}
	scope, err = srv.desktopScope(t.Context(), sb.ID)
	if err != nil || officialDesktopScope(scope) {
		t.Fatal("authorization survived revocation")
	}
}
