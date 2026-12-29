package sbx

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestClaudeCatalogTree(t *testing.T) {
	if claudeCat == nil || len(claudeCat.Items) != 510 || claudeCat.Total != 510 {
		t.Fatalf("catalog should carry the 510 items of 0.4.14, got %d", len(claudeCat.Items))
	}
	wantCounts := map[string]int{
		"permissions": 7, "sandbox": 30, "privacy": 3, "sessions": 10, "model": 7,
		"tools": 51, "interface": 14, "updates": 12, "env": 305, "advanced": 71,
	}
	for cat, want := range wantCounts {
		if got := claudeCat.Counts[cat]; got != want {
			t.Errorf("category %s = %d, want %d", cat, got, want)
		}
	}
	if len(claudeCat.Common) != 21 {
		t.Errorf("common shortcuts = %d, want 21", len(claudeCat.Common))
	}
	paths := map[string]bool{}
	for _, it := range claudeCat.Items {
		paths[it.Path] = true
	}
	for _, p := range claudeCat.Common {
		if !paths[p] {
			t.Errorf("common item %s is not in the tree", p)
		}
	}
	if len(claudeCat.ForcedEnv) != 15 {
		t.Errorf("forced env = %d, want the 15 of 0.4.22", len(claudeCat.ForcedEnv))
	}
	if len(claudeCat.ProtectedEnv) < 19 {
		t.Errorf("protected env = %d, want at least 19", len(claudeCat.ProtectedEnv))
	}
	// The 0.4.22 guard must not over-block ordinary tuning variables.
	for _, p := range []string{"env.CLAUDE_CODE_MAX_OUTPUT_TOKENS", "env.MAX_THINKING_TOKENS", "env.CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"} {
		if isProtectedClaudePath(p) {
			t.Errorf("%s must stay editable", p)
		}
	}
	for _, p := range []string{"env.ANTHROPIC_API_KEY", "env.ANTHROPIC_BASE_URL", "env.CLAUDE_CODE_OAUTH_TOKEN", "env.CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "apiKeyHelper", "awsAuthRefresh", "env.ANTHROPIC_FOO_API_KEY"} {
		if !isProtectedClaudePath(p) {
			t.Errorf("%s should be protected", p)
		}
	}
}

func TestClaudeSettingsAPI(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	srv, focus := NewDesktopServer(svc)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = srv.Serve(ln) }()
	url := "http://" + ln.Addr().String() + "/api/sandboxes/" + sb.ID + "/claude"
	request := func(method, body string) (*http.Response, map[string]any) {
		t.Helper()
		return jsonRequestWithToken(t, method, url, body, srv.Token())
	}
	// Even the API token must not work before the desktop peer is bound.
	denied, _ := request("GET", "")
	wantStatus(t, denied, http.StatusForbidden)
	srv.desktop.peer.Store(&desktopPeer{accepts: func(*http.Request) bool { return true }})
	for _, token := range []string{"", focus} {
		denied, _ := jsonRequestWithToken(t, "GET", url, "", token)
		wantStatus(t, denied, http.StatusUnauthorized)
	}
	res, body := request("GET", "")
	wantStatus(t, res, http.StatusOK)
	if body["path"] != "/workspace/.claude/settings.json" {
		t.Errorf("path = %v", body["path"])
	}
	items, _ := body["items"].(map[string]any)
	if items["permissions.defaultMode"] != "acceptEdits" {
		t.Errorf("default mode missing from flattened items: %v", items["permissions.defaultMode"])
	}
	if items["env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] != "1" {
		t.Errorf("forced env missing from flattened items: %v", items["env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"])
	}
	jsonText, _ := body["settings_json"].(string)
	for _, want := range []string{`"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"`, `"DISABLE_UPDATES": "1"`, `"ENABLE_CLAUDEAI_MCP_SERVERS": "false"`} {
		if !strings.Contains(jsonText, want) {
			t.Errorf("settings_json lacks %s:\n%s", want, jsonText)
		}
	}

	// Per-item set: nested, deep nested and list.
	for _, tc := range []struct {
		payload string
		check   func(t *testing.T, body map[string]any)
	}{
		{`{"action":"set","path":"permissions.defaultMode","value":"plan"}`, func(t *testing.T, body map[string]any) {
			items := body["items"].(map[string]any)
			if items["permissions.defaultMode"] != "plan" {
				t.Errorf("defaultMode = %v, want plan", items["permissions.defaultMode"])
			}
		}},
		{`{"action":"set","path":"permissions.allow","value":"Bash(npm run *)\nRead(./src/**)"}`, func(t *testing.T, body map[string]any) {
			jsonText := body["settings_json"].(string)
			if !strings.Contains(jsonText, `"Bash(npm run *)"`) || !strings.Contains(jsonText, `"Read(./src/**)"`) {
				t.Errorf("allow list not saved as array:\n%s", jsonText)
			}
		}},
		{`{"action":"set","path":"sandbox.network.allowedDomains","value":["example.com"]}`, func(t *testing.T, body map[string]any) {
			root := body["settings"].(map[string]any)
			sandbox := root["sandbox"].(map[string]any)
			network := sandbox["network"].(map[string]any)
			if got := network["allowedDomains"].([]any); len(got) != 1 || got[0] != "example.com" {
				t.Errorf("deep nested list = %v", network["allowedDomains"])
			}
		}},
	} {
		res, body := request("POST", tc.payload)
		wantStatus(t, res, http.StatusOK)
		tc.check(t, body)
	}

	// Policy refusals keep the old messages and cover the 0.4.22 guard.
	for _, tc := range []struct{ name, payload, want string }{
		{"api key", `{"action":"set","path":"env.ANTHROPIC_API_KEY","value":"sk-1"}`, "禁止写入"},
		{"oauth token", `{"action":"set","path":"env.CLAUDE_CODE_OAUTH_TOKEN","value":"x"}`, "禁止写入"},
		{"top helper", `{"action":"set","path":"apiKeyHelper","value":"/tmp/x"}`, "禁止写入"},
		{"auto mode", `{"action":"set","path":"permissions.defaultMode","value":"auto"}`, "不支持启用该模式"},
		{"forced env", `{"action":"set","path":"env.CLAUDE_CODE_ENABLE_TELEMETRY","value":"1"}`, "固定值"},
		{"raw api key", `{"action":"save","settings":{"env":{"ANTHROPIC_API_KEY":"sk-1"}}}`, "禁止写入"},
		{"raw auto mode", `{"action":"save","settings":{"permissions":{"defaultMode":"auto"}}}`, "不支持启用该模式"},
		{"delete forced", `{"action":"delete","path":"env.DISABLE_UPDATES"}`, "固定值"},
	} {
		res, body := request("POST", tc.payload)
		wantStatus(t, res, http.StatusBadRequest)
		wantError(t, body, tc.want)
	}

	// Delete removes a leaf and prunes an emptied section.
	res, body = request("POST", `{"action":"delete","path":"permissions.allow"}`)
	wantStatus(t, res, http.StatusOK)
	if strings.Contains(body["settings_json"].(string), `"allow"`) {
		t.Errorf("deleted permission.allow is still present:\n%s", body["settings_json"])
	}

	// A raw save that tries to change a forced env is refused outright.
	res, body = request("POST", `{"action":"save","settings":{"env":{"DISABLE_UPDATES":"0"}}}`)
	wantStatus(t, res, http.StatusBadRequest)
	wantError(t, body, "固定值")

	// Raw save keeps the forced env pinned even though the body omits them.
	res, body = request("POST", `{"action":"save","settings":{"model":"opus","env":{"DISABLE_TELEMETRY":"1"},"sandbox":{"network":{"allowedDomains":["a.example"]}}}}`)
	wantStatus(t, res, http.StatusOK)
	text := body["settings_json"].(string)
	if !strings.Contains(text, `"model": "opus"`) || !strings.Contains(text, `"DISABLE_UPDATES": "1"`) || !strings.Contains(text, `"DO_NOT_TRACK": "1"`) {
		t.Errorf("raw save did not keep model or re-pin forced env:\n%s", text)
	}

	// Reset restores the default document with all forced env present.
	res, body = request("POST", `{"action":"reset"}`)
	wantStatus(t, res, http.StatusOK)
	root := body["settings"].(map[string]any)
	if root["$schema"] == nil {
		t.Errorf("reset lost the default schema: %v", root)
	}
	env := root["env"].(map[string]any)
	if env["DO_NOT_TRACK"] != "1" || env["BUN_ENABLE_CRASH_REPORTING"] != "0" {
		t.Errorf("reset lost forced env: %v", env)
	}

	// Persisted document is the single source of truth after reloading.
	sb, _ = svc.get(sb.ID)
	cfg, err := sb.ClaudeConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Items) != 0 {
		t.Errorf("legacy Items should be cleared, got %v", cfg.Items)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(cfg.SettingsJSON), &parsed); err != nil {
		t.Fatalf("persisted settings_json invalid: %v", err)
	}
	if parsed["$schema"] == nil {
		t.Errorf("persisted settings_json lost schema")
	}
}
