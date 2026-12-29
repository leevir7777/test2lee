package sbx

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// TestSettingsPages mirrors Code Sandbox's settings rules: Claude's service
// domains cannot leave directly, credential keys are refused, the "auto"
// permission mode is refused, and a telemetry domain can be switched off.
func TestSettingsPages(t *testing.T) {
	backend := newFakeBackend(t)
	egress, err := backend.AddEgress("", testLink)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := backend.Create(context.Background(), "a", egress.ID, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	url := startTestServer(t, backend)

	res, body := jsonRequest(t, "GET", url+"/api/sandboxes/"+sb.ID+"/settings", "")
	wantStatus(t, res, http.StatusOK)
	settings := body["settings"].(map[string]any)
	if len(settings["telemetry_rules"].([]any)) != 4 {
		t.Fatalf("a new sandbox should carry the four built-in telemetry rules, got %v", settings["telemetry_rules"])
	}

	for _, tc := range []struct{ name, patch, want string }{
		{"locked domain", `{"bypass_rules":[{"value":"api.claude.ai","enabled":true}]}`, "已锁定为代理出口"},
		{"api key", `{"claude_items":{"env.ANTHROPIC_API_KEY":"sk-1"}}`, "禁止写入"},
		{"auto mode", `{"claude_items":{"permissions.defaultMode":"auto"}}`, "不支持启用该模式"},
		{"bad locale", `{"locale":"en--US"}`, "语言"},
	} {
		res, body := jsonRequest(t, "POST", url+"/api/sandboxes/"+sb.ID+"/settings", tc.patch)
		wantStatus(t, res, http.StatusBadRequest)
		wantError(t, body, tc.want)
	}

	res, _ = jsonRequest(t, "POST", url+"/api/sandboxes/"+sb.ID+"/settings", `{"locale":"en-US"}`)
	wantStatus(t, res, http.StatusOK)
	sb, _ = backend.get(sb.ID)
	if sb.Locale != "en_US.UTF-8" {
		t.Fatalf("English tag not saved as a guest locale: %q", sb.Locale)
	}

	res, body = jsonRequest(t, "POST", url+"/api/sandboxes/"+sb.ID+"/settings", `{"bypass_mode":"custom",
		"bypass_rules":[{"value":"*.Github.com.","enabled":true},{"value":"off.example","enabled":false}],
		"telemetry_rules":[{"domain":"statsig.anthropic.com","built_in":true,"enabled":false},{"domain":"Telemetry.Example.COM","enabled":true}],
		"claude_items":{"permissions.defaultMode":"bypassPermissions","permissions.allow":"Bash(npm run *)\nRead(./src/**)","model":"sonnet"},
		"locale":"de_DE.UTF-8","timezone":"Europe/Berlin"}`)
	wantStatus(t, res, http.StatusOK)
	settings = body["settings"].(map[string]any)
	sb, _ = backend.get(sb.ID)
	// As in Code Sandbox's editor, a leading "*." and a trailing dot are dropped.
	if sb.BypassRulesJSON != `["github.com"]` {
		t.Errorf("bypass rules = %s, want the one enabled domain in lower case", sb.BypassRulesJSON)
	}
	if got := sb.TelemetryDomains(); strings.Join(got, ",") != "telemetry.example.com,sentry.io,growthbook.io,datadoghq.com" {
		t.Errorf("telemetry domains = %v; statsig should be off and the custom domain on", got)
	}
	cfg, err := sb.ClaudeConfig()
	if err != nil {
		t.Fatal(err)
	}
	text, err := cfg.SettingsText()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"defaultMode": "bypassPermissions"`, `"Bash(npm run *)"`, `"Read(./src/**)"`, `"model": "sonnet"`, `"DISABLE_TELEMETRY": "1"`} {
		if !strings.Contains(text, want) {
			t.Errorf("settings.json lacks %s:\n%s", want, text)
		}
	}
	if strings.Contains(text, `"defaultMode": "acceptEdits"`) {
		t.Error("settings.json still carries the default mode the user replaced")
	}
	if sb.Locale != "de_DE.UTF-8" || sb.Timezone != "Europe/Berlin" || settings["running"] != false {
		t.Errorf("locale/timezone/running = %s/%s/%v", sb.Locale, sb.Timezone, settings["running"])
	}
}
