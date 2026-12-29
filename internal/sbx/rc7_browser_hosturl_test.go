package sbx

// R7-P1-09 回归：可由沙箱/插件/账号触发的宿主浏览器外链必须过白名单；
// 固定文档链接与 loopback 本地管理面保留允许。审计决策必须可观测。

import (
	"strings"
	"testing"
)

func TestRC7HostOpenURLAllowsFixedDocsAndLoopback(t *testing.T) {
	allowed := DefaultHostOpenAllowlist()
	for _, raw := range []string{
		"https://github.com/leevir7777/Lee-sandbox/commits/main",
		"https://github.com/leevir7777/Lee-sandbox/releases",
		"https://github.com/leevir7777/Lee-sandbox/blob/main/docs/guide/network.md",
		"http://127.0.0.1:51822/",
		"http://localhost:8080/workbench",
	} {
		if err := ValidateHostOpenURL(raw, allowed); err != nil {
			t.Errorf("fixed/loopback URL %q should be allowed: %v", raw, err)
		}
	}
}

func TestRC7HostOpenURLRejectsUntrustedExternal(t *testing.T) {
	allowed := DefaultHostOpenAllowlist()
	for _, raw := range []string{
		"https://evil.example.com/oauth/authorize",
		"https://github.com.evil.com/phish",
		"https://leevir7777.github.io.evil.net/",
		"javascript:alert(1)",
		"file:///C:/Windows/System32/cmd.exe",
		"data:text/html,<script>alert(1)</script>",
		"https://github.com/leevir7777/Lee-sandbox@evil.com/",
		"",
		"not-a-url",
	} {
		if err := ValidateHostOpenURL(raw, allowed); err == nil {
			t.Errorf("untrusted URL %q must be rejected", raw)
		}
	}
}

func TestRC7HostOpenURLPluginScopedPatterns(t *testing.T) {
	// 插件 manifest 声明的 https 命名主机模式（路径可带 *）应可作为该插件的白名单。
	patterns := []string{
		"https://login.tailscale.com/a/*",
		"https://login.tailscale.com/c/*",
	}
	if err := ValidateHostOpenURL("https://login.tailscale.com/a/123", patterns); err != nil {
		t.Fatalf("declared plugin URL should pass: %v", err)
	}
	if err := ValidateHostOpenURL("https://login.tailscale.com/other", patterns); err == nil {
		t.Fatal("path outside declared prefix must be rejected")
	}
	if err := ValidateHostOpenURL("https://evil.tailscale.com/x", patterns); err == nil {
		t.Fatal("suffix-confusion host must be rejected")
	}
}

func TestRC7HostOpenAuditRecordsDecision(t *testing.T) {
	var events []HostOpenDecision
	audit := func(d HostOpenDecision) { events = append(events, d) }

	_, err := ValidateAndAuditHostOpenURL(HostOpenRequest{
		URL:      "https://evil.example.com/oauth",
		Source:   "plugin:untrusted",
		PluginID: "evil",
	}, nil, audit)
	if err == nil {
		t.Fatal("non-whitelist URL must error")
	}
	if len(events) != 1 || events[0].Allowed {
		t.Fatalf("audit should record a denied decision, got %+v", events)
	}
	if !strings.Contains(events[0].Reason, "whitelist") && events[0].Reason == "" {
		t.Fatalf("denial reason should explain, got %+v", events[0])
	}

	_, err = ValidateAndAuditHostOpenURL(HostOpenRequest{
		URL:    "https://github.com/leevir7777/Lee-sandbox/releases",
		Source: "desktop:appReference",
	}, nil, audit)
	if err != nil {
		t.Fatalf("allowed URL should not error: %v", err)
	}
	if len(events) != 2 || !events[1].Allowed {
		t.Fatalf("audit should record allowed decision, got %+v", events)
	}
}
