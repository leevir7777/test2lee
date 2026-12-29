package sbx

// R7-P2-04 回归：
//  - 下载不再弹“另存为”，强制落到沙箱 Downloads；
//  - Preferences 显式关闭 DoH；
//  - bypass 规则拒绝 * / 默认路由 / 公网 CIDR，仅允许私网/LAN 与明确域名。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRC7DownloadPreferencesForcedDirectoryAndDoHOff(t *testing.T) {
	profile := filepath.Join(t.TempDir(), "fingerprint-profile")
	downloads := filepath.Join(t.TempDir(), "Downloads")
	if err := ensureBrowserDownloadPreferences(profile, downloads); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(profile, "Default", "Preferences"))
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatalf("Preferences invalid JSON: %v\n%s", err, data)
	}
	dl, _ := root["download"].(map[string]any)
	if dl == nil {
		t.Fatal("download section missing")
	}
	if dl["default_directory"] != downloads {
		t.Errorf("default_directory = %v, want %s", dl["default_directory"], downloads)
	}
	if dl["prompt_for_download"] != false {
		t.Errorf("prompt_for_download = %v, want false (强制沙箱目录)", dl["prompt_for_download"])
	}
	if dl["directory_upgrade"] != true {
		t.Errorf("directory_upgrade = %v, want true", dl["directory_upgrade"])
	}
	doh, _ := root["dns_over_https"].(map[string]any)
	if doh == nil || doh["mode"] != "off" {
		t.Errorf("dns_over_https = %v, want mode=off", root["dns_over_https"])
	}
}

func TestRC7BypassRulesRejectBroadAndPublicCIDR(t *testing.T) {
	bad := []string{
		"*",
		"0.0.0.0/0",
		"::/0",
		"8.8.8.8/32",
		"203.0.113.0/24",
		"198.51.100.0/24",
		"2001:db8::/32",
		"*.*",
	}
	for _, rule := range bad {
		if err := validateBypassRuleValue(rule); err == nil {
			t.Errorf("rule %q must be rejected", rule)
		}
	}

	good := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"fc00::/7",
		"api.example.com",
		"*.example.com",
		"localhost",
		"router.lan",
	}
	for _, rule := range good {
		if err := validateBypassRuleValue(rule); err != nil {
			t.Errorf("rule %q should be allowed: %v", rule, err)
		}
	}
}

func TestRC7BypassRulesJSONRejectsDefaultRoute(t *testing.T) {
	if err := validateBypassRulesJSON(`["192.168.0.0/16","*"]`); err == nil {
		t.Fatal("JSON containing * must fail validation")
	}
	if err := validateBypassRulesJSON(`["0.0.0.0/0"]`); err == nil {
		t.Fatal("JSON containing default route must fail validation")
	}
	if err := validateBypassRulesJSON(`["10.0.0.0/8","api.example.com","*.internal"]`); err != nil {
		t.Fatalf("private CIDR + domains should pass: %v", err)
	}
	// 空规则与非法 JSON 的处理：空数组通过；非法 JSON 返回错误。
	if err := validateBypassRulesJSON(`[]`); err != nil {
		t.Fatalf("empty rules should pass: %v", err)
	}
	if err := validateBypassRulesJSON(`{not-json`); err == nil {
		t.Fatal("malformed JSON must return an error")
	}
}

func TestRC7BypassValidationErrorMentionsRule(t *testing.T) {
	err := validateBypassRuleValue("0.0.0.0/0")
	if err == nil || !strings.Contains(err.Error(), "0.0.0.0/0") {
		t.Fatalf("error should name the offending rule, got %v", err)
	}
}
