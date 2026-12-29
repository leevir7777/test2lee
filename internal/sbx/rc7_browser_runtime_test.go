package sbx

// R7-P1-07 回归：指纹扩展运行时配置必须随沙箱种子/语言生成，
// fingerprint-guard.js 不再无条件硬编码 12/8/en-US/1920x1080。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readGuardSource 读取嵌入扩展里的 guard 脚本（测试工作目录即包目录）。
func readGuardSource(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("extensions", "fingerprint-guard-extension", "fingerprint-guard.js"))
	if err != nil {
		t.Fatalf("read fingerprint-guard.js: %v", err)
	}
	return string(data)
}

func TestRC7RuntimeConfigFollowsSeedAndIdentity(t *testing.T) {
	// 选两个设备组合确实不同的种子（5 个域哈希，穷举少量候选即可）。
	seedA, seedB := "", ""
	var cfgA, cfgB guardRuntimeConfig
	for i := 1; i < 200; i++ {
		s := itoaRC7(i*7919 + 13)
		c := guardRuntimeConfigFor(s, "zh_CN.UTF-8", "Asia/Shanghai", fingerprintDeviceForSeed(s))
		if seedA == "" {
			seedA, cfgA = s, c
			continue
		}
		if !runtimeConfigsEqual(cfgA, c) {
			seedB, cfgB = s, c
			break
		}
	}
	if seedB == "" {
		t.Fatal("could not find two seeds with distinct device profiles")
	}

	dirA := t.TempDir()
	if err := writeGuardRuntimeConfig(dirA, cfgA); err != nil {
		t.Fatalf("write runtime A: %v", err)
	}
	dirB := filepath.Join(t.TempDir(), "guard")
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeGuardRuntimeConfig(dirB, cfgB); err != nil {
		t.Fatalf("write runtime B: %v", err)
	}

	rawA, err := os.ReadFile(filepath.Join(dirA, "fingerprint-runtime.js"))
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := os.ReadFile(filepath.Join(dirB, "fingerprint-runtime.js"))
	if err != nil {
		t.Fatal(err)
	}

	if string(rawA) == string(rawB) {
		t.Fatalf("runtime config identical for seeds %s and %s", seedA, seedB)
	}
	for _, raw := range [][]byte{rawA, rawB} {
		text := string(raw)
		if !strings.Contains(text, "globalThis.__LEE_FP__") {
			t.Fatalf("runtime file must expose globalThis.__LEE_FP__:\n%s", text)
		}
		if !strings.Contains(text, "hardwareConcurrency") || !strings.Contains(text, "screenWidth") ||
			!strings.Contains(text, "language") || !strings.Contains(text, "timezone") {
			t.Fatalf("runtime config missing required fields:\n%s", text)
		}
	}

	// 解析出的 JSON 必须与种子派生设备、语言、时区一致。
	parsedA := parseRuntimeJS(t, rawA)
	if parsedA.HardwareConcurrency != cfgA.HardwareConcurrency ||
		parsedA.DeviceMemory != cfgA.DeviceMemory ||
		parsedA.ScreenWidth != cfgA.ScreenWidth ||
		parsedA.ScreenHeight != cfgA.ScreenHeight {
		t.Fatalf("parsed runtime A %+v does not match device %+v", parsedA, cfgA)
	}
	if parsedA.Language != "zh-CN" || parsedA.Timezone != "Asia/Shanghai" {
		t.Fatalf("runtime identity = %q/%q, want zh-CN/Asia/Shanghai", parsedA.Language, parsedA.Timezone)
	}
	if len(parsedA.Languages) != 2 || parsedA.Languages[0] != "zh-CN" || parsedA.Languages[1] != "zh" {
		t.Fatalf("languages = %v, want [zh-CN zh]", parsedA.Languages)
	}
	if parsedA.Seed != seedA {
		t.Fatalf("seed = %q, want %q", parsedA.Seed, seedA)
	}
}

func TestRC7GuardJSReadsRuntimeAndHasNoUnconditionalConstants(t *testing.T) {
	src := readGuardSource(t)

	// 必须优先读取注入配置。
	if !strings.Contains(src, "__LEE_FP__") {
		t.Fatal("fingerprint-guard.js must read globalThis.__LEE_FP__")
	}

	// 不允许再出现无条件的 12/8/en-US/1920x1080 getter 常量。
	badPatterns := []string{
		"hardwareConcurrency', () => 12",
		`hardwareConcurrency", () => 12`,
		"deviceMemory', () => 8",
		`deviceMemory", () => 8`,
		"language', () => \"en-US\"",
		`language", () => "en-US"`,
		"width', () => 1920",
		`width", () => 1920`,
		"height', () => 1080",
		`height", () => 1080`,
	}
	for _, p := range badPatterns {
		if strings.Contains(src, p) {
			t.Errorf("fingerprint-guard.js still has unconditional hardcoded getter %q", p)
		}
	}

	// Worker 引导脚本必须同样参数化：注入 JSON 占位符，且不再内联 12/8/en-US。
	if !strings.Contains(src, "__LEE_FP_JSON__") {
		t.Fatal("worker bootstrap must be parameterized with __LEE_FP_JSON__")
	}
	if strings.Contains(src, "() => 12") || strings.Contains(src, "() => 8") {
		t.Error("worker bootstrap still hardcodes concurrency/memory constants")
	}
}

func TestRC7ManifestLoadsRuntimeBeforeGuard(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("extensions", "fingerprint-guard-extension", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		ContentScripts []struct {
			JS []string `json:"js"`
		} `json:"content_scripts"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.ContentScripts) == 0 {
		t.Fatal("no content scripts")
	}
	js := manifest.ContentScripts[0].JS
	if len(js) < 2 || js[0] != "fingerprint-runtime.js" || js[1] != "fingerprint-guard.js" {
		t.Fatalf("content script order = %v, want fingerprint-runtime.js first then fingerprint-guard.js", js)
	}
}

// parseRuntimeJS 从生成的 fingerprint-runtime.js 中抽出 JSON 并解析。
func parseRuntimeJS(t *testing.T, raw []byte) guardRuntimeConfig {
	t.Helper()
	text := string(raw)
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		t.Fatalf("runtime JS has no JSON object: %s", text)
	}
	var cfg guardRuntimeConfig
	if err := json.Unmarshal([]byte(text[start:end+1]), &cfg); err != nil {
		t.Fatalf("parse runtime JSON: %v\n%s", err, text)
	}
	return cfg
}

func runtimeConfigsEqual(a, b guardRuntimeConfig) bool {
	// 比较会影响 JS 面的字段（种子相同与否不影响设备差异判断）。
	return a.HardwareConcurrency == b.HardwareConcurrency &&
		a.DeviceMemory == b.DeviceMemory &&
		a.ScreenWidth == b.ScreenWidth && a.ScreenHeight == b.ScreenHeight &&
		a.OuterWidth == b.OuterWidth && a.OuterHeight == b.OuterHeight
}

// itoaRC7 避免在测试里引入 strconv 的别名冲突。
func itoaRC7(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
