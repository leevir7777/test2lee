package sbx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacCheckSafeLabels(t *testing.T) {
	for _, s := range []string{"/Users/private", "Apple M4\nid=123", "Apple M2 @device", "1.2.3/private", "unknown"} {
		if strings.Contains(macCheckCPU(1, s), s) || macCheckVersion(s) != "未知" {
			t.Fatal("unexpected system text was included in the report")
		}
	}
	if macCheckCPU(1, "Apple M4 Pro") != "Apple M4 Pro" || macCheckCPU(0, "Apple M4 Pro") == "Apple M4 Pro" || macCheckVersion("20.3155.1") != "20.3155.1" {
		t.Fatal("wrong CPU or version classification")
	}
	for result, want := range map[macIsolationResult]string{
		macIsolationOK: "仍需验证", macIsolationDenied: "拒绝", macIsolationTimeout: "超时",
		macIsolationTempDir: "临时检查目录", macIsolationFailed: "不可用", "/private/name": "不可用",
	} {
		if got := macCheckIsolation(result); !strings.Contains(got, want) || strings.Contains(got, "/") {
			t.Fatalf("incorrect isolation report %q", got)
		}
	}
}

func TestMacCheckOfflineSignatures(t *testing.T) {
	if macCheckStatic == nil {
		t.Skip("requires native Security.framework")
	}
	// Check a signed OS file without executing it. Its valid signature
	// alone must not make it Claude or a privileged Lima manager.
	const tool = "/usr/bin/true"
	if macCheckStatic(tool, "", false, false) != 1 ||
		macCheckStatic(tool, macDesktopRequirement, false, false) != 2 ||
		macCheckStatic(tool, "", false, true) != 3 {
		t.Fatal("signature, publisher and entitlement results were conflated")
	}
}

func TestMacCheckNoUserState(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	t.Setenv("LEE_SANDBOX_LOCAL", filepath.Join(dir, "private-local"))
	t.Setenv("LEE_SANDBOX_ROAMING", filepath.Join(dir, "private-roaming"))
	got := MacCheckReport()
	for _, s := range []string{"本机只读检查", "编译架构 arm64", "虚拟化 VZ", "Lee 管理的副本 · 未找到", "Desktop 隔离预检", "未启动应用"} {
		if !strings.Contains(got, s) {
			t.Fatalf("missing %q", s)
		}
	}
	if strings.ContainsAny(got, "/\\@") || strings.Contains(got, "private-") {
		t.Fatal("unexpected path or identity in report")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("diagnostic created user data")
	}
}

func TestMacCheckRejectRedirectedFiles(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "fixture"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base, filepath.Join(base, "redirect")); err != nil {
		t.Fatal(err)
	}
	if macCheckFile(filepath.Join(base, "fixture"), false) != "" || macCheckFile(filepath.Join(base, "redirect", "fixture"), false) == "" {
		t.Fatal("failed to identify a redirected file")
	}
	var text strings.Builder
	macCheckBundle(&text, filepath.Join(base, "LeeSandbox.app", "Contents", "MacOS", "sandbox"))
	for _, name := range []string{"Lee 应用包", "limactl", "guestd", "Lima Guest Agent", "sing-box", "mihomo", "xray", "内置 Chromium"} {
		if !strings.Contains(text.String(), name+" · 未找到") {
			t.Fatalf("missing component %q reported incorrectly", name)
		}
	}
}
