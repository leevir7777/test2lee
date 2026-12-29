package sbx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeyFingerprint(t *testing.T) {
	// ssh-keygen 报出来的一个 ed25519 公钥指纹，作基准。
	b64 := "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	got := keyFingerprint(b64)
	if !strings.HasPrefix(got, "SHA256:") || len(got) != len("SHA256:")+43 {
		t.Fatalf("指纹格式不对: %q", got)
	}
	if keyFingerprint("not base64 !!") != "" {
		t.Fatal("坏 base64 应该返回空指纹")
	}
}

func TestListHostSSHKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LEE_SANDBOX_HOST_SSH", dir)
	os.WriteFile(filepath.Join(dir, "id_ed25519.pub"),
		[]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lee@laptop\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "work_rsa.pub"),
		[]byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ==\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "multi.pub"),
		[]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl work key\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "id_ed25519"), []byte("private"), 0o600) // 私钥不算
	keys := listHostSSHKeys()
	if len(keys) != 3 {
		t.Fatalf("应该读到 3 把公钥，得到 %d: %+v", len(keys), keys)
	}
	if keys[0].File != "id_ed25519.pub" || keys[0].Name != "lee@laptop" || keys[0].Type != "ssh-ed25519" {
		t.Fatalf("第一把不对: %+v", keys[0])
	}
	if !strings.HasPrefix(keys[0].Fingerprint, "SHA256:") {
		t.Fatalf("缺指纹: %+v", keys[0])
	}
	// 没有注释时用文件名当显示名；注释带空格时整段保留。
	if keys[1].Name != "multi" && keys[1].Name != "work key" {
		t.Fatalf("注释带空格应该整段保留: %+v", keys[1])
	}
	if keys[1].Name != "work key" {
		t.Fatalf("注释带空格应该整段保留: %+v", keys[1])
	}
	if keys[2].Name != "work_rsa" {
		t.Fatalf("没有注释应该退回文件名: %+v", keys[2])
	}
}

func TestHostSSHDirEnvOverride(t *testing.T) {
	t.Setenv("LEE_SANDBOX_HOST_SSH", `D:\nowhere`)
	if got := hostSSHDir(); got != `D:\nowhere` {
		t.Fatalf("环境变量覆盖失效: %q", got)
	}
}
