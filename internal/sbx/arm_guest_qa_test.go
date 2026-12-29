package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

// Only the offline emulator harness opts in. This fixture is executable
// solely inside its disposable Ubuntu guest. There is no credential here:
// the only key placeholder is replaced with a guest-generated public key.
func TestArmGuestQAFixture(t *testing.T) {
	dir := os.Getenv("LEE_ARM_QA_FIXTURE_DIR")
	if dir == "" {
		t.Skip("offline ARM guest fixture generation is opt-in")
	}
	parent, err := os.Stat(filepath.Dir(dir))
	tmp, tmpErr := os.Stat(os.TempDir())
	fi, dirErr := os.Lstat(dir)
	if err != nil || tmpErr != nil || dirErr != nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir ||
		!os.SameFile(parent, tmp) || !strings.HasPrefix(filepath.Base(dir), "lee-arm-qa-") ||
		!fi.IsDir() || runtime.GOOS != "windows" && fi.Mode().Perm() != 0700 {
		t.Fatal("expected a new private arm guest QA directory in temporary storage")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	sb := &Sandbox{ID: "sbx_0123456789abcdef", Name: "ARM QA", SSHAccessJSON: jsonText(SSHAccess{Enabled: true})}
	const port = 23452
	const uid = 501 // Common macOS first-user UID, inside the disposable guest only.
	bootstrap, err := limaBootstrapScript(uid)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := renderLimaArmTunnel(sbxguest.Config{
		SchemaVersion: sbxguest.SchemaVersion, SandboxID: "arm-qa", WorkspaceUser: "workspace",
		ProxyHost: "10.199.42.2", ProxyPort: 18080, TunInterface: "lee-tun0", DedicatedNetwork: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{
		// Exercise the actual privilege transition and descriptor checks
		// against an isolated Linux bind mount. No macOS shares are exposed.
		"mount_access":  strings.TrimSuffix(limaArmMountProgram(uid), guestMountInvoke) + "\nmounted(open_dir(dst))\n",
		"workspace_uid": uid, "boot_guard": limaBootGuard,
		"port": port, "bootstrap": bootstrap, "hostname": limaLocalHostname, "check_image": limaCheckImage,
		"tunnel": tunnel, "verify_tunnel": limaArmTunReady,
		"login": renderLimaLogin(sb, port, "LEE_QA_WORKSPACE_PUB", ""),
		"ready": limaLoginReadiness(port), "close": limaCloseLogin,
		"resources": wslResourceProbe, "challenge": localChallengeScript("10.199.42.2", 18080),
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := root.OpenFile("fixture.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal("writing arm guest fixture failed")
	}
}
