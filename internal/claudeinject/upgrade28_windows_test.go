//go:build windows

package claudeinject

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Read-only, explicitly supplied offline fixture. Never discover a real
// account, launch Claude or access an existing user profile in this test.
func TestDesktop28OfficialOffline(t *testing.T) {
	root := os.Getenv("LEE_QA_ORIGINAL28")
	if root == "" {
		t.Skip("requires a private offline MSIX fixture")
	}
	pkg := officialRoot("", root)
	install, err := locateManagedWindows(pkg)
	if err != nil || install.Version != officialVersion || !install.SignedOnly() {
		t.Fatal("official client inventory", err)
	}
	release, err := install.HoldOfficialFiles()
	if err != nil {
		t.Fatal("hold original tree", err)
	}
	defer release()
	a := AuditInstallAt(install, AuditOptions{})
	t.Logf("Windows x64 PE=%s status=%s matched=%d original=%t versionMismatch=%t", a.ExeVersion, a.ExeSignatureStatus, a.VerifiedFiles, a.OriginalTreeValid, a.VersionMismatch)
	if a.VerifiedFiles != 109 || !a.ExeSignatureValid || a.VersionMismatch || !a.ASAROriginal || !a.ASAROriginalKnown || !a.OriginalTreeValid || a.ASARInjected || a.ASARRepairable || a.ExeRepairable {
		t.Fatal("official original audit failed")
	}
	dir := filepath.Join(t.TempDir(), "new-profile")
	cmd, err := SignedDesktopCommand(install, dir, 41899, "en-US", DesktopLocaleSettings{TZ: "Asia/Tokyo"})
	if err != nil || cmd == nil || cmd.Path != install.Exe || cmd.Process != nil {
		t.Fatal("could not prepare signed command", err)
	}
	args := strings.Join(cmd.Args, " ")
	if !strings.Contains(args, "--lang=en-US") || !strings.Contains(args, "--user-data-dir="+dir) || !strings.Contains(args, "--proxy-server=socks5://127.0.0.1:41899") {
		t.Fatal("isolated launch flags missing")
	}
	if _, err := LoadContract(install.Version); err == nil || expectedSourceASAR(install.Version) != "" {
		t.Fatal("legacy compatibility was fabricated")
	}
	t.Log("Only signed start eligible. Isolated command built without execution. No patch contract.")
}

func desktop28Sample(t *testing.T, dir string, resources bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "resources"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "claude.exe"), []byte("inert inventory sample"), 0600); err != nil {
		t.Fatal(err)
	}
	if resources {
		if err := os.WriteFile(filepath.Join(dir, "resources", "app.asar"), []byte("inert test data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDesktop28RegisteredPackage(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "local")
	desktop28Sample(t, filepath.Join(local, "AnthropicClaude", "app-4.23118.1"), true)
	const name = "Claude_18.35363.2.0_x64__pzs8sxrjxfjjc"
	dir := filepath.Join(root, "other volume", "WindowsApps", name)
	desktop28Sample(t, filepath.Join(dir, "app"), true)
	pkgNames := []string{"Claude_19.999.2.0_x64__unrelated", name}
	utf := func(value string) []uint16 {
		result, err := windows.UTF16FromString(value)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	calls := 0
	names := func(n *uint32, pointers **uint16, size *uint32, data *uint16) windows.Errno {
		calls++
		if calls == 1 {
			*n, *size = 1, 64
			return windows.ERROR_INSUFFICIENT_BUFFER
		}
		if calls == 2 {
			*n, *size = 2, 180
			return windows.ERROR_INSUFFICIENT_BUFFER
		}
		ptrs, buf := unsafe.Slice(pointers, *n), unsafe.Slice(data, *size)
		pos := 0
		for i, name := range pkgNames {
			ptrs[i] = &buf[pos]
			pos += copy(buf[pos:], utf(name))
		}
		*size = uint32(pos)
		return 0
	}
	path := func(p *uint16, size *uint32, data *uint16) windows.Errno {
		if windows.UTF16PtrToString(p) != name {
			t.Fatal("wrong publisher lookup")
		}
		*size = uint32(copy(unsafe.Slice(data, *size), utf(dir)))
		return 0
	}
	pkgs, err := queryDesktopPackages(names, path)
	if err != nil || len(pkgs) != 1 || pkgs[0].root != dir || calls != 3 {
		t.Fatal("registered app missing after package inventory changed")
	}
	i, err := locateWindowsIn(local, pkgs)
	if err != nil || i.Version != "18.35363.2" || filepath.Dir(i.Exe) != filepath.Join(dir, "app") {
		t.Fatal("newer registered app lost to Squirrel")
	}
	if i, err := locateWindowsIn(local, nil); err != nil || i.Version != "4.23118.1" {
		t.Fatal("unregistered folders should not shadow the current user")
	}
	for _, invalidRoot := range []string{"", filepath.Join(root, "other package"), "relative", `\\invalid\share\` + name} {
		pkgs[0].root = invalidRoot
		if _, err := locateWindowsIn(local, pkgs); !errors.Is(err, ErrDesktopUpgradeIncomplete) {
			t.Fatal("inaccessible newer package fell back to an old client")
		}
	}
	pkgs[0].root = dir
	if err := os.Remove(filepath.Join(dir, "app", "resources", "app.asar")); err != nil {
		t.Fatal(err)
	}
	if _, err := locateWindowsIn(local, pkgs); !errors.Is(err, ErrDesktopUpgradeIncomplete) {
		t.Fatal("missing package resource silently selected an old client")
	}
}

func TestDesktop28PackageLookupErrors(t *testing.T) {
	path := func(*uint16, *uint32, *uint16) windows.Errno {
		t.Fatal("invalid package name reached path resolver")
		return 0
	}
	for _, rc := range []windows.Errno{windows.ERROR_NOT_FOUND, windows.APPMODEL_ERROR_NO_PACKAGE, 0} {
		n, err := queryDesktopPackages(func(*uint32, **uint16, *uint32, *uint16) windows.Errno { return rc }, path)
		if err != nil || len(n) != 0 {
			t.Fatal("empty inventory must not block a standalone install")
		}
	}
	for _, mode := range []string{"denied", "oversized", "invalid pointer", "unterminated"} {
		t.Run(mode, func(t *testing.T) {
			_, err := queryDesktopPackages(func(n *uint32, list **uint16, size *uint32, data *uint16) windows.Errno {
				if mode == "denied" {
					return windows.ERROR_ACCESS_DENIED
				}
				if list == nil {
					*n, *size = 1, 1
					if mode == "oversized" {
						*size = 1 << 24
					}
					return windows.ERROR_INSUFFICIENT_BUFFER
				}
				if mode == "unterminated" {
					*list = data
					*data = 65
				}
				return 0
			}, path)
			if !errors.Is(err, ErrDesktopInventory) {
				t.Fatal("failed query treated as an empty package set")
			}
		})
	}
}

func TestDesktop28AuditAndLaunch(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "local")
	squirrel := func(version string) string { return filepath.Join(local, "AnthropicClaude", "app-"+version) }
	desktop28Sample(t, squirrel("4.23118.1"), true)
	desktop28Sample(t, squirrel("18.35363.2.0"), true)
	i, err := locateWindowsIn(local, nil)
	if err != nil || i.Version != "18.35363.2" {
		t.Fatal("zero revision did not resolve to the correct contract")
	}
	t.Setenv("GOOS", "darwin")
	contract, err := LoadContract(i.Version)
	if err != nil || expectedSourceASAR(i.Version) == "" || expectedSourceASAR(i.Version) != contract.Platforms["windows"].SourceAsarSHA256 {
		t.Fatal("Windows audit selected another platform contract")
	}
	mock := exeSignatureInspector
	t.Cleanup(func() { exeSignatureInspector = mock })
	reported := productVersionString(18<<16|35363, 2<<16)
	if reported != "18.35363.2" || productVersionString(18<<16|35363, 2<<16|3) != "18.35363.2.3" {
		t.Fatal("numeric version truncated or nonzero revision lost")
	}
	exeSignatureInspector = func(string) ExeSignatureInfo {
		return ExeSignatureInfo{Valid: true, Status: "Valid", ProductVersion: reported}
	}
	opts := AuditOptions{ExpectedASARSHA256: sha256Bytes([]byte("inert test data"))}
	for _, v := range []string{"18.35363.2", "18.35363.2.0", "4.23118.1", "18.35363.2.1", ""} {
		reported = v
		a := AuditInstallAt(i, opts)
		wantMismatch := v != "18.35363.2" && v != "18.35363.2.0"
		if !a.ExeSignatureValid || !a.ASAROriginal || a.VersionMismatch != wantMismatch {
			t.Fatal("signature, resource and version checks were conflated")
		}
	}
	reject := func(i *DesktopInstall) {
		t.Helper()
		profile := filepath.Join(root, "temporary-profile")
		cmd, err := SignedDesktopCommand(i, profile, 44123, "en-US", DesktopLocaleSettings{})
		if err == nil || cmd != nil {
			t.Fatal("unverified client produced a launch command")
		}
		if _, err := os.Lstat(profile); !os.IsNotExist(err) {
			t.Fatal("launch refusal touched a profile")
		}
	}
	reported = "4.23118.1"
	reject(i)
	desktop28Sample(t, squirrel("18.35363.2.3"), true)
	i, err = locateWindowsIn(local, nil)
	if err != nil || i.Version != "18.35363.2.3" {
		t.Fatal("unknown new release incorrectly fell back")
	}
	reported = i.Version
	a := AuditInstallAt(i, AuditOptions{})
	if !a.ExeSignatureValid || a.VersionMismatch || a.ASAROriginalKnown || !strings.Contains(strings.Join(a.Notes, " "), "更新 Lee Sandbox") {
		t.Fatal("unsupported release reported as damaged or compatible")
	}
	reject(i)
	desktop28Sample(t, squirrel("21.2.3"), false)
	reported = "21.2.3"
	if _, err := locateWindowsIn(local, nil); !errors.Is(err, ErrDesktopUpgradeIncomplete) {
		t.Fatal("incomplete signed upgrade fell back to older version")
	}
}

func TestDesktop28ImmutableLayout(t *testing.T) {
	root := t.TempDir()
	original := officialRoot("", root)
	app := filepath.Join(original, "app")
	hashes := officialHashes()
	if len(hashes) != 109 {
		t.Fatal("incomplete manifest")
	}
	for rel := range hashes {
		p := filepath.Join(app, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("inert placeholder"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	install, err := locateManagedWindows(original)
	if err != nil || !install.SignedOnly() {
		t.Fatal("fixture discovery", err)
	}
	release, err := install.HoldOfficialFiles()
	if err != nil {
		t.Fatal("complete layout must support read locks", err)
	}
	defer release()
	if f, e := os.OpenFile(install.Exe, os.O_WRONLY, 0); e == nil {
		f.Close()
		t.Fatal("locked executable could be replaced during launch")
	}
	release()
	a := AuditInstallAt(install, AuditOptions{ExpectedASARSHA256: sha256Bytes([]byte("inert placeholder"))})
	if !a.SignedOnly || a.OriginalTreeValid || a.VerifiedFiles != 0 || a.ASAROriginal {
		t.Fatal("altered content or override accepted")
	}
	profile := filepath.Join(root, "should-not-exist")
	if cmd, e := SignedDesktopCommand(install, profile, 41000, "en-US", DesktopLocaleSettings{}); cmd != nil || !errors.Is(e, ErrOfficialFiles) {
		t.Fatal("altered bundle eligible for launch")
	}
	if _, e := StageInstall(install, profile); !errors.Is(e, ErrOfficialReadOnly) {
		t.Fatal("allowed legacy stage")
	}
	if _, e := install.RepairLegacyInstallWithOptions(RepairOptions{BackupRoot: profile, DryRun: true}); !errors.Is(e, ErrOfficialReadOnly) {
		t.Fatal("allowed legacy repair")
	}
	if _, e := os.Stat(profile); !os.IsNotExist(e) {
		t.Fatal("rejection touched the profile")
	}
	reject := func() {
		t.Helper()
		unlock, e := install.HoldOfficialFiles()
		if unlock != nil {
			unlock()
		}
		if !errors.Is(e, ErrOfficialFiles) {
			t.Fatal("unexpected file layout accepted")
		}
	}
	for _, extra := range []string{filepath.Join(app, "unexpected.dll"), filepath.Join(app, "resources", "extra.node"), filepath.Join(original, "side.dll")} {
		if err := os.WriteFile(extra, nil, 0600); err != nil {
			t.Fatal(err)
		}
		reject()
		if err := os.Remove(extra); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "alias")
	if err := os.Link(install.Exe, link); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(install.Asar.Asar); err != nil {
		t.Fatal(err)
	}
	reject()
	if regularOriginalPath(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT, true) || regularOriginalPath(windows.FILE_ATTRIBUTE_REPARSE_POINT, false) {
		t.Fatal("reparse point not rejected")
	}
	if originalDirectory(`\\server\share\`+officialPackage) || originalDirectory(`C:\test\..\other`) || originalDirectory("..") {
		t.Fatal("nonlocal or escaping path accepted")
	}
	t.Log("109-file inventory. Rejected tampering, extra DLL/Node modules, hardlinks, missing files, reparse attributes, nonlocal and escaping paths. No launch, stage or repair.")
}
