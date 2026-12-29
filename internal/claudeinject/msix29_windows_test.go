//go:build windows

package claudeinject

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func msix29File(t *testing.T, name, content string) *zip.File {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	entry, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return z.File[0]
}

func msix29Roots(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("LOCALAPPDATA", filepath.Join(tmp, "local"))
	t.Setenv("ProgramFiles", filepath.Join(tmp, "programs"))
	root := filepath.Join(tmp, "independent root")
	t.Setenv("LEE_SANDBOX_LOCAL", root)
	return officialRoot("", root)
}

func TestMSIX29Names(t *testing.T) {
	const raw = "app/resources/app.asar.unpacked/node_modules/%40ant/claude-native/claude-native-binding.node"
	name, e := msixName(&zip.File{FileHeader: zip.FileHeader{Name: raw}})
	if e != nil || officialHashes()[strings.TrimPrefix(name, "app/")] == "" || !strings.Contains(name, "/@ant/") {
		t.Fatal("encoded vendor path did not resolve")
	}
	for _, bad := range []string{"../x", "app/../other", "app/%2e%2e/x", "app/%2540ant", "app//x", "app/file:stream", "app/aux.txt", "app/x.", "app/x ", "app/%2F", "app/%5C", "app/@ant", "app/invalid%", "/app/x", `C:\other`, `app\other`} {
		if _, err := msixName(&zip.File{FileHeader: zip.FileHeader{Name: bad}}); err == nil {
			t.Errorf("unsafe name accepted %q", bad)
		}
	}
	f := msix29File(t, "app/claude.exe", "inert")
	f.SetMode(fs.ModeSymlink | 0777)
	if _, err := msixName(f); err == nil {
		t.Fatal("zip symlink")
	}
	f.SetMode(0600)
	f.ExternalAttrs |= windows.FILE_ATTRIBUTE_REPARSE_POINT
	if _, err := msixName(f); err == nil {
		t.Fatal("reparse tag")
	}
	for _, files := range [][]*zip.File{
		{msix29File(t, "app/extra.dll", "inert")},
		{msix29File(t, "app/claude.exe", "inert"), msix29File(t, "app/CLAUDE.EXE", "inert")},
		{msix29File(t, "app/claude.exe", "inert"), msix29File(t, "app/claude.exe", "other")},
		{msix29File(t, "app/claude.exe", "inert")},
	} {
		if _, err := msixPayload(files); err == nil {
			t.Fatal("invalid inventory accepted")
		}
	}
}

func TestMSIX29Identity(t *testing.T) {
	const valid = `<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="Claude" ProcessorArchitecture="x64" Publisher="CN=&quot;Anthropic, PBC&quot;, O=&quot;Anthropic, PBC&quot;, C=US" Version="20.3155.1.0"/><Applications><Application Id="Claude" Executable="app\Claude.exe"/></Applications></Package>`
	if !msixIdentity(msix29File(t, "AppxManifest.xml", valid)) {
		t.Fatal("valid identity not recognized")
	}
	for _, pair := range [][2]string{{"x64", "arm64"}, {"20.3155.1.0", "20.3155.1.1"}, {"Anthropic", "Unrelated"}, {"Name=\"Claude\"", "Name=\"Another\""}, {"Claude.exe", "other.exe"}, {"<Identity ", "<Identity/><Identity "}} {
		if msixIdentity(msix29File(t, "AppxManifest.xml", strings.ReplaceAll(valid, pair[0], pair[1]))) {
			t.Fatal("identity mismatch accepted", pair[0])
		}
	}
}

func TestMSIX29DestinationAndConflicts(t *testing.T) {
	for _, mode := range []string{"newer system install", "newer independent directory", "incomplete destination", "already damaged"} {
		t.Run(mode, func(t *testing.T) {
			dest := msix29Roots(t)
			switch mode {
			case "newer system install":
				desktop28Sample(t, filepath.Join(os.Getenv("LOCALAPPDATA"), "AnthropicClaude", "app-21.10.1"), true)
			case "newer independent directory":
				if err := os.MkdirAll(filepath.Join(filepath.Dir(dest), "Claude_20.3155.1.1_x64__pzs8sxrjxfjjc"), 0700); err != nil {
					t.Fatal(err)
				}
			case "incomplete destination":
				if err := os.MkdirAll(dest, 0700); err != nil {
					t.Fatal(err)
				}
			case "already damaged":
				desktop28Sample(t, filepath.Join(dest, "app"), true)
			}
			if present, err := importDestination(dest); err == nil || present || (strings.HasPrefix(mode, "newer") && !errors.Is(err, errMSIXDowngrade)) {
				t.Fatal("unsafe replacement allowed", err)
			}
		})
	}
}

func TestMSIX29StagingAndAtomicity(t *testing.T) {
	dest := msix29Roots(t)
	rootDir := t.TempDir()
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	file := msix29File(t, "app/claude.exe", "inert")
	if err = extractMSIXFile(root, file, officialHashes()); !errors.Is(err, errMSIXContents) {
		t.Fatal("unapproved file accepted", err)
	}
	if _, err = os.Lstat(dest); !os.IsNotExist(err) {
		t.Fatal("partial files became visible")
	}
	if err = extractMSIXFile(root, file, officialHashes()); !errors.Is(err, errMSIXWrite) {
		t.Fatal("duplicate write clobbered a staged file")
	}
	if err = root.WriteFile("unrelated", []byte("leave"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanMSIXStage(root)
	if b, err := root.ReadFile("unrelated"); err != nil || string(b) != "leave" {
		t.Fatal("cleanup changed a non-payload file")
	}
	if _, err = root.Stat(officialPackage); !os.IsNotExist(err) {
		t.Fatal("stage residue")
	}
	parent := filepath.Dir(dest)
	if err = os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	first, err := os.MkdirTemp(parent, "first-")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(first, "marker"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = placeMSIX(first, dest); err != nil {
		t.Fatal(err)
	}
	second, err := os.MkdirTemp(parent, "second-")
	if err != nil {
		t.Fatal(err)
	}
	if err = placeMSIX(second, dest); err == nil {
		t.Fatal("replaced winner")
	}
	if b, err := os.ReadFile(filepath.Join(dest, "marker")); err != nil || string(b) != "first" {
		t.Fatal("changed winner")
	}
}

func TestMSIX29UntrustedSource(t *testing.T) {
	target := msix29Roots(t)
	path := filepath.Join(t.TempDir(), "untrusted.msix")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{path, filepath.Join(filepath.Dir(path), "missing.msix"), path + ":stream", `\\server\share\example.msix`} {
		if result, err := ImportOfficialMSIX(input); err == nil || result != nil {
			t.Fatal("invalid package accepted")
		}
	}
	if _, err := os.Stat(filepath.Dir(target)); !os.IsNotExist(err) {
		t.Fatal("invalid source created a destination")
	}
}

// Explicit fixture only. No package discovery in the normal account, no
// installation, and no launch. The standalone CLI test also covers this flow.
func TestMSIX29OfflineOriginal(t *testing.T) {
	path := os.Getenv("LEE_QA_MSIX29")
	if path == "" {
		t.Skip("requires a private copy of the official MSIX")
	}
	target := msix29Roots(t)
	imported, err := ImportOfficialMSIX(path)
	if err != nil || imported.AlreadyPresent || imported.Files != 109 || imported.Version != officialVersion {
		t.Fatal("fresh import", err)
	}
	exe := filepath.Join(target, "app", "claude.exe")
	before, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ImportOfficialMSIX(path)
	if err != nil || !again.AlreadyPresent {
		t.Fatal("duplicate import", err)
	}
	extra := filepath.Join(target, "app", "unapproved.dll")
	if err = os.WriteFile(extra, []byte("inert"), 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := ImportOfficialMSIX(path); result != nil || !errors.Is(err, errMSIXConflict) {
		t.Fatal("changed target accepted", err)
	}
	if err = os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	newer := filepath.Join(filepath.Dir(target), "Claude_21.1.0.0_x64__pzs8sxrjxfjjc")
	if err = os.Mkdir(newer, 0700); err != nil {
		t.Fatal(err)
	}
	if result, err := ImportOfficialMSIX(path); result != nil || !errors.Is(err, errMSIXDowngrade) {
		t.Fatal("newer package ignored", err)
	}
	after, err := os.Stat(exe)
	if err != nil || !os.SameFile(before, after) || !verifiedMSIXDirectory(target) {
		t.Fatal("previously published original changed")
	}
	t.Log("Signed package, 109 verified originals, repeat, extra file rejection, downgrade refusal and retained file identity passed. No launch.")
}
