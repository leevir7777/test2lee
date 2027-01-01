package claudeinject

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// A known newer package must not silently redirect launch or repair to an
// older installation while Windows is replacing the current build.
var ErrDesktopUpgradeIncomplete = errors.New("Claude Desktop 更新尚未完成或新版文件不可读，请完成官方更新后重新检测")
var ErrDesktopInventory = errors.New("无法核对当前用户的 Claude Desktop 安装版本，请稍后重新检测")
var errDesktopNotInstalled = errors.New("Claude Desktop not found in Squirrel or MSIX installations")

type desktopPackage struct {
	name, root string
}

// DesktopInstall describes a located Claude Desktop installation on the host.
type DesktopInstall struct {
	officialRoot string
	// Exe is the absolute path of the Claude Desktop executable to spawn.
	Exe string
	// ResourcesDir is the directory that contains app.asar (the Electron
	// resources root).
	ResourcesDir string
	// Asar is the resolved ASAR location for this install.
	Asar ASAR
	// Version is the installed app directory version (for example
	// 4.23118.1). Windows looks this up in the installation directory or
	// the MSIX package name before any version-specific checks.
	Version string
	// StageRoot is the private writable staging root. An empty value lets the
	// launcher derive a sandbox-local root. The original install is never
	// used as the stage root.
	StageRoot string
	// Staged reports that Exe/ResourcesDir/Asar point inside a private copy.
	Staged bool
}

// Locate finds the native Claude Desktop install on the current host, matching
// the paths Code Sandbox supports. It returns an error when no install is
// found so the launcher can direct the user to install it.
//
// Windows installs (Squirrel/EXE and MSIX/Store) live in different roots; both
// are probed. Only Windows and darwin are supported by the split SDK, mirroring
// split-sdk.cjs splitDesktopPlatformSupported().
func Locate() (*DesktopInstall, error) {
	switch runtime.GOOS {
	case "windows":
		return locateWindows()
	case "darwin":
		return locateDarwin()
	default:
		return nil, fmt.Errorf("Claude Desktop injection is supported on Windows and macOS only (platform %q)", runtime.GOOS)
	}
}

// Lee's pinned copy has an independent lifetime. Never select a different
// installation if that directory exists but cannot be safely opened.
func locateWindows() (*DesktopInstall, error) {
	root := officialRoot(os.Getenv("LOCALAPPDATA"), os.Getenv("LEE_SANDBOX_LOCAL"))
	if inst, err := locateManagedWindows(root); !errors.Is(err, errDesktopNotInstalled) {
		return inst, err
	}
	return locateSystemWindows()
}

func locateManagedWindows(root string) (*DesktopInstall, error) {
	if root == "" {
		return nil, errDesktopNotInstalled
	}
	exists, err := checkOriginalDirectory(root)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errDesktopNotInstalled
	}
	app := filepath.Join(root, "app")
	resources := filepath.Join(app, "resources")
	if filepath.Base(root) != officialPackage || !originalDirectory(resources) {
		return nil, ErrOfficialFiles
	}
	exe := filepath.Join(app, "claude.exe")
	if info, err := os.Lstat(exe); err != nil || !info.Mode().IsRegular() {
		return nil, ErrOfficialFiles
	}
	inst, err := newInstall(exe, resources)
	if err != nil || !inst.SignedOnly() {
		return nil, ErrOfficialFiles
	}
	inst.officialRoot = root
	return inst, nil
}

// Windows updaters leave older versions side by side. Compare numbers, not
// directory names, and audit the newest complete install even when its version
// is unsupported. Do not silently launch or repair an older installation.
// Prefer the per-user installation on an exact tie.
func locateSystemWindows() (*DesktopInstall, error) {
	local, pf := os.Getenv("LOCALAPPDATA"), os.Getenv("ProgramFiles")
	packages, authoritative, err := registeredDesktopPackages(pf)
	if err != nil {
		return nil, ErrDesktopInventory
	}
	// The current user's registration is authoritative. A readable shared
	// folder alone may contain packages belonging to another account.
	if !authoritative && filepath.IsAbs(pf) {
		root := filepath.Join(pf, "WindowsApps")
		dirs, _ := os.ReadDir(root)
		for _, entry := range dirs {
			if entry.IsDir() && msixVersion(entry.Name()) != "" {
				packages = append(packages, desktopPackage{entry.Name(), filepath.Join(root, entry.Name())})
			}
		}
	}
	return locateWindowsIn(local, packages)
}

func locateWindowsIn(local string, packages []desktopPackage) (*DesktopInstall, error) {
	var best *DesktopInstall
	var highest, incomplete [4]uint32
	consider := func(dir, version string, registered bool) {
		parts, ok := desktopVersionParts(version)
		if !ok || (best != nil && slices.Compare(parts[:], highest[:]) <= 0) {
			return
		}
		if dir != "" {
			exe := filepath.Join(dir, "claude.exe")
			info, err := os.Lstat(exe)
			if err == nil && info.Mode().IsRegular() {
				inst, err := newInstall(exe, filepath.Join(dir, "resources"))
				if err == nil {
					best, highest = inst, parts
					return
				}
				// Ignore empty or abandoned app-* directories, but recognize
				// a signed new EXE whose resources have not arrived yet.
				if !registered && (runtime.GOOS != "windows" || !exeSignatureInspector(exe).Valid) {
					return
				}
			} else if !registered {
				return
			}
		}
		if slices.Compare(parts[:], incomplete[:]) > 0 {
			incomplete = parts
		}
	}
	if filepath.IsAbs(local) {
		root := filepath.Join(local, "AnthropicClaude")
		dirs, _ := os.ReadDir(root)
		for _, entry := range dirs {
			if entry.IsDir() && strings.HasPrefix(strings.ToLower(entry.Name()), "app-") {
				dir := filepath.Join(root, entry.Name())
				consider(dir, inferDesktopVersion(filepath.Join(dir, "claude.exe")), false)
			}
		}
	}
	// The alias under LocalAppData\Microsoft\WindowsApps is not an install.
	for _, pkg := range packages {
		version := msixVersion(pkg.name)
		if version == "" {
			continue
		}
		dir := ""
		if filepath.IsAbs(pkg.root) && !strings.HasPrefix(pkg.root, `\\`) && strings.EqualFold(filepath.Base(pkg.root), pkg.name) {
			dir = filepath.Join(pkg.root, "app")
		}
		consider(dir, version, true)
	}
	if slices.Compare(incomplete[:], highest[:]) > 0 {
		return nil, ErrDesktopUpgradeIncomplete
	}
	if best == nil {
		return nil, errDesktopNotInstalled
	}
	return best, nil
}

// locateDarwin finds Claude Desktop at /Applications/Claude.app, resources at
// Contents/Resources/app.asar. The bundle version is read from Info.plist
// (macOS carries no app-<version> directory), and symlink components are
// rejected so a look-alike bundle cannot redirect injection.
func locateDarwin() (*DesktopInstall, error) {
	app := "/Applications/Claude.app"
	exe := filepath.Join(app, "Contents", "MacOS", "Claude")
	resources := filepath.Join(app, "Contents", "Resources")

	if ok, err := checkOriginalDirectory(app); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrOfficialFiles
	}
	if !originalDirectory(resources) {
		return nil, ErrOfficialFiles
	}
	exeInfo, err := os.Lstat(exe)
	if err != nil || !exeInfo.Mode().IsRegular() || exeInfo.Mode()&0111 == 0 {
		return nil, fmt.Errorf("Claude Desktop not found at %s", app)
	}

	inst, err := newInstall(exe, resources)
	if err != nil {
		return nil, err
	}
	inst.Version = readMacBundleVersion(app)
	return inst, nil
}

// readMacBundleVersion returns CFBundleShortVersionString from the bundle's
// Info.plist. It is only invoked on darwin, but lives here so the cross
// platform Locate flow can call it without a build tag.
func readMacBundleVersion(app string) string {
	out, err := exec.Command("/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", filepath.Join(app, "Contents", "Info.plist")).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func newInstall(exe, resources string) (*DesktopInstall, error) {
	asar := DefaultASAR(resources)
	asar.Exe = exe
	if info, err := os.Stat(asar.Asar); err != nil || !info.Mode().IsRegular() {
		// The upstream may already be preserved (already patched); accept that.
		if up, upErr := os.Stat(asar.Upstream); upErr != nil || !up.Mode().IsRegular() {
			return nil, fmt.Errorf("app.asar not found in %s", resources)
		}
	}
	return &DesktopInstall{
		Exe:          exe,
		ResourcesDir: resources,
		Asar:         asar,
		Version:      inferDesktopVersion(exe),
	}, nil
}

// A Store package includes a fourth revision field. Only a zero revision
// maps to the corresponding three-component contract. A nonzero revision
// remains distinct and must pass its own version and resource checks.
func msixVersion(folder string) string {
	name, ok := strings.CutPrefix(strings.ToLower(folder), "claude_")
	if !ok {
		return ""
	}
	version, ok := strings.CutSuffix(name, "_x64__pzs8sxrjxfjjc")
	if !ok || strings.Count(version, ".") != 3 {
		return ""
	}
	if _, ok := desktopVersionParts(version); !ok {
		return ""
	}
	return strings.TrimSuffix(version, ".0")
}

func inferDesktopVersion(exe string) string {
	parent := filepath.Dir(exe)
	dir := strings.ToLower(filepath.Base(parent))
	if v, ok := strings.CutPrefix(dir, "app-"); ok {
		if _, valid := desktopVersionParts(v); valid {
			if strings.Count(v, ".") == 3 {
				return strings.TrimSuffix(v, ".0")
			}
			return v
		}
	}
	if dir == "app" {
		return msixVersion(filepath.Base(filepath.Dir(parent)))
	}
	return ""
}

func desktopVersionParts(v string) ([4]uint32, bool) {
	var result [4]uint32
	fields := strings.Split(v, ".")
	if len(fields) != 3 && len(fields) != 4 {
		return result, false
	}
	for i, field := range fields {
		n, err := strconv.ParseUint(field, 10, 32)
		if err != nil || (len(field) > 1 && field[0] == '0') {
			return result, false
		}
		result[i] = uint32(n)
	}
	return result, true
}

// IsWindows reports whether the host is Windows (the split SDK supports
// win32+x64 and darwin+arm64 only).
func IsWindows() bool {
	return runtime.GOOS == "windows"
}
