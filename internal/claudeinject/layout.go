package claudeinject

import (
	"path/filepath"
	"runtime"
	"strings"
)

// desktopStageLayout maps a located install to the private stage layout.
//
// Windows stages the flat app directory (claude.exe + resources/). macOS
// stages the whole Claude.app bundle *including the .app directory name*, so
// the staged executable lives at Claude.app/Contents/MacOS/Claude and the
// staged resources at Claude.app/Contents/Resources. Keeping the .app name is
// required by the desktop relay proof: helper processes are identified as
// paths ending in ".app/Contents/MacOS/Claude" (desktopEmbeddedHelper), and
// Launch Services must be handed a real ".app" bundle.
type desktopStageLayout struct {
	exeName      string
	exeRel       string
	resourcesRel string
	// bundleName is the enclosing ".app" directory that the staged copy must
	// retain. Empty on Windows, where the app directory has no bundle wrapper.
	bundleName string
}

func hostDesktopLayout() desktopStageLayout {
	if runtime.GOOS == "darwin" {
		return desktopStageLayout{
			exeName:      "Claude",
			exeRel:       "Contents/MacOS",
			resourcesRel: "Contents/Resources",
			bundleName:   "Claude.app",
		}
	}
	return desktopStageLayout{
		exeName:      "claude.exe",
		exeRel:       "",
		resourcesRel: "resources",
	}
}

// destRoot is the destination directory inside stageDir that holds the copied
// tree. On macOS the bundle name is preserved so the staged executable keeps a
// ".app/Contents/MacOS/Claude" suffix; on Windows the tree is staged flat.
func (l desktopStageLayout) destRoot(stageDir string) string {
	if l.bundleName == "" {
		return stageDir
	}
	return filepath.Join(stageDir, l.bundleName)
}

func (l desktopStageLayout) exePath(stageDir string) string {
	return filepath.Join(l.destRoot(stageDir), filepath.FromSlash(l.exeRel), l.exeName)
}

func (l desktopStageLayout) resourcesPath(stageDir string) string {
	return filepath.Join(l.destRoot(stageDir), filepath.FromSlash(l.resourcesRel))
}

// excludedRel returns stage-relative paths that copyInstallTree must skip
// because they are written separately from verified clean sources. These are
// relative to the copied source root (the .app bundle on macOS), not to the
// stage root.
func (l desktopStageLayout) excludedRel() map[string]bool {
	exe := filepath.ToSlash(filepath.Join(l.exeRel, l.exeName))
	res := filepath.ToSlash(l.resourcesRel)
	return map[string]bool{
		filepath.ToSlash(filepath.Join(res, "app.asar")):          true,
		filepath.ToSlash(filepath.Join(res, "cs.cjs")):            true,
		filepath.ToSlash(filepath.Join(res, "app.asar.upstream")): true,
		exe:                 true,
		exe + ".orig":       true,
	}
}

// srcRootFor returns the absolute source directory whose contents are staged.
// Windows copies the app directory; macOS copies the whole Claude.app bundle.
func (l desktopStageLayout) srcRootFor(install *DesktopInstall) string {
	if runtime.GOOS == "darwin" {
		return appBundleRoot(install.Exe)
	}
	return filepath.Dir(install.Exe)
}

// stageDirFor derives the stage root from a staged install's executable path.
func stageDirFor(install *DesktopInstall) string {
	l := hostDesktopLayout()
	suffix := filepath.FromSlash(l.exeRel)
	if suffix == "" {
		suffix = l.exeName
	} else {
		suffix = filepath.Join(suffix, l.exeName)
	}
	if l.bundleName != "" {
		suffix = filepath.Join(l.bundleName, suffix)
	}
	rel := strings.TrimSuffix(install.Exe, suffix)
	return strings.TrimSuffix(rel, string(filepath.Separator))
}

// appBundleRoot walks upward from the executable to the enclosing ".app"
// directory. It returns "" when exe is not inside a .app bundle.
func appBundleRoot(exe string) string {
	p := filepath.Clean(exe)
	for i := 0; i < 6; i++ {
		if strings.HasSuffix(p, ".app") {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return ""
		}
		p = parent
	}
	return ""
}
