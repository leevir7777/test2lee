package claudeinject

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// StageDirName is the private staging directory under the caller-provided
// local root. It is deliberately outside the original Anthropic install.
const StageDirName = "claude-desktop-staged"

var (
	stageMutex       sync.Mutex
	stageInProcess   = map[string]*sync.Mutex{}
	errStageInOrigin = errors.New("stage root must be outside the original Claude Desktop installation")
)

// StageManifest records the immutable source identity of a staged copy. The
// source hashes are computed before any patch is applied.
type StageManifest struct {
	Version           string    `json:"version"`
	StageHash         string    `json:"stage_hash"`
	SourceASARPath    string    `json:"source_asar_path,omitempty"`
	SourceASARKind    string    `json:"source_asar_kind,omitempty"`
	SourceASARSHA256  string    `json:"source_asar_sha256"`
	SourceExeSHA256   string    `json:"source_exe_sha256"`
	SourceASARSize    int64     `json:"source_asar_size"`
	SourceExeSize     int64     `json:"source_exe_size"`
	SourceASARModTime time.Time `json:"source_asar_mtime"`
	SourceExeModTime  time.Time `json:"source_exe_mtime"`
	CreatedAt         time.Time `json:"created_at"`
	Prepared          bool      `json:"prepared"`
}

// StagedInstall is the private, patched copy. All writes from injection and
// launch are confined to StageDir.
type StagedInstall struct {
	Install  *DesktopInstall
	StageDir string
	Manifest *StageManifest
	Created  bool
	Prepared bool
}

// DefaultStageRoot returns the stable per-user staging root. Callers with a
// sandbox-managed local root should pass that root explicitly.
func DefaultStageRoot(localRoot string) string {
	if strings.TrimSpace(localRoot) == "" {
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			localRoot = v
		} else if cache, err := os.UserCacheDir(); err == nil {
			localRoot = cache
		} else {
			localRoot = os.TempDir()
		}
	}
	return filepath.Join(localRoot, StageDirName)
}

// DefaultStageRootForManaged derives the shared local staging root from the
// conventional per-sandbox managed directory:
//
//	<local>/browsers/<sandbox-id>/claude-desktop-managed
//
// For other layouts it falls back to a sibling of the managed directory.
func DefaultStageRootForManaged(managedDir string) string {
	if strings.TrimSpace(managedDir) == "" {
		return DefaultStageRoot("")
	}
	abs, err := filepath.Abs(managedDir)
	if err == nil {
		managedDir = abs
	}
	if filepath.Base(managedDir) == "claude-desktop-managed" {
		sandboxDir := filepath.Dir(managedDir)
		browsersDir := filepath.Dir(sandboxDir)
		if filepath.Base(browsersDir) == "browsers" {
			return filepath.Join(filepath.Dir(browsersDir), StageDirName)
		}
	}
	return filepath.Join(filepath.Dir(managedDir), StageDirName)
}

// StageInstall copies the original installation into a version/content
// addressed private directory and prepares the injected ASAR and executable
// only in that copy. The original directory is opened read-only and is never
// modified.
//
// Concurrent callers for the same stage directory are serialized both in
// process and through an OS byte-range lock. Failed builds use a unique temp
// directory and are removed; completed directories are atomically renamed
// into place.
func StageInstall(install *DesktopInstall, stageRoot string) (*StagedInstall, error) {
	if install == nil {
		return nil, errors.New("claude install is nil")
	}
	if install.SignedOnly() {
		return nil, ErrOfficialReadOnly
	}
	if install.Exe == "" || install.ResourcesDir == "" || install.Asar.Asar == "" {
		return nil, errors.New("claude install paths are incomplete")
	}
	if stageRoot == "" {
		stageRoot = DefaultStageRootForManaged("")
	}
	stageRoot, err := filepath.Abs(stageRoot)
	if err != nil {
		return nil, err
	}
	if err := ensureStageOutsideOrigin(stageRoot, install); err != nil {
		return nil, err
	}

	version := effectiveVersion(install)
	sourceASAR, sourceKind, asarInfo, err := chooseCleanSourceASAR(install, version)
	if err != nil {
		return nil, err
	}
	exeInfo, err := os.Stat(install.Exe)
	if err != nil {
		return nil, fmt.Errorf("stat original claude.exe: %w", err)
	}
	asarHash, err := sha256File(sourceASAR)
	if err != nil {
		return nil, fmt.Errorf("hash source app.asar: %w", err)
	}
	exeHash, err := sha256File(install.Exe)
	if err != nil {
		return nil, fmt.Errorf("hash original claude.exe: %w", err)
	}
	stageHash := shortHash(sha256Bytes([]byte(asarHash + "\n" + exeHash)))
	dirName := sanitizeVersion(version) + "-" + stageHash
	stageDir := filepath.Join(stageRoot, dirName)

	unlock, err := acquireStageLock(stageRoot, dirName)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if existing, err := readStageManifest(stageDir); err == nil && stageManifestMatches(existing, version, asarHash, exeHash, asarInfo, exeInfo) {
		installed := stagedDesktopInstall(install, stageDir, version, stageRoot)
		prepared := existing.Prepared && stageFilesReady(stageDir)
		if !prepared {
			if err := prepareStaged(installed, existing); err != nil {
				return nil, err
			}
			prepared = true
		}
		return &StagedInstall{
			Install:  installed,
			StageDir: stageDir,
			Manifest: existing,
			Created:  false,
			Prepared: prepared,
		}, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read stage manifest: %w", err)
	}

	if err := os.RemoveAll(stageDir); err != nil {
		return nil, fmt.Errorf("remove incomplete stage: %w", err)
	}
	if err := os.MkdirAll(stageRoot, 0o755); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(stageRoot, ".tmp-"+dirName+"-*")
	if err != nil {
		return nil, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	layout := hostDesktopLayout()
	srcRoot := layout.srcRootFor(install)
	if err := copyInstallTree(srcRoot, layout.destRoot(tmpDir), layout); err != nil {
		return nil, fmt.Errorf("copy Claude Desktop tree to stage: %w", err)
	}
	if err := copyFile(sourceASAR, filepath.Join(layout.resourcesPath(tmpDir), "app.asar"), 0o644); err != nil {
		return nil, fmt.Errorf("copy clean app.asar: %w", err)
	}
	if err := copyFile(install.Exe, layout.exePath(tmpDir), 0o755); err != nil {
		return nil, fmt.Errorf("copy Claude Desktop executable: %w", err)
	}

	manifest := &StageManifest{
		Version:           version,
		StageHash:         stageHash,
		SourceASARPath:    sourceASAR,
		SourceASARKind:    sourceKind,
		SourceASARSHA256:  asarHash,
		SourceExeSHA256:   exeHash,
		SourceASARSize:    asarInfo.Size(),
		SourceExeSize:     exeInfo.Size(),
		SourceASARModTime: asarInfo.ModTime().UTC(),
		SourceExeModTime:  exeInfo.ModTime().UTC(),
		CreatedAt:         time.Now().UTC(),
		Prepared:          false,
	}
	installed := stagedDesktopInstall(install, tmpDir, version, stageRoot)
	if err := writeStageManifest(tmpDir, manifest); err != nil {
		return nil, err
	}
	if err := prepareStaged(installed, manifest); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpDir, stageDir); err != nil {
		return nil, fmt.Errorf("atomic activate stage %s: %w", stageDir, err)
	}
	cleanupTmp = false

	return &StagedInstall{
		Install:  stagedDesktopInstall(install, stageDir, version, stageRoot),
		StageDir: stageDir,
		Manifest: manifest,
		Created:  true,
		Prepared: true,
	}, nil
}

// prepareStageContents is the side-effecting preparation seam. Production
// deploys cs.cjs and patches the staged ASAR/executable; tests can count or
// block concurrent preparations.
var prepareStageContents = func(install *DesktopInstall) error {
	if _, err := DeployEntryStub(install.ResourcesDir); err != nil {
		return err
	}
	return install.Asar.Prepare()
}

// PrepareStaged deploys the entry stub and patches the staged ASAR and staged
// executable. It must only be called on a private staged install. Concurrent
// callers serialize on the same stage file lock and re-check the manifest
// after acquiring it, so preparation runs at most once for a ready stage.
func PrepareStaged(stage *StagedInstall) error {
	if stage == nil || stage.Install == nil {
		return errors.New("staged install is nil")
	}
	if !stage.Install.Staged {
		return errors.New("refusing to prepare a non-staged Claude Desktop install")
	}
	if stage.StageDir == "" {
		return errors.New("staged directory is empty")
	}
	stageRoot := filepath.Dir(stage.StageDir)
	dirName := filepath.Base(stage.StageDir)
	if !strings.EqualFold(filepath.Base(stageRoot), StageDirName) {
		return fmt.Errorf("refusing to prepare outside managed stage root %s: %s", StageDirName, stage.StageDir)
	}
	realRoot := canonicalPathForBoundary(stageRoot)
	realDir := canonicalPathForBoundary(stage.StageDir)
	if !strings.EqualFold(filepath.Dir(realDir), realRoot) {
		return fmt.Errorf("staged directory escapes managed stage root: %s", stage.StageDir)
	}
	if strings.Contains(strings.ToLower(realRoot), strings.ToLower("AnthropicClaude")) {
		return fmt.Errorf("refusing to prepare inside the original Claude installation root: %s", stageRoot)
	}
	if stage.Install.StageRoot != "" && !samePath(realRoot, canonicalPathForBoundary(stage.Install.StageRoot)) {
		return fmt.Errorf("staged directory does not belong to declared stage root: %s", stage.StageDir)
	}
	if !samePath(stageDirFor(stage.Install), stage.StageDir) {
		return fmt.Errorf("staged executable is outside staged directory: %s", stage.Install.Exe)
	}
	if !samePath(filepath.Join(hostDesktopLayout().resourcesPath(stage.StageDir), "app.asar"), stage.Install.Asar.Asar) {
		return fmt.Errorf("staged app.asar is outside staged directory: %s", stage.Install.Asar.Asar)
	}
	if _, err := os.Lstat(stage.StageDir); err != nil {
		return fmt.Errorf("stat staged directory: %w", err)
	}
	unlock, err := acquireStageLock(stageRoot, dirName)
	if err != nil {
		return err
	}
	defer unlock()

	manifest, err := readStageManifest(stage.StageDir)
	if err != nil {
		return fmt.Errorf("read stage manifest before prepare: %w", err)
	}
	if manifest.Version != effectiveVersion(stage.Install) || manifest.StageHash == "" || manifest.SourceASARSHA256 == "" || manifest.SourceExeSHA256 == "" {
		return errors.New("staged manifest is incomplete or does not match the staged install")
	}
	if !strings.HasSuffix(dirName, "-"+manifest.StageHash) {
		return errors.New("staged directory name does not match manifest stage hash")
	}
	if manifest.Prepared && stagePreparationReady(stage.StageDir) {
		stage.Manifest = manifest
		stage.Prepared = true
		return nil
	}

	if err := prepareStaged(stage.Install, manifest); err != nil {
		return err
	}
	stage.Manifest = manifest
	stage.Prepared = true
	return nil
}

func stagePreparationReady(dir string) bool {
	if !stageFilesReady(dir) {
		return false
	}
	csPath := filepath.Join(hostDesktopLayout().resourcesPath(dir), "cs.cjs")
	hash, err := sha256File(csPath)
	if err != nil {
		return false
	}
	return hash == embeddedCSCjsHash()
}

func prepareStaged(install *DesktopInstall, manifest *StageManifest) error {
	if install == nil || !install.Staged {
		return errors.New("prepareStaged requires a staged install")
	}
	if err := prepareStageContents(install); err != nil {
		return err
	}
	if manifest != nil {
		manifest.Prepared = true
		if err := writeStageManifest(stageDirFor(install), manifest); err != nil {
			return err
		}
	}
	return nil
}

// FindPreparedStage returns the newest ready stage matching the current
// source file identity. It is read-only and does not create a stage.
func FindPreparedStage(install *DesktopInstall, stageRoot string) (*StagedInstall, error) {
	if install == nil || stageRoot == "" {
		return nil, nil
	}
	version := effectiveVersion(install)
	exeInfo, err := os.Stat(install.Exe)
	if err != nil {
		return nil, err
	}
	sourceASAR, _, asarInfo, err := chooseCleanSourceASAR(install, version)
	if err != nil {
		// A dirty original ASAR is not a usable staging source.
		return nil, nil
	}
	asarHash, err := sha256File(sourceASAR)
	if err != nil {
		return nil, err
	}
	exeHash, err := sha256File(install.Exe)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(stageRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var candidates []*StagedInstall
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), sanitizeVersion(version)+"-") {
			continue
		}
		dir := filepath.Join(stageRoot, entry.Name())
		m, err := readStageManifest(dir)
		if err != nil || !m.Prepared || !stagePreparationReady(dir) {
			continue
		}
		if !stageManifestMatches(m, version, asarHash, exeHash, asarInfo, exeInfo) {
			continue
		}
		candidates = append(candidates, &StagedInstall{
			Install:  stagedDesktopInstall(install, dir, version, stageRoot),
			StageDir: dir,
			Manifest: m,
			Prepared: true,
		})
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Manifest.CreatedAt.After(candidates[j].Manifest.CreatedAt)
	})
	return candidates[0], nil
}

func effectiveVersion(install *DesktopInstall) string {
	if install.Version != "" {
		return install.Version
	}
	if c, err := LoadContract(PlatformDesktopVersion); err == nil {
		return c.Version
	}
	return PlatformDesktopVersion
}

func chooseCleanSourceASAR(install *DesktopInstall, version string) (string, string, os.FileInfo, error) {
	current := install.Asar.Asar
	currentInfo, currentErr := os.Stat(current)
	expected := expectedSourceASAR(version)
	if currentErr == nil {
		currentHash, err := sha256File(current)
		if err != nil {
			return "", "", nil, err
		}
		if expected == "" || currentHash == expected {
			return current, "current", currentInfo, nil
		}
	}

	if install.Asar.Upstream != "" {
		upInfo, upErr := os.Stat(install.Asar.Upstream)
		if upErr == nil {
			upHash, hashErr := sha256File(install.Asar.Upstream)
			if hashErr == nil && (expected == "" || upHash == expected) {
				return install.Asar.Upstream, "upstream", upInfo, nil
			}
		}
	}

	if currentErr != nil {
		return "", "", nil, fmt.Errorf("stat current app.asar: %w", currentErr)
	}

	// For a pinned contract, never stage from an already-injected or unknown
	// archive. That state is a legacy mutation; explicit audit/repair must
	// restore a clean upstream first so we do not build on a dirty source.
	if expected != "" {
		return "", "", nil, fmt.Errorf("original app.asar 与合约 source_sha256 不一致，且没有可验证的 app.asar.upstream；请先运行 claude-desktop --audit 并显式 --repair-legacy")
	}
	// Unknown versions have no pinned hash; the private copy is still the
	// only tree staging mutates, and audit remains available for inspection.
	return current, "current-unknown", currentInfo, nil
}

func expectedSourceASAR(version string) string {
	c, err := LoadContract(version)
	if err != nil {
		return ""
	}
	platform := hostPlatform()
	p, ok := c.Platforms[platform]
	if !ok {
		return ""
	}
	return p.SourceAsarSHA256
}

func stagedDesktopInstall(original *DesktopInstall, stageDir, version, stageRoot string) *DesktopInstall {
	layout := hostDesktopLayout()
	resources := layout.resourcesPath(stageDir)
	exe := layout.exePath(stageDir)
	asar := DefaultASAR(resources)
	asar.Exe = exe
	return &DesktopInstall{
		Exe:          exe,
		ResourcesDir: resources,
		Asar:         asar,
		Version:      version,
		StageRoot:    stageRoot,
		Staged:       true,
	}
}

func stageFilesReady(dir string) bool {
	layout := hostDesktopLayout()
	for _, p := range []string{
		layout.exePath(dir),
		filepath.Join(layout.resourcesPath(dir), "app.asar"),
		filepath.Join(layout.resourcesPath(dir), "cs.cjs"),
		filepath.Join(layout.resourcesPath(dir), "app.asar.upstream"),
	} {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}

func readStageManifest(dir string) (*StageManifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stage.json"))
	if err != nil {
		return nil, err
	}
	var m StageManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func writeStageManifest(dir string, m *StageManifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "stage.json"), b, 0o644)
}

func stageManifestMatches(m *StageManifest, version, asarHash, exeHash string, asarInfo, exeInfo os.FileInfo) bool {
	if m == nil || m.Version != version || m.SourceASARSHA256 != asarHash || m.SourceExeSHA256 != exeHash {
		return false
	}
	if m.SourceASARSize != asarInfo.Size() || m.SourceExeSize != exeInfo.Size() {
		return false
	}
	if !m.SourceASARModTime.Equal(asarInfo.ModTime().UTC()) || !m.SourceExeModTime.Equal(exeInfo.ModTime().UTC()) {
		return false
	}
	return true
}

func sanitizeVersion(v string) string {
	v = strings.TrimSpace(v)
	var b strings.Builder
	for _, r := range v {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func ensureStageOutsideOrigin(stageRoot string, install *DesktopInstall) error {
	origin := filepath.Dir(install.Exe)
	realStage := canonicalPathForBoundary(stageRoot)
	realOrigin := canonicalPathForBoundary(origin)
	if samePath(realStage, realOrigin) || pathWithin(realStage, realOrigin) || pathWithin(realOrigin, realStage) {
		return fmt.Errorf("%w: stage=%s origin=%s", errStageInOrigin, stageRoot, origin)
	}
	if install.ResourcesDir != "" {
		realResources := canonicalPathForBoundary(install.ResourcesDir)
		if pathWithin(realStage, realResources) || pathWithin(realResources, realStage) {
			return fmt.Errorf("%w: stage=%s resources=%s", errStageInOrigin, stageRoot, install.ResourcesDir)
		}
	}
	return nil
}

// canonicalPathForBoundary resolves symlinks/junctions for the existing
// portion of a path. Non-existent children are appended to the resolved
// nearest existing ancestor so a not-yet-created stage root is compared on
// the real filesystem boundary, not just lexically.
func canonicalPathForBoundary(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...)
		}
	}
}

func pathWithin(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	return rel != ".." && !strings.HasPrefix(rel, "../") && !filepath.IsAbs(rel)
}

func samePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	return strings.EqualFold(aa, bb)
}

// copyInstallTree always copies bytes into the private stage. It never
// hard-links original files: even a read-mostly file could later be opened
// for write by Electron, and a hard link would then mutate the user's signed
// installation. Legacy artifacts are excluded: cs.cjs is deployed fresh into
// the stage and backups are not runtime files. app.asar and claude.exe are
// copied separately from clean sources after this tree copy.
func copyInstallTree(src, dst string, layout desktopStageLayout) error {
	exclude := layout.excludedRel()
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if exclude[rel] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		dstPath := filepath.Join(dst, filepath.FromSlash(rel))
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			// macOS .framework bundles are built from relative symlinks, e.g.
			// "Electron Framework.framework/Electron Framework" ->
			// "Versions/A/Electron Framework", plus "Versions/Current".
			// Preserve in-tree relative links so the staged copy keeps the
			// framework layout and the code-signing bundle structure.
			// Absolute or escaping links are still refused, as are Windows
			// junctions (an official Windows install contains no links).
			if runtime.GOOS != "darwin" {
				return fmt.Errorf("refusing symlink or junction in Claude Desktop install tree: %s", rel)
			}
			linkTarget, err := os.Readlink(path)
			if err != nil {
				return fmt.Errorf("read symlink %s: %w", rel, err)
			}
			if filepath.IsAbs(linkTarget) || !relativeLinkStaysInside(src, path, linkTarget) {
				return fmt.Errorf("refusing escaping symlink in Claude Desktop install tree: %s -> %s", rel, linkTarget)
			}
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(linkTarget, dstPath); err != nil && !os.IsExist(err) {
				return fmt.Errorf("create staged symlink %s: %w", rel, err)
			}
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		return copyFile(path, dstPath, 0o644)
	})
}

// relativeLinkStaysInside reports whether a relative symlink target resolves
// to a path still within the source tree. Lexical resolution is sufficient:
// the verified official bundle only uses intra-bundle links, and an absolute
// target is rejected separately.
func relativeLinkStaysInside(root, linkPath, target string) bool {
	resolved := filepath.Clean(filepath.Join(filepath.Dir(linkPath), target))
	rel, err := filepath.Rel(root, resolved)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	return rel != ".." && !strings.HasPrefix(rel, "../")
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := fmt.Sprintf("%s.tmp-%s", path, randomToken(8))
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func acquireStageLock(root, dirName string) (func(), error) {
	lockDir := filepath.Join(root, ".locks")
	if err := os.MkdirAll(lockDir, 0o755); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(lockDir, sanitizeVersion(dirName)+".lock")

	stageMutex.Lock()
	mu, ok := stageInProcess[lockPath]
	if !ok {
		mu = &sync.Mutex{}
		stageInProcess[lockPath] = mu
	}
	stageMutex.Unlock()
	mu.Lock()

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	if err := lockStageFile(f); err != nil {
		_ = f.Close()
		mu.Unlock()
		return nil, err
	}
	return func() {
		_ = unlockStageFile(f)
		_ = f.Close()
		mu.Unlock()
	}, nil
}
