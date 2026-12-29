// Command sbxfiles is embedded in Sbx.nsi, never in the installed payload.
// Its per-user Windows integration is limited to this product's registration,
// PATH entry and four shortcut names. It never invokes a shell or other tools.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	updateManifest = "update-manifest.json"
	assetManifest  = "runtime-assets/manifest.json"
	optionalCore   = "runtime-assets/mihomo-windows-amd64.exe"
	uninstaller    = "Uninstall.exe"
)

var required = []string{
	"LeeSandbox.exe", "sandbox.exe", "sandbox.cmd", "claude-sandbox.cmd", "LICENSE.txt",
	"build-info.json", updateManifest, assetManifest, "runtime-assets/guestd-linux-amd64",
	"runtime-assets/sbx-guestd.service", "runtime-assets/sing-box-windows-amd64.exe",
	"runtime-assets/xray-windows-amd64.exe",
}

type entry struct {
	Path   string
	Size   int64
	SHA256 string
}

type manifest struct {
	Schema  int
	Version string
	Commit  string `json:"git_commit"`
	Files   []entry
}

type buildInfo struct {
	Version        string
	Commit         string `json:"git_commit"`
	Manifest       string
	ManifestSHA256 string `json:"manifest_sha256"`
}

func ordinary(info fs.FileInfo) bool {
	attr, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && attr.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func checkDir(dir string) error {
	volume := filepath.VolumeName(dir)
	if !filepath.IsAbs(dir) || len(volume) != 2 || dir != filepath.Clean(dir) || filepath.Dir(dir) == dir ||
		strings.ContainsAny(dir[len(volume):], ":;") {
		return errors.New("unsafe directory")
	}
	for path := dir; path != filepath.Dir(path); path = filepath.Dir(path) {
		if strings.TrimRight(filepath.Base(path), ". ") != filepath.Base(path) {
			return errors.New("ambiguous directory")
		}
		st, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !st.IsDir() || !ordinary(st) {
			return errors.New("directory inaccessible or redirected")
		}
	}
	return nil
}

// Only inspect known filenames at the root and in runtime-assets. Never
// relocate a custom user directory, another application or a junction.
func inventory(dir string) (map[string]bool, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	allow := map[string]bool{
		optionalCore: true, uninstaller: true, ".lee-version": true,
		"Uninstall.dat": true, "Uninstall.log": true, "LeeSandbox.install-id": true,
	}
	for _, name := range required {
		allow[name] = true
	}
	have := map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		stat, err := d.Info()
		if err != nil || !ordinary(stat) {
			return errors.New("unsafe item")
		}
		if path == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() && rel == "runtime-assets" {
			return nil
		}
		if !allow[rel] || !stat.Mode().IsRegular() {
			return errors.New("unexpected item in program directory")
		}
		have[rel] = true
		return nil
	})
	return have, err
}

func readJSON(dir, name string, target any) error {
	_, err := readMetadata(dir, name, target)
	return err
}

// Hash exactly the bytes that were parsed. Never associate a receipt with
// metadata read from a second, possibly replaced file.
func readMetadata(dir, name string, target any) (entry, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return entry{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return entry{}, errors.New("missing or oversized metadata")
	}
	return entry{name, int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data))}, json.Unmarshal(data, target)
}

func fileEntry(dir, name string) (entry, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return entry{}, err
	}
	defer f.Close()
	sum := sha256.New()
	size, err := io.Copy(sum, f)
	return entry{name, size, hex.EncodeToString(sum.Sum(nil))}, err
}

// Metadata must describe exactly the same release as build-sbx.sh. These
// are integrity checks. Publisher authentication remains a release concern.
func inspect(dir, version string, installed bool) (map[string]entry, error) {
	have, err := inventory(dir)
	if err != nil {
		return nil, err
	}
	if have[uninstaller] != installed || have[".lee-version"] || have["Uninstall.dat"] || have["Uninstall.log"] || have["LeeSandbox.install-id"] {
		return nil, errors.New("unexpected install layout")
	}
	for _, name := range required {
		if !have[name] {
			return nil, fmt.Errorf("missing %s", name)
		}
	}
	var build buildInfo
	var update, assets manifest
	files := map[string]entry{}
	for name, target := range map[string]any{"build-info.json": &build, updateManifest: &update, assetManifest: &assets} {
		files[name], err = readMetadata(dir, name, target)
		if err != nil {
			return nil, err
		}
	}
	if build.Version == "" || (version != "" && build.Version != version) || update.Version != build.Version || assets.Version != build.Version ||
		update.Schema != 1 || assets.Schema != 1 || strings.TrimSpace(build.Commit) == "" || build.Commit != update.Commit || build.Manifest != assetManifest {
		return nil, errors.New("release metadata mismatch")
	}
	for name := range have {
		if _, metadata := files[name]; metadata {
			continue
		}
		item, err := fileEntry(dir, name)
		if err != nil || item.Size <= 0 {
			return nil, fmt.Errorf("unreadable or empty %s", name)
		}
		files[name] = item
	}
	if files[assetManifest].SHA256 != build.ManifestSHA256 {
		return nil, errors.New("runtime manifest digest mismatch")
	}
	for _, m := range []struct {
		manifest
		runtime bool
	}{{update, false}, {assets, true}} {
		needed := map[string]entry{}
		for name, item := range files {
			if name == uninstaller || name == updateManifest || (m.runtime && (name == assetManifest || !strings.HasPrefix(name, "runtime-assets/"))) {
				continue
			}
			needed[name] = item
		}
		for _, item := range m.Files {
			expect, ok := needed[item.Path]
			if !ok || expect != item {
				return nil, errors.New("unexpected, duplicate or damaged release file")
			}
			delete(needed, item.Path)
		}
		if len(needed) != 0 {
			return nil, errors.New("incomplete release manifest")
		}
	}
	return files, nil
}

var errBusy = errors.New("close any application using program files")
var errRecovery = errors.New("automatic restore failed; previous installation retained beside target")
var errConflict = errors.New("destination is not a dedicated Lee Sandbox program directory")

func checkClosed(dir string, have map[string]bool) error {
	for name := range have {
		path, err := syscall.UTF16PtrFromString(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		h, err := syscall.CreateFile(path, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return errBusy
		}
		syscall.CloseHandle(h)
	}
	return nil
}

func checkOld(dir string) (bool, error) {
	if err := checkDir(dir); err != nil {
		return false, errConflict
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	have, err := inventory(dir)
	if err != nil || len(have) > 0 && (!have["LeeSandbox.exe"] || !have["sandbox.exe"] || !(have["build-info.json"] || have[assetManifest])) {
		return false, errConflict
	}
	return true, checkClosed(dir, have)
}

func copyOne(src, dst string, want entry, created map[string]fs.FileInfo) error {
	from, err := os.Open(filepath.Join(src, want.Path))
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := os.OpenFile(filepath.Join(dst, want.Path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	key, err := to.Stat()
	if err != nil {
		_ = to.Close()
		return err
	}
	created[want.Path] = key
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(to, sum), io.LimitReader(from, want.Size+1))
	if err == nil {
		err = to.Sync()
	}
	if closeErr := to.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != want.Size || hex.EncodeToString(sum.Sum(nil)) != want.SHA256 {
		return errors.New("source changed while staging")
	}
	return nil
}

func move(from, to string) error {
	a, err := syscall.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	b, err := syscall.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return syscall.MoveFile(a, b) // never replace an unexpected file or directory
}

// File.Stat on an open handle captures the Windows file ID before a rename.
// Never move a directory that someone else substituted at the destination.
func identity(dir string) (fs.FileInfo, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

func stillSame(path string, id fs.FileInfo) bool {
	if id == nil {
		return false
	}
	st, err := os.Lstat(path)
	if err != nil || !ordinary(st) {
		return false
	}
	now, err := identity(path)
	return err == nil && os.SameFile(id, now)
}

// This is never recursive. Leave unknown, redirected, edited or replaced
// objects alone, including partially written files of uncertain identity.
func discardStaging(work string, ids map[string]fs.FileInfo, expected map[string]entry) {
	next := filepath.Join(work, "next")
	assets := filepath.Join(next, "runtime-assets")
	if checkDir(work) != nil || !stillSame(work, ids["."]) {
		return
	}
	defer removeEmptyOwnedDir(work, ids["."])
	if !stillSame(next, ids["next"]) {
		return
	}
	defer removeEmptyOwnedDir(next, ids["next"])
	if checkDir(assets) != nil || !stillSame(assets, ids["runtime-assets"]) {
		return
	}
	root, err := os.OpenRoot(next)
	if err != nil {
		return
	}
	for name, want := range expected {
		path := filepath.Join(next, name)
		id := ids[name]
		if id == nil || !stillSame(path, id) {
			continue
		}
		f, err := cleanupHandle(path, id, false)
		if err != nil {
			continue
		}
		if noNamedStreams(f, false) && matchesHandle(f, want) {
			_ = disposition(f, true)
		}
		_ = f.Close()
	}
	removeEmptyOwnedDir(assets, ids["runtime-assets"])
	_ = root.Close()
}

func checkStaged(dir, version string, expected map[string]entry) error {
	actual, err := inspect(dir, version, true)
	if err != nil {
		return err
	}
	if !maps.Equal(actual, expected) {
		return errors.New("staged payload changed")
	}
	return nil
}

// The two renames are on one volume. Keep the old tree outside the validated
// installation, including previously modified program files. Never merge it
// into the new release. A failed restoration must leave the backup intact.
func publish(src, dst, version string, rename func(string, string) error) (string, error) {
	files, err := inspect(src, version, true)
	if err != nil {
		return "", err
	}
	return publishPrepared(src, dst, version, files, rename, nil, nil)
}

func publishPrepared(src, dst, version string, files map[string]entry, rename func(string, string) error, ready func() error, cleanup *previousCleanup) (string, error) {
	if version == "" {
		return "", errors.New("missing expected version")
	}
	existed, err := checkOld(dst)
	if err != nil {
		return "", err
	}
	var prior fs.FileInfo
	if existed {
		prior, err = identity(dst)
		if err != nil {
			return "", err
		}
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(parent, ".lee-setup-")
	if err != nil {
		return "", err
	}
	next := filepath.Join(work, "next")
	old := filepath.Join(work, "previous")
	ids := map[string]fs.FileInfo{}
	defer discardStaging(work, ids, files)
	for _, path := range []string{work, next, filepath.Join(next, "runtime-assets")} {
		name := "."
		if path != work {
			name = filepath.Base(path)
			if err := os.Mkdir(path, 0700); err != nil {
				return "", err
			}
		}
		ids[name], err = identity(path)
		if err != nil {
			return "", err
		}
	}
	if cleanup != nil {
		cleanup.workID, cleanup.installedID = ids["."], ids["next"]
	}
	for _, item := range files {
		if err := copyOne(src, next, item, ids); err != nil {
			return "", err
		}
	}
	if err := checkStaged(next, version, files); err != nil {
		return "", err
	}
	stagedID := ids["next"]
	now, err := checkOld(dst)
	if err != nil {
		return "", err
	}
	if now != existed || (existed && !stillSame(dst, prior)) || !stillSame(next, stagedID) {
		return "", errConflict
	}
	if ready != nil {
		if err := ready(); err != nil {
			return "", err
		}
		now, err = checkOld(dst)
		if err != nil {
			return "", err
		}
		if now != existed || existed && !stillSame(dst, prior) || !stillSame(next, stagedID) {
			return "", errConflict
		}
	}
	if existed {
		if err := rename(dst, old); err != nil {
			return "", err
		}
		if !stillSame(old, prior) {
			if restore := rename(old, dst); restore != nil {
				return old, errors.Join(errRecovery, errConflict, restore)
			}
			return "", errConflict
		}
	}
	err = rename(next, dst)
	if err == nil {
		err = checkStaged(dst, version, files)
		if err != nil {
			current, idErr := identity(dst)
			if idErr != nil || !os.SameFile(stagedID, current) || rename(dst, next) != nil {
				if existed {
					return old, errors.Join(errRecovery, err)
				}
				return "", err
			}
		}
	}
	if err != nil {
		if existed {
			if !stillSame(old, prior) {
				return old, errors.Join(errRecovery, errConflict, err)
			}
			if restore := rename(old, dst); restore != nil {
				return old, errors.Join(errRecovery, err, restore)
			}
		}
		return "", err
	}
	// Any nonempty backup remains intact until integration also commits.
	if existed {
		removeEmptyOwnedDir(old, prior)
		if _, err := os.Lstat(old); !errors.Is(err, fs.ErrNotExist) {
			return old, nil
		}
	}
	return "", nil
}

// NSIS reads this single line in the private plugin directory for its
// localized recovery message. Never replace a file from another operation.
func recordBackup(dir, backup string) {
	data, err := syscall.UTF16FromString(backup)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "previous-path.txt"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = binary.Write(f, binary.LittleEndian, data[:len(data)-1])
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "network-notice" {
		if networkNotice(os.Args[2]) {
			os.Exit(33)
		}
		return
	}
	if err := runSetup(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		switch {
		case errors.Is(err, errRecovery):
			os.Exit(22)
		case errors.Is(err, errRemovalIncomplete):
			os.Exit(27)
		case errors.Is(err, errIntegrationRecovery):
			os.Exit(28)
		case errors.Is(err, errBusy):
			os.Exit(20)
		case errors.Is(err, errConflict):
			os.Exit(21)
		case errors.Is(err, errPath):
			os.Exit(25)
		case errors.Is(err, errPriorInstall):
			os.Exit(29)
		case errors.Is(err, errRegistration):
			os.Exit(30)
		case errors.Is(err, errShortcut):
			os.Exit(31)
		case errors.Is(err, errTemplate):
			os.Exit(32)
		case errors.Is(err, errIntegration):
			os.Exit(26)
		default:
			os.Exit(23)
		}
	}
}
