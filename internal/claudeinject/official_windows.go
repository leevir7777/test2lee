//go:build windows

package claudeinject

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// SHA-256 of every app/ member of the verified x64 MSIX. The names are
// installed paths (the three %40 escapes in the archive become @).
// No vendor binaries or patch contracts are embedded here.
//
//go:embed assets/windows-original-20.3155.1.sha256
var officialManifest string

func officialHashes() map[string]string {
	hashes := make(map[string]string, 109)
	for line := range strings.SplitSeq(officialManifest, "\n") {
		if line == "" {
			continue
		}
		hash, path, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "  ")
		if !ok || len(hash) != 64 || !fs.ValidPath(path) || hashes[path] != "" {
			return nil
		}
		hashes[path] = hash
	}
	if len(hashes) != 109 || hashes["claude.exe"] == "" || hashes["resources/app.asar"] == "" {
		return nil
	}
	return hashes
}

func originalAttributes(path string) (uint32, error) {
	p, err := windows.UTF16PtrFromString(`\\?\` + path)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(p)
}

func regularOriginalPath(attr uint32, directory bool) bool {
	return attr&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && (attr&windows.FILE_ATTRIBUTE_DIRECTORY != 0) == directory
}

// Check from the volume down. Never follow a parent junction even to
// inspect the contents of the apparent application directory.
func originalDirectory(path string) bool {
	present, err := checkOriginalDirectory(path)
	return present && err == nil
}

func checkOriginalDirectory(path string) (bool, error) {
	if !filepath.IsAbs(path) || !filepath.IsLocal(strings.TrimPrefix(path, filepath.VolumeName(path)+`\`)) ||
		len(filepath.VolumeName(path)) != 2 || filepath.Clean(path) != path {
		return false, ErrOfficialFiles
	}
	dir := filepath.VolumeName(path) + `\`
	for part := range strings.SplitSeq(path[len(dir):], `\`) {
		dir = filepath.Join(dir, part)
		attr, err := originalAttributes(dir)
		if os.IsNotExist(err) {
			return false, nil
		}
		if err != nil || !regularOriginalPath(attr, true) {
			return false, ErrOfficialFiles
		}
	}
	return true, nil
}

func openOriginalFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(`\\?\` + path)
	if err != nil {
		return nil, ErrOfficialFiles
	}
	// Deny replacement or modification while the launcher is auditing and
	// creating the process. Other instances can still read this image.
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, ErrOfficialFiles
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = windows.CloseHandle(h)
		return nil, ErrOfficialFiles
	}
	return os.NewFile(uintptr(h), path), nil
}

func inspectOriginalTree(root string, hashes map[string]string, visit func(string, *os.File) error) error {
	if len(hashes) == 0 || !originalDirectory(root) {
		return ErrOfficialFiles
	}
	dirs := map[string]bool{".": true}
	for name := range hashes {
		for dir := filepath.Dir(filepath.FromSlash(name)); dir != "."; dir = filepath.Dir(dir) {
			dirs[filepath.ToSlash(dir)] = true
		}
	}
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return ErrOfficialFiles
		}
		rel, err := filepath.Rel(root, path)
		attr, attrErr := originalAttributes(path)
		if err != nil || attrErr != nil || !regularOriginalPath(attr, d.IsDir()) {
			return ErrOfficialFiles
		}
		name := filepath.ToSlash(rel)
		if d.IsDir() {
			if !dirs[name] {
				return ErrOfficialFiles
			}
			return nil
		}
		if hashes[name] == "" {
			return ErrOfficialFiles
		}
		f, err := openOriginalFile(path)
		if err != nil {
			return err
		}
		seen++
		return visit(name, f)
	})
	if err != nil || seen != len(hashes) {
		return ErrOfficialFiles
	}
	return nil
}

func (i *DesktopInstall) originalTree() (string, error) {
	dir := filepath.Dir(i.Exe)
	if i.Staged || i.Version != officialVersion || inferDesktopVersion(i.Exe) != officialVersion ||
		!samePath(i.Exe, filepath.Join(dir, "claude.exe")) || !samePath(i.ResourcesDir, filepath.Join(dir, "resources")) ||
		!samePath(i.Asar.Asar, filepath.Join(dir, "resources", "app.asar")) || !originalDirectory(dir) {
		return "", ErrOfficialFiles
	}
	if i.officialRoot != "" {
		if !samePath(filepath.Join(i.officialRoot, "app"), dir) || filepath.Base(i.officialRoot) != officialPackage {
			return "", ErrOfficialFiles
		}
		children, err := os.ReadDir(i.officialRoot)
		if err != nil || len(children) != 1 || children[0].Name() != "app" || !children[0].IsDir() {
			return "", ErrOfficialFiles
		}
	}
	return dir, nil
}

// HoldOfficialFiles pins the 109 original files across SignedDesktopCommand's
// full verification and cmd.Start. The normal Squirrel path is unchanged.
func (i *DesktopInstall) HoldOfficialFiles() (func(), error) {
	if !i.SignedOnly() {
		return func() {}, nil
	}
	dir, err := i.originalTree()
	if err != nil {
		return nil, err
	}
	var locked []*os.File
	release := func() {
		for _, f := range locked {
			_ = f.Close()
		}
		locked = nil
	}
	err = inspectOriginalTree(dir, officialHashes(), func(_ string, f *os.File) error {
		locked = append(locked, f)
		return nil
	})
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func auditOfficial(i *DesktopInstall, a *InstallAudit) {
	a.SignedOnly = true
	hashes := officialHashes()
	a.ExpectedASARHash = hashes["resources/app.asar"]
	dir, err := i.originalTree()
	if err == nil {
		err = inspectOriginalTree(dir, hashes, func(name string, f *os.File) error {
			defer f.Close()
			h := sha256.New()
			if _, err := io.Copy(h, f); err != nil || hex.EncodeToString(h.Sum(nil)) != hashes[name] {
				return ErrOfficialFiles
			}
			a.VerifiedFiles++
			if name == "claude.exe" || name == "resources/app.asar" {
				st, err := f.Stat()
				if err != nil {
					return ErrOfficialFiles
				}
				fa := FileAudit{Path: f.Name(), Size: st.Size(), ModTime: st.ModTime().UTC(), SHA256: hashes[name], Exists: true}
				if name == "claude.exe" {
					info := exeSignatureInspector(f.Name())
					fa.Signature, fa.SignatureOK = info.Status, info.Valid
					a.Exe = fa
					a.ExeSignatureValid, a.ExeSignatureStatus, a.ExeSignatureError = info.Valid, info.Status, info.Error
					a.ExeVersion = info.ProductVersion
					a.VersionMismatch = info.ProductVersion != officialVersion
				} else {
					a.AppASAR = fa
					a.ASAROriginalKnown, a.ASAROriginal, a.ASARInjectedKnown = true, true, true
				}
			}
			return nil
		})
	}
	a.OriginalTreeValid = err == nil
	switch {
	case err != nil:
		a.Notes = append(a.Notes, ErrOfficialFiles.Error())
	case !a.ExeSignatureValid || a.VersionMismatch:
		a.Notes = append(a.Notes, "官方程序的签名或版本未通过验证，已暂停启动。")
	default:
		a.Notes = append(a.Notes, "已校验 109 个原版文件，仅支持签名原版启动。")
	}
}
