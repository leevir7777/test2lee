//go:build windows

package claudeinject

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
)

// Exact expanded app/ payload size for the pinned package.
const officialAppSize = 820355446

var (
	errMSIXSource      = errors.New("请提供可读取、未被改写的本机 Claude Desktop .msix 原文件，不能使用链接或网络路径")
	errMSIXUnsupported = fmt.Errorf("仅支持已核验的 Claude Desktop %s x64 官方完整 MSIX，请核对版本及文件完整性", OfficialMSIXVersion)
	errMSIXSignature   = errors.New("未能验证 MSIX 的 Anthropic 签名，已取消导入")
	errMSIXContents    = errors.New("MSIX 产品、路径或文件清单不匹配，已取消导入")
	errMSIXDowngrade   = errors.New("检测到更高版本的 Claude Desktop，已拒绝降级")
	errMSIXConflict    = errors.New("现有客户端未通过完整校验，已保留原目录，请先检查安装状态")
	errMSIXWrite       = errors.New("无法安全写入 Lee Sandbox 的独立客户端目录，请检查磁盘空间和目录权限")
)

func localMSIXPath(path string) bool {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path[2:], ":") {
		return false
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil {
		return false
	}
	switch windows.GetDriveType(root) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK, windows.DRIVE_CDROM:
		return true
	}
	return false
}

func openMSIX(path string) (*os.File, []*zip.File, error) {
	path, err := filepath.Abs(path)
	if err != nil || !localMSIXPath(path) || !strings.EqualFold(filepath.Ext(path), ".msix") {
		return nil, nil, errMSIXSource
	}
	dir := filepath.Dir(path)
	if dir != filepath.VolumeName(dir)+`\` && !originalDirectory(dir) {
		return nil, nil, errMSIXSource
	}
	f, err := openOriginalFile(path)
	if err != nil {
		return nil, nil, errMSIXSource
	}
	// The handle denies write and delete sharing through extraction. Verify
	// the exact approved distribution before parsing any archive metadata.
	files, err := verifyMSIX(f)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, files, nil
}

func verifyMSIX(f *os.File) ([]*zip.File, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != OfficialMSIXBytes {
		return nil, errMSIXUnsupported
	}
	h := sha256.New()
	if n, err := io.Copy(h, f); err != nil || n != OfficialMSIXBytes || hex.EncodeToString(h.Sum(nil)) != OfficialMSIXDigest {
		return nil, errMSIXUnsupported
	}
	// WinVerifyTrust uses cached trust data only, and requires the same
	// publisher as the executable check. A pinned digest alone is insufficient.
	if !inspectFileSignature(f.Name(), windows.Handle(f.Fd())).Valid {
		return nil, errMSIXSignature
	}
	z, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, errMSIXContents
	}
	return msixPayload(z.File)
}

// MSIX uses URL-escaped names. These specific installed paths contain
// exactly three encoded @ signs. Never perform a second decode.
func msixName(f *zip.File) (string, error) {
	if !f.Mode().IsRegular() || f.ExternalAttrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || f.NonUTF8 || f.Flags&1 != 0 {
		return "", errMSIXContents
	}
	name, err := url.PathUnescape(f.Name)
	if err != nil || name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "%:\\*?\"<>|") || strings.ReplaceAll(name, "@", "%40") != f.Name {
		return "", errMSIXContents
	}
	local, err := filepath.Localize(name)
	if err != nil || !filepath.IsLocal(local) {
		return "", errMSIXContents
	}
	for part := range strings.SplitSeq(name, "/") {
		// Test the stem as well. Different Windows builds can disagree
		// about device aliases with extensions such as AUX.txt.
		stem, _, _ := strings.Cut(part, ".")
		if !filepath.IsLocal(strings.TrimRight(stem, " ")) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", errMSIXContents
		}
	}
	return name, nil
}

func msixIdentity(file *zip.File) bool {
	if file == nil || file.UncompressedSize64 > 1<<20 {
		return false
	}
	rc, err := file.Open()
	if err != nil {
		return false
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return false
	}
	var doc struct {
		XMLName  xml.Name `xml:"http://schemas.microsoft.com/appx/manifest/foundation/windows10 Package"`
		Identity []struct {
			Name      string `xml:"Name,attr"`
			Arch      string `xml:"ProcessorArchitecture,attr"`
			Publisher string `xml:"Publisher,attr"`
			Version   string `xml:"Version,attr"`
		} `xml:"Identity"`
		Apps []struct {
			ID  string `xml:"Id,attr"`
			Exe string `xml:"Executable,attr"`
		} `xml:"Applications>Application"`
	}
	if xml.Unmarshal(raw, &doc) != nil || len(doc.Identity) != 1 {
		return false
	}
	id := doc.Identity[0]
	if id.Name != "Claude" || id.Arch != "x64" || id.Version != OfficialMSIXVersion || !strings.HasPrefix(id.Publisher, `CN="Anthropic, PBC", O="Anthropic, PBC",`) {
		return false
	}
	found := false
	for _, app := range doc.Apps {
		if app.ID == "Claude" {
			if found || !strings.EqualFold(app.Exe, `app\claude.exe`) {
				return false
			}
			found = true
		}
	}
	return found
}

func msixPayload(entries []*zip.File) ([]*zip.File, error) {
	hashes := officialHashes()
	var manifest *zip.File
	var payload []*zip.File
	seen := map[string]bool{}
	var total uint64
	for _, f := range entries {
		name, err := msixName(f)
		key := strings.ToLower(name)
		if err != nil || seen[key] {
			return nil, errMSIXContents
		}
		seen[key] = true
		switch {
		case strings.HasPrefix(name, "app/"):
			rel := strings.TrimPrefix(name, "app/")
			if hashes[rel] == "" || f.UncompressedSize64 > officialAppSize-total {
				return nil, errMSIXContents
			}
			total += f.UncompressedSize64
			payload = append(payload, f)
		case name == "AppxManifest.xml":
			manifest = f
		case strings.HasPrefix(name, "assets/") && (strings.HasSuffix(name, ".png") || name == "assets/AppxManifest.xml.in"):
			// Shell assets and package metadata are not application files.
		case name == "AppxBlockMap.xml", name == "AppxSignature.p7x", name == "[Content_Types].xml", name == "[Content_Types].old",
			name == "resources.pri", name == "resources.scale-125.pri", name == "resources.scale-150.pri", name == "resources.scale-200.pri", name == "resources.scale-400.pri":
		default:
			return nil, errMSIXContents
		}
	}
	if len(entries) != 188 || len(payload) != 109 || total != officialAppSize || !seen["appxsignature.p7x"] || !msixIdentity(manifest) {
		return nil, errMSIXContents
	}
	return payload, nil
}

func importDestination(target string) (bool, error) {
	// Manual CLI import keeps its system-wide version comparison, even
	// when the pinned private copy already takes precedence for launch.
	current, err := locateSystemWindows()
	want, _ := desktopVersionParts(officialVersion)
	if err == nil {
		parts, ok := desktopVersionParts(current.Version)
		if !ok {
			return false, ErrDesktopInventory
		}
		if slices.Compare(parts[:], want[:]) > 0 {
			return false, errMSIXDowngrade
		}
	} else if !errors.Is(err, errDesktopNotInstalled) {
		return false, err
	}
	return managedDestination(target)
}

func managedDestination(target string) (bool, error) {
	if !localMSIXPath(target) || filepath.Base(target) != officialPackage {
		return false, errMSIXWrite
	}
	parent := filepath.Dir(target)
	exists, err := checkOriginalDirectory(parent)
	if err != nil {
		return false, errMSIXWrite
	}
	if !exists {
		return false, nil
	}
	want, _ := desktopVersionParts(officialVersion)
	items, err := os.ReadDir(parent)
	if err != nil {
		return false, errMSIXWrite
	}
	for _, entry := range items {
		if v := msixVersion(entry.Name()); v != "" {
			parts, _ := desktopVersionParts(v)
			if slices.Compare(parts[:], want[:]) > 0 {
				return false, errMSIXDowngrade
			}
		}
	}
	exists, err = checkOriginalDirectory(target)
	if err != nil {
		return false, errMSIXConflict
	}
	if !exists {
		return false, nil
	}
	if !verifiedMSIXDirectory(target) {
		return false, errMSIXConflict
	}
	return true, nil
}

func verifiedMSIXDirectory(pkg string) bool {
	i, err := locateManagedWindows(pkg)
	if err != nil || !i.SignedOnly() {
		return false
	}
	unlock, err := i.HoldOfficialFiles()
	if err != nil {
		return false
	}
	defer unlock()
	a := AuditInstallAt(i, AuditOptions{})
	return a.OriginalTreeValid && a.VerifiedFiles == 109 && a.ExeSignatureValid && !a.VersionMismatch && a.ASAROriginalKnown && a.ASAROriginal && !a.ASARInjected
}

// ImportOfficialMSIX is an explicit local, Windows-only operation. It never
// invokes a system installer, changes registration, or closes any client.
func ImportOfficialMSIX(source string) (*DesktopImportReceipt, error) {
	return importMSIX(source, importDestination)
}

// ImportManagedMSIX installs the pinned build in Lee's private directory.
// A newer system client belongs to Windows and is never changed or replaced.
func ImportManagedMSIX(source string) (*DesktopImportReceipt, error) {
	return importMSIX(source, managedDestination)
}

func importMSIX(source string, checkDestination func(string) (bool, error)) (*DesktopImportReceipt, error) {
	f, files, err := openMSIX(source)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	target := officialRoot(os.Getenv("LOCALAPPDATA"), os.Getenv("LEE_SANDBOX_LOCAL"))
	receipt := &DesktopImportReceipt{Version: officialVersion, Package: officialPackage, Files: len(files)}
	present, err := checkDestination(target)
	if err != nil {
		return nil, err
	}
	if present {
		receipt.AlreadyPresent = true
		return receipt, nil
	}
	parent := filepath.Dir(target)
	if os.MkdirAll(parent, 0700) != nil || !originalDirectory(parent) {
		return nil, errMSIXWrite
	}
	dir, err := windows.UTF16PtrFromString(parent)
	var capacity uint64
	if err != nil || windows.GetDiskFreeSpaceEx(dir, &capacity, nil, nil) != nil || capacity < officialAppSize {
		return nil, errMSIXWrite
	}
	stage, err := os.MkdirTemp(parent, ".msix-")
	if err != nil {
		return nil, errMSIXWrite
	}
	root, err := os.OpenRoot(stage)
	if err != nil {
		_ = os.Remove(stage)
		return nil, errMSIXWrite
	}
	published := false
	defer func() {
		if !published {
			cleanMSIXStage(root)
		}
		_ = root.Close()
		_ = os.Remove(stage)
	}()
	hashes := officialHashes()
	for _, entry := range files {
		if err := extractMSIXFile(root, entry, hashes); err != nil {
			return nil, err
		}
	}
	pkg := filepath.Join(stage, officialPackage)
	if !verifiedMSIXDirectory(pkg) {
		return nil, ErrOfficialFiles
	}
	present, err = checkDestination(target)
	if err != nil {
		return nil, err
	}
	if present {
		receipt.AlreadyPresent = true
		return receipt, nil
	}
	if err := placeMSIX(pkg, target); err != nil {
		// A concurrent importer can only win by publishing another complete
		// instance of the exact same verified distribution.
		if present, e := checkDestination(target); e == nil && present {
			receipt.AlreadyPresent = true
			return receipt, nil
		}
		return nil, err
	}
	published = true
	return receipt, nil
}

func extractMSIXFile(root *os.Root, entry *zip.File, hashes map[string]string) error {
	name, err := msixName(entry)
	if err != nil || !strings.HasPrefix(name, "app/") {
		return errMSIXContents
	}
	hash := hashes[strings.TrimPrefix(name, "app/")]
	if hash == "" || entry.UncompressedSize64 > officialAppSize {
		return errMSIXContents
	}
	rel := filepath.Join(officialPackage, filepath.FromSlash(name))
	if root.MkdirAll(filepath.Dir(rel), 0700) != nil {
		return errMSIXWrite
	}
	in, err := entry.Open()
	if err != nil {
		return errMSIXContents
	}
	defer in.Close()
	out, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errMSIXWrite
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, int64(entry.UncompressedSize64)+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		return errMSIXWrite
	}
	if n != int64(entry.UncompressedSize64) || hex.EncodeToString(h.Sum(nil)) != hash {
		return errMSIXContents
	}
	return nil
}

// This is one same-volume rename of an already verified directory. Never
// use MOVEFILE_REPLACE_EXISTING or copy across a volume boundary.
func placeMSIX(pkg, target string) error {
	from, err := windows.UTF16PtrFromString(`\\?\` + pkg)
	if err != nil {
		return errMSIXWrite
	}
	to, err := windows.UTF16PtrFromString(`\\?\` + target)
	if err != nil || windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH) != nil {
		return errMSIXWrite
	}
	return nil
}

// Only remove the known payload under this invocation's private root.
// Unrecognized files or nonempty directories are never recursively removed.
func cleanMSIXStage(root *os.Root) {
	dirs := map[string]bool{}
	for rel := range officialHashes() {
		file := filepath.Join(officialPackage, "app", filepath.FromSlash(rel))
		_ = root.Remove(file)
		for dir := filepath.Dir(file); dir != "."; dir = filepath.Dir(dir) {
			dirs[dir] = true
		}
	}
	var order []string
	for dir := range dirs {
		order = append(order, dir)
	}
	slices.SortFunc(order, func(a, b string) int { return len(b) - len(a) })
	for _, dir := range order {
		_ = root.Remove(dir)
	}
}
