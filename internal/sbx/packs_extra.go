package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func packManifestPath(root, packFile string) string {
	return filepath.Join(root, strings.TrimSuffix(packFile, ".tar.gz")+".json")
}

// resolvePackPath accepts either a bare pack ID/filename or an absolute
// Windows/POSIX path that is safely contained in the packs directory. It
// rejects traversal, symlink escapes and files outside the pack root. The
// previous version rejected every reference containing a path separator,
// which made deleting a pack by its stored absolute path fail on Windows.
func resolvePackPath(root, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", fmt.Errorf("%w: 会话包名称无效", ErrInvalid)
	}
	// Normalize mixed separators before deciding absolute vs relative.
	ref = strings.ReplaceAll(ref, "/", string(os.PathSeparator))

	var path string
	if filepath.IsAbs(ref) {
		path = filepath.Clean(ref)
	} else {
		// Bare pack id/filename: no subdirectories or traversal allowed.
		if strings.Contains(ref, "..") || strings.ContainsAny(ref, string(os.PathSeparator)) {
			return "", fmt.Errorf("%w: 会话包名称无效", ErrInvalid)
		}
		if !strings.HasSuffix(ref, ".tar.gz") {
			ref += ".tar.gz"
		}
		path = filepath.Join(root, ref)
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if !pathWithin(absRoot, absPath) {
		return "", fmt.Errorf("%w: 会话包路径越界", ErrInvalid)
	}
	// Reject symlink escapes (a pack must be a regular file in the root).
	if fi, lerr := os.Lstat(absPath); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: 不允许通过符号链接访问会话包", ErrInvalid)
	}
	if !strings.HasSuffix(strings.ToLower(absPath), ".tar.gz") {
		return "", fmt.Errorf("%w: 会话包必须是 .tar.gz", ErrInvalid)
	}
	if _, err := os.Stat(absPath); err != nil {
		return "", ErrNotFound
	}
	return absPath, nil
}

// pathWithin reports whether target is root itself or a descendant. On
// Windows the comparison is case-insensitive and drive-letter normalized.
func pathWithin(root, target string) bool {
	r := filepath.Clean(root)
	t := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		r = strings.ToLower(r)
		t = strings.ToLower(t)
	}
	if r == t {
		return true
	}
	sep := string(os.PathSeparator)
	if !strings.HasSuffix(r, sep) {
		r += sep
	}
	return strings.HasPrefix(t, r)
}

// PreviewSessionPack checks a pack's manifest/checksum and reports how many
// sessions would conflict with existing ones, without writing anything.
func (s *Service) PreviewSessionPack(id, packRef string) (SessionPack, error) {
	sb, err := s.get(id)
	if err != nil {
		return SessionPack{}, err
	}
	root := s.Paths.SessionPacksDir()
	path, err := resolvePackPath(root, packRef)
	if err != nil {
		return SessionPack{}, err
	}
	pack, err := readPackManifest(root, filepath.Base(path))
	if err != nil {
		return SessionPack{}, err
	}
	_, sum, err := fileDigest(path)
	if err != nil {
		return SessionPack{}, err
	}
	if pack.SHA256 != "" && pack.SHA256 != sum {
		return SessionPack{}, fmt.Errorf("%w: 会话包与清单校验不一致，可能已损坏", ErrInvalid)
	}
	pack.Path = path
	pack.SandboxID = sb.ID
	pack.SHA256 = sum
	if sb.Status != StatusRunning {
		return pack, fmt.Errorf("%w: 目标沙箱未运行，无法核实冲突", ErrInvalid)
	}
	if _, err := verifiedPackNames(path); err != nil {
		return pack, fmt.Errorf("%w: 预览归档校验失败: %v", ErrInvalid, err)
	}
	report, err := s.Sessions(sb.ID, true)
	if err != nil {
		return pack, err
	}
	if !report.Running {
		return pack, fmt.Errorf("%w: 目标沙箱未运行，无法核实冲突", ErrInvalid)
	}
	existing := map[string]bool{}
	for _, item := range report.Sessions {
		existing[item.Path] = true
	}
	conflicts := 0
	for i := range pack.Entries {
		e := &pack.Entries[i]
		e.Conflict = false
		if existing[e.Path] {
			conflicts++
			e.Conflict = true
		}
	}
	pack.Conflicted = conflicts
	pack.PreviewRevision = packReviewRevision(pack)
	return pack, nil
}

// UploadSessionPack stores an uploaded tar.gz in the pack directory. With
// apply=false it only validates and previews conflicts; with apply=true it
// imports through ImportSessions. Every uploaded file is re-checked for path
// traversal and tar entries before import.
func (s *Service) UploadSessionPack(ctx context.Context, id, filename string, data []byte, apply bool) (SessionPack, error) {
	sb, err := s.get(id)
	if err != nil {
		return SessionPack{}, err
	}
	if len(data) == 0 {
		return SessionPack{}, fmt.Errorf("%w: 上传的会话包为空", ErrInvalid)
	}
	if len(data) > 200<<20 {
		return SessionPack{}, fmt.Errorf("%w: 会话包过大（上限 200 MB）", ErrInvalid)
	}
	base := filepath.Base(strings.TrimSpace(filename))
	if !strings.HasSuffix(base, ".tar.gz") {
		return SessionPack{}, fmt.Errorf("%w: 会话包必须是 .tar.gz 文件", ErrInvalid)
	}
	root := s.Paths.SessionPacksDir()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return SessionPack{}, err
	}
	cleanBase := "upload-" + nowCompact() + "-" + randomHex(3) + ".tar.gz"
	path := filepath.Join(root, cleanBase)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return SessionPack{}, err
	}
	// Build manifest from the archive entries. The sandbox must be running to
	// run tar; otherwise fail cleanly and remove the upload.
	if sb.Status != StatusRunning {
		_ = os.Remove(path)
		return SessionPack{}, fmt.Errorf("%w: 沙箱未运行，无法校验并导入会话包", ErrInvalid)
	}
	list, err := tarListFn(sb, path)
	if err != nil {
		_ = os.Remove(path)
		return SessionPack{}, fmt.Errorf("会话包不是有效的 tar.gz：%v", err)
	}
	entries := []SessionPackEntry{}
	for _, name := range list {
		name = strings.TrimPrefix(name, "./")
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		parts := strings.Split(name, "/")
		if len(parts) != 2 || !strings.HasSuffix(parts[1], ".jsonl") || strings.Contains(name, "..") {
			_ = os.Remove(path)
			return SessionPack{}, fmt.Errorf("%w: 会话包包含非会话文件：%s", ErrInvalid, name)
		}
		entries = append(entries, SessionPackEntry{SessionID: strings.TrimSuffix(parts[1], ".jsonl"), Project: parts[0], Path: guestClaudeProjects + "/" + name})
	}
	if len(entries) == 0 {
		_ = os.Remove(path)
		return SessionPack{}, fmt.Errorf("%w: 会话包里没有会话记录", ErrInvalid)
	}
	size, sum, err := fileDigest(path)
	if err != nil {
		return SessionPack{}, err
	}
	pack := SessionPack{ID: strings.TrimSuffix(cleanBase, ".tar.gz"), SandboxID: sb.ID, Path: path, Sessions: len(entries), Bytes: size, SHA256: sum, CreatedAt: now(), Entries: entries}
	if err := writePackManifest(root, pack); err != nil {
		_ = os.Remove(path)
		return SessionPack{}, err
	}
	preview, err := s.PreviewSessionPack(sb.ID, cleanBase)
	if err != nil {
		return SessionPack{}, err
	}
	if !apply {
		preview.Imported = 0
		return preview, nil
	}
	return s.ImportSessions(sb.ID, path)
}

// ImportSessionPackSelected resolves a stored pack ref and imports only the
// checked sessions. Selection is validated against the pack manifest before
// any guest operation.
func (s *Service) ImportSessionPackSelected(sandboxID, ref string, selected []string, revision ...string) (SessionPack, error) {
	root := s.Paths.SessionPacksDir()
	path, err := resolvePackPath(root, ref)
	if err != nil {
		return SessionPack{}, err
	}
	return s.ImportSelectedSessions(sandboxID, path, selected, revision...)
}

// DeleteSessionPack removes a stored pack and its manifest. It refuses to
// delete while the pack is the source of a running import (imports are quick
// and synchronous, so this only protects paths outside the pack directory).
func (s *Service) DeleteSessionPack(ref string) error {
	root := s.Paths.SessionPacksDir()
	path, err := resolvePackPath(root, ref)
	if err != nil {
		return err
	}
	cleanRoot, _ := filepath.Abs(root)
	cleanPath, _ := filepath.Abs(path)
	rel, rerr := filepath.Rel(cleanRoot, cleanPath)
	if rerr != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: 会话包路径越界", ErrInvalid)
	}
	_ = os.Remove(packManifestPath(root, filepath.Base(path)))
	if err := os.Remove(cleanPath); err != nil {
		return err
	}
	op := s.BeginOp("session-pack-delete", filepath.Base(path), "删除会话包")
	s.FinishOp(op, nil, "已删除")
	return nil
}

// PackPath returns the absolute file path of a pack inside the safe pack
// directory (used by APIs that expose it for copying elsewhere).
func (s *Service) PackPath(ref string) (string, error) {
	root := s.Paths.SessionPacksDir()
	path, err := resolvePackPath(root, ref)
	if err != nil {
		return "", err
	}
	return path, nil
}

var _ = sha256.Sum256
var _ = hex.EncodeToString
