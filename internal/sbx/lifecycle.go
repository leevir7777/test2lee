package sbx

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DeleteOptions chooses what a delete keeps. The zero value is the safe
// default: back up the workspace first and keep persistent host data.
type DeleteOptions struct {
	BackupFirst    bool `json:"backup_first"`
	KeepPersistent bool `json:"keep_persistent"`
	Permanent      bool `json:"permanent"`
}

// BackupInfo describes one workspace backup archive under the roaming root.
type BackupInfo struct {
	ID              string   `json:"id"`
	SandboxID       string   `json:"sandbox_id"`
	OriginSandboxID string   `json:"origin_sandbox_id,omitempty"`
	SandboxName     string   `json:"sandbox_name,omitempty"`
	Timezone        string   `json:"timezone,omitempty"`
	Locale          string   `json:"locale,omitempty"`
	Name            string   `json:"name"`
	CreatedAt       string   `json:"created_at"`
	Bytes           int64    `json:"bytes"`
	SHA256          string   `json:"sha256,omitempty"`
	Includes        []string `json:"includes"`
	Unverified      bool     `json:"unverified,omitempty"`
}

// DeletePreview lists what deleting a sandbox touches before the user decides.
type DeletePreview struct {
	SandboxID       string `json:"sandbox_id"`
	Name            string `json:"name"`
	Running         bool   `json:"running"`
	RuntimeBytes    int64  `json:"runtime_bytes"`
	BrowserBytes    int64  `json:"browser_bytes"`
	PersistentBytes int64  `json:"persistent_bytes"`
	BackupCount     int    `json:"backup_count"`
	BackupBytes     int64  `json:"backup_bytes"`
	BackupsDir      string `json:"backups_dir"`
}

var backupIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func (p Paths) BackupsDir(id string) string { return filepath.Join(p.Roaming, "backups", id) }

func dirSize(path string) int64 {
	var total int64
	_ = filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// RenameSandbox changes only the visible name: the id, distribution, ports and
// mounts are untouched. Names must be non-empty, <=64 runes, and unique among
// other sandboxes (case-insensitive).
func (s *Service) RenameSandbox(id, name string) (*Sandbox, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: 名称不能为空", ErrInvalid)
	}
	if len([]rune(name)) > 64 {
		return nil, fmt.Errorf("%w: 名称过长：最多 64 个字符", ErrInvalid)
	}
	if strings.ContainsAny(name, "\r\n\t") {
		return nil, fmt.Errorf("%w: 名称不能包含换行或制表符", ErrInvalid)
	}
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	for _, other := range all {
		if other.ID != sb.ID && strings.EqualFold(other.Name, name) {
			return nil, fmt.Errorf("%w: 已有同名沙箱：%s", ErrInvalid, name)
		}
	}
	old := sb.Name
	sb.Name = name
	if err := s.Store.SaveSandbox(sb); err != nil {
		return nil, err
	}
	op := s.BeginOp("rename", sb.ID, fmt.Sprintf("改名：%s → %s", old, name))
	s.FinishOp(op, nil, "ID 与配置保持不变")
	return sb, nil
}

// Restart stops and starts one sandbox. Other sandboxes are untouched; if the
// start fails the recorded status reflects that failure and the error is
// returned.
func (s *Service) Restart(ctx context.Context, id string, log func(string)) error {
	if s.launchDisabled {
		return ErrDesktopRequired
	}
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "restart", "")
	if err != nil {
		return err
	}
	defer unlock()
	if sb, err = s.modeAfterLock(sb, false); err != nil {
		return err
	}
	op := s.BeginOp("restart", sb.ID, "重启沙箱 "+sb.Name)
	if !sb.webOnly() {
		if _, err := s.resourcePreflight(ctx, sb, true); err != nil {
			s.FinishOp(op, err, "")
			return err
		}
	}
	log("正在停止 " + sb.Name + " …")
	if err := s.stopLocked(ctx, sb, log); err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	log("已停止，正在重新启动 " + sb.Name + " …")
	if err := s.startLocked(ctx, sb, log); err != nil {
		// Restore a coherent state: the sandbox really is stopped after a
		// failed start of a stopped instance, but keep the failure visible.
		if cur, gerr := s.Store.GetSandbox(sb.ID); gerr == nil {
			cur.Status = StatusStopped
			cur.LastError = err.Error()
			_ = s.Store.SaveSandbox(cur)
		}
		s.FinishOp(op, err, "")
		return err
	}
	log("重启完成：" + sb.Name)
	s.FinishOp(op, nil, "沙箱与代理已重新就绪")
	return nil
}

// Backup writes a gzip tar of the guest's /workspace into the roaming backup
// store. The guest may be stopped; WSL starts it for the tar command.
func (s *Service) Backup(ctx context.Context, id string, log func(string)) (*BackupInfo, error) {
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "backup", "")
	if lockErr != nil {
		return nil, lockErr
	}
	defer func() { _ = unlock() }()
	if sb, err = s.modeAfterLock(sb, true); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.runtime.Registered(sb) {
		return nil, fmt.Errorf("沙箱 %s 的运行环境尚未创建，无法备份工作区", sb.Name)
	}
	op := s.BeginOp("backup", sb.ID, "备份沙箱 "+sb.Name)
	info, err := s.backupWorkspace(sb, "手动备份")
	s.FinishOp(op, err, backupDetail(info))
	if err != nil {
		return nil, err
	}
	log(fmt.Sprintf("工作区已备份：%s（%d 字节）", info.ID, info.Bytes))
	return info, nil
}

func backupDetail(info *BackupInfo) string {
	if info == nil {
		return ""
	}
	return fmt.Sprintf("%s · %d 字节", info.ID, info.Bytes)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyBackupArchive checks gzip/tar integrity, that every member stays
// inside the workspace tree (including symlink/hardlink targets), and that it
// actually contains the workspace directory.
func verifyBackupArchive(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("备份不是有效的 gzip：%w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	entries := 0
	var totalBytes int64
	const maxBackupEntries = 200000
	const maxBackupBytes = int64(20) << 30
	hasWorkspace := false
	seen := make(map[string]struct{})
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("备份归档已损坏：%w", err)
		}
		entries++
		if entries > maxBackupEntries {
			return fmt.Errorf("备份归档成员数量超过上限（%d）", maxBackupEntries)
		}
		if hdr.Size > 0 {
			totalBytes += hdr.Size
			if totalBytes > maxBackupBytes {
				return fmt.Errorf("备份归档解压后大小超过上限（%d GiB）", maxBackupBytes>>30)
			}
		}
		raw := hdr.Name
		if strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") {
			return fmt.Errorf("备份归档包含非法路径：%s", raw)
		}
		name := pathpkg.Clean(strings.TrimPrefix(raw, "./"))
		if name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("备份归档包含越界路径：%s", raw)
		}
		if name != "workspace" && !strings.HasPrefix(name, "workspace/") {
			return fmt.Errorf("备份归档包含工作区以外的成员：%s", raw)
		}
		// A missing explicit directory header is legal for legacy archives
		// containing children. An explicit root must be a real directory.
		if name == "workspace" && hdr.Typeflag != tar.TypeDir {
			return errors.New("备份根目录 workspace 不是目录")
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("备份归档包含重复成员：%s", raw)
		}
		seen[name] = struct{}{}
		hasWorkspace = true
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeRegA:
		case tar.TypeSymlink:
			link := hdr.Linkname
			if link == "" || strings.HasPrefix(link, "/") || strings.Contains(link, "\\") {
				return fmt.Errorf("备份归档包含非法符号链接：%s", raw)
			}
			target := pathpkg.Clean(pathpkg.Join(pathpkg.Dir(name), link))
			if target != "workspace" && !strings.HasPrefix(target, "workspace/") {
				return fmt.Errorf("备份归档的符号链接指向工作区之外：%s -> %s", raw, link)
			}
		case tar.TypeLink:
			link := pathpkg.Clean(strings.TrimPrefix(hdr.Linkname, "./"))
			if strings.HasPrefix(hdr.Linkname, "/") || strings.Contains(hdr.Linkname, "\\") ||
				(link != "workspace" && !strings.HasPrefix(link, "workspace/")) {
				return fmt.Errorf("备份归档包含越界硬链接：%s -> %s", raw, hdr.Linkname)
			}
		default:
			return fmt.Errorf("备份归档包含不支持的特殊文件：%s", raw)
		}
	}
	if entries == 0 || !hasWorkspace {
		return errors.New("备份归档为空或缺少 workspace 目录")
	}
	// Consume the rest of the gzip stream so the CRC32 and ISIZE trailer are
	// verified and truncated archives are rejected.
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return fmt.Errorf("备份归档 gzip 尾部校验失败（可能被截断）：%w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("备份归档 gzip 关闭校验失败：%w", err)
	}
	return nil
}

// verifyBackupIntegrity validates the archive and, when the metadata carries a
// SHA-256, also proves the bytes still match the recorded digest.
func verifyBackupIntegrity(info BackupInfo, archive string) error {
	if info.Unverified || strings.TrimSpace(info.SHA256) == "" {
		return fmt.Errorf("备份缺少可校验的 SHA-256 信息（旧格式或元数据不完整），请重新创建备份后再恢复")
	}
	if err := verifyBackupArchive(archive); err != nil {
		return err
	}
	if strings.TrimSpace(info.SHA256) != "" {
		sum, err := sha256File(archive)
		if err != nil {
			return err
		}
		if !strings.EqualFold(sum, strings.TrimSpace(info.SHA256)) {
			return fmt.Errorf("备份归档 SHA-256 不匹配（记录 %s，实际 %s）", info.SHA256, sum)
		}
	}
	return nil
}

// stageVerifiedBackup copies archive to a private staging file while computing
// its SHA-256, then verifies the staged copy's digest and archive structure.
// Restoration extracts from the staged file, closing the window between digest
// verification and extraction on the original path.
func stageVerifiedBackup(info BackupInfo, archive, stageDir string) (string, func(), error) {
	if info.Unverified || strings.TrimSpace(info.SHA256) == "" {
		return "", func() {}, fmt.Errorf("备份缺少可校验的 SHA-256 信息（旧格式或元数据不完整），请重新创建备份后再恢复")
	}
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return "", func() {}, err
	}
	if st, err := os.Lstat(stageDir); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return "", func() {}, errors.New("恢复暂存路径不是独立目录")
	}
	staged := filepath.Join(stageDir, "restore-"+randomHex(6)+".tar.gz")
	in, err := os.Open(archive)
	if err != nil {
		return "", func() {}, err
	}
	defer in.Close()
	out, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", func() {}, err
	}
	created, err := out.Stat()
	if err != nil {
		_ = out.Close()
		return "", func() {}, err
	}
	cleanup := func() {
		if current, err := os.Lstat(staged); err == nil && current.Mode().IsRegular() && os.SameFile(created, current) {
			_ = os.Remove(staged)
		}
	}
	h := sha256.New()
	if _, err := io.Copy(out, io.TeeReader(in, h)); err != nil {
		out.Close()
		cleanup()
		return "", func() {}, err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		cleanup()
		return "", func() {}, err
	}
	if err := out.Close(); err != nil {
		cleanup()
		return "", func() {}, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(sum, strings.TrimSpace(info.SHA256)) {
		cleanup()
		return "", func() {}, fmt.Errorf("备份归档 SHA-256 不匹配（记录 %s，实际 %s）", info.SHA256, sum)
	}
	if err := verifyBackupArchive(staged); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return staged, cleanup, nil
}

func readBackupInfo(dir, fallbackID, ownerID string) (BackupInfo, error) {
	var info BackupInfo
	// Never allow metadata to turn the entire staging directory into
	// a legacy backup that the library can display, restore or delete.
	if !validWorkspaceBackupID(fallbackID) {
		return info, fmt.Errorf("%w: 备份目录无效", ErrInvalid)
	}
	raw, rerr := os.ReadFile(filepath.Join(dir, "info.json"))
	if rerr == nil {
		if uerr := json.Unmarshal(raw, &info); uerr != nil {
			return info, fmt.Errorf("备份元数据 info.json 损坏：%w", uerr)
		}
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return info, fmt.Errorf("读取备份元数据失败：%w", rerr)
	} else {
		// Legacy backup with no info.json: keep it visible by folder name but
		// mark it unverified; restore refuses it until re-verified.
		info.Unverified = true
	}
	if strings.TrimSpace(info.SHA256) == "" {
		info.Unverified = true
	}
	if info.ID == "" {
		info.ID = fallbackID
	}
	if !validWorkspaceBackupID(info.ID) {
		return info, fmt.Errorf("%w: 备份元数据编号无效", ErrInvalid)
	}
	orig := info.OriginSandboxID
	if orig == "" {
		orig = info.SandboxID
	}
	if orig == "" {
		orig = ownerID
	}
	info.OriginSandboxID = orig
	info.SandboxID = ownerID
	st, serr := os.Stat(filepath.Join(dir, "workspace.tar.gz"))
	if serr != nil {
		return info, serr
	}
	info.Bytes = st.Size()
	if len(info.Includes) == 0 {
		info.Includes = []string{"workspace"}
	}
	return info, nil
}

// copyFileAtomic streams src to dst via a temporary file in dst's directory,
// fsyncs and renames it; it never loads the whole archive into memory.
func copyFileAtomic(src, dst string, limit int64) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	tmp := dst + ".part-" + randomHex(4)
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmp)
	}
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if err != nil {
		cleanup()
		return 0, err
	}
	if limit > 0 && n > limit {
		cleanup()
		return 0, errors.New("文件超过复制限额")
	}
	if err := out.Sync(); err != nil {
		cleanup()
		return 0, err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return n, nil
}

func (s *Service) backupWorkspace(sb *Sandbox, label string) (*BackupInfo, error) {
	root := s.Paths.BackupsDir(sb.ID)
	capture, err := beginWorkspaceBackup(root)
	if err != nil {
		return nil, err
	}
	defer capture.cleanup()
	part := filepath.Join(capture.dir, "workspace.tar.gz")
	wslArchive, err := wslPath(part)
	if err != nil {
		return nil, err
	}
	// The bundled CLI uses an absolute link into the same workspace. A raw
	// absolute link would escape the restore staging directory. Capture only
	// this known link as a relative one, without changing the live workspace
	// or relaxing verification of archived links.
	script := "live=/workspace\n" + workspaceRecoveryGuard + fmt.Sprintf(`set -eu
stage=$(mktemp -d /tmp/lee-backup-XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
archive="$stage/workspace.tar.gz"
entry=/workspace/.local/bin/claude
target=$(readlink -- "$entry" 2>/dev/null || true)
case "$target" in
  /workspace/.local/share/claude/versions/*)
    version=${target##*/}
    case "$version" in ''|.|..|*[!a-zA-Z0-9._-]*) echo "invalid managed CLI version"; exit 1;; esac
    [ "$target" = "/workspace/.local/share/claude/versions/$version" ]
    [ "$(realpath -e -- "$entry")" = "$target" ] && [ -f "$target" ] || exit 1
    [ "$(realpath -e -- /workspace/.local/bin)" = "/workspace/.local/bin" ] || exit 1
    ln -s -- "../share/claude/versions/$version" "$stage/cli-link"
    tar -C / -czf "$archive" --anchored --exclude=workspace/.local/bin/claude \
      --transform='flags=r;s|^cli-link$|workspace/.local/bin/claude|' workspace -C "$stage" cli-link
    ;;
  *) tar -C / -czf "$archive" workspace ;;
esac
cp "$archive" %s
`, shQuote(wslArchive))
	if out, err := s.runtime.RootExec(sb, script); err != nil {
		return nil, fmt.Errorf("备份工作区失败：%s", strings.TrimSpace(out+" "+err.Error()))
	}
	info := &BackupInfo{ID: capture.id, SandboxID: sb.ID, OriginSandboxID: sb.ID, SandboxName: sb.Name, Timezone: sb.Timezone, Locale: sb.Locale, Name: label, CreatedAt: now(), Includes: []string{"workspace"}}
	if err := capture.publish(info); err != nil {
		return nil, err
	}
	return info, nil
}

// ListBackups returns backups newest first.
func (s *Service) ListBackups(id string) ([]BackupInfo, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	root := s.Paths.BackupsDir(sb.ID)
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []BackupInfo{}, nil
		}
		return nil, err
	}
	out := []BackupInfo{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		info, rerr := readBackupInfo(filepath.Join(root, e.Name()), e.Name(), sb.ID)
		if rerr != nil {
			continue
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

// DeleteBackup removes one saved workspace backup.
func (s *Service) DeleteBackup(id, backupID string) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	if !validWorkspaceBackupID(backupID) {
		return fmt.Errorf("%w: 备份编号无效", ErrInvalid)
	}
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "backup-delete", "")
	if lockErr != nil {
		return lockErr
	}
	defer func() { _ = unlock() }()
	dir := filepath.Join(s.Paths.BackupsDir(sb.ID), backupID)
	if !safeWithin(s.Paths.BackupsDir(sb.ID), dir) {
		return fmt.Errorf("%w: 路径越界", ErrInvalid)
	}
	if _, err := os.Stat(dir); err != nil {
		return ErrNotFound
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	op := s.BeginOp("backup-delete", sb.ID, "删除备份 "+backupID)
	s.FinishOp(op, nil, "已删除")
	return nil
}

// RestoreBackup extracts one workspace backup into the sandbox.
func (s *Service) RestoreBackup(ctx context.Context, id, backupID string, log func(string)) error {
	if s.launchDisabled {
		return ErrDesktopRequired
	}
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	// 恢复从校验备份前就持有 per-sandbox 操作锁，与 Start/Stop/Delete/Rebuild
	// 互斥；锁由跨进程 OS guard 保护，stale 回收也在 guard 内完成。
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "restore", "")
	if lockErr != nil {
		return lockErr
	}
	defer func() { _ = unlock() }()
	if sb, err = s.modeAfterLock(sb, true); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validWorkspaceBackupID(backupID) {
		return fmt.Errorf("%w: 备份编号无效", ErrInvalid)
	}
	archive := filepath.Join(s.Paths.BackupsDir(sb.ID), backupID, "workspace.tar.gz")
	if st, err := os.Stat(archive); err != nil || st.Size() == 0 {
		return fmt.Errorf("找不到备份 %s", backupID)
	}
	info, ierr := readBackupInfo(filepath.Join(s.Paths.BackupsDir(sb.ID), backupID), backupID, sb.ID)
	if ierr != nil {
		return fmt.Errorf("备份 %s 的元数据不可读：%w", backupID, ierr)
	}
	if err := verifyBackupIntegrity(info, archive); err != nil {
		return fmt.Errorf("备份 %s 无法恢复：%w", backupID, err)
	}
	if !s.runtime.Registered(sb) {
		return fmt.Errorf("沙箱 %s 的运行环境尚未创建，无法恢复", sb.Name)
	}
	op := s.BeginOp("restore", sb.ID, "恢复备份到 "+sb.Name)
	staged, cleanupStage, serr := stageVerifiedBackup(info, archive, filepath.Join(s.Paths.BackupsDir(sb.ID), ".staging"))
	if serr != nil {
		err := fmt.Errorf("备份 %s 无法恢复：%w", backupID, serr)
		s.FinishOp(op, err, "")
		return err
	}
	defer cleanupStage()
	if err = ctx.Err(); err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	if err = s.requireIdleTasks(sb.ID); err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	wasRunning := sb.Status == StatusRunning
	if wasRunning {
		// Stop write activity before snapshotting and swapping /workspace so a
		// running process cannot write into the directory being replaced.
		if err = s.stopLocked(ctx, sb, log); err != nil {
			s.FinishOp(op, err, "")
			return err
		}
	}
	// Freeze/failed tasks are cancelled best-effort and the current workspace is
	// saved as a safety backup before it is replaced: a restore never destroys
	// newer data without leaving a recoverable snapshot.
	if _, berr := s.backupWorkspace(sb, "恢复前自动备份"); berr != nil {
		err = fmt.Errorf("恢复前保存当前工作区快照失败，已取消恢复：%w", berr)
		s.FinishOp(op, err, "")
		return err
	}
	err = s.restoreWorkspace(sb, workspaceRestore{ctx, staged, info})
	s.FinishOp(op, err, backupID)
	if err != nil {
		return err
	}
	if wasRunning {
		sb.Status = StatusStopped
		if sb2, gerr := s.get(sb.ID); gerr == nil {
			sb2.Status = StatusStopped
			_ = s.Store.SaveSandbox(sb2)
		}
		log("工作区备份已恢复；沙箱已停止，请重新启动后使用")
	} else {
		log("已恢复工作区备份：" + backupID)
	}
	return nil
}

// Keep the verified digest independent from the staged bytes. Making a
// safety snapshot or creating a fresh guest can take minutes after staging.
type workspaceRestore struct {
	ctx     context.Context
	archive string
	info    BackupInfo
}

func (s *Service) restoreWorkspace(sb *Sandbox, staged workspaceRestore) error {
	if err := staged.ctx.Err(); err != nil {
		return err
	}
	if err := s.checkWorkspaceIdle(sb.ID, "", "/workspace"); err != nil {
		return err
	}
	if err := verifyBackupIntegrity(staged.info, staged.archive); err != nil {
		return fmt.Errorf("备份校验失败：%w", err)
	}
	wslArchive, err := wslPath(staged.archive)
	if err != nil {
		return err
	}
	digest := strings.ToLower(strings.TrimSpace(staged.info.SHA256))
	script := workspaceRestoreScript("/workspace", wslArchive, digest)
	// Cancellation before handoff cannot authorize the exchange. Once the
	// guest begins, let it finish or report the actual result of the swap.
	if err := staged.ctx.Err(); err != nil {
		return err
	}
	if out, err := s.runtime.RootExec(sb, script); err != nil {
		return fmt.Errorf("恢复备份失败：%s", strings.TrimSpace(out+" "+err.Error()))
	}
	return nil
}

// DeletePreview reports what a delete would remove.
func (s *Service) DeletePreview(id string) (DeletePreview, error) {
	sb, err := s.get(id)
	if err != nil {
		return DeletePreview{}, err
	}
	backups, _ := s.ListBackups(sb.ID)
	var backupBytes int64
	for _, b := range backups {
		backupBytes += b.Bytes
	}
	runtimeBytes := dirSize(s.Paths.RuntimeDir(sb.ID))
	if s.runtime != nil && s.runtime.wslStore != nil {
		if p, e := s.runtime.registeredPlacement(sb); e == nil && !strings.EqualFold(p.Root, s.Paths.RuntimesDir()) {
			runtimeBytes += dirSize(wslInstanceDir(p.Root, sb.ID))
		}
	}
	return DeletePreview{
		SandboxID:       sb.ID,
		Name:            sb.Name,
		Running:         s.runtime.Running(sb),
		RuntimeBytes:    runtimeBytes,
		BrowserBytes:    dirSize(s.Paths.BrowserDir(sb.ID)),
		PersistentBytes: dirSize(s.Paths.PersistentDir(sb.ID)),
		BackupCount:     len(backups),
		BackupBytes:     backupBytes,
		BackupsDir:      s.Paths.BackupsDir(sb.ID),
	}, nil
}

// DeleteWithOptions deletes a sandbox according to opts. By default the
// workspace is archived to the roaming backup store first and persistent host
// data is kept; opts.Permanent removes everything without a new backup.
func (s *Service) DeleteWithOptions(ctx context.Context, id string, opts DeleteOptions, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	wasZero := opts == DeleteOptions{}
	if opts.Permanent {
		opts.BackupFirst, opts.KeepPersistent = false, false
	} else {
		opts.BackupFirst = true
		if wasZero {
			opts.KeepPersistent = true
		}
	}
	if err := s.requireIdleTasks(sb.ID); err != nil {
		return err
	}
	op := s.BeginOp("delete", sb.ID, "删除沙箱 "+sb.Name)
	// A WSL query failure must not be folded into "not registered": refuse
	// before backup/delete so an unknown-but-live instance is not removed.
	if gerr := s.guardDestructiveRuntime(sb, "删除"); gerr != nil {
		s.FinishOp(op, gerr, "WSL 状态未知，未执行删除")
		return gerr
	}
	// Cross-process serialization: another CLI/GUI/worker delete or uninstall
	// for the same sandbox must not run concurrently.
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "delete", op)
	if lockErr != nil {
		s.FinishOp(op, lockErr, "已有删除/卸载任务在执行")
		return lockErr
	}
	defer unlock()

	if sb, err = s.modeAfterLock(sb, false); err != nil {
		s.FinishOp(op, err, "沙箱模式已变化，未执行删除")
		return err
	}
	if sb.webOnly() {
		fresh, err := s.webOnlyUnprovisioned(sb)
		if err == nil && !fresh {
			err = errors.New("此沙箱保留了原虚拟机，请先添加终端切回完整模式，备份工作区后再删除")
		}
		if err != nil {
			s.FinishOp(op, err, "已保留原沙箱")
			return err
		}
	}
	if busy := s.requireIdleTasks(sb.ID); busy != nil {
		s.FinishOp(op, busy, "有活动任务，未执行删除")
		return busy
	}
	if busy := s.guardDesktopDelete(ctx, sb.ID); busy != nil {
		s.FinishOp(op, busy, busy.Error())
		return busy
	}
	// One consistent observation for the whole phase chain. A query error is
	// Unknown and blocks backup/stop/delete/release; it is never folded to
	// "absent" or "stopped".
	state, _, obsErr := s.runtime.RuntimeObserve(sb)
	if obsErr != nil || state == RuntimeUnknown {
		msg := fmt.Sprintf("无法确认运行时状态（%v），已拒绝删除，目录/端口/业务记录均保留", obsErr)
		s.fail(sb, "%s", msg)
		s.FinishOp(op, errors.New(msg), "")
		return errors.New(msg)
	}

	if s.runtime != nil && s.runtime.wslStore != nil && state == RuntimeInstalled {
		// Verify and pin a legacy location before the first guest operation,
		// including a backup. A reused distro name alone is insufficient.
		if _, err := s.runtime.preflightWSLRemoval(sb, true); err != nil {
			s.FinishOp(op, err, "WSL 安装位置或归属异常，未备份、停止或删除")
			return err
		}
	}
	if opts.BackupFirst && !opts.Permanent {
		// Backup is mandatory for a normal delete. A failed state query must
		// NOT silently skip backup: refuse the deletion instead.
		if state != RuntimeInstalled {
			// Not registered: there is no guest workspace to archive.
			log("运行时未注册，跳过工作区备份")
		} else {
			info, berr := deleteBackupWorkspace(s, sb)
			if berr != nil {
				log("删除前备份失败：" + berr.Error())
				s.FinishOp(op, berr, "")
				return fmt.Errorf("删除前备份失败，已取消删除：%w", berr)
			}
			log(fmt.Sprintf("删除前已备份工作区：%s（%d 字节）", info.ID, info.Bytes))
			// A long backup can overlap an independent Electron restart.
			if busy := s.guardDesktopDelete(ctx, sb.ID); busy != nil {
				s.FinishOp(op, busy, busy.Error())
				return busy
			}
		}
	}

	// Read-only port capture: deletion must never allocate missing ports or
	// write ports.json/locks. ErrPortsNotAllocated means no reservation.
	ports, lookupErr := s.Paths.LookupPorts(sb.ID)
	if lookupErr != nil && !errors.Is(lookupErr, ErrPortsNotAllocated) {
		msg := fmt.Sprintf("端口记录不可读（%v），为避免误释放/误删已取消删除；可修复 ports.json 后重试", lookupErr)
		s.fail(sb, "%s", msg)
		s.FinishOp(op, errors.New(msg), "")
		return errors.New(msg)
	}
	if errors.Is(lookupErr, ErrPortsNotAllocated) {
		ports = Ports{}
	}
	// Capture the owning generation once from the sidecars. The strict
	// generation release below refuses a delayed cleanup that would remove a
	// newer generation's allocation (N20).
	generation := s.currentLeaseGeneration(sb.ID, ports)
	allocations := s.currentLeaseAllocations(sb.ID, generation, ports)

	// Stop browser and proxy, propagating ANY failure (unknown/pending/other).
	// A failure here aborts before unregister/dir removal/port release; the
	// browser close state is persisted as pending so a restarted process can
	// still block destructive operations.
	if berr := s.CloseBrowser(ctx, sb.ID); berr != nil {
		msg := fmt.Sprintf("浏览器未确认关闭（%v），已停止删除：不删除目录、不释放端口，请处理后重试", berr)
		s.fail(sb, "%s", msg)
		s.FinishOp(op, errors.New(msg), "")
		return errors.New(msg)
	}
	releaseNetwork, networkErr := s.lockGuestMembership(ctx)
	if networkErr != nil {
		s.FinishOp(op, networkErr, "")
		return networkErr
	}
	defer releaseNetwork()
	if perr := StopProxyAt(s.Paths.BrowserDir(sb.ID)); perr != nil {
		msg := fmt.Sprintf("代理停止未确认（%v），已停止删除：不删除目录、不释放端口", perr)
		s.fail(sb, "%s", msg)
		s.FinishOp(op, errors.New(msg), "")
		return errors.New(msg)
	}
	s.StopPortMaps(sb.ID)

	// Explicit stop confirmation before unregister. Query failure propagates.
	if sterr := s.runtime.Stop(sb); sterr != nil {
		msg := fmt.Sprintf("停止运行时失败（%v），目录/端口/业务记录保留", sterr)
		s.fail(sb, "%s", msg)
		s.FinishOp(op, sterr, "")
		return sterr
	}

	removePersistent := !opts.KeepPersistent || opts.Permanent
	delRes := s.runtime.DeleteRuntimeEx(sb, removePersistent, false)
	if delRes.QueryError != nil || delRes.DeleteError != nil || delRes.GoneUnconfirmed {
		msg := fmt.Sprintf("运行时删除未完成（query=%v delete=%v gone=%v），目录/端口/业务记录保留",
			delRes.QueryError, delRes.DeleteError, delRes.GoneUnconfirmed)
		s.fail(sb, "%s", msg)
		s.FinishOp(op, errors.New(msg), "")
		return errors.New(msg)
	}
	// Confirm the entity is actually unregistered and no guest process remains
	// before releasing port leases/locks or deleting the business row.
	gone, gerr := s.runtime.ConfirmRuntimeGone(sb)
	if gerr != nil || !gone {
		msg := fmt.Sprintf("运行时删除后状态确认失败（gone=%v query=%v），端口与沙箱记录保留，请检查 WSL 后重试", gone, gerr)
		s.fail(sb, "%s", msg)
		s.FinishOp(op, errors.New(msg), "")
		return errors.New(msg)
	}

	if err := s.reconcileGuestDeparture(sb.ID, false); err != nil {
		s.FinishOp(op, err, "已保留端口和业务记录")
		return err
	}
	// Release ports only after gone is confirmed. Generation-bearing leases use
	// strict scoped release; legacy lock-only records (no generation sidecar)
	// use the terminal owner-scoped cleanup under the held op lock.
	var released []int
	var blocked []PortLease
	var rerr error
	if generation != "" {
		released, blocked, rerr = s.releaseRuntimePortsWithAllocations(sb.ID, generation, allocations, ports, true)
	} else {
		released, blocked, rerr = s.releaseOwnerPortsAfterGone(sb.ID, ports, true)
	}
	if rerr != nil || len(blocked) > 0 {
		msg := fmt.Sprintf("运行时已注销，但端口租约释放未完成（released=%v err=%v blocked=%d），沙箱记录保留", released, rerr, len(blocked))
		s.fail(sb, "%s", msg)
		s.FinishOp(op, errors.New(msg), "")
		return errors.New(msg)
	}
	s.Paths.refreshAliasesConfig()
	if err := s.Store.DeleteSandbox(sb.ID); err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	// Deleting the sandbox row used to leave its browser profile, per-sandbox
	// settings/credentials, task/project records and task event journals
	// behind. Remove them here; persistent browser data is kept only when the
	// caller explicitly asked to keep persistent data.
	s.cleanupSandboxResidue(sb.ID, removePersistent, log)
	s.FinishOp(op, nil, "已删除运行环境")
	log(fmt.Sprintf("deleted sandbox %s", sb.Name))
	return nil
}

// deleteBackupWorkspace is the delete-path backup seam; tests override it to
// avoid a real guest tar. Production delegates to backupWorkspace.
var deleteBackupWorkspace = func(s *Service, sb *Sandbox) (*BackupInfo, error) {
	return s.backupWorkspace(sb, "删除前自动备份")
}

// rebuildBackupWorkspace is the current-workspace safety-snapshot seam for
// Rebuild. A selected historical archive must not replace a failed/missing
// current snapshot gate.
var rebuildBackupWorkspace = func(s *Service, sb *Sandbox) (*BackupInfo, error) {
	return s.backupWorkspace(sb, "重建前自动备份")
}

// Rebuild replaces the WSL runtime of an existing sandbox while keeping the
// same logical id. Projects, sessions, backups, tags and favorites are stored
// under that id, so they all remain attached after a rebuild.
//
// v0.2.28 P0-03: rebuild is split into non-destructive prepare (both the
// selected archive and the independent safety snapshot are staged and
// digest-verified), stop, delete-old with a re-check of the staged bytes, and
// create/restore/health/commit. A prepare failure never stops or deletes the
// original instance. After stop, if the old entity is not confirmed gone,
// failures restart the original instead of compensating from an archive;
// compensation runs only after the old entity is deleted or confirmed
// corrupt, and a failed compensation keeps the safety archive, workspace
// snapshot and diagnostics.
func (s *Service) Rebuild(ctx context.Context, id, backupID string, log func(string)) (*Sandbox, error) {
	if s.launchDisabled {
		return nil, ErrDesktopRequired
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.runtime == nil {
		return nil, errors.New("运行时管理不可用")
	}
	if log == nil {
		log = func(string) {}
	}
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "rebuild", "")
	if lockErr != nil {
		return nil, lockErr
	}
	defer func() { _ = unlock() }()
	if sb, err = s.modeAfterLock(sb, true); err != nil {
		return nil, err
	}
	if usesLima {
		if initial, err := s.firstLimaMarker(sb); err != nil {
			return nil, err
		} else if initial {
			return nil, fmt.Errorf("%w: 首次启动完成前无法重建虚拟机", ErrInvalid)
		}
	}
	// A replacement and its recovery both have to pass the saved boot
	// policy. Catch known failures before touching the live distribution.
	if _, err := s.resourcePreflight(ctx, sb, true); err != nil {
		return nil, err
	}

	// Unknown WSL state must not be folded into "not registered": refuse before
	// any stop/delete so a transient query error cannot unregister a live box.
	registered := false
	if s.runtime != nil {
		state, qerr := s.runtime.QueryRuntimeState(sb)
		if qerr != nil || state == RuntimeUnknown {
			return nil, fmt.Errorf("无法确认沙箱 %s 的 WSL 运行时状态（%v），为避免误删已取消重建；请检查 WSL 后重试", sb.Name, qerr)
		}
		if state == RuntimeInstalled {
			// The legacy Registered() bool collapses a second query failure to
			// false. Re-query explicitly before the safety snapshot and abort on
			// Unknown so a historical backup selection cannot replace the
			// current-workspace snapshot gate.
			secondState, secondErr := s.runtime.QueryRuntimeState(sb)
			if secondErr != nil || secondState == RuntimeUnknown {
				return nil, fmt.Errorf("重建前二次确认沙箱 %s 的 WSL 状态失败（%v），已取消重建且未停止/注销/清理；请检查 WSL 后重试", sb.Name, secondErr)
			}
			registered = secondState == RuntimeInstalled
		}
	}

	var image *rebuildWSLImage
	ready := func(ctx context.Context) error {
		if image == nil {
			prepared, err := s.runtime.prepareRebuildWSLImage(ctx, sb, log)
			if err != nil {
				return fmt.Errorf("重建前 rootfs 镜像校验失败：%w", err)
			}
			image = prepared
		}
		return s.runtime.rebuildWSLReady(ctx, sb, registered, image)
	}
	defer func() {
		if image != nil {
			image.file.Close()
		}
	}()
	if s.runtime.wslStore != nil {
		if err := s.runtime.checkRebuildWSLStorage(sb, registered); err != nil {
			return nil, err
		}
		if err := ready(ctx); err != nil {
			return nil, err
		}
	}
	// Always capture the CURRENT workspace as an independently verifiable
	// rollback snapshot before touching the runtime, whether the user picked a
	// historical backup or the default latest state. If this fails nothing is
	// changed; if the rebuild fails after the old entity is gone we recreate
	// from THIS snapshot, never from the historical target archive.
	var safetyInfo *BackupInfo
	safetyArchive := ""
	if registered {
		info, berr := rebuildBackupWorkspace(s, sb)
		if berr != nil {
			return nil, fmt.Errorf("重建前备份失败，未改动原沙箱：%w", berr)
		}
		if info == nil {
			return nil, errors.New("重建前安全快照创建结果为空，已取消重建且未改动原沙箱")
		}
		safetyInfo = info
		safetyArchive = filepath.Join(s.Paths.BackupsDir(sb.ID), info.ID, "workspace.tar.gz")
		if st, serr := os.Stat(safetyArchive); serr != nil || st.Size() == 0 {
			return nil, fmt.Errorf("重建前当前工作区安全快照不可用（%s），已取消重建：%w", safetyArchive, serr)
		}
	} else if backupID == "" {
		return nil, fmt.Errorf("沙箱 %s 没有可备份的运行环境", sb.Name)
	}

	// Resolve the selected target (explicit history backup or the current
	// snapshot). Metadata and integrity are checked here; the private staged
	// copy is made in the prepare phase below.
	var selectedInfo BackupInfo
	selectedArchive := safetyArchive
	if backupID != "" {
		if !validWorkspaceBackupID(backupID) {
			return nil, fmt.Errorf("%w: 备份编号无效", ErrInvalid)
		}
		dir := filepath.Join(s.Paths.BackupsDir(sb.ID), backupID)
		selectedArchive = filepath.Join(dir, "workspace.tar.gz")
		if st, serr := os.Stat(selectedArchive); serr != nil || st.Size() == 0 {
			return nil, fmt.Errorf("找不到备份 %s", backupID)
		}
		info, ierr := readBackupInfo(dir, backupID, sb.ID)
		if ierr != nil {
			return nil, fmt.Errorf("备份 %s 的元数据不可读：%w", backupID, ierr)
		}
		if verr := verifyBackupIntegrity(info, selectedArchive); verr != nil {
			return nil, fmt.Errorf("备份 %s 不可用：%w", backupID, verr)
		}
		selectedInfo = info
	} else if safetyInfo != nil {
		selectedInfo = *safetyInfo
	}
	if safetyArchive != "" && safetyArchive != selectedArchive {
		if st, serr := os.Stat(safetyArchive); serr != nil || st.Size() == 0 {
			return nil, fmt.Errorf("重建前安全快照缺失：%s", safetyArchive)
		}
	}

	releaseProfiles, err := s.lockRebuildProfiles(ctx, sb.ID)
	if err != nil {
		return nil, err
	}
	defer releaseProfiles()

	// Stable port reservation: load before stop; only allocate if no record
	// exists. This is non-destructive and the saved record is restored after
	// the old runtime directories are removed.
	// Rebuild is an explicit stable-port allocation/repair action. EnsurePorts
	// allocates only when no valid record exists and refuses to overwrite a
	// corrupt record. Read-only status paths use LookupPorts.
	ports, perr := s.Paths.EnsurePorts(sb.ID)
	if perr != nil {
		return nil, perr
	}

	op := s.BeginOp("rebuild", sb.ID, "重建沙箱 "+sb.Name)
	generation := fmt.Sprintf("rebuild-%s", time.Now().UTC().Format("20060102-150405"))
	stageDir := filepath.Join(s.Paths.BackupsDir(sb.ID), ".staging")

	// Rebuild can restore either the selection or a distinct safety backup
	// during compensation. Bind each private copy to its own original digest.
	stagedInfo := make(map[string]BackupInfo, 2)
	deps := rebuildDeps{
		stage: func(info BackupInfo, archive, stageDir string) (string, func(), error) {
			file, cleanup, err := stageVerifiedBackup(info, archive, stageDir)
			if err == nil {
				stagedInfo[file] = info
			}
			return file, cleanup, err
		},
		stageReady:  verifyStagedDigest,
		importReady: ready,
		stop: func(ctx context.Context) error {
			return s.stopLocked(ctx, sb, log)
		},
		deleteOld: func() ([]string, error, error) {
			// Browser and Desktop profiles persist across WSL generations.
			res := s.runtime.DeleteRuntimeEx(sb, false, true)
			return s.rebuildGuestDirs(sb.ID, res.Dirs), res.QueryError, res.DeleteError
		},
		moveAside: func(dirs []string) []string {
			return s.moveRuntimeDirsAside(sb.ID, dirs)
		},
		confirmGone: func() (bool, error) { return s.runtime.ConfirmRuntimeGone(sb) },
		restartOriginal: func(ctx context.Context) error {
			return s.startLocked(ctx, sb, log)
		},
		savePorts: func() error {
			// Both the candidate and compensation start with fresh generated
			// state, while the user's profiles stay at their original paths.
			if err := s.resetRebuildBrowserRuntime(sb.ID); err != nil {
				return err
			}
			return s.Paths.savePorts(sb.ID, ports)
		},
		createCandidate: func(ctx context.Context) error {
			return s.runtime.createWithWSLImage(ctx, sb, ports, writer(log), image)
		},
		restoreCandidate: func(runCtx context.Context, staged string) error {
			// Recovery must use its own deadline after unregistering.
			return s.restoreWorkspace(sb, workspaceRestore{runCtx, staged, stagedInfo[staged]})
		},
		startCandidate: func(ctx context.Context) error {
			return s.startLocked(ctx, sb, log)
		},
		waitGuest: func(runCtx context.Context) error {
			return s.runtime.waitGuestAgentContext(runCtx, sb, 45*time.Second)
		},
		cleanupCandidate: func() error { return s.cleanupRebuildCandidate(sb) },
		removePreserved: func(dirs []string) {
			for _, d := range dirs {
				_ = os.RemoveAll(d)
			}
		},
		logf: log,
	}
	req := rebuildRequest{
		SelectedInfo:    selectedInfo,
		SelectedArchive: selectedArchive,
		SafetyArchive:   safetyArchive,
		StageDir:        stageDir,
		Ports:           ports,
	}
	if safetyInfo != nil {
		req.SafetyInfo = *safetyInfo
	}

	rep, rerr := runRebuild(ctx, req, deps)
	if rerr != nil {
		var rf *RebuildFailure
		kind := ""
		if errors.As(rerr, &rf) && rf != nil {
			kind = rf.Kind
		}
		switch kind {
		case "original-restarted":
			// The original runtime was restarted: do not move its lease
			// generation to the abandoned rebuild generation.
			if e := s.touchSandboxLeases(sb.ID, "", ports, LeaseActive); e != nil {
				rerr = errors.Join(rerr, e)
			}
			s.FinishOp(op, rerr, "原实例已重新启动，重建中止")
			return nil, rerr
		case "compensated":
			if e := s.acquireSandboxLeases(sb.ID, generation, ports); e != nil {
				rerr = errors.Join(rerr, e)
			} else if e := s.touchSandboxLeases(sb.ID, generation, ports, LeaseActive); e != nil {
				rerr = errors.Join(rerr, e)
			}
			s.FinishOp(op, rerr, "已用重建前安全快照恢复")
			return nil, rerr
		case "prepare", "canceled":
			s.FinishOp(op, rerr, "准备阶段失败，原沙箱未停止、未删除")
			return nil, rerr
		default:
			// degraded / compensation-failed / unknown-state: persist a
			// failed status and a diagnostic file; never claim success.
			if cur, gerr := s.get(sb.ID); gerr == nil {
				cur.Status = StatusError
				cur.LastError = rerr.Error()
				_ = s.Store.SaveSandbox(cur)
			}
			diagPath := writeRebuildDiagnostics(s.Paths.BackupsDir(sb.ID), sb.ID, rep, rerr)
			s.FinishOp(op, rerr, "重建失败且需人工恢复"+diagSuffix(diagPath))
			return nil, rerr
		}
	}

	if aerr := s.acquireSandboxLeases(sb.ID, generation, ports); aerr != nil {
		s.FinishOp(op, aerr, "新运行时已启动，但端口代次登记失败")
		return nil, aerr
	}
	if e := s.touchSandboxLeases(sb.ID, generation, ports, LeaseActive); e != nil {
		s.FinishOp(op, e, "端口租约激活失败")
		return nil, e
	}
	cur, gerr := s.get(sb.ID)
	if gerr != nil {
		cur = sb
	}
	detail := "新运行环境已启动，ID 与项目/会话/备份关联保持不变"
	if safetyInfo != nil {
		detail += "；重建前快照 " + safetyInfo.ID
	}
	s.FinishOp(op, nil, detail)
	log("重建完成：" + sb.ID)
	return cur, nil
}

func (s *Service) poolEgressesForClone(sb *Sandbox) ([]string, error) {
	ids, err := s.Store.listLineIDs(sb.ID)
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// CloneSandbox creates an independent copy: new id, ports, passwords,
// fingerprint seed and runtime; non-secret settings and optionally the
// workspace are copied. The clone starts stopped.
func (s *Service) CloneSandbox(ctx context.Context, id, name string, copyWorkspace bool, log func(string)) (*Sandbox, error) {
	if log == nil {
		log = func(string) {}
	}
	src, err := s.get(id)
	if err != nil {
		return nil, err
	}
	if src.webOnly() && (copyWorkspace || !usesLima) {
		return nil, fmt.Errorf("%w: 仅浏览器模式无法复制虚拟机工作区", ErrInvalid)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = src.Name + "-副本"
	}
	if len([]rune(name)) > 64 {
		return nil, fmt.Errorf("%w: 名称过长", ErrInvalid)
	}
	var archive string
	var cloneInfo *BackupInfo
	// Reject a damaged policy before taking a backup or reserving ports.
	// The creation transaction reads it again so a concurrent save is not lost.
	if _, _, err := s.Store.resourceAdmission(src.ID); err != nil {
		return nil, err
	}
	if copyWorkspace {
		if gerr := s.guardDestructiveRuntime(src, "克隆"); gerr != nil {
			return nil, gerr
		}
		if !s.runtime.Registered(src) {
			return nil, fmt.Errorf("源沙箱没有运行环境，无法复制工作区")
		}
		info, berr := cloneBackupWorkspace(s, src)
		if berr != nil {
			return nil, berr
		}
		cloneInfo = info
		archive = filepath.Join(s.Paths.BackupsDir(src.ID), info.ID, "workspace.tar.gz")
	}
	op := s.BeginOp("clone", src.ID, "克隆沙箱为 "+name)

	// Stage and verify the workspace BEFORE allocating ports or inserting the
	// clone row: a bad archive must not leave a half-created clone behind.
	var staged workspaceRestore
	var cleanupStage func()
	if archive != "" {
		stageDir := filepath.Join(s.Paths.BackupsDir(src.ID), ".staging")
		st, cl, serr := stageVerifiedBackup(*cloneInfo, archive, stageDir)
		if serr != nil {
			s.FinishOp(op, serr, "克隆工作区校验失败，未创建运行时")
			return nil, fmt.Errorf("克隆工作区校验失败：%w", serr)
		}
		staged, cleanupStage = workspaceRestore{ctx, st, *cloneInfo}, cl
		defer cleanupStage()
	}

	next := NewSandbox(name)
	if src.webOnly() {
		next.Mode = ModeWebOnly
	}
	next.FingerprintSeed = s.uniqueFingerprintSeed(next.ID)
	next.Timezone, next.Locale = src.Timezone, src.Locale
	next.BypassMode, next.BypassRulesJSON, next.TelemetryBlockRulesJSON = src.BypassMode, src.BypassRulesJSON, src.TelemetryBlockRulesJSON
	next.CustomEgressID, next.EgressLabel, next.ProxyConfigJSON = src.CustomEgressID, src.EgressLabel, src.ProxyConfigJSON
	next.ClaudeConfigJSON = src.ClaudeConfigJSON
	next.LimaResourcesJSON = src.LimaResourcesJSON
	ports, err := s.Paths.AllocatePorts()
	if err != nil {
		s.FinishOp(op, err, "")
		return nil, err
	}
	generation := fmt.Sprintf("clone-%s", time.Now().UTC().Format("20060102-150405"))
	if err := s.Paths.savePorts(next.ID, ports); err != nil {
		s.Paths.ReleasePorts(ports)
		s.FinishOp(op, err, "")
		return nil, err
	}
	if err := s.acquireSandboxLeases(next.ID, generation, ports); err != nil {
		if rerr := s.releaseCreatedPorts(next.ID, generation, ports); rerr != nil {
			err = errors.Join(err, rerr)
		}
		s.FinishOp(op, err, "")
		return nil, err
	}
	next.Status = StatusCreating
	if err := s.createSandboxRecordFrom(ctx, next, src.ID); err != nil {
		s.releaseRuntimePorts(next.ID, generation, ports, true)
		s.FinishOp(op, err, "")
		return nil, err
	}
	// Cleanup is hardened: the DB row and port leases are removed only after
	// the runtime is confirmed gone and ports are released. A DeleteRuntime
	// error that leaves the entity registered/unknown keeps the row and ports
	// with a degraded status and a diagnostic.
	cleanup := func(cause error) error {
		if cerr := s.cleanupCreatedRuntime(next, ports, generation, true, cause); cerr != nil {
			s.FinishOp(op, cerr, "克隆失败且半成品清理未确认，业务记录与端口保留")
			return cerr
		}
		_ = s.Store.DeleteSandbox(next.ID)
		return nil
	}
	if pool, _ := s.poolEgressesForClone(src); len(pool) > 0 {
		for i, eid := range pool {
			_ = s.Store.addLine(next.ID, eid, i)
		}
	} else if src.CustomEgressID != "" {
		_ = s.Store.addLine(next.ID, src.CustomEgressID, 0)
	}
	if !next.webOnly() {
		if err := s.runtime.Create(ctx, next, ports, writer(log)); err != nil {
			if cerr := cleanup(err); cerr != nil {
				return nil, cerr
			}
			s.FinishOp(op, err, "")
			return nil, err
		}
	}
	if err := s.touchSandboxLeases(next.ID, generation, ports, LeaseActive); err != nil {
		if cerr := cleanup(err); cerr != nil {
			return nil, errors.Join(err, cerr)
		}
		return nil, err
	}
	if staged.archive != "" {
		if err := s.restoreWorkspace(next, staged); err != nil {
			if cerr := cleanup(err); cerr != nil {
				return nil, cerr
			}
			s.FinishOp(op, err, "")
			return nil, err
		}
	}
	next.Status = StatusStopped
	if err := s.Store.SaveSandbox(next); err != nil {
		if cerr := cleanup(err); cerr != nil {
			return nil, cerr
		}
		s.FinishOp(op, err, "")
		return nil, err
	}
	s.FinishOp(op, nil, "新沙箱 "+next.ID)
	log("克隆完成：" + next.ID)
	return next, nil
}

// BatchAction runs start/stop/delete/backup for several sandboxes and returns
// one receipt per item; one failure does not stop the others.
func (s *Service) BatchAction(ctx context.Context, ids []string, action string) []BatchResult {
	out := make([]BatchResult, 0, len(ids))
	for _, id := range ids {
		sb, err := s.get(id)
		if err != nil {
			out = append(out, BatchResult{ID: id, OK: false, Error: err.Error()})
			continue
		}
		res := BatchResult{ID: sb.ID, Name: sb.Name}
		switch action {
		case "start":
			err = s.Start(ctx, sb.ID, nil)
		case "stop":
			err = s.Stop(ctx, sb.ID, nil)
		case "backup":
			_, err = s.Backup(ctx, sb.ID, nil)
		case "delete":
			err = s.DeleteWithOptions(ctx, sb.ID, DeleteOptions{}, nil)
		default:
			err = fmt.Errorf("%w: 未知批量操作 %s", ErrInvalid, action)
		}
		if err != nil {
			res.Error = err.Error()
		} else {
			res.OK = true
		}
		if cur, gerr := s.Store.GetSandbox(sb.ID); gerr == nil {
			res.Status = string(cur.Status)
		}
		out = append(out, res)
	}
	return out
}

// ListAllBackups scans the backup library across all sandbox ids, including
// backups whose sandbox record was deleted.
func (s *Service) ListAllBackups() []BackupInfo {
	root := filepath.Join(s.Paths.Roaming, "backups")
	ids, err := os.ReadDir(root)
	if err != nil {
		return []BackupInfo{}
	}
	out := []BackupInfo{}
	for _, sid := range ids {
		if !sid.IsDir() {
			continue
		}
		sbDir := filepath.Join(root, sid.Name())
		entries, err := os.ReadDir(sbDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			info, rerr := readBackupInfo(filepath.Join(sbDir, e.Name()), e.Name(), sid.Name())
			if rerr != nil {
				continue
			}
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

// ResolveBackup finds one backup in the global library. Archive ids are
// globally unique; if legacy data contains duplicates the lookup fails
// explicitly instead of silently picking whichever entry is listed first.
func (s *Service) ResolveBackup(backupID string) (BackupInfo, string, error) {
	if !validWorkspaceBackupID(backupID) {
		return BackupInfo{}, "", fmt.Errorf("%w: 备份编号无效", ErrInvalid)
	}
	root := filepath.Join(s.Paths.Roaming, "backups")
	sids, err := os.ReadDir(root)
	if err != nil {
		return BackupInfo{}, "", ErrNotFound
	}
	var found []BackupInfo
	var foundArchive string
	foundOwners := []string{}
	for _, sid := range sids {
		if !sid.IsDir() || !backupIDRe.MatchString(sid.Name()) {
			continue
		}
		sbDir := filepath.Join(root, sid.Name())
		entries, rerr := os.ReadDir(sbDir)
		if rerr != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !backupIDRe.MatchString(e.Name()) {
				continue
			}
			dir := filepath.Join(sbDir, e.Name())
			archive := filepath.Join(dir, "workspace.tar.gz")
			if st, serr := os.Stat(archive); serr != nil || st.Size() == 0 {
				continue
			}
			info, ierr := readBackupInfo(dir, e.Name(), sid.Name())
			if ierr != nil {
				continue
			}
			if info.ID != backupID {
				continue
			}
			found = append(found, info)
			foundArchive = archive
			foundOwners = append(foundOwners, sid.Name()+"/"+e.Name())
		}
	}
	if len(found) == 0 {
		return BackupInfo{}, "", ErrNotFound
	}
	if len(found) > 1 {
		return BackupInfo{}, "", fmt.Errorf("%w: 备份编号 %s 在备份库中出现 %d 次（%s），无法确定要操作哪一个", ErrInvalid, backupID, len(found), strings.Join(foundOwners, ", "))
	}
	if !safeWithin(root, foundArchive) {
		return BackupInfo{}, "", fmt.Errorf("%w: 备份路径越界", ErrInvalid)
	}
	return found[0], foundArchive, nil
}

// RestoreLibraryBackup restores a backup from the global library either into
// an existing sandbox or into a newly created sandbox (when targetID is empty).
func (s *Service) RestoreLibraryBackup(ctx context.Context, backupID, targetID, newName string, log func(string)) (*Sandbox, error) {
	if s.launchDisabled {
		return nil, ErrDesktopRequired
	}
	if log == nil {
		log = func(string) {}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, archive, err := s.ResolveBackup(backupID)
	if err != nil {
		return nil, err
	}
	if err := verifyBackupIntegrity(info, archive); err != nil {
		return nil, fmt.Errorf("备份 %s 已损坏：%w", backupID, err)
	}
	if targetID != "" {
		sb, err := s.get(targetID)
		if err != nil {
			return nil, err
		}
		unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "restore", "")
		if lockErr != nil {
			return nil, lockErr
		}
		defer func() { _ = unlock() }()
		if sb, err = s.modeAfterLock(sb, true); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if gerr := s.guardDestructiveRuntime(sb, "恢复到已有沙箱"); gerr != nil {
			return nil, gerr
		}
		if !s.runtime.Registered(sb) {
			if err := s.ensureRuntimeForStart(ctx, sb, log); err != nil {
				return nil, err
			}
		}
		staged, cleanupStage, serr := stageVerifiedBackup(info, archive, filepath.Join(s.Paths.BackupsDir(sb.ID), ".staging"))
		if serr != nil {
			return nil, fmt.Errorf("备份 %s 无法恢复：%w", backupID, serr)
		}
		defer cleanupStage()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := s.requireIdleTasks(sb.ID); err != nil {
			return nil, err
		}
		if sb.Status == StatusRunning {
			if err := s.stopLocked(ctx, sb, log); err != nil {
				return nil, err
			}
		}
		if _, berr := s.backupWorkspace(sb, "恢复前自动备份"); berr != nil {
			return nil, fmt.Errorf("恢复前保存当前工作区快照失败，已取消恢复：%w", berr)
		}
		if err := s.restoreWorkspace(sb, workspaceRestore{ctx, staged, info}); err != nil {
			return nil, err
		}
		sb.Status = StatusStopped
		if cur, gerr := s.get(sb.ID); gerr == nil {
			cur.Status = StatusStopped
			_ = s.Store.SaveSandbox(cur)
		}
		return sb, nil
	}
	name := strings.TrimSpace(newName)
	if name == "" {
		name = firstNonEmpty(info.SandboxName, "恢复沙箱") + "-恢复"
	}
	next := NewSandbox(name)
	next.FingerprintSeed = s.uniqueFingerprintSeed(next.ID)
	next.Timezone, next.Locale = info.Timezone, info.Locale
	// A restored sandbox must not start without a legal exit: pick the first
	// currently usable egress and make it both the active line and pool member.
	if egresses, lerr := s.Store.ListEgresses(); lerr == nil {
		for _, eg := range egresses {
			if eg != nil && s.EgressUsable(eg.ID) == nil {
				next.CustomEgressID, next.EgressLabel, next.ProxyConfigJSON = eg.ID, eg.EgressLabel, eg.ProxyConfigJSON
				break
			}
		}
	}
	// Verify and stage the library archive before allocating ports or creating
	// the DB row, so a corrupt backup leaves no half-created restore sandbox.
	stagedNew, cleanNew, serr := stageVerifiedBackup(info, archive, filepath.Join(s.Paths.BackupsDir(next.ID), ".staging"))
	if serr != nil {
		return nil, fmt.Errorf("备份 %s 无法恢复：%w", backupID, serr)
	}
	defer cleanNew()

	ports, err := s.Paths.AllocatePorts()
	if err != nil {
		return nil, err
	}
	generation := fmt.Sprintf("restore-%s", time.Now().UTC().Format("20060102-150405"))
	if err := s.Paths.savePorts(next.ID, ports); err != nil {
		s.Paths.ReleasePorts(ports)
		return nil, err
	}
	s.acquireSandboxLeases(next.ID, generation, ports)
	next.Status = StatusCreating
	if err := s.createSandboxRecord(ctx, next); err != nil {
		s.releaseRuntimePorts(next.ID, generation, ports, true)
		return nil, err
	}
	if next.CustomEgressID != "" {
		if lerr := s.Store.addLine(next.ID, next.CustomEgressID, 0); lerr != nil {
			log("恢复沙箱的默认线路池登记失败：" + lerr.Error())
		}
	}
	// Hardened cleanup: DB row/ports are removed only after the candidate
	// runtime is confirmed gone. A failed DeleteRuntime keeps the row, ports
	// and diagnostic instead of silently deleting the business record.
	cleanup := func(cause error) error {
		if cerr := s.cleanupCreatedRuntime(next, ports, generation, true, cause); cerr != nil {
			return cerr
		}
		_ = s.Store.DeleteSandbox(next.ID)
		return nil
	}
	if err := s.runtime.Create(ctx, next, ports, writer(log)); err != nil {
		if cerr := cleanup(err); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	if err := s.touchSandboxLeases(next.ID, generation, ports, LeaseActive); err != nil {
		if cerr := cleanup(err); cerr != nil {
			return nil, errors.Join(err, cerr)
		}
		return nil, err
	}
	if err := s.restoreWorkspace(next, workspaceRestore{ctx, stagedNew, info}); err != nil {
		if cerr := cleanup(err); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	next.Status = StatusStopped
	if err := s.Store.SaveSandbox(next); err != nil {
		if cerr := cleanup(err); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	// Publish a separate archive and metadata together, using the same
	// verified copy that was used for the restore.
	if err := s.copyRestoredWorkspaceBackup(next, info, stagedNew); err != nil {
		log("恢复成功，但备份副本写入失败：" + err.Error())
	}
	return next, nil
}

// DeleteLibraryBackup removes a backup from the global library (used for
// backups whose original sandbox was already deleted).
func (s *Service) DeleteLibraryBackup(backupID string) error {
	info, archive, err := s.ResolveBackup(backupID)
	if err != nil {
		return err
	}
	unlock, lockErr := s.acquireSandboxOpLock(info.SandboxID, "backup-delete", "")
	if lockErr != nil {
		return lockErr
	}
	defer func() { _ = unlock() }()
	dir := filepath.Dir(archive)
	root := filepath.Join(s.Paths.Roaming, "backups")
	if !safeWithin(root, dir) || dir == root {
		return fmt.Errorf("%w: 备份路径越界", ErrInvalid)
	}
	return os.RemoveAll(dir)
}
