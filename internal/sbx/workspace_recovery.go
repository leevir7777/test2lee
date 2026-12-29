package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The private staging area also holds in-flight restores and must never
// be addressable as a library entry, including by a Windows case alias.
func validWorkspaceBackupID(id string) bool {
	return backupIDRe.MatchString(id) && !strings.HasSuffix(id, ".") &&
		!strings.EqualFold(id, ".staging")
}

type workspaceCapture struct {
	root, dir, id string
	identity      os.FileInfo
}

func (c *workspaceCapture) ownsDir() bool {
	cur, err := os.Lstat(c.dir)
	return err == nil && cur.IsDir() && cur.Mode()&os.ModeSymlink == 0 && os.SameFile(c.identity, cur)
}

// Never recursively remove the staging path. An interrupted Windows copy
// can leave it pointing at a different directory by the time cleanup runs.
func (c *workspaceCapture) cleanup() {
	if !c.ownsDir() {
		return
	}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || entry.Name() != "workspace.tar.gz" && entry.Name() != "info.json" {
			return
		}
	}
	for _, entry := range entries {
		if !c.ownsDir() {
			return
		}
		_ = os.Remove(filepath.Join(c.dir, entry.Name()))
	}
	if c.ownsDir() {
		_ = os.Remove(c.dir)
	}
}

// Do not create the final directory until the archive and its metadata
// are complete. A process exit during capture leaves only private work,
// not an apparent legacy backup that can shadow the latest good one.
func beginWorkspaceBackup(root string) (*workspaceCapture, error) {
	staging := filepath.Join(root, ".staging")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(staging); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("备份暂存路径不是独立目录")
	}
	for attempt := 0; attempt < 8; attempt++ {
		id := fmt.Sprintf("bk-%s-%s", time.Now().UTC().Format("20060102-150405"), randomHex(8))
		if _, err := os.Lstat(filepath.Join(root, id)); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return nil, err
			}
			continue
		}
		dir := filepath.Join(staging, id)
		if err := os.Mkdir(dir, 0o700); err == nil {
			f, err := os.Open(dir)
			if err != nil {
				return nil, err
			}
			// Stat the open directory handle. On Windows a name-only
			// FileInfo can defer obtaining the file ID until SameFile.
			identity, err := f.Stat()
			_ = f.Close()
			if err != nil {
				return nil, err
			}
			c := &workspaceCapture{root: root, dir: dir, id: id, identity: identity}
			if !c.ownsDir() {
				return nil, errors.New("备份暂存目录已变更")
			}
			return c, nil
		} else if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	return nil, errors.New("无法生成唯一备份编号")
}

func (c *workspaceCapture) publish(info *BackupInfo) error {
	root, dir := c.root, c.dir
	if !c.ownsDir() || !validWorkspaceBackupID(info.ID) || dir != filepath.Join(root, ".staging", info.ID) {
		return fmt.Errorf("%w: 备份暂存路径无效", ErrInvalid)
	}
	archive := filepath.Join(dir, "workspace.tar.gz")
	st, err := os.Lstat(archive)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return errors.New("备份文件没有生成或为空")
	}
	f, err := os.OpenFile(archive, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := verifyBackupArchive(archive); err != nil {
		return fmt.Errorf("备份校验失败：%w", err)
	}
	sum, err := sha256File(archive)
	if err != nil {
		return err
	}
	if info.Bytes > 0 && info.Bytes != st.Size() || info.SHA256 != "" && !strings.EqualFold(strings.TrimSpace(info.SHA256), sum) {
		return errors.New("备份副本与源归档不一致")
	}
	info.Bytes, info.SHA256 = st.Size(), sum
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	if !c.ownsDir() {
		return errors.New("备份暂存目录在校验期间已变更")
	}
	meta, err := os.OpenFile(filepath.Join(dir, "info.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := meta.Write(raw); err != nil {
		_ = meta.Close()
		return err
	}
	if err := errors.Join(meta.Sync(), meta.Close()); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 || !c.ownsDir() {
		return errors.New("备份暂存目录内容已变更，未写入备份库")
	}
	return os.Rename(dir, filepath.Join(root, info.ID))
}

func (s *Service) copyRestoredWorkspaceBackup(next *Sandbox, source BackupInfo, staged string) error {
	root := s.Paths.BackupsDir(next.ID)
	c, err := beginWorkspaceBackup(root)
	if err != nil {
		return err
	}
	defer c.cleanup()
	limit := source.Bytes
	if limit <= 0 {
		limit = 64 << 30
	}
	if _, err := copyFileAtomic(staged, filepath.Join(c.dir, "workspace.tar.gz"), limit); err != nil {
		return err
	}
	if source.OriginSandboxID == "" {
		source.OriginSandboxID = source.SandboxID
	}
	source.ID, source.SandboxID, source.SandboxName = c.id, next.ID, next.Name
	return c.publish(&source)
}

// Hold a guest lock on the parent directory inode for the full operation.
// If the Windows process dies, the guest may still be copying or exchanging
// data. The descriptor releases automatically when the guest command exits.
// No persistent lock file or stale PID is trusted.
const workspaceRecoveryGuard = `set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
check_tree() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ "$(realpath -e -- "$1")" = "$1" ] || { echo '恢复目录缺失或存在链接'; return 1; }
  awk -v base="$1" '$5==base || index($5,base "/")==1 {found=1} END {if (NR==0 || found) exit 1}' /proc/self/mountinfo || { echo '请先解除工作区挂载'; return 1; }
}
tree_identity() { stat -c '%d:%i' -- "$1"; }
parent=$(dirname -- "$live")
[ "$(realpath -e -- "$parent")" = "$parent" ] || { echo '工作区父目录存在链接'; exit 1; }
exec 9<"$parent"
flock -n 9 || { echo '工作区仍在备份或恢复，无法取得来宾操作锁'; exit 1; }
check_tree "$live"
original=$(tree_identity "$live")
stage="${parent%/}/.lee-restore-active"
incoming="$stage/workspace"
journal="$stage/.lee-recovery-v1"
previous_restore() {
  if [ ! -e "$stage" ] && [ ! -L "$stage" ]; then return 0; fi
  # Never scan or remove unrelated directories by prefix. A recognized
  # transaction is archived only if the recorded identities match reality.
  check_tree "$stage"
  [ "$(stat -c '%u:%a' -- "$stage")" = 0:700 ] &&
    [ -f "$journal" ] && [ ! -L "$journal" ] &&
    [ "$(stat -c '%u:%a:%h' -- "$journal")" = 0:600:1 ] &&
    [ "$(stat -c '%s' -- "$journal")" -le 256 ] ||
    { echo "无法核验上次恢复记录，已保留 $stage"; exit 1; }
  IFS=' ' read -r version owner prior next digest rest < "$journal" ||
    { echo '上次恢复记录不完整，已保留现场'; exit 1; }
  [ "$version" = lee-v1 ] && [ -z "$rest" ] &&
    [ "$owner" = "$(tree_identity "$stage")" ] &&
    [[ "$prior" =~ ^[0-9]+:[0-9]+$ && "$digest" =~ ^[a-f0-9]{64}$ ]] &&
    [ "$prior" != "$next" ] &&
    [ "$(printf 'lee-v1 %s %s %s %s\n' "$owner" "$prior" "$next" "$digest" | wc -c)" -eq "$(stat -c '%s' -- "$journal")" ] ||
    { echo "上次恢复记录异常，已保留 $stage"; exit 1; }
  found=-
  if [ -e "$incoming" ] || [ -L "$incoming" ]; then
    check_tree "$incoming"
    found=$(tree_identity "$incoming")
  fi
  if [ "$prior" = "$original" ] && { [ "$next" = - ] || [ "$found" = "$next" ]; }; then
    outcome='上次恢复在切换前中断，当前工作区保持原状'
  elif [ "$next" = "$original" ] && [ "$found" = "$prior" ]; then
    outcome='上次恢复已切换，当前工作区及后续修改未被覆盖'
  else
    echo "上次恢复目录身份不匹配，已保留 $stage"
    exit 1
  fi
  # Quarantine only by same-parent rename into a fresh private directory.
  # Even an intact candidate may have changed. Never replay it or erase it.
  saved=$(mktemp -d -- "${parent%/}/.lee-preserved-XXXXXXXXXX")
  mv -T -- "$stage" "$saved/transaction"
  sync -f "$parent"
  echo "$outcome。上次暂存内容已保留在 $saved/transaction。本次操作已取消，请核对后重新发起。"
  exit 1
}
previous_restore
`

// Prepare a sibling of the live directory on the same guest filesystem.
// No step removes or renames the live path on its own. Before the exchange
// an interruption leaves the original visible. After it, the fully checked
// replacement is visible and the original is retained until the sync.
func workspaceRestoreScript(live, archive, digest string) string {
	return "live=" + shQuote(live) + "\nsource_archive=" + shQuote(archive) + "\nexpected=" + shQuote(digest) + "\n" + workspaceRecoveryGuard + `mkdir -m 700 -- "$stage"
exec 8<"$stage"
stage_id=$(stat -Lc '%d:%i' /proc/self/fd/8)
candidate=-
synced=no
same_stage() {
  check_tree "$stage" && [ "$(tree_identity "$stage")" = "$stage_id" ]
}
write_journal() {
  same_stage || { echo '暂存目录已变更'; exit 1; }
  record=$(mktemp -- "$stage/.record-XXXXXXXXXX")
  printf 'lee-v1 %s %s %s %s\n' "$stage_id" "$original" "$candidate" "$expected" > "$record"
  mv -T -- "$record" "$journal"
}
cleanup() {
  if ! same_stage; then
    echo "暂存目录身份或挂载已变化，未清理 $stage" >&2
    return
  fi
  current=$(tree_identity "$live" 2>/dev/null || true)
  prior=$(tree_identity "$incoming" 2>/dev/null || true)
  if { [ "$synced" = yes ] && [ "$current" = "$candidate" ] && [ "$prior" = "$original" ]; } ||
     { [ "$current" = "$original" ] && { [ "$candidate" = - ] || [ "$prior" = "$candidate" ]; }; }; then
    rm -rf --one-file-system -- "$stage" || echo "请检查恢复暂存目录：$stage" >&2
  else
    echo "工作区可能已切换，原目录保留在 $stage，请核对后再操作" >&2
  fi
}
trap cleanup EXIT
write_journal
cp -- "$source_archive" "$stage/backup.tar.gz"
printf '%s  %s\n' "$expected" "$stage/backup.tar.gz" | sha256sum --check --status - || { echo '备份暂存副本校验失败'; exit 1; }
tar -C "$stage" -xzf "$stage/backup.tar.gz"
rm -- "$stage/backup.tar.gz"
check_tree "$incoming"
candidate=$(tree_identity "$incoming")
chown -hR workspace:workspace -- "$incoming"
[ "$(stat -c %U -- "$incoming")" = workspace ] || { echo '恢复目录属主校验失败'; exit 1; }
# Test the candidate as the real workspace account without making its
# private parent traversable. Only remove the file created by mktemp.
(
  cd -- "$incoming" || exit 1
  export LEE_RESTORE_CANDIDATE
  LEE_RESTORE_CANDIDATE=$(stat -c '%d:%i' .) || exit 1
  su -s /bin/sh workspace -c 'set -eu; test "$(stat -c %d:%i .)" = "$LEE_RESTORE_CANDIDATE"; test -r .; test -x .; probe=$(mktemp .lee-probe-XXXXXXXXXX); echo ok > "$probe"; rm -- "$probe"' 8<&- 9<&-
) || { echo '新工作区读写校验失败，已保留当前工作区'; exit 1; }
write_journal
sync -f "$stage"
check_tree "$live"
check_tree "$incoming"
same_stage && [ "$(tree_identity "$incoming")" = "$candidate" ] || { echo '恢复候选目录已变更'; exit 1; }
[ "$(stat -c '%d:%i' -- "$live")" = "$original" ] || { echo '恢复期间工作区已变更'; exit 1; }
# Exchange boundary. Never use ordinary mv or a two-step fallback.
if mv --help 2>/dev/null | grep -q -- '--exchange'; then
  mv --exchange --no-copy -T -- "$incoming" "$live"
elif [ -x /usr/bin/python3 ]; then
  /usr/bin/python3 -I -S - "$incoming" "$live" <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
exchange = getattr(libc, "renameat2", None)
if exchange is None:
    sys.exit("renameat2 unavailable; workspace unchanged")
AT_FDCWD, RENAME_EXCHANGE = -100, 2
if exchange(AT_FDCWD, os.fsencode(sys.argv[1]), AT_FDCWD, os.fsencode(sys.argv[2]), RENAME_EXCHANGE):
    err = ctypes.get_errno()
    raise OSError(err, os.strerror(err))
PY
else
  echo '来宾缺少原子目录交换支持，已保留当前工作区'
  exit 1
fi
# Exchange complete. Preserve the previous tree on any uncertain result.
same_stage && [ "$(tree_identity "$live")" = "$candidate" ] || { echo '工作区切换后候选目录校验失败'; exit 1; }
[ "$(stat -c '%d:%i' -- "$incoming")" = "$original" ] || { echo '工作区切换后原目录校验失败'; exit 1; }
sync -f "$parent"
synced=yes
`
}
