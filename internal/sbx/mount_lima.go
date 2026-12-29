package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"runtime"
	"strings"
)

// A cached Stopped row can survive a crash while VZ still exposes the
// previous shares. Both the owner lease and Lima's inventory must agree.
func limaMountEditAllowed(sb *Sandbox, state RuntimeState, live map[string]bool) error {
	if sb == nil || live == nil || sb.Status != StatusStopped {
		return errors.New("请先确认沙箱已停止，再修改 Mac 共享目录")
	}
	up, present := live[sb.DistroName()]
	if up {
		return errors.New("请先停止虚拟机，再修改 Mac 共享目录")
	}
	if present && state == RuntimeInstalled || !present && state == RuntimeAbsent {
		return nil
	}
	return errors.New("虚拟机登记与实际目录不一致，未修改 Mac 共享目录")
}

func (r *Runtime) checkLimaMountEdit(ctx context.Context, sb *Sandbox) error {
	if r == nil || r.limaService == nil || sb == nil {
		return errors.New("无法确认虚拟机归属，未修改 Mac 共享目录")
	}
	state, err := r.limaState(sb)
	if err != nil {
		return err
	}
	if state == RuntimeAbsent {
		if _, err := os.Lstat(r.limaLeasePath(sb)); !os.IsNotExist(err) {
			return errors.New("虚拟机目录丢失或归属不明，未修改 Mac 共享目录")
		}
		if err := verifyLimaVacant(ctx, sb.DistroName()); err != nil {
			return err
		}
		return limaMountEditAllowed(sb, state, map[string]bool{})
	}
	live, err := limaTarget(ctx, sb)
	if err != nil {
		return fmt.Errorf("未确认虚拟机运行状态，映射未更改：%w", err)
	}
	return limaMountEditAllowed(sb, state, live)
}

// This exact selection is required for a VZ export and for every subsequent
// observation or repair, including records created by older releases.
func limaSourceMatches(m DirMount, real, id string) bool {
	return id != "" && id == m.SourceID && real != "" && m.HostPath == real && m.RealSource == real
}

// Must match the bundled Lima limayaml.MountTag. Only this tag, never a
// host path or a guest-supplied fstab entry, crosses the recovery channel.
func limaMountTag(source, guest string) string {
	hash := sha256.Sum256([]byte(source + ":" + guest))
	return fmt.Sprintf("lima-%x", hash[:8])
}

func (s *Service) verifyLimaMounts(ctx context.Context, sb *Sandbox) error {
	mounts, err := s.readMounts(sb.ID)
	if err != nil {
		return err
	}
	if len(mounts) == 0 {
		return nil
	}
	s.applyMountsContext(ctx, sb, mounts)
	for _, m := range mounts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.Status != "mounted" {
			return fmt.Errorf("未能确认共享目录 %s：%s", m.GuestPath, m.Detail)
		}
		// root can bind an inaccessible directory. Check as the real guest
		// account without creating files or modifying host permissions.
		flags := "-r"
		if !m.ReadOnly {
			flags = "-w"
		}
		check := `set -eu
runuser -u workspace -- /bin/bash --noprofile --norc -c 'test -d "$1" && test -x "$1" && test -r "$1" && test ` + flags + ` "$1"' -- ` + shQuote(m.GuestPath)
		if _, err := s.runtime.RootExecContext(ctx, sb, check); err != nil {
			return fmt.Errorf("工作账户无法按授权访问共享目录 %s，请检查 Mac 文件权限", m.GuestPath)
		}
	}
	return nil
}

func limaSharePath(raw string) (string, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	return limaPathUnder(raw, home)
}
func limaPathUnder(raw, home string) (string, error) {
	// Only a selected project. Never expose the user's home, SSH keys or the
	// workbench's Library. Lima expands templates inside locations.
	if !path.IsAbs(home) || home == "/" || path.Clean(raw) != raw || !strings.HasPrefix(raw, home+"/") || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\x00\r\n\t{}$\\") {
		return "", fmt.Errorf("%w: 请选择个人目录下的项目文件夹", ErrInvalid)
	}
	for _, part := range strings.Split(strings.TrimPrefix(raw, home+"/"), "/") {
		if strings.HasPrefix(part, ".") || strings.EqualFold(part, "Library") {
			return "", fmt.Errorf("%w: 不支持共享隐藏目录或系统资料库", ErrInvalid)
		}
	}
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("/mnt/lee/%x", sum[:16]), nil
}

// JSON arrays are valid YAML values. A single deterministic line keeps the
// ACL and the rest of the VM configuration independent on a stopped VM.
func limaMounts(s *Service, sb *Sandbox) (string, error) {
	if runtime.GOOS != "darwin" || s == nil || sb == nil || s.Store == nil {
		return "", ErrInvalid
	}
	type share struct {
		Location   string `json:"location"`
		MountPoint string `json:"mountPoint"`
		Writable   bool   `json:"writable"`
	}
	items := []share{}
	mounts, err := s.readMounts(sb.ID)
	if err != nil {
		return "", err
	}
	for _, m := range mounts {
		src, e := s.verifiedMountSource(sb.ID, m)
		if e != nil {
			return "", e
		}
		if target, err := normalizeGuestMountPath(m.GuestPath); err != nil || target != m.GuestPath {
			return "", ErrInvalid
		}
		for _, prev := range items {
			if pathWithin(prev.Location, src) || pathWithin(src, prev.Location) {
				return "", ErrInvalid
			}
		}
		guest, e := limaSharePath(src)
		if e != nil {
			return "", e
		}
		items = append(items, share{src, guest, !m.ReadOnly})
	}
	data, e := json.Marshal(items)
	if e != nil {
		return "", e
	}
	return "mounts: " + string(data) + "\n", nil
}
