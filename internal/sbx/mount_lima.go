package sbx

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"runtime"
	"strings"
)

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
	for _, m := range s.loadMounts(sb.ID) {
		src, e := s.verifiedMountSource(sb.ID, m)
		if e != nil {
			return "", e
		}
		if src != m.RealSource || m.SourceID == "" {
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
