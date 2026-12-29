package sbx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// resolveAuthorizedDirectory resolves the real directory behind a requested
// host source. Symlinks and Windows reparse points are followed so that a
// lexical path inside an authorized root cannot hide an outside target.
func resolveAuthorizedDirectory(path string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return "", fmt.Errorf("%w: 目录路径为空", ErrInvalid)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return "", fmt.Errorf("宿主机目录不存在或无法访问：%s: %w", clean, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("宿主机路径不是目录：%s", clean)
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("解析宿主机真实路径失败：%s: %w", clean, err)
	}
	realInfo, err := os.Stat(real)
	if err != nil || !realInfo.IsDir() {
		return "", fmt.Errorf("宿主机真实路径不是可访问目录：%s", real)
	}
	return filepath.Clean(real), nil
}

// Each explicit selection grants the selected directory only. Startup,
// periodic checks, completion and MCP never create or extend a grant.
func (s *Service) authorizeExplicitMountSource(sandboxID, host string) (string, *mountGrant, error) {
	real, _, err := checkedMountDirectory(host)
	if err != nil {
		return "", nil, err
	}
	g, err := s.AddDirectoryGrant(sandboxID, real)
	if err != nil {
		return "", nil, err
	}
	if g.SandboxID != sandboxID || g.ID == "" || !strings.EqualFold(g.RealRoot, real) || usesLima && g.RealRoot != real {
		return "", nil, fmt.Errorf("%w: 目录授权不匹配", ErrInvalid)
	}
	return real, g, nil
}

func checkedMountDirectory(host string) (string, string, error) {
	if !filepath.IsAbs(host) || strings.ContainsAny(host, "\x00\r\n") {
		return "", "", fmt.Errorf("%w: 需要宿主机绝对路径", ErrInvalid)
	}
	clean, err := validateHostMountPath(host)
	if err != nil {
		return "", "", err
	}
	var components []string
	for p := clean; p != filepath.Dir(p); p = filepath.Dir(p) {
		components = append(components, p)
	}
	// Never inspect a child through an unchecked parent junction.
	for i := len(components) - 1; i >= 0; i-- {
		link, err := isReparsePoint(components[i])
		if err != nil || link {
			return "", "", fmt.Errorf("%w: 请直接选择真实目录，不支持链接或目录联接", ErrInvalid)
		}
	}
	real, err := resolveAuthorizedDirectory(clean)
	if err != nil {
		return "", "", err
	}
	if _, err = validateHostMountPath(real); err != nil {
		return "", "", err
	}
	id, err := mountDirectoryID(real)
	return real, id, err
}

func (s *Service) verifiedMountSource(sandboxID string, m DirMount) (string, error) {
	if _, err := wslPath(m.HostPath); err != nil {
		return "", err
	}
	real, id, err := checkedMountDirectory(m.HostPath)
	if err != nil {
		return "", err
	}
	if m.GrantID == "" || !strings.EqualFold(m.RealSource, real) || m.SourceID != "" && id != m.SourceID ||
		usesLima && !limaSourceMatches(m, real, id) {
		return "", fmt.Errorf("%w: 宿主目录身份已变化，请确认后重新保存映射", ErrInvalid)
	}
	grants, err := s.loadMountGrants(sandboxID)
	if err != nil {
		return "", err
	}
	for _, g := range grants {
		if usesLima && g.RealRoot != real {
			continue
		}
		if g.ID == m.GrantID && g.SandboxID == sandboxID && filepath.IsAbs(g.RealRoot) && filepath.Dir(g.RealRoot) != g.RealRoot && pathWithin(g.RealRoot, real) {
			return real, nil
		}
	}
	return "", fmt.Errorf("%w: 目录授权已失效，请重新选择要映射的目录", ErrInvalid)
}
