package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var ErrDownloadNotAllowed = errors.New("文件不在允许下载的导出目录内")

var allowedDownloadExt = map[string]bool{
	".csv":  true,
	".html": true,
	".htm":  true,
	".json": true,
	".zip":  true,
	".gz":   true,
	".tgz":  true,
}

// downloadRoots maps a URL token prefix to an absolute on-disk root. Only
// generated export/backup directories are downloadable; arbitrary app data
// (state DB, keys, logs) is never exposed through this endpoint.
func (s *Service) downloadRoots() []struct{ token, dir string } {
	return []struct{ token, dir string }{
		{"exports", filepath.Join(s.Paths.Roaming, "exports")},
		{"bookmarks", filepath.Join(s.Paths.Roaming, "bookmarks")},
		{"packs", filepath.Join(s.Paths.Local, "session-packs")},
	}
}

// GeneratedDownloadURL converts an absolute server-generated export path into
// a same-origin relative download URL.
func (s *Service) GeneratedDownloadURL(absPath string) (string, error) {
	absPath = filepath.Clean(absPath)
	for _, root := range s.downloadRoots() {
		rootDir := filepath.Clean(root.dir)
		rel, err := filepath.Rel(rootDir, absPath)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			continue
		}
		if !allowedDownloadExt[strings.ToLower(filepath.Ext(absPath))] {
			return "", ErrDownloadNotAllowed
		}
		return "/api/download/generated?file=" + root.token + "/" + urlQueryEscape(filepath.ToSlash(rel)), nil
	}
	return "", ErrDownloadNotAllowed
}

// ResolveGeneratedDownload validates a relative download token and returns
// the absolute regular-file path. It rejects traversal, symlink escape and
// disallowed extensions.
func (s *Service) ResolveGeneratedDownload(rel string) (string, error) {
	rel = strings.ReplaceAll(rel, "\\", "/")
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" || strings.Contains(rel, "..") {
		return "", ErrDownloadNotAllowed
	}
	parts := strings.Split(rel, "/")
	if len(parts) < 2 {
		return "", ErrDownloadNotAllowed
	}
	var rootDir string
	for _, r := range s.downloadRoots() {
		if parts[0] == r.token {
			rootDir = r.dir
			break
		}
	}
	if rootDir == "" {
		return "", ErrDownloadNotAllowed
	}
	root := filepath.Clean(rootDir)
	abs := filepath.Clean(filepath.Join(root, filepath.FromSlash(strings.Join(parts[1:], "/"))))
	if !pathWithin(root, abs) {
		return "", ErrDownloadNotAllowed
	}
	if !allowedDownloadExt[strings.ToLower(filepath.Ext(abs))] {
		return "", ErrDownloadNotAllowed
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", ErrNotFound
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", ErrDownloadNotAllowed
	}
	if realRoot, err1 := filepath.EvalSymlinks(root); err1 == nil {
		if realFile, err2 := filepath.EvalSymlinks(abs); err2 == nil && !pathWithin(realRoot, realFile) {
			return "", ErrDownloadNotAllowed
		}
	}
	return abs, nil
}

// urlQueryEscape is a tiny net/url wrapper kept local to avoid import churn.
func urlQueryEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' || c == '/' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xF])
		}
	}
	return b.String()
}
