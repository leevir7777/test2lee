package sbx

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

func mcpRelative(rel string) bool {
	if rel == "." {
		return true
	}
	if len(rel) > 1024 || !fs.ValidPath(rel) || !filepath.IsLocal(filepath.FromSlash(rel)) || strings.ContainsAny(rel, "\\:~*?\"<>|") || strings.Count(rel, "/") > 24 {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if strings.HasPrefix(part, ".") || strings.TrimSpace(part) != part || strings.HasSuffix(part, ".") || strings.IndexFunc(part, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
			return false
		}
		n := strings.ToLower(part)
		for _, term := range []string{"credential", "password", "secret", "private_key", "private-key", "apikey", "api_key", "access_token", "access-token", "oauth", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "known_hosts", "authorized_keys", "host-clash", "host-singbox", "host-xray"} {
			if strings.Contains(n, term) {
				return false
			}
		}
		switch n {
		case "node_modules", "appdata", "windows", "programdata", "program files", "users", "system32", "ssh", "auth", "config.json", "auth.json", "token", "token.json", "tokens.json", "desktop.ini", "autorun.inf", "mcp.json", "claude_desktop_config.json", "dockerconfigjson", "passwd", "shadow":
			return false
		}
		switch path.Ext(n) {
		case ".pem", ".key", ".ppk", ".cer", ".crt", ".p12", ".pfx", ".der", ".keystore", ".sqlite", ".sqlite3", ".db", ".log", ".env", ".exe", ".dll", ".lnk", ".url", ".scf", ".msi", ".sys", ".com", ".scr", ".reg", ".vbs", ".wsf", ".pif":
			return false
		}
	}
	return true
}

func mcpOpenProject(m DirMount) (*mcpProject, error) {
	if !mcpRootVolume(m.HostPath) {
		return nil, errMCPProject
	}
	for dir := m.HostPath; filepath.Dir(dir) != dir; dir = filepath.Dir(dir) {
		if link, err := isReparsePoint(dir); err != nil || link {
			return nil, errMCPProject
		}
	}
	root, e := os.OpenRoot(m.HostPath)
	if e != nil {
		return nil, errMCPProject
	}
	p := &mcpProject{root, m.HostPath, m.ReadOnly}
	f, info, e := p.open(".")
	if e != nil {
		root.Close()
		return nil, e
	}
	f.Close()
	if !info.IsDir() {
		root.Close()
		return nil, errMCPProject
	}
	return p, nil
}

func (p *mcpProject) open(rel string) (*os.File, os.FileInfo, error) {
	if !mcpRelative(rel) {
		return nil, nil, errMCPProject
	}
	var info os.FileInfo
	var e error
	prefix := ""
	for _, part := range strings.Split(rel, "/") {
		prefix = filepath.Join(prefix, part)
		info, e = p.root.Lstat(prefix)
		if e != nil || (!info.Mode().IsRegular() && !info.IsDir()) || !mcpPlainEntry(info) {
			return nil, nil, errMCPProject
		}
	}
	f, e := p.root.Open(filepath.FromSlash(rel))
	if e != nil {
		return nil, nil, errMCPProject
	}
	actual, e := f.Stat()
	if e != nil || !os.SameFile(info, actual) || !mcpProjectHandle(f, filepath.Join(p.base, filepath.FromSlash(rel)), actual.IsDir()) {
		f.Close()
		return nil, nil, errMCPProject
	}
	return f, actual, nil
}

func mcpTextOK(b []byte) bool {
	if len(b) > mcpTextLimit || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	s := string(b)
	return !strings.Contains(strings.ToUpper(s), "PRIVATE KEY-----") && redactCredentials(s) == s
}

func (p *mcpProject) read(rel string) ([]byte, os.FileInfo, error) {
	f, info, e := p.open(rel)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	if !info.Mode().IsRegular() {
		return nil, nil, errMCPProject
	}
	if info.Size() > mcpTextLimit {
		return nil, nil, errMCPLimit
	}
	b, e := io.ReadAll(io.LimitReader(f, mcpTextLimit+1))
	if e != nil || int64(len(b)) != info.Size() || !mcpTextOK(b) {
		return nil, nil, errMCPProject
	}
	return b, info, nil
}

func (p *mcpProject) search(ctx context.Context, name string, a mcpProjectArgs) (string, error) {
	recursive := name == "host_glob" || name == "host_grep"
	if recursive && (a.Pattern == "" || len(a.Pattern) > 160) {
		return "", errMCPParams
	}
	if name == "host_glob" {
		if _, err := path.Match(a.Pattern, ""); err != nil || strings.ContainsAny(a.Pattern, "/\\") {
			return "", errMCPParams
		}
	}
	type hit struct {
		Path      string `json:"path"`
		Directory bool   `json:"directory,omitempty"`
		Line      int    `json:"line,omitempty"`
		Text      string `json:"text,omitempty"`
	}
	out := []hit{}
	visited, scanned := 0, 0
	cut := false
	var visit func(string, int) error
	visit = func(rel string, depth int) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f, info, e := p.open(rel)
		if e != nil {
			return e
		}
		defer f.Close()
		if !info.IsDir() {
			if name == "host_glob" {
				if match, _ := path.Match(a.Pattern, path.Base(rel)); match {
					out = append(out, hit{Path: rel})
				}
				return nil
			}
			if name != "host_grep" {
				return errMCPProject
			}
			if info.Size() > mcpTextLimit {
				return nil
			}
			scanned += int(info.Size())
			if scanned > 2<<20 {
				cut = true
				return nil
			}
			b, _, e := p.read(rel)
			if e != nil {
				return nil
			}
			for i, line := range strings.Split(string(b), "\n") {
				if strings.Contains(line, a.Pattern) {
					out = append(out, hit{Path: rel, Line: i + 1, Text: truncateRunes(line, 192)})
					if len(out) >= 64 {
						cut = true
						break
					}
				}
			}
			return nil
		}
		rows, e := f.ReadDir(513 - visited)
		if e != nil && e != io.EOF {
			return errMCPProject
		}
		for _, entry := range rows {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			visited++
			if cut || len(out) >= 64 || visited > 512 {
				cut = true
				break
			}
			child := path.Join(rel, entry.Name())
			if !mcpRelative(child) {
				continue
			}
			if recursive {
				if depth >= 6 && entry.IsDir() {
					cut = true
					continue
				}
				if e := visit(child, depth+1); e != nil && ctx.Err() != nil {
					return ctx.Err()
				}
			} else {
				file, sub, e := p.open(child)
				if e != nil {
					continue
				}
				file.Close()
				out = append(out, hit{Path: child, Directory: sub.IsDir()})
			}
		}
		return nil
	}
	if e := visit(a.Path, 0); e != nil {
		return "", e
	}
	return mcpProjectJSON(map[string]any{"root": a.Root, "path": a.Path, "read_only": p.readOnly, "entries": out, "truncated": cut})
}
