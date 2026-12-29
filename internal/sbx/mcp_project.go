package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// The desktop authenticates the sandbox, refreshes the grant list and
// confirms each mutation before entry. There is no command or URL tool.
type mcpProjectSpec struct {
	name, description, fields string
	write                     bool
}

var mcpProjectSpecs = []mcpProjectSpec{
	{"host_get_context", "List approved guest project roots and read-only status.", "", false},
	{"host_project_context", "List this project root and its visible entries.", "root", false},
	{"host_translate_path", "Translate an existing project path to host and guest paths.", "root path", false},
	{"host_stat", "Get project file or directory metadata.", "root path", false},
	{"host_list_directory", "List visible entries. Use . for the project root.", "root path", false},
	{"host_glob", "Find file basenames with a shell-free glob such as *.go. Bounded recursive search.", "root path pattern", false},
	{"host_grep", "Search project text for a literal substring. Bounded recursive search.", "root path pattern", false},
	{"host_read_file", "Read a UTF-8 project file up to 64 KiB.", "root path", false},
	{"host_read_files", "Read up to 8 UTF-8 files, 64 KiB total.", "root paths", false},
	{"host_write_file", "Create a new UTF-8 file. Never overwrite an existing file.", "root path content", true},
	{"host_edit_file", "Replace one unique exact text match.", "root path old_text new_text", true},
	{"host_mkdir", "Create one child directory. Parent must exist.", "root path", true},
	{"host_copy", "Copy a small text file to a new path in the same project.", "root path destination", true},
	{"host_move", "Move a small text file to a new path in the same project.", "root path destination", true},
	{"host_delete", "Delete one small text file. Directories are never removed.", "root path", true},
	{"host_apply_patch", "Apply 1-16 ordered, unique exact text replacements atomically to one file.", "root path edits", true},
	{"host_notebook_edit", "Replace one notebook cell's source by zero-based cell index. Does not execute it.", "root path cell content", true},
}

func mcpProjectMutation(name string) bool {
	for _, spec := range mcpProjectSpecs {
		if spec.name == name {
			return spec.write
		}
	}
	return false
}

func mcpInput(fields string) map[string]any {
	props := map[string]any{}
	required := []string{}
	for _, key := range strings.Fields(fields) {
		required = append(required, key)
		p := map[string]any{"type": "string"}
		switch key {
		case "root":
			p["description"] = "Exact guest root from host_get_context."
		case "path", "destination":
			p["description"] = "Relative path with / separators. No links or hidden files."
		case "paths":
			p = map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 8}
		case "cell":
			p = map[string]any{"type": "integer", "minimum": 0}
		case "edits":
			p = map[string]any{"type": "array", "items": mcpInput("old_text new_text"), "minItems": 1, "maxItems": 16}
		}
		props[key] = p
	}
	return map[string]any{"type": "object", "required": required, "properties": props, "additionalProperties": false}
}

func mcpProjectTools() []map[string]any {
	out := make([]map[string]any, 0, len(mcpProjectSpecs))
	for _, spec := range mcpProjectSpecs {
		out = append(out, map[string]any{"name": spec.name, "description": spec.description, "inputSchema": mcpInput(spec.fields)})
	}
	return out
}

const mcpTextLimit = 64 << 10

var (
	errMCPProject  = errors.New("项目未授权、路径受保护或文件不可用")
	errMCPParams   = errors.New("项目工具参数不符合要求")
	errMCPLimit    = errors.New("项目内容超出限制，请缩小范围")
	errMCPConflict = errors.New("目标已存在、文件已更改或文本匹配不唯一")
)

type mcpTextEdit struct {
	Old string `json:"old_text"`
	New string `json:"new_text"`
}
type mcpProjectArgs struct {
	Root, Path, Destination, Pattern, Content string
	Paths                                     []string
	Cell                                      int
	Edits                                     []mcpTextEdit
	mcpTextEdit
}

// Reject alternate spellings, duplicate or absent fields and JSON null.
// The operation that runs must match the fields in the approval prompt.
func mcpExactObject(raw []byte, fields string) bool {
	keys := make(map[string]bool)
	for _, key := range strings.Fields(fields) {
		keys[key] = true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, e := d.Token(); e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		token, e := d.Token()
		key, ok := token.(string)
		if e != nil || !ok || !keys[key] {
			return false
		}
		delete(keys, key)
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return false
		}
		if key == "edits" {
			var edits []json.RawMessage
			if json.Unmarshal(value, &edits) != nil || len(edits) < 1 || len(edits) > 16 {
				return false
			}
			for _, edit := range edits {
				if !mcpExactObject(edit, "old_text new_text") {
					return false
				}
			}
		}
	}
	tok, e := d.Token()
	return e == nil && tok == json.Delim('}') && len(keys) == 0 && d.Decode(new(any)) == io.EOF
}

func mcpProjectJSON(v any) (string, error) {
	b, e := json.Marshal(v)
	if e != nil || len(b) > mcpTextLimit {
		return "", errMCPLimit
	}
	return string(b), nil
}

func mcpProjectCall(ctx context.Context, mounts []DirMount, name string, args json.RawMessage) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if len(args) > 128<<10 || !utf8.Valid(args) {
		return "", errMCPParams
	}
	var a mcpProjectArgs
	var selected *mcpProjectSpec
	for i := range mcpProjectSpecs {
		if mcpProjectSpecs[i].name == name {
			selected = &mcpProjectSpecs[i]
			break
		}
	}
	if selected == nil || !mcpExactObject(args, selected.fields) || json.Unmarshal(args, &a) != nil {
		return "", errMCPParams
	}
	if name == "host_get_context" {
		list := []map[string]any{}
		for _, m := range mounts {
			if !mcpMountValid(m) {
				continue
			}
			list = append(list, map[string]any{"root": m.GuestPath, "read_only": m.ReadOnly})
		}
		return mcpProjectJSON(list)
	}
	var grant *DirMount
	for i := range mounts {
		if mounts[i].GuestPath == a.Root {
			if grant != nil {
				return "", errMCPProject
			}
			grant = &mounts[i]
		}
	}
	if grant == nil || !mcpMountValid(*grant) || selected.write && grant.ReadOnly {
		return "", errMCPProject
	}
	p, e := mcpOpenProject(*grant)
	if e != nil {
		return "", errMCPProject
	}
	defer p.root.Close()
	if name == "host_project_context" {
		a.Path = "."
	}
	if name == "host_read_files" {
		if len(a.Paths) < 1 || len(a.Paths) > 8 {
			return "", errMCPParams
		}
		contents := map[string]string{}
		total := 0
		for _, rel := range a.Paths {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			b, _, e := p.read(rel)
			if e != nil {
				return "", e
			}
			total += len(b)
			if total > mcpTextLimit {
				return "", errMCPLimit
			}
			contents[rel] = string(b)
		}
		return mcpProjectJSON(contents)
	}
	if selected.write {
		if !mcpWritable(mounts, p.base, a.Path) || (name == "host_copy" || name == "host_move") && !mcpWritable(mounts, p.base, a.Destination) {
			return "", errMCPProject
		}
		if e = p.change(ctx, name, a); e != nil {
			return "", e
		}
		return "ok", nil
	}
	switch name {
	case "host_read_file":
		b, _, e := p.read(a.Path)
		return string(b), e
	case "host_project_context", "host_list_directory", "host_glob", "host_grep":
		return p.search(ctx, name, a)
	case "host_stat", "host_translate_path":
		f, info, e := p.open(a.Path)
		if e != nil {
			return "", e
		}
		defer f.Close()
		if name == "host_translate_path" {
			return mcpProjectJSON(map[string]string{"guest_path": path.Join(a.Root, a.Path), "host_path": filepath.Join(p.base, filepath.FromSlash(a.Path))})
		}
		return mcpProjectJSON(map[string]any{"path": a.Path, "directory": info.IsDir(), "bytes": info.Size(), "read_only": grant.ReadOnly})
	}
	return "", errMCPParams
}

type mcpProject struct {
	root     *os.Root
	base     string
	readOnly bool
}

func mcpMountValid(m DirMount) bool {
	// A broad filesystem grant does not turn a credential store into a
	// project. Also deny a selected directory immediately *inside* one.
	for dir := m.HostPath; filepath.Dir(dir) != dir; dir = filepath.Dir(dir) {
		switch strings.ToLower(filepath.Base(dir)) {
		case ".ssh", ".gnupg", ".git", ".kube", ".aws", ".azure", ".docker", ".claude", ".codex", ".config", "system32", "windowsapps":
			return false
		}
	}
	switch strings.ToLower(filepath.Base(m.HostPath)) {
	case "users", "windows", "program files", "program files (x86)", "appdata", "programdata", "roaming", "login data", "local storage", "user data":
		return false
	}
	if home, err := os.UserHomeDir(); err == nil && strings.EqualFold(m.HostPath, home) {
		return false
	}
	return strings.HasPrefix(m.GuestPath, "/workspace/") && path.Clean(m.GuestPath) == m.GuestPath &&
		mcpRelative(strings.TrimPrefix(m.GuestPath, "/workspace/")) &&
		filepath.IsAbs(m.HostPath) && filepath.Clean(m.HostPath) == m.HostPath && filepath.Dir(m.HostPath) != m.HostPath &&
		(m.RealSource == "" || strings.EqualFold(m.HostPath, m.RealSource))
}

func mcpWritable(mounts []DirMount, base, rel string) bool {
	if rel == "." || !mcpRelative(rel) {
		return false
	}
	full := filepath.Join(base, filepath.FromSlash(rel))
	for _, m := range mounts {
		if !m.ReadOnly {
			continue
		}
		if sub, e := filepath.Rel(m.HostPath, full); e == nil && filepath.IsLocal(sub) {
			return false
		}
	}
	return true
}
