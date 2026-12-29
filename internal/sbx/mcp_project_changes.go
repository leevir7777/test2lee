package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func mcpNotebookSource(b []byte, index int, content string) ([]byte, error) {
	var book map[string]json.RawMessage
	var cells []map[string]json.RawMessage
	if index < 0 || json.Unmarshal(b, &book) != nil || json.Unmarshal(book["cells"], &cells) != nil || index >= len(cells) || cells[index] == nil || cells[index]["source"] == nil {
		return nil, errMCPParams
	}
	cells[index]["source"], _ = json.Marshal(content)
	book["cells"], _ = json.Marshal(cells)
	out, err := json.MarshalIndent(book, "", " ")
	if err != nil || len(out) > mcpTextLimit {
		return nil, errMCPLimit
	}
	return out, nil
}

func mcpApplyEdits(b []byte, edits []mcpTextEdit) ([]byte, error) {
	for _, edit := range edits {
		i := bytes.Index(b, []byte(edit.Old))
		if edit.Old == "" || i < 0 || bytes.Contains(b[i+1:], []byte(edit.Old)) {
			return nil, errMCPConflict
		}
		if len(b)-len(edit.Old)+len(edit.New) > mcpTextLimit {
			return nil, errMCPLimit
		}
		b = bytes.Replace(b, []byte(edit.Old), []byte(edit.New), 1)
	}
	return b, nil
}

// Operations are relative to an already opened project and never create
// intermediate directories. Check every existing parent, then work from
// its own directory handle so a renamed ancestor cannot redirect the write.
func (p *mcpProject) parent(rel string) (*os.Root, string, error) {
	if p.readOnly || rel == "." || !mcpRelative(rel) {
		return nil, "", errMCPProject
	}
	dir := path.Dir(rel)
	f, info, e := p.open(dir)
	if e != nil {
		return nil, "", e
	}
	defer f.Close()
	if !info.IsDir() {
		return nil, "", errMCPProject
	}
	r, e := p.root.OpenRoot(filepath.FromSlash(dir))
	if e != nil {
		return nil, "", errMCPProject
	}
	opened, e := r.Stat(".")
	if e != nil || !os.SameFile(info, opened) {
		r.Close()
		return nil, "", errMCPProject
	}
	return r, path.Base(rel), nil
}

func (p *mcpProject) unchanged(rel string, prior os.FileInfo, content []byte) bool {
	b, info, e := p.read(rel)
	return e == nil && os.SameFile(prior, info) && bytes.Equal(b, content)
}

func mcpRemoveCreated(r *os.Root, name string, created os.FileInfo) {
	if current, e := r.Lstat(name); e == nil && created != nil && os.SameFile(current, created) {
		_ = r.Remove(name)
	}
}

func (p *mcpProject) save(ctx context.Context, rel string, data []byte, prior os.FileInfo, old []byte) error {
	if !mcpTextOK(data) {
		return errMCPProject
	}
	r, base, e := p.parent(rel)
	if e != nil {
		return e
	}
	defer r.Close()
	target := base
	if prior != nil {
		target = ".lee-edit-" + randomHex(12) + ".tmp"
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f, e := r.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errMCPConflict
	}
	created, e := f.Stat()
	if e != nil || !mcpProjectHandle(f, filepath.Join(p.base, filepath.FromSlash(path.Dir(rel)), target), false) {
		f.Close()
		mcpRemoveCreated(r, target, created)
		return errMCPProject
	}
	defer func() {
		if target != "" {
			mcpRemoveCreated(r, target, created)
		}
	}()
	n, e := f.Write(data)
	if e == nil && n != len(data) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e != nil || closeErr != nil {
		return errMCPProject
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if prior != nil {
		if !p.unchanged(rel, prior, old) {
			return errMCPConflict
		}
		check, e := r.Lstat(target)
		if e != nil || !os.SameFile(created, check) || ctx.Err() != nil || r.Rename(target, base) != nil {
			return errMCPConflict
		}
	}
	target = ""
	return nil
}

func (p *mcpProject) change(ctx context.Context, name string, a mcpProjectArgs) error {
	if !mcpProjectMutation(name) || p.readOnly {
		return errMCPProject
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch name {
	case "host_write_file":
		return p.save(ctx, a.Path, []byte(a.Content), nil, nil)
	case "host_mkdir":
		r, base, e := p.parent(a.Path)
		if e != nil {
			return e
		}
		defer r.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if r.Mkdir(base, 0700) != nil {
			return errMCPConflict
		}
		return nil
	}
	original, info, e := p.read(a.Path)
	if e != nil {
		return e
	}
	var changed []byte
	switch name {
	case "host_move", "host_copy", "host_delete":
		if name != "host_delete" {
			if e = p.save(ctx, a.Destination, original, nil, nil); e != nil {
				return e
			}
			if name == "host_copy" {
				return nil
			}
		}
		r, base, e := p.parent(a.Path)
		if e != nil {
			return e
		}
		defer r.Close()
		if !p.unchanged(a.Path, info, original) || ctx.Err() != nil || r.Remove(base) != nil {
			return errMCPConflict
		}
		return nil
	case "host_edit_file":
		changed, e = mcpApplyEdits(original, []mcpTextEdit{a.mcpTextEdit})
	case "host_apply_patch":
		changed, e = mcpApplyEdits(original, a.Edits)
	case "host_notebook_edit":
		if !strings.HasSuffix(a.Path, ".ipynb") {
			return errMCPParams
		}
		changed, e = mcpNotebookSource(original, a.Cell, a.Content)
	default:
		return errMCPParams
	}
	if e != nil {
		return e
	}
	return p.save(ctx, a.Path, changed, info, original)
}
