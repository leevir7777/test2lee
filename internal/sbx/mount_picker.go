package sbx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"
)

// The desktop supplies a native directory panel. Returning a selection never
// grants access by itself. The service normalizes and confirms it on save.
type MountPicker func() (string, error)
type mountConfirmation func(*Sandbox, []DirMount, []DirMount, []DirMount) error

func (s *Server) SetMountPicker(p MountPicker) {
	if p == nil {
		s.mountPicker.Store(nil)
		return
	}
	s.mountPicker.Store(&p)
}

func (s *Server) pickMountDirectory(w http.ResponseWriter, r *http.Request, id string) {
	picker := s.mountPicker.Load()
	svc, ok := s.backend.(*Service)
	if !usesLima || !ok || s.desktop == nil || picker == nil {
		writeError(w, http.StatusNotImplemented, "请使用 Mac 桌面工作台选择目录")
		return
	}
	sb, err := svc.lookupSandbox(id)
	if err != nil {
		adminErr(w, err)
		return
	}
	if err := svc.runtime.checkLimaMountEdit(r.Context(), sb); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if r.Context().Err() != nil || s.workbenchExiting.Load() || !s.dialogBusy.CompareAndSwap(false, true) {
		s.dialogFailure(w, s.dialogEnglish())
		return
	}
	defer s.dialogBusy.Store(false)
	selected, err := (*picker)()
	if err != nil || s.mountPicker.Load() != picker || r.Context().Err() != nil || s.workbenchExiting.Load() {
		s.dialogFailure(w, s.dialogEnglish())
		return
	}
	if selected == "" {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
		return
	}
	current, err := svc.lookupSandbox(id)
	if err != nil || current.ID != sb.ID || current.CreatedAt != sb.CreatedAt || svc.runtime.checkLimaMountEdit(r.Context(), current) != nil {
		writeError(w, http.StatusConflict, "沙箱状态已变化，请重新选择")
		return
	}
	if _, err = limaSharePath(selected); err != nil {
		adminErr(w, err)
		return
	}
	real, identity, err := checkedMountDirectory(selected)
	if err != nil || real != selected || identity == "" {
		writeError(w, http.StatusBadRequest, "请选择未经过链接的项目目录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host_path": selected, "source_id": identity})
}

func safeMountLabel(path string) bool {
	return path != "" && strings.IndexFunc(path, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) < 0
}

// Reconfirm additions, moved targets, replaced source directories and write
// upgrades using the actual resolved directory. Never accept a web-supplied
// grant, identity or read-only label as proof of user consent.
func (s *Server) confirmMacMounts(ctx context.Context) mountConfirmation {
	return func(sb *Sandbox, raw, old, clean []DirMount) error {
		if sb == nil || len(raw) != len(clean) || ctx.Err() != nil || s.workbenchExiting.Load() {
			return ErrInvalid
		}
		for i, m := range clean {
			if !safeMountLabel(m.RealSource) || !safeMountLabel(m.GuestPath) || m.RealSource != m.HostPath || m.SourceID == "" || raw[i].SourceID != m.SourceID {
				return errors.New("宿主目录已变更，请重新选择")
			}
			approved := false
			for _, prev := range old {
				if prev.RealSource == m.RealSource && prev.HostPath == m.HostPath && prev.GuestPath == m.GuestPath && prev.SourceID == m.SourceID && prev.GrantID != "" && (m.ReadOnly || !prev.ReadOnly) {
					if svc, ok := s.backend.(*Service); ok && svc.Store != nil {
						_, err := svc.verifiedMountSource(sb.ID, prev)
						approved = err == nil
					}
					break
				}
			}
			if approved {
				continue
			}
			en := s.dialogEnglish()
			msg := "只读"
			if !m.ReadOnly {
				msg = "读写，沙箱可修改或删除此目录中的文件"
			}
			d := Dialog{Kind: "confirm", Title: "允许共享项目目录？", Action: "允许共享"}
			if en {
				d.Title, d.Action, d.English = "Share project folder?", "Share", true
				msg = "Read only"
				if !m.ReadOnly {
					msg = "Read and write. The sandbox can change or delete files here."
				}
			}
			d.Text = fmt.Sprintf("%s · %s\n%s\n→ %s", dialogLabel(sb.Name), msg, m.RealSource, m.GuestPath)
			answer, err := s.askDialog(ctx, d)
			if err != nil || !answer.Accepted || ctx.Err() != nil || s.workbenchExiting.Load() {
				return errors.New("已取消目录授权")
			}
		}
		// The user may have spent time in multiple dialogs. Check every directory
		// again before creating even the first grant.
		for _, m := range clean {
			path, id, err := checkedMountDirectory(m.HostPath)
			if err != nil || path != m.RealSource || id != m.SourceID {
				return errors.New("宿主目录已变更，请重新选择")
			}
		}
		return ctx.Err()
	}
}
