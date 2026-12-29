package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// These are boot-time allocations, independent of minimum free-space and
// available-memory checks and of the live usage measurements.
type limaResources struct {
	CPUs      int `json:"cpus"`
	MemoryGiB int `json:"memory_gib"`
}

type vmResourcesView struct {
	limaResources
	MaxCPUs         int  `json:"max_cpus"`
	MaxMemoryGiB    int  `json:"max_memory_gib"`
	ActiveCPUs      int  `json:"active_cpus"`
	ActiveMemoryGiB int  `json:"active_memory_gib"`
	Pending         bool `json:"pending"`
	Editable        bool `json:"editable"`
}

var errLimaLimits = errors.New("当前 Mac 无法确认虚拟机可用资源")

func (v limaResources) validate(maximum limaResources) error {
	if maximum.CPUs < 1 || maximum.MemoryGiB < 1 {
		return errLimaLimits
	}
	if v.CPUs < 1 || v.CPUs > maximum.CPUs {
		return fmt.Errorf("%w: CPU 核心数须为 1 到 %d 之间的整数", ErrInvalid, maximum.CPUs)
	}
	if v.MemoryGiB < 1 || v.MemoryGiB > maximum.MemoryGiB {
		return fmt.Errorf("%w: 内存须为 1 到 %d GiB 之间的整数", ErrInvalid, maximum.MemoryGiB)
	}
	return nil
}

// Reject ambiguous duplicate keys, fractions, null, trailing input and
// fields outside this endpoint. Only the store may supply the schema.
func readLimaResources(r io.Reader, stored bool) (limaResources, bool, error) {
	bad := fmt.Errorf("%w: 虚拟机资源设置无效", ErrInvalid)
	d := json.NewDecoder(r)
	if tok, e := d.Token(); e != nil || tok != json.Delim('{') {
		return limaResources{}, false, bad
	}
	var v limaResources
	schema := 0
	keys := map[string]*int{"cpus": &v.CPUs, "memory_gib": &v.MemoryGiB}
	if stored {
		keys["schema"] = &schema
	}
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		var n *int
		if err != nil || !ok || keys[key] == nil || d.Decode(&n) != nil || n == nil || *n < 1 {
			return limaResources{}, false, bad
		}
		*keys[key] = *n
		delete(keys, key)
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || keys["cpus"] != nil || keys["memory_gib"] != nil || schema > 1 {
		return limaResources{}, false, bad
	}
	if _, err := d.Token(); err != io.EOF {
		return limaResources{}, false, bad
	}
	return v, schema == 1, nil
}

// The unversioned 4/8 row shipped before the UI controlled the VM.
// Never turn that placeholder into an implicit upgrade from the actual
// 2/4 template. An existing VM without an explicit choice keeps its YAML.
func configuredLimaResources(raw string, limit limaResources) (limaResources, bool, error) {
	v := limaResources{CPUs: 2, MemoryGiB: 4}
	if raw = strings.TrimSpace(raw); raw != "" && raw != "{}" {
		selection, explicit, err := readLimaResources(strings.NewReader(raw), true)
		if err != nil {
			return limaResources{}, false, err
		}
		if explicit {
			return selection, true, nil
		}
	}
	if limit.CPUs > 0 && limit.MemoryGiB > 0 {
		v.CPUs = min(v.CPUs, limit.CPUs)
		v.MemoryGiB = min(v.MemoryGiB, limit.MemoryGiB)
	}
	return v, false, nil
}

func desiredLimaResources(sb *Sandbox) (limaResources, bool, error) {
	if sb == nil || sb.webOnly() {
		return limaResources{}, false, errFullSandboxRequired
	}
	limit := nativeLimaLimits()
	v, explicit, err := configuredLimaResources(sb.LimaResourcesJSON, limit)
	if err == nil && explicit {
		err = v.validate(limit)
	}
	return v, explicit, err
}

func (s *Service) readVMResources(ctx context.Context, sb *Sandbox) (vmResourcesView, error) {
	var result vmResourcesView
	if !usesLima || sb == nil || sb.webOnly() || s.runtime == nil || s.runtime.limaService != s {
		return result, errFullSandboxRequired
	}
	limit := nativeLimaLimits()
	if limit.CPUs < 1 || limit.MemoryGiB < 1 {
		return result, errLimaLimits
	}
	want, explicit, err := configuredLimaResources(sb.LimaResourcesJSON, limit)
	if err != nil {
		return result, err
	}
	result.MaxCPUs, result.MaxMemoryGiB = limit.CPUs, limit.MemoryGiB
	fresh, err := s.firstLimaPending(sb)
	if err != nil {
		return result, err
	}
	editable := sb.Status == StatusStopped && !s.limaStartPending(sb)
	if !fresh {
		active, e := s.runtime.installedLimaResources(sb)
		if e != nil {
			return result, e
		}
		if !explicit {
			want = active
		}
		result.ActiveCPUs, result.ActiveMemoryGiB = active.CPUs, active.MemoryGiB
		if editable {
			live, err := limaTarget(ctx, sb)
			if err != nil {
				return result, err
			}
			running, found := live[sb.DistroName()]
			editable = found && !running
		}
	}
	result.Editable = editable
	result.withTarget(want)
	return result, ctx.Err()
}

func (v *vmResourcesView) withTarget(want limaResources) {
	v.limaResources = want
	v.Pending = want.CPUs != v.ActiveCPUs || want.MemoryGiB != v.ActiveMemoryGiB
}

// This is the only allocation writer. A concurrent old row cannot restore
// stale values through SaveSandbox, nor can a stopped-row snapshot overwrite
// a newer choice, a running instance or a retained browser-only VM.
func (st *Store) saveVMTarget(ctx context.Context, sb *Sandbox, want, limit limaResources) error {
	if sb == nil || sb.webOnly() || sb.Status != StatusStopped {
		return ErrInvalid
	}
	if err := want.validate(limit); err != nil {
		return err
	}
	if err := st.beginStateWrite(); err != nil {
		return err
	}
	defer st.endStateWrite()
	value := jsonText(struct {
		Schema int `json:"schema"`
		limaResources
	}{1, want})
	res, err := st.db.ExecContext(ctx, `UPDATE sandboxes SET lima_resources_json=?,updated_at=?
WHERE id=? AND created_at=? AND mode=? AND status=? AND lima_resources_json=?`,
		value, now(), sb.ID, sb.CreatedAt, sb.Mode, StatusStopped, sb.LimaResourcesJSON)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("%w: 沙箱状态或资源设置已变化，请刷新后重试", ErrInvalid)
	}
	return nil
}

func (s *Service) saveLimaResources(ctx context.Context, id string, want limaResources) (vmResourcesView, error) {
	var empty vmResourcesView
	if !usesLima || s.launchDisabled || !loginIdentifier.MatchString(id) {
		return empty, ErrInvalid
	}
	unlock, err := s.acquireSandboxOpLock(id, "vm-resources", "")
	if err != nil {
		return empty, err
	}
	defer unlock()
	sb, err := s.Store.GetSandbox(id)
	if err != nil {
		return empty, err
	}
	view, err := s.readVMResources(ctx, sb)
	if err != nil {
		return empty, err
	}
	if !view.Editable {
		return empty, fmt.Errorf("%w: 请先停止虚拟机，再修改资源设置", ErrInvalid)
	}
	if err := s.Store.saveVMTarget(ctx, sb, want, limaResources{view.MaxCPUs, view.MaxMemoryGiB}); err != nil {
		return empty, err
	}
	view.withTarget(want)
	return view, nil
}

func (s *Server) vmResources(w http.ResponseWriter, r *http.Request) {
	svc, ok := s.backend.(*Service)
	if !ok || !usesLima {
		http.NotFound(w, r)
		return
	}
	id := r.PathValue("id")
	var res vmResourcesView
	var err error
	if r.Method == http.MethodPut {
		if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(ct), "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, "请求必须以 application/json 发送")
			return
		}
		var v limaResources
		v, _, err = readLimaResources(http.MaxBytesReader(w, r.Body, 512), false)
		if err == nil {
			res, err = svc.saveLimaResources(r.Context(), id, v)
		}
	} else {
		var sb *Sandbox
		sb, err = svc.Store.GetSandbox(id)
		if err == nil {
			res, err = svc.readVMResources(r.Context(), sb)
		}
	}
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resources": res})
}
