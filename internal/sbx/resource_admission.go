package sbx

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Minimum capacity at startup, never an allocation, reservation or cgroup
// limit. WSL shares CPU and memory. Both disk checks are independent.
type ResourceAdmission struct {
	Revision       int64 `json:"revision"`
	MinCPUs        int64 `json:"min_cpus"`
	MinMemoryMB    int64 `json:"min_memory_mb"`
	MinWorkspaceMB int64 `json:"min_workspace_mb"`
	MinHostDiskMB  int64 `json:"min_host_disk_mb"`
}

const resourceAdmissionPrefix = "wsl:resource-admission:"

var errResourceRevision = errors.New("启动条件已被其他操作修改，请刷新资源后重试")

func (a ResourceAdmission) needsGuest() bool {
	return a.MinCPUs != 0 || a.MinMemoryMB != 0 || a.MinWorkspaceMB != 0
}

func (a ResourceAdmission) enabled() bool { return a.needsGuest() || a.MinHostDiskMB != 0 }

func (a ResourceAdmission) validate() error {
	if a.Revision < 0 || a.Revision > 1<<53-1 {
		return fmt.Errorf("%w: 启动条件版本无效，请刷新后重试", ErrInvalid)
	}
	if a.MinCPUs < 0 || a.MinCPUs > 1024 {
		return fmt.Errorf("%w: 最低逻辑处理器数须为 0 至 1024 的整数", ErrInvalid)
	}
	for _, n := range []int64{a.MinMemoryMB, a.MinWorkspaceMB, a.MinHostDiskMB} {
		if n < 0 || n > 1<<31-1 {
			return fmt.Errorf("%w: 可用容量须为 0 至 2147483647 的整数，单位 MiB", ErrInvalid)
		}
	}
	return nil
}

// A missing, null or duplicated minimum must never silently turn off a
// previously enabled check. Apply exactly the same contract on disk and HTTP.
func readResourceAdmission(r io.Reader) (ResourceAdmission, error) {
	var a ResourceAdmission
	bad := fmt.Errorf("%w: 请提交版本和全部四项启动条件，每个字段须为整数且仅出现一次", ErrInvalid)
	fields := map[string]*int64{
		"revision": &a.Revision, "min_cpus": &a.MinCPUs, "min_memory_mb": &a.MinMemoryMB,
		"min_workspace_mb": &a.MinWorkspaceMB, "min_host_disk_mb": &a.MinHostDiskMB,
	}
	d := json.NewDecoder(r)
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return ResourceAdmission{}, bad
	}
	for d.More() {
		token, err := d.Token()
		name, _ := token.(string)
		var n *int64
		if err != nil || fields[name] == nil || d.Decode(&n) != nil || n == nil {
			return ResourceAdmission{}, bad
		}
		*fields[name] = *n
		delete(fields, name)
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || len(fields) != 0 {
		return ResourceAdmission{}, bad
	}
	if _, err := d.Token(); err != io.EOF {
		return ResourceAdmission{}, bad
	}
	return a, a.validate()
}

func (st *Store) resourceAdmission(id string) (ResourceAdmission, string, error) {
	return scanResourceAdmission(st.db.QueryRow("SELECT value FROM settings WHERE key=?", resourceAdmissionPrefix+id))
}

func scanResourceAdmission(row *sql.Row) (ResourceAdmission, string, error) {
	var raw string
	err := row.Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ResourceAdmission{}, "", nil
	}
	if err != nil {
		return ResourceAdmission{}, "", errors.New("无法读取启动条件，请检查本机数据存储后重试")
	}
	a, err := readResourceAdmission(strings.NewReader(raw))
	if err != nil || a.Revision == 0 {
		return ResourceAdmission{}, "", errors.New("沙箱启动条件记录损坏，请先修复本机数据，未跳过资源校验")
	}
	return a, raw, nil
}

// Read under the clone's write transaction. A deleted source must not be
// mistaken for a legacy sandbox without a policy. Revisions belong to each
// sandbox, including when all four thresholds were explicitly disabled.
func cloneResourceAdmission(ctx context.Context, tx *sql.Tx, sourceID, targetID string) error {
	var exists int
	err := tx.QueryRowContext(ctx, "SELECT 1 FROM sandboxes WHERE id=?", sourceID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	a, raw, err := scanResourceAdmission(tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", resourceAdmissionPrefix+sourceID))
	if err != nil || raw == "" {
		return err
	}
	a.Revision = 1
	_, err = tx.ExecContext(ctx, "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)", resourceAdmissionPrefix+targetID, jsonText(a), now())
	return err
}

// This deliberately does not probe or wake a guest. Saving new requirements
// must not interrupt active tasks, even when the current machine falls short.
func (s *Service) SaveResourceAdmission(ctx context.Context, id string, a ResourceAdmission) (ResourceAdmission, error) {
	if err := a.validate(); err != nil {
		return ResourceAdmission{}, err
	}
	if !loginIdentifier.MatchString(id) {
		return ResourceAdmission{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return ResourceAdmission{}, err
	}
	// Reject unknown IDs before creating even the operation guard file.
	var exists int
	if err := s.Store.db.QueryRowContext(ctx, "SELECT 1 FROM sandboxes WHERE id=?", id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ResourceAdmission{}, ErrNotFound
		}
		return ResourceAdmission{}, err
	}
	unlock, err := s.acquireSandboxOpLock(id, "save-resource-admission", "")
	if err != nil {
		return ResourceAdmission{}, err
	}
	defer unlock()
	st := s.Store
	if usesLima {
		// A mode switch can finish between the existence check and the lock.
		// A browser-only sandbox never enforces guest admission requirements.
		current, err := st.GetSandbox(id)
		if err != nil {
			return ResourceAdmission{}, err
		}
		if current.webOnly() {
			return ResourceAdmission{}, errFullSandboxRequired
		}
	}
	if err := st.beginStateWrite(); err != nil {
		return ResourceAdmission{}, err
	}
	defer st.endStateWrite()
	old, raw, err := st.resourceAdmission(id)
	if err != nil {
		return ResourceAdmission{}, err
	}
	if a.Revision != old.Revision || a.Revision == 1<<53-1 {
		return ResourceAdmission{}, errResourceRevision
	}
	a.Revision++
	// Keep a revision for a disabled policy too. Clearing the row would
	// allow an old first-time edit to overwrite a later disable operation.
	key := resourceAdmissionPrefix + id
	var result sql.Result
	if raw == "" {
		result, err = st.db.ExecContext(ctx, `INSERT INTO settings(key,value,updated_at)
			SELECT ?,?,? FROM sandboxes WHERE id=? ON CONFLICT(key) DO NOTHING`, key, jsonText(a), now(), id)
	} else {
		result, err = st.db.ExecContext(ctx, `UPDATE settings SET value=?,updated_at=?
			WHERE key=? AND value=? AND EXISTS (SELECT 1 FROM sandboxes WHERE id=?)`, jsonText(a), now(), key, raw, id)
	}
	if isSQLiteBusyError(err) {
		return ResourceAdmission{}, errResourceRevision
	}
	if err != nil {
		return ResourceAdmission{}, fmt.Errorf("无法保存资源启动条件：%w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ResourceAdmission{}, errResourceRevision
	}
	return a, nil
}

func (s *Server) putResourceAdmission(w http.ResponseWriter, r *http.Request) {
	if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(ct), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "请求必须以 application/json 发送")
		return
	}
	a, ok := s.admin(w)
	if !ok {
		return
	}
	p, err := readResourceAdmission(http.MaxBytesReader(w, r.Body, 2048))
	if err == nil {
		p, err = a.SaveResourceAdmission(r.Context(), r.PathValue("id"), p)
	}
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"admission": p})
	case errors.Is(err, errResourceRevision), errors.Is(err, ErrSandboxOpBusy), errors.Is(err, ErrSandboxOpLockCorrupt):
		writeError(w, http.StatusConflict, err.Error())
	default:
		adminErr(w, err)
	}
}

// Both the settings page and the boot gate use the same comparison. An
// unknown required measurement is never represented as a numeric zero.
func (res *SandboxResources) evaluateAdmission() {
	a := res.Admission
	guest := resourceRuntimeName()
	var missing []string
	check := func(name, unit string, need, free int64) {
		if free < need {
			missing = append(missing, fmt.Sprintf("%s需要至少 %d%s，当前 %d%s", name, need, unit, free, unit))
		}
	}
	unknownDisk := a.MinHostDiskMB > 0 && res.HostDiskFreeMB == nil
	if res.HostDiskFreeMB != nil {
		check(guest+" 安装盘 "+res.HostVolume+" 可用空间", " MiB", a.MinHostDiskMB, *res.HostDiskFreeMB)
	}
	if res.ActualAvailable {
		check(guest+" 可见逻辑处理器", " 个", a.MinCPUs, int64(res.CPUs))
		check(guest+" 可用内存", " MiB", a.MinMemoryMB, res.MemoryAvailable)
		check("/workspace 可用空间", " MiB", a.MinWorkspaceMB, res.DiskFreeMB)
	}
	switch {
	case !a.enabled():
		res.AdmissionStatus, res.AdmissionNote = "disabled", "未指定最低启动条件。"
	case len(missing) > 0:
		res.AdmissionStatus, res.AdmissionNote = "blocked", strings.Join(missing, "。")+"。请释放资源或调整启动条件。"
	case unknownDisk:
		res.AdmissionStatus, res.AdmissionNote = "unknown", "无法确认 "+guest+" 安装盘可用空间，请检查安装位置和磁盘访问权限。"
	case res.ProbeStatus == "unknown":
		res.AdmissionStatus, res.AdmissionNote = "unknown", res.Note
	case a.needsGuest() && !res.ActualAvailable && res.ProbeStatus == "stopped":
		res.AdmissionStatus, res.AdmissionNote = "pending", "沙箱已停止，将在下次启动时检查来宾资源。"
	case a.needsGuest() && !res.ActualAvailable:
		res.AdmissionStatus, res.AdmissionNote = "unknown", res.Note
	default:
		res.AdmissionStatus, res.AdmissionNote = "ready", "当前满足启动条件，启动时将重新核验。"
	}
}

func (r *Runtime) checkStartResources(ctx context.Context, sb *Sandbox, a ResourceAdmission) error {
	if !a.enabled() {
		return nil
	}
	check, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	res := SandboxResources{Admission: a}
	if a.needsGuest() {
		// WSL may have stopped between the initial preflight and the SSH
		// gate. Running a probe by name would otherwise start it again.
		if r.hasResourceOwner() {
			if up, err := r.ObserveContext(check, sb); err != nil || !up {
				if check.Err() != nil {
					return check.Err()
				}
				return errors.New("未通过启动资源检查。无法确认 " + resourceRuntimeName() + " 正在运行，未读取来宾资源。")
			}
		}
		res.measureGuest(check, r, sb, a.MinHostDiskMB > 0)
	} else if a.MinHostDiskMB > 0 {
		// The running instance must have a live registration even for a
		// host-only policy. A saved future installation path is insufficient.
		if r.hasResourceOwner() {
			if p, err := r.registeredPlacement(sb); err == nil {
				res.HostVolume, res.HostDiskFreeMB = resourceHostDiskAt(sb, p)
			}
		}
	}
	return res.requireAdmission(check)
}

func (res *SandboxResources) requireAdmission(check context.Context) error {
	if err := check.Err(); err != nil {
		return fmt.Errorf("启动资源检查超时或已取消：%w", err)
	}
	res.evaluateAdmission()
	if res.AdmissionStatus != "ready" {
		return fmt.Errorf("未通过启动资源检查。%s", res.AdmissionNote)
	}
	return nil
}

// Called under the per-sandbox lifecycle lock. Do not wake a stopped
// distribution merely for the preflight. Cold starts recheck the host disk
// after any restore/import, and sample the guest before opening SSH.
func (s *Service) resourcePreflight(ctx context.Context, sb *Sandbox, restart bool) (ResourceAdmission, error) {
	a, _, err := s.Store.resourceAdmission(sb.ID)
	if err != nil || !a.enabled() {
		return ResourceAdmission{}, err
	}
	up, err := s.runtime.ObserveContext(ctx, sb)
	if err != nil {
		if ctx.Err() != nil {
			return ResourceAdmission{}, ctx.Err()
		}
		guest := resourceRuntimeName()
		return ResourceAdmission{}, errors.New("无法确认 " + guest + " 是否正在运行，未启动或停止沙箱。请检查 " + guest + " 访问权限后重试。")
	}
	if up {
		// A repeated Start on an active sandbox is not a cold start. Never
		// take down current sessions to enforce a recently saved condition.
		if sb.Status == StatusRunning && !restart {
			return ResourceAdmission{}, nil
		}
		// An explicit restart must first check the live guest without
		// stopping it. Also handle WSL running ahead of persisted status.
		return ResourceAdmission{}, s.runtime.checkStartResources(ctx, sb, a)
	}
	if a.MinHostDiskMB > 0 {
		// Before import, a stopped sandbox may have only a reserved root.
		res := SandboxResources{Admission: ResourceAdmission{MinHostDiskMB: a.MinHostDiskMB}}
		res.HostVolume, res.HostDiskFreeMB = s.runtime.resourceHostDisk(sb)
		if err := res.requireAdmission(ctx); err != nil {
			return ResourceAdmission{}, err
		}
	}
	return a, nil
}
