package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const guestProxyCredentialSettingPrefix = "guest_proxy_credential:"

type guestProxyCredentialRecord struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	UpdatedAt string `json:"updated_at"`
}

// ensureGuestProxyCredential creates a per-sandbox, independently rotatable
// proxy password. It is deliberately not derived from RootPassword/SSH tokens
// and is only held in memory on the Sandbox value after reading the settings
// row. The settings store is local SQLite and must remain 0600 at the file level.
func (s *Service) ensureGuestProxyCredential(sb *Sandbox) error {
	if sb == nil {
		return errors.New("缺少沙箱")
	}
	key := guestProxyCredentialSettingPrefix + sb.ID
	if err := s.Store.loadGuestCredential(sb); err != nil || sb.GuestProxyPassword != "" {
		return err
	}
	return s.writeGuestCredential(sb, key, false)
}

func (st *Store) loadGuestCredential(sb *Sandbox) error {
	raw, err := st.Setting(guestProxyCredentialSettingPrefix + sb.ID)
	if err != nil {
		return err
	}
	sb.GuestProxyPassword = ""
	if raw == "" {
		return nil
	}
	var rec guestProxyCredentialRecord
	if json.Unmarshal([]byte(raw), &rec) != nil || strings.TrimSpace(rec.Password) == "" {
		return errors.New("沙箱代理凭据不可读，请在停机后重新设置")
	}
	sb.GuestProxyPassword = rec.Password
	return nil
}

func (s *Service) writeGuestCredential(sb *Sandbox, key string, replace bool) error {
	rec := guestProxyCredentialRecord{
		Username:  "sbx",
		Password:  randomHex(24),
		UpdatedAt: now(),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if replace {
		err = s.Store.SetSetting(key, string(data))
	} else {
		_, err = s.Store.db.Exec("INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO NOTHING", key, string(data), now())
	}
	if err != nil {
		return err
	}
	return s.Store.loadGuestCredential(sb)
}

// RotateGuestProxyCredential replaces the guest proxy secret. The next proxy
// configuration/start uses the new value; old guest processes must reload.
func (s *Service) RotateGuestProxyCredential(id string) (string, error) {
	sb, err := s.get(id)
	if err != nil {
		return "", err
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "rotate-credential", "")
	if err != nil {
		return "", err
	}
	defer unlock()
	sb, err = s.Store.GetSandbox(sb.ID)
	if err != nil {
		return "", err
	}
	if sb.Status != StatusStopped {
		return "", fmt.Errorf("%w: 请先停止沙箱再轮换凭据", ErrInvalid)
	}
	if err := s.writeGuestCredential(sb, guestProxyCredentialSettingPrefix+sb.ID, true); err != nil {
		return "", err
	}
	return sb.GuestProxyPassword, nil
}

// stopProxyAtFn is the test seam for the host proxy stop path. Production
// behavior remains StopProxyAt; tests can assert inverse cleanup order without
// touching real proxy processes.
var stopProxyAtFn = StopProxyAt

// compensateFailedStart performs inverse cleanup for resources created by the
// failed Start attempt. It is intentionally best-effort and aggregates cleanup
// errors so a later failure cannot hide an earlier one. A pre-existing hold is
// not stopped: repeated Start must not tear down a runtime it did not create.
func (s *Service) compensateFailedStart(sb *Sandbox, attempt *startAttempt, log func(string)) error {
	if sb == nil || attempt == nil {
		return nil
	}
	if log == nil {
		log = func(string) {}
	}
	var errs []error

	// Creation order: hold -> proxy -> guest agent. Reverse it.
	if attempt.startedDistribution() && attempt.guestAgentStarted {
		if err := s.runtime.quiesceGuestAgent(sb); err != nil {
			errs = append(errs, fmt.Errorf("停止本次创建的 guest agent 失败: %w", err))
		} else {
			log("start compensation: guest agent stopped")
		}
	}
	if attempt.proxyStarted {
		if err := stopProxyAtFn(s.Paths.BrowserDir(sb.ID)); err != nil {
			errs = append(errs, fmt.Errorf("停止本次创建的宿主代理失败: %w", err))
		} else {
			log("start compensation: host proxy stopped")
		}
	}
	if attempt.startedDistribution() {
		if err := s.runtime.Stop(sb); err != nil {
			errs = append(errs, fmt.Errorf("停止本次创建的 hold runtime 失败: %w", err))
		} else {
			log("start compensation: hold runtime stopped")
		}
	}
	return errors.Join(errs...)
}

// proxyIdentityMatches requires the authenticated control-plane response to
// correspond to this sandbox's own PID generation and the exact listening
// ports. A PID file that is Unknown/Other/Exited, a mismatched sandbox/generation,
// or a port owned by another process makes the proxy unhealthy.
func (s *Service) proxyIdentityMatches(ports Ports, sb *Sandbox, kernel string) bool {
	if s == nil || s.Paths.Local == "" || sb == nil {
		return false
	}
	role := proxyRoleClash
	pidPath := clashPIDPath(s.Paths.BrowserDir(sb.ID))
	if kernel == KernelSingbox {
		role = proxyRoleSingbox
		pidPath = proxyPIDPath(s.Paths.BrowserDir(sb.ID))
	}
	rec, err := readProxyPIDRecord(pidPath)
	if err != nil || rec == nil {
		return false
	}
	state, _ := classifyProxyPIDBasic(rec, pidPath)
	if state != proxyStateOwn {
		return false
	}
	if strings.TrimSpace(rec.SandboxID) != sb.ID {
		return false
	}
	if strings.TrimSpace(rec.Generation) != proxyGeneration(sb) {
		return false
	}
	if strings.TrimSpace(rec.Role) != "" && rec.Role != role {
		return false
	}

	owners := []int{ports.BrowserSocks, ports.VMSocks}
	if ports.ClashAPI > 0 {
		owners = append(owners, ports.ClashAPI)
	}
	return proxyPortOwnersMatch(rec.PID, owners...)
}

// recoverInterruptedKernelCommit handles a crash between desired/effective and
// the compatibility proxy_kernel write. An active validation pending record is
// left for the existing start recovery path. Otherwise, a desired value that
// was never effective is not auto-used: the compatibility selection is rolled
// back to effective/last-good and a terminal failure is recorded.
func (s *Service) recoverInterruptedKernelCommit(sb *Sandbox, log func(string)) error {
	if s == nil || sb == nil {
		return nil
	}
	if s.ActivePendingKernel(sb.ID) != nil {
		return nil
	}
	desired, _ := s.Store.Setting(kernelDesiredSettingKey(sb.ID))
	effective, _ := s.Store.Setting(kernelEffectiveSettingKey(sb.ID))
	lastGood, _ := s.Store.Setting(kernelLastGoodSettingKey(sb.ID))
	desired = strings.TrimSpace(desired)
	effective = strings.TrimSpace(effective)
	lastGood = strings.TrimSpace(lastGood)
	current := strings.TrimSpace(s.kernel(sb))

	safe := firstNonEmptyKernel(effective, lastGood)
	if desired != "" && effective != "" && desired != effective {
		if safe != "" && current != safe {
			if err := s.writeKernelSetting(sb.ID, safe); err != nil {
				return fmt.Errorf("回滚中断的内核提交失败: %w", err)
			}
		}
		s.markPendingKernelFailed(sb.ID, "上次内核提交在 desired/effective 之间中断；已回滚到已验证内核，需重新验证后再切换", desired)
		if log != nil {
			log("检测到中断的内核提交，已回滚到已验证内核")
		}
		return nil
	}
	if desired == "" && effective != "" && current != effective {
		if err := s.writeKernelSetting(sb.ID, effective); err != nil {
			return fmt.Errorf("恢复 effective 内核选择失败: %w", err)
		}
		if log != nil {
			log("检测到 proxy_kernel 与 effective 不一致，已恢复 effective 内核")
		}
	}
	return nil
}

func firstNonEmptyKernel(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// mountGrant is an explicit user authorization for a host directory root. The
// grant is resolved to its real path and is the only boundary used by mount
// reconciliation. Exact requested mount sources are registered when the user
// explicitly applies a directory mapping; symlink/reparse targets outside the
// authorized root cannot inherit that authorization through a link.
type mountGrant struct {
	ID        string `json:"id"`
	SandboxID string `json:"sandbox_id"`
	Root      string `json:"root"`
	RealRoot  string `json:"real_root"`
	CreatedAt string `json:"created_at"`
}

const directoryGrantsSettingPrefix = "directory_grants:"

func directoryGrantsSettingKey(sandboxID string) string {
	return directoryGrantsSettingPrefix + sandboxID
}

func (s *Service) loadMountGrants(sandboxID string) ([]mountGrant, error) {
	raw, err := s.Store.Setting(directoryGrantsSettingKey(sandboxID))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var grants []mountGrant
	if err := json.Unmarshal([]byte(raw), &grants); err != nil {
		return nil, fmt.Errorf("解析目录授权失败: %w", err)
	}
	return grants, nil
}

func (s *Service) saveMountGrants(sandboxID string, grants []mountGrant) error {
	data, err := json.Marshal(grants)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(directoryGrantsSettingKey(sandboxID), string(data))
}

// AddDirectoryGrant records an explicit authorized project root. It resolves
// symlinks at grant time and rejects a missing or non-directory source.
func (s *Service) AddDirectoryGrant(sandboxID, root string) (*mountGrant, error) {
	if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("%w: sandboxID/root 不能为空", ErrInvalid)
	}
	real, err := resolveAuthorizedDirectory(root)
	if err != nil {
		return nil, err
	}
	grants, err := s.loadMountGrants(sandboxID)
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		if samePath(g.RealRoot, real) {
			return &g, nil
		}
	}
	g := mountGrant{
		ID:        randomHex(8),
		SandboxID: sandboxID,
		Root:      root,
		RealRoot:  real,
		CreatedAt: now(),
	}
	grants = append(grants, g)
	if err := s.saveMountGrants(sandboxID, grants); err != nil {
		return nil, err
	}
	return &g, nil
}

// authorizeMountSource resolves the source and requires it to be inside an
// explicit grant root. A symlink/reparse point whose real target escapes the
// granted tree is rejected even if the requested lexical path is inside it.
func (s *Service) authorizeMountSource(sandboxID, source string) (string, *mountGrant, error) {
	real, err := resolveAuthorizedDirectory(source)
	if err != nil {
		return "", nil, err
	}
	grants, err := s.loadMountGrants(sandboxID)
	if err != nil {
		return "", nil, err
	}
	var matched *mountGrant
	for i := range grants {
		g := &grants[i]
		if pathWithin(g.RealRoot, real) {
			matched = g
			break
		}
	}
	if matched == nil {
		return "", nil, fmt.Errorf("%w: 宿主目录 %q 不在已授权 project 根内；请先显式授权该目录", ErrInvalid, source)
	}
	return real, matched, nil
}

func samePath(a, b string) bool {
	pa, errA := filepath.EvalSymlinks(a)
	pb, errB := filepath.EvalSymlinks(b)
	if errA != nil || errB != nil {
		pa, pb = filepath.Clean(a), filepath.Clean(b)
	}
	return filepath.Clean(pa) == filepath.Clean(pb)
}

// MountObservation persists the last mount/unmount result, including failures
// for mappings that have since been removed from the desired table. This keeps
// revocation errors visible instead of letting the desired table deletion
// erase the observed failure.
type MountObservation struct {
	GuestPath  string `json:"guest_path"`
	HostPath   string `json:"host_path,omitempty"`
	RealSource string `json:"real_source,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty"`
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	UpdatedAt  string `json:"updated_at"`
}

const mountObservedSettingPrefix = "mount_observed:"

func mountObservedSettingKey(sandboxID string) string {
	return mountObservedSettingPrefix + sandboxID
}

func (s *Service) loadMountObservations(sandboxID string) map[string]MountObservation {
	raw, err := s.Store.Setting(mountObservedSettingKey(sandboxID))
	if err != nil || strings.TrimSpace(raw) == "" {
		return map[string]MountObservation{}
	}
	var observations map[string]MountObservation
	if err := json.Unmarshal([]byte(raw), &observations); err != nil || observations == nil {
		return map[string]MountObservation{}
	}
	return observations
}

func (s *Service) saveMountObservations(sandboxID string, observations map[string]MountObservation) error {
	if observations == nil {
		observations = map[string]MountObservation{}
	}
	data, err := json.Marshal(observations)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(mountObservedSettingKey(sandboxID), string(data))
}

func (s *Service) recordMountObservation(sb *Sandbox, m DirMount, status, detail string) {
	if sb == nil {
		return
	}
	observations := s.loadMountObservations(sb.ID)
	guest := filepath.ToSlash(filepath.Clean(m.GuestPath))
	observations[guest] = MountObservation{
		GuestPath:  guest,
		HostPath:   m.HostPath,
		RealSource: m.RealSource,
		ReadOnly:   m.ReadOnly,
		Status:     status,
		Detail:     detail,
		UpdatedAt:  now(),
	}
	_ = s.saveMountObservations(sb.ID, observations)
}

func (s *Service) clearMountObservation(sandboxID, guestPath string) {
	observations := s.loadMountObservations(sandboxID)
	guest := filepath.ToSlash(filepath.Clean(guestPath))
	if _, ok := observations[guest]; !ok {
		return
	}
	delete(observations, guest)
	_ = s.saveMountObservations(sandboxID, observations)
}

// PortObservation records listener drain/bind failures that are not represented
// by the desired table. It is intentionally separate from desired PortMap so a
// failed transaction is visible as degraded observed state.
type PortObservation struct {
	HostPort  int    `json:"host_port"`
	GuestPort int    `json:"guest_port,omitempty"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

const portObservedSettingPrefix = "port_observed:"

func portObservedSettingKey(sandboxID string) string {
	return portObservedSettingPrefix + sandboxID
}

func (s *Service) loadPortObservations(sandboxID string) map[int]PortObservation {
	raw, err := s.Store.Setting(portObservedSettingKey(sandboxID))
	if err != nil || strings.TrimSpace(raw) == "" {
		return map[int]PortObservation{}
	}
	var observations map[int]PortObservation
	if err := json.Unmarshal([]byte(raw), &observations); err != nil || observations == nil {
		return map[int]PortObservation{}
	}
	return observations
}

func (s *Service) savePortObservations(sandboxID string, observations map[int]PortObservation) error {
	data, err := json.Marshal(observations)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(portObservedSettingKey(sandboxID), string(data))
}

func (s *Service) recordPortObservation(sandboxID string, hostPort, guestPort int, status, detail string) {
	observations := s.loadPortObservations(sandboxID)
	observations[hostPort] = PortObservation{
		HostPort:  hostPort,
		GuestPort: guestPort,
		Status:    status,
		Detail:    detail,
		UpdatedAt: now(),
	}
	_ = s.savePortObservations(sandboxID, observations)
}

func (s *Service) clearPortObservation(sandboxID string, hostPort int) {
	observations := s.loadPortObservations(sandboxID)
	if _, ok := observations[hostPort]; !ok {
		return
	}
	delete(observations, hostPort)
	_ = s.savePortObservations(sandboxID, observations)
}

// PortEffectiveState is the last fully applied port transaction. Desired is
// the saved table; effective is the last known-good listener set. A failed
// replacement preserves the previous effective state and marks degraded.
type PortEffectiveState struct {
	Desired   []PortMap `json:"desired,omitempty"`
	Effective []PortMap `json:"effective,omitempty"`
	Degraded  bool      `json:"degraded,omitempty"`
	Error     string    `json:"error,omitempty"`
	UpdatedAt string    `json:"updated_at"`
}

const portEffectiveSettingPrefix = "port_effective:"

func portEffectiveSettingKey(sandboxID string) string {
	return portEffectiveSettingPrefix + sandboxID
}

func (s *Service) loadPortEffective(sandboxID string) PortEffectiveState {
	raw, err := s.Store.Setting(portEffectiveSettingKey(sandboxID))
	if err != nil || strings.TrimSpace(raw) == "" {
		return PortEffectiveState{}
	}
	var state PortEffectiveState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return PortEffectiveState{}
	}
	return state
}

func (s *Service) savePortEffective(sandboxID string, desired []PortMap, degraded bool, detail string) {
	state := s.loadPortEffective(sandboxID)
	state.UpdatedAt = now()
	if degraded {
		state.Degraded = true
		state.Error = detail
		// Keep the previous effective listener snapshot; do not overwrite it
		// with a desired transaction that did not fully bind.
	} else {
		state.Desired = append([]PortMap(nil), desired...)
		state.Effective = append([]PortMap(nil), desired...)
		state.Degraded = false
		state.Error = ""
	}
	data, err := json.Marshal(state)
	if err == nil {
		_ = s.Store.SetSetting(portEffectiveSettingKey(sandboxID), string(data))
	}
}
