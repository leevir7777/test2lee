package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// browserStateFile is the cross-process persisted close-state record. It lives
// next to browser.pid in the browser working directory. Unlike the in-process
// sync.Map marks, another CLI/GUI/worker process and a restarted Service can
// read the same pending/closing/failed phase.
const browserStateFile = "browser-close-state.json"

// ErrBrowserStatePersist marks a durable browser close-state write/clear
// failure. Callers must surface it alongside the business close error so a
// failed persistence is never reported as a clean close or silently ignored.
var ErrBrowserStatePersist = errors.New("浏览器关闭状态未能持久化")

// saveBrowserCloseStateFn is the injectable write seam for fault tests.
var saveBrowserCloseStateFn = saveBrowserCloseState

// Browser close phases persisted across processes.
const (
	BrowserPhaseClosing = "closing"
	BrowserPhasePending = "pending"
	BrowserPhaseClosed  = "closed"
	BrowserPhaseFailed  = "failed"
)

// BrowserCloseState is the durable close-operation evidence. PID/creation
// time/exe path identify the process across PID reuse; operationID ties the
// record to one close request; revision is the optimistic version.
type BrowserCloseState struct {
	Version            int    `json:"version"`
	SandboxID          string `json:"sandbox_id"`
	ProfileDir         string `json:"profile_dir,omitempty"`
	OperationID        string `json:"operation_id"`
	Generation         string `json:"generation,omitempty"`
	PID                int    `json:"pid,omitempty"`
	ProcessCreatedAtMS int64  `json:"process_created_at_ms,omitempty"`
	ExePath            string `json:"exe_path,omitempty"`
	Phase              string `json:"phase"`
	Reason             string `json:"reason,omitempty"`
	Revision           int    `json:"revision"`
	UpdatedAt          string `json:"updated_at"`
	ClosedAt           string `json:"closed_at,omitempty"`
}

func browserStatePath(workDir string) string {
	return filepath.Join(workDir, browserStateFile)
}

// loadBrowserCloseState reads the durable record. os.ErrNotExist means no
// close was ever persisted (or it was cleared after a confirmed exit). A
// corrupt file is returned as an error so callers treat the state as unknown
// and never silently delete it.
func loadBrowserCloseState(workDir string) (*BrowserCloseState, error) {
	data, err := os.ReadFile(browserStatePath(workDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var st BrowserCloseState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("浏览器关闭状态文件损坏：%w", err)
	}
	if st.Phase == "" {
		st.Phase = BrowserPhasePending
	}
	return &st, nil
}

// saveBrowserCloseState atomically replaces the record. Callers serialize
// read-modify-write with the cross-process browser close lock.
func saveBrowserCloseState(workDir string, st *BrowserCloseState) error {
	if st == nil {
		return nil
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}
	st.Version = 1
	if st.UpdatedAt == "" {
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := browserStatePath(workDir) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, browserStatePath(workDir))
}

// clearBrowserCloseState removes the durable record after a confirmed clean
// exit. The browser.pid file is removed separately by the caller.
func clearBrowserCloseState(workDir string) error {
	err := os.Remove(browserStatePath(workDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// clearBrowserCloseStateFn is the injectable clear seam for fault tests.
var clearBrowserCloseStateFn = clearBrowserCloseState

// ErrBrowserEvidenceSuperseded means a delayed close request tried to remove
// PID/state evidence that a newer browser launch or close operation has
// already replaced. The old request must not delete the new evidence.
var ErrBrowserEvidenceSuperseded = errors.New("浏览器 PID/关闭状态已被更新的操作替换，旧关闭请求拒绝清理")

// removeBrowserPIDRecordIfIdentity removes browser.pid only when it still
// identifies the exact process captured by the close request. A reused PID or
// a newly launched browser leaves the record in place.
func removeBrowserPIDRecordIfIdentity(workDir string, expectedPID int, expectedCreatedMS int64) error {
	if expectedPID <= 0 {
		return removeBrowserPIDRecord(workDir)
	}
	currentPID, currentCreated := browserRecord(workDir)
	if currentPID == 0 {
		return nil
	}
	if currentPID != expectedPID || (expectedCreatedMS > 0 && currentCreated != expectedCreatedMS) {
		return fmt.Errorf("%w: current pid=%d created=%d, expected pid=%d created=%d",
			ErrBrowserEvidenceSuperseded, currentPID, currentCreated, expectedPID, expectedCreatedMS)
	}
	return removeBrowserPIDRecord(workDir)
}

// clearBrowserCloseStateCAS removes the durable close record only when its
// operation id and revision still match the request. A missing file is
// idempotent; a newer operation or revision is a conflict and is retained.
func clearBrowserCloseStateCAS(workDir, operationID string, expectedRevision int) error {
	st, err := loadBrowserCloseState(workDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st == nil {
		return nil
	}
	if operationID != "" && st.OperationID != operationID {
		return fmt.Errorf("%w: state operation=%s, expected=%s", ErrBrowserEvidenceSuperseded, st.OperationID, operationID)
	}
	if expectedRevision > 0 && st.Revision != expectedRevision {
		return fmt.Errorf("%w: state revision=%d, expected=%d", ErrBrowserEvidenceSuperseded, st.Revision, expectedRevision)
	}
	return clearBrowserCloseStateFn(workDir)
}

// clearBrowserEvidenceCAS removes PID and close-state evidence only after
// both identities pass the optimistic checks. It is the production convergence
// path used by Close and the explicit reconcile worker.
func clearBrowserEvidenceCAS(workDir string, identity *browserProcessIdentity, operationID string, expectedRevision int) error {
	var expectedPID int
	var expectedCreated int64
	if identity != nil {
		expectedPID = identity.PID
		expectedCreated = identity.CreatedAtMS
	}
	// Validate both records before mutating either one so a conflict does not
	// leave a half-cleared evidence set.
	if expectedPID > 0 {
		currentPID, currentCreated := browserRecord(workDir)
		if currentPID != 0 && (currentPID != expectedPID ||
			(expectedCreated > 0 && currentCreated != expectedCreated)) {
			return fmt.Errorf("%w: current pid=%d created=%d, expected pid=%d created=%d",
				ErrBrowserEvidenceSuperseded, currentPID, currentCreated, expectedPID, expectedCreated)
		}
	}
	if err := clearBrowserCloseStateCAS(workDir, operationID, expectedRevision); err != nil {
		return fmt.Errorf("关闭状态文件删除失败: %w", err)
	}
	if err := removeBrowserPIDRecordIfIdentity(workDir, expectedPID, expectedCreated); err != nil {
		return fmt.Errorf("browser.pid 删除失败: %w", err)
	}
	return nil
}

// persistBrowserPhase updates (or creates) the durable close record under the
// cross-process lock. It returns the saved state.
func (s *Service) persistBrowserPhase(sb *Sandbox, workDir, phase, reason, operationID string, identity *browserProcessIdentity) (*BrowserCloseState, error) {
	st, err := loadBrowserCloseState(workDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if st == nil {
		st = &BrowserCloseState{SandboxID: sb.ID, ProfileDir: browserProfileDir(s.Paths, sb.ID)}
	}
	if operationID != "" {
		st.OperationID = operationID
	}
	if st.Generation == "" {
		st.Generation = proxyGeneration(sb)
	}
	if identity != nil {
		if identity.PID > 0 {
			st.PID = identity.PID
		}
		if identity.CreatedAtMS > 0 {
			st.ProcessCreatedAtMS = identity.CreatedAtMS
		}
		if identity.ExePath != "" {
			st.ExePath = identity.ExePath
		}
	}
	st.Phase = phase
	if reason != "" {
		st.Reason = reason
	}
	st.Revision++
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if phase == BrowserPhaseClosed {
		st.ClosedAt = st.UpdatedAt
	}
	if err := saveBrowserCloseStateFn(workDir, st); err != nil {
		return nil, fmt.Errorf("%w（阶段=%s，operation=%s）: %v", ErrBrowserStatePersist, phase, operationID, err)
	}
	return st, nil
}

// browserProcessIdentity is the verified PID identity captured at close start.
type browserProcessIdentity struct {
	PID         int
	CreatedAtMS int64
	ExePath     string
}

// browserMutationBlocked returns a user-facing error when a destructive
// browser operation (clear/reset/import) must be refused because the process
// is open, its state is unknown, or a close is pending/closing/failed.
func browserMutationBlocked(st BrowserStatus) error {
	switch {
	case st.Open:
		return fmt.Errorf("%w: 浏览器正在运行，请先关闭浏览器再操作", ErrInvalid)
	case st.Unknown:
		return fmt.Errorf("%w: 无法确认浏览器进程状态，为避免破坏正在使用的资料暂不操作", ErrInvalid)
	case st.Pending || st.Closing || st.Phase == BrowserPhasePending || st.Phase == BrowserPhaseClosing || st.Phase == BrowserPhaseFailed:
		return fmt.Errorf("%w: 浏览器正在关闭或关闭结果尚未确认（%s），PID/状态记录仍保留；请稍后重试，或确认进程已退出后再操作",
			ErrInvalid, browserPhaseLabel(st.Phase))
	}
	return nil
}

func browserPhaseLabel(phase string) string {
	switch phase {
	case BrowserPhaseClosing:
		return "关闭中"
	case BrowserPhasePending:
		return "关闭结果待确认"
	case BrowserPhaseFailed:
		return "关闭失败/进程仍在"
	case BrowserPhaseClosed:
		return "已关闭"
	default:
		return "未知"
	}
}
