package sbx

import (
	"encoding/json"
	"os"
	"strings"
	"time"
)

// Operation is one long-running product action recorded in the local journal.
// It is deliberately small and durable so the workbench can show history
// after a restart instead of losing everything when a dialog closes.
type Operation struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	Title      string `json:"title"`
	Status     string `json:"status"` // running | done | failed
	Detail     string `json:"detail,omitempty"`
	Error      string `json:"error,omitempty"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
	// Ownership and heartbeat: operations belong to the process/instance that
	// started them, so a second client (CLI/GUI) opening the same database never
	// marks another live process's work as interrupted.
	OwnerPID      int    `json:"owner_pid,omitempty"`
	OwnerInstance string `json:"owner_instance,omitempty"`
	HeartbeatAt   string `json:"heartbeat_at,omitempty"`
}

const opJournalKey = "op_journal"
const opJournalLimit = 200

func (o Operation) forDisplay() Operation {
	o.Target = redactCredentials(o.Target)
	o.Title = redactCredentials(o.Title)
	o.Error = redactCredentials(o.Error)
	o.Detail = redactCredentials(o.Detail)
	return o
}

func (s *Service) loadOps() []Operation {
	if s.Store == nil {
		return []Operation{}
	}
	var ops []Operation
	raw, err := s.Store.Setting(opJournalKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return []Operation{}
	}
	if json.Unmarshal([]byte(raw), &ops) != nil || ops == nil {
		return []Operation{}
	}
	return ops
}

func (s *Service) saveOpsLocked(ops []Operation) {
	if s.Store == nil {
		return
	}
	if len(ops) > opJournalLimit {
		ops = ops[len(ops)-opJournalLimit:]
	}
	b, _ := json.Marshal(ops)
	_ = s.Store.SetSetting(opJournalKey, string(b))
}

// ReconcileOps marks operations left in "running" state by a previous process
// as failed/interrupted, so the journal never shows a stale spinner forever.
func (s *Service) ReconcileOps() {
	s.opsMu.Lock()
	defer s.opsMu.Unlock()
	ops := s.loadOps()
	changed := false
	// Refresh heartbeats of operations owned by this live instance.
	for i := range ops {
		if ops[i].Status == "running" && ops[i].OwnerInstance != "" && ops[i].OwnerInstance == s.instanceID {
			ops[i].HeartbeatAt = now()
			changed = true
		}
	}
	for i := range ops {
		if ops[i].Status != "running" {
			continue
		}
		// Another process owns this operation and is still alive: leave it alone.
		if ops[i].OwnerPID > 0 && ops[i].OwnerPID != os.Getpid() && processAlive(ops[i].OwnerPID) {
			continue
		}
		// Same process but a different service instance: if its heartbeat is
		// fresh (< 90s) it is still running in this process.
		if ops[i].OwnerPID == os.Getpid() && ops[i].OwnerInstance != "" && ops[i].OwnerInstance != s.instanceID {
			if ts, err := time.Parse(time.RFC3339, ops[i].HeartbeatAt); err == nil && time.Since(ts) < 90*time.Second {
				continue
			}
		}
		ops[i].Status = "failed"
		ops[i].Error = "应用退出时任务被中断"
		if ops[i].Detail == "" {
			ops[i].Detail = "上次运行被中断，未确认完成"
		}
		ops[i].FinishedAt = now()
		changed = true
	}
	if changed {
		s.saveOpsLocked(ops)
	}
}

// BeginOp records the start of a long operation and returns its id.
func (s *Service) BeginOp(kind, target, title string) string {
	s.opsMu.Lock()
	defer s.opsMu.Unlock()
	op := Operation{ID: NewID(), Kind: kind, Target: target, Title: title, Status: "running", StartedAt: now(), OwnerPID: os.Getpid(), OwnerInstance: s.instanceID, HeartbeatAt: now()}
	ops := s.loadOps()
	ops = append(ops, op.forDisplay())
	s.saveOpsLocked(ops)
	return op.ID
}

// FinishOp marks an operation done or failed.
func (s *Service) FinishOp(id string, err error, detail string) {
	if id == "" {
		return
	}
	s.opsMu.Lock()
	defer s.opsMu.Unlock()
	ops := s.loadOps()
	for i := range ops {
		if ops[i].ID != id {
			continue
		}
		ops[i].FinishedAt = now()
		ops[i].Detail = redactCredentials(detail)
		if err != nil {
			ops[i].Status = "failed"
			ops[i].Error = redactCredentials(err.Error())
		} else {
			ops[i].Status = "done"
			ops[i].Error = ""
		}
		break
	}
	s.saveOpsLocked(ops)
}

// Operations returns the journal, newest first.
func (s *Service) Operations() []Operation {
	s.opsMu.Lock()
	defer s.opsMu.Unlock()
	ops := s.loadOps()
	touched := false
	for i := range ops {
		if ops[i].Status == "running" && ops[i].OwnerInstance == s.instanceID {
			ops[i].HeartbeatAt = now()
			touched = true
		}
	}
	if touched {
		s.saveOpsLocked(ops)
	}
	// Filter the returned copy after any heartbeat writes. Reading an older
	// journal must not migrate or overwrite its original entries.
	for i := range ops {
		ops[i] = ops[i].forDisplay()
	}
	for i, j := 0, len(ops)-1; i < j; i, j = i+1, j-1 {
		ops[i], ops[j] = ops[j], ops[i]
	}
	return ops
}

// ClearOperations drops finished history (running entries stay).
func (s *Service) ClearOperations() []Operation {
	s.opsMu.Lock()
	var keep []Operation
	for _, op := range s.loadOps() {
		if op.Status == "running" {
			keep = append(keep, op)
		}
	}
	s.saveOpsLocked(keep)
	s.opsMu.Unlock()
	return s.Operations()
}

// SandboxMeta stores user-facing metadata that does not belong in the
// sandbox row (tags, favourite, per-sandbox project list).
type SandboxMeta struct {
	Tags      []string `json:"tags"`
	Favorite  bool     `json:"favorite"`
	UpdatedAt string   `json:"updated_at,omitempty"`
}

func sandboxMetaKey(id string) string { return "sandbox_meta:" + id }

func (s *Service) SandboxMeta(id string) SandboxMeta {
	var m SandboxMeta
	if raw, err := s.Store.Setting(sandboxMetaKey(id)); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	return m
}

// SetSandboxMeta validates and persists tags (trimmed, unique, max 12).
func (s *Service) SetSandboxMeta(id string, tags []string, favorite *bool) (SandboxMeta, error) {
	sb, err := s.get(id)
	if err != nil {
		return SandboxMeta{}, err
	}
	m := s.SandboxMeta(sb.ID)
	if tags != nil {
		clean := make([]string, 0, len(tags))
		seen := map[string]bool{}
		for _, t := range tags {
			t = strings.TrimSpace(t)
			if t == "" || len([]rune(t)) > 24 || seen[strings.ToLower(t)] {
				continue
			}
			seen[strings.ToLower(t)] = true
			clean = append(clean, t)
			if len(clean) >= 12 {
				break
			}
		}
		m.Tags = clean
	}
	if favorite != nil {
		m.Favorite = *favorite
	}
	m.UpdatedAt = now()
	b, _ := json.Marshal(m)
	if err := s.Store.SetSetting(sandboxMetaKey(sb.ID), string(b)); err != nil {
		return m, err
	}
	return m, nil
}

// SandboxListItem is the API view plus metadata tags/favourite.
type SandboxListItem struct {
	SandboxView
	Tags     []string `json:"tags"`
	Favorite bool     `json:"favorite"`
}

func (s *Service) limaStartPending(sb *Sandbox) bool {
	created, ok := s.limaStarting.Load(sb.ID)
	return ok && created == sb.CreatedAt
}

// Keep the in-memory observation. Reading the DB again would replace an
// unknown observation with stale data and enable actions prematurely.
func (s *Service) ListWithMeta() ([]SandboxListItem, error) {
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	out := make([]SandboxListItem, 0, len(all))
	for _, sb := range all {
		m := s.SandboxMeta(sb.ID)
		view := sandboxView(sb)
		s.applyDesktopMode(sb, &view)
		if s.limaStartPending(sb) {
			// Display-only. Never save a transient phase to the status column.
			view.Status = "starting"
			view.LastError = ""
		}
		view.Features, err = s.sandboxFeatures(sb.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, SandboxListItem{SandboxView: view, Tags: m.Tags, Favorite: m.Favorite})
	}
	return out, nil
}

// BatchResult is the per-sandbox outcome of a batch action.
type BatchResult struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Status string `json:"status,omitempty"`
}
