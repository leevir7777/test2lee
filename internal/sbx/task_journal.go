package sbx

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// TaskEvent is an append-only durable record of a task lifecycle transition.
// It is written to disk as JSONL so a restart can reconstruct ordering and the
// last known state even when the in-memory task manager is gone.
type TaskEvent struct {
	Seq    int    `json:"seq"`
	At     string `json:"at"`
	Type   string `json:"type"` // created|started|cancelled|finished|failed|interrupted
	Status string `json:"status,omitempty"`
	Detail string `json:"detail,omitempty"`
}

var taskEventWriteMu sync.Mutex

func (s *Service) taskEventsDir() string {
	return filepath.Join(s.Paths.Local, "task-events")
}

func (s *Service) taskEventsPath(id string) string {
	return filepath.Join(s.taskEventsDir(), id+".jsonl")
}

// markTaskEventWriteFailure merges event-journal failure markers into the
// persisted task without replacing the whole task from a potentially stale
// in-memory copy.
func (s *Service) markTaskEventWriteFailure(taskID, detail string) {
	if s == nil || s.Store == nil || taskID == "" {
		return
	}
	m := s.taskMgr()
	m.mu.Lock()
	defer m.mu.Unlock()

	_ = s.mutateTaskList(func(tasks []AITask) []AITask {
		for i := range tasks {
			if tasks[i].ID == taskID {
				tasks[i].EventsIncomplete = true
				if tasks[i].EventError == "" {
					tasks[i].EventError = detail
				}
				return tasks
			}
		}
		return nil
	})
}

// recordTaskEvent appends a durable task event and preserves the write error
// on the task projection. The returned error remains available to callers that
// need to change control flow.
func (s *Service) recordTaskEvent(task *AITask, eventType, status, detail string) error {
	if task == nil {
		return s.appendTaskEvent("", eventType, status, detail)
	}
	err := s.appendTaskEvent(task.ID, eventType, status, detail)
	if err != nil {
		task.EventsIncomplete = true
		task.EventError = err.Error()
		s.markTaskEventWriteFailure(task.ID, err.Error())
	}
	return err
}

// recordTaskKillFailure persists a direct/guest cancellation kill error. The
// event journal is best-effort; even if that append fails, the task field and
// merged store marker remain observable.
func (s *Service) recordTaskKillFailure(task *AITask, killErr error) {
	if task == nil || killErr == nil {
		return
	}
	detail := "direct runtime kill failed: " + killErr.Error()
	task.KillError = detail
	s.recordTaskEvent(task, "kill_failed", "failed", detail)
	_ = s.updateTask(*task)
}

// appendTaskEvent durably appends one event. The sequence is monotonic per task
// and the file is fsynced best-effort; a write failure is returned so callers
// do not pretend the transition was recorded.
func (s *Service) appendTaskEvent(id, typ, status, detail string) error {
	if id == "" {
		return nil
	}
	taskEventWriteMu.Lock()
	defer taskEventWriteMu.Unlock()
	if err := os.MkdirAll(s.taskEventsDir(), 0o700); err != nil {
		return err
	}
	path := s.taskEventsPath(id)
	seq := 1
	if data, err := os.ReadFile(path); err == nil {
		seq = strings.Count(string(data), "\n") + 1
	}
	ev := TaskEvent{Seq: seq, At: now(), Type: typ, Status: status, Detail: detail}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	_ = f.Sync()
	return nil
}

// TaskEvents reads the durable event log in append order. A missing log
// returns an empty slice (older tasks may predate event persistence).
func (s *Service) TaskEvents(id string) ([]TaskEvent, error) {
	if !safeSessionID(id) || id == "." || id == ".." {
		return nil, ErrInvalid
	}
	f, err := os.Open(s.taskEventsPath(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []TaskEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev TaskEvent
		if json.Unmarshal([]byte(line), &ev) == nil {
			ev.Detail = redactCredentials(ev.Detail)
			out = append(out, ev)
		}
	}
	return out, sc.Err()
}

// ReconcileTasks marks tasks left running/queued across a process restart as
// interrupted. Their persisted output is preserved; the task is never reported
// as successfully done or cancelled when the guest process could not be
// confirmed. It returns the number of reconciled tasks.
func (s *Service) ReconcileTasks() int {
	if s == nil || s.Store == nil {
		return 0
	}
	var changed []string
	err := s.mutateTaskList(func(all []AITask) []AITask {
		for i := range all {
			if !taskIsActive(all[i].Status) {
				continue
			}
			var owner int
			if _, err := fmt.Sscanf(all[i].OwnerInstance, "pid-%d-", &owner); err == nil && owner > 0 && processAlive(owner) && (all[i].OwnerCreated == 0 || processCreationUnix(owner) == all[i].OwnerCreated) {
				continue
			}
			all[i].Status = "interrupted"
			all[i].EndedAt = now()
			changed = append(changed, all[i].ID)
		}
		if len(changed) == 0 {
			return nil
		}
		return all
	})
	if err != nil {
		return 0
	}
	for _, id := range changed {
		_ = s.appendTaskEvent(id, "interrupted", "interrupted", "宿主已退出，guest 状态待核实")
	}
	return len(changed)
}

// cancelOutcome classifies the guest-side identity-aware cancel probe.
//   - killed: process was confirmed gone (or already absent) after TERM/KILL
//   - alive:  still alive after the kill attempt (do not mark cancelled)
//   - mismatch: PID belongs to a different task/process identity (refuse kill)
//   - no_pid: no pid file (cannot confirm)
//   - unknown: unexpected output (cannot confirm)
func cancelOutcome(out string) string {
	switch {
	case strings.Contains(out, "IDENTITY_MISMATCH"):
		return "mismatch"
	case strings.Contains(out, "NO_PID"):
		return "no_pid"
	case strings.Contains(out, "ALIVE"):
		return "alive"
	case strings.Contains(out, "KILLED"), strings.Contains(out, "GONE"):
		return "killed"
	default:
		return "unknown"
	}
}

// cancelIdentityScript returns the guest shell that only signals the PID when
// its environment carries the task's cancel token. A bare reused PID is never
// killed. The script prints one of NO_PID/IDENTITY_MISMATCH/ALIVE/KILLED/GONE.
func cancelIdentityScript(pidPath, token string) string {
	return `pid=$(cat ` + shQuote(pidPath) + ` 2>/dev/null || true)
case "$pid" in ''|*[!0-9]*|0|1) echo NO_PID; exit 0;; esac
expected=` + shQuote("LEE_TASK_TOKEN="+token) + `
owned() {
  [ "$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')" = "$pid" ] &&
  tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -Fxq -- "$expected"
}
if ! owned; then echo "IDENTITY_MISMATCH:$pid"; exit 0; fi
kill -TERM -- "-$pid" 2>/dev/null || { echo "ALIVE:$pid"; exit 0; }
sleep 1
if owned; then kill -KILL -- "-$pid" 2>/dev/null || true; sleep 0.3; fi
if kill -0 -- "-$pid" 2>/dev/null; then echo "ALIVE:$pid"; else echo "KILLED:$pid"; fi`
}
