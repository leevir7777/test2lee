package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

type workerTicket struct{ ID, Token string }

// Filter only the copy returned to the API and CLI. The worker still needs
// its original command, output and cancellation identity.
func (t AITask) Public() AITask {
	publicText := func(text string) string {
		text = redactCredentials(text)
		if t.CancelToken != "" {
			text = strings.ReplaceAll(text, t.CancelToken, "[REDACTED]")
		}
		return text
	}
	t.Title = publicText(t.Title)
	t.Command = publicText(t.Command)
	t.Output = publicText(t.Output)
	t.EventError = publicText(t.EventError)
	t.KillError = publicText(t.KillError)
	t.SessionID = publicText(t.SessionID)
	t.CancelToken = ""
	t.GuestRuntimeID = ""
	return t
}

// A worker can fail its preflight before the launcher first polls the store.
// A short-lived command can also have already failed after a successful start.
func taskLaunchResult(t AITask) (AITask, error) {
	if t.Status == "failed" && t.StartedAt == "" {
		return t.Public(), fmt.Errorf("后台任务 %s 启动失败，请检查沙箱状态和工作目录后重试", t.ID)
	}
	return t.Public(), nil
}

func (s *Service) launchTaskWorker(ctx context.Context, t AITask) (AITask, error) {
	path, err := os.Executable()
	if err != nil {
		return AITask{}, s.failUnclaimedTask(t, err)
	}
	payload, err := json.Marshal(workerTicket{t.ID, t.CancelToken})
	if err != nil {
		return AITask{}, s.failUnclaimedTask(t, err)
	}
	cmd := exec.Command(path, "task-worker")
	// The worker can outlive the window and its launch directory. Never keep
	// a project, update or frontend scratch directory open on Windows.
	cmd.Dir = s.Paths.Local
	cmd.SysProcAttr = backgroundWorkerAttributes()
	cmd.Env = append(os.Environ(), "LEE_SANDBOX_LOCAL="+s.Paths.Local, "LEE_SANDBOX_ROAMING="+s.Paths.Roaming, "LEE_SANDBOX_CANDIDATE=", "LEE_SANDBOX_COMMIT_TOKEN=", "LEE_SANDBOX_STATE_DB=", "LEE_SANDBOX_DB_PATH=")
	cmd.Stdin = strings.NewReader(string(payload))
	if err = cmd.Start(); err != nil {
		return AITask{}, s.failUnclaimedTask(t, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case e := <-done:
			cur, readErr := s.GetTask(t.ID)
			if readErr != nil {
				return AITask{}, readErr
			}
			if cur.Status != "queued" {
				return taskLaunchResult(cur)
			}
			if e == nil {
				e = errors.New("后台任务未取得执行权")
			}
			return AITask{}, s.failUnclaimedTask(t, e)
		case <-tick.C:
			cur, e := s.GetTask(t.ID)
			if e != nil {
				return AITask{}, e
			}
			if cur.Status != "queued" {
				return taskLaunchResult(cur)
			}
		case <-ctx.Done():
			return t.Public(), ctx.Err()
		case <-timer.C:
			return t.Public(), fmt.Errorf("任务 %s 仍待启动，请查询任务状态", t.ID)
		}
	}
}

func (s *Service) failUnclaimedTask(t AITask, cause error) error {
	changed := false
	err := s.mutateTaskList(func(all []AITask) []AITask {
		for i := range all {
			if all[i].ID == t.ID && all[i].Status == "queued" && all[i].OwnerInstance == t.OwnerInstance {
				all[i].Status = "failed"
				all[i].ExitCode = -1
				all[i].EndedAt = now()
				changed = true
				return all
			}
		}
		return nil
	})
	if changed && err == nil {
		s.recordTaskEvent(&t, "failed", "failed", "后台执行进程未启动")
	}
	return errors.Join(cause, err)
}

// The ticket travels only through the child's stdin. A worker may consume
// a queued request once. It cannot take over another worker's running job.
func RunTaskWorker(in io.Reader) error {
	self, err := os.Executable()
	parent := os.Getppid()
	if err != nil || parent <= 0 || !sameBrowserProfilePath(self, processExecutablePath(parent)) {
		return ErrDesktopRequired
	}
	var ticket workerTicket
	if err := json.NewDecoder(io.LimitReader(in, 1024)).Decode(&ticket); err != nil || !taskRe.MatchString(ticket.ID) || len(ticket.Token) != 48 {
		return ErrInvalid
	}
	s, err := OpenWorker()
	if err != nil {
		return err
	}
	defer s.Close()
	s.runtime = &Runtime{Paths: s.Paths, wslStore: s.Store}
	var t AITask
	err = s.mutateTaskList(func(all []AITask) []AITask {
		for i := range all {
			if all[i].ID == ticket.ID && all[i].Status == "queued" && all[i].CancelToken == ticket.Token && !all[i].WorkerClaimed {
				all[i].OwnerInstance = s.instanceID
				all[i].OwnerCreated = processCreationUnix(os.Getpid())
				all[i].WorkerClaimed = true
				t = all[i]
				return all
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if t.ID == "" {
		return ErrInvalid
	}
	sb, err := s.get(t.SandboxID)
	if err != nil {
		return s.failUnclaimedTask(t, err)
	}
	if sb.Status != StatusRunning {
		return s.failUnclaimedTask(t, ErrInvalid)
	}
	ctx := context.Background()
	guestID, err := s.runtime.taskGuestIdentity(ctx, sb, t.GuestRuntimeID)
	if err != nil {
		return s.failUnclaimedTask(t, err)
	}
	if err = s.requireWorkspaceDirectory(ctx, sb, t.Cwd); err != nil {
		return s.failUnclaimedTask(t, err)
	}
	if _, err := s.runtime.taskGuestIdentity(ctx, sb, guestID); err != nil {
		return s.failUnclaimedTask(t, err)
	}
	_, err = s.executeWorkerTask(sb, t)
	if err != nil {
		return s.failUnclaimedTask(t, err)
	}
	return nil
}

// An interrupted task may have outlived both its submitting process and
// the guest. Inventory queries never start WSL. Check the registered path
// and directory identity even when the sandbox has no legacy placement row.
func (r *Runtime) taskGuestIdentity(ctx context.Context, sb *Sandbox, expected string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r == nil || sb == nil {
		return "", ErrInvalid
	}
	up, err := r.ObserveContext(ctx, sb)
	if err != nil || !up {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("%w: 未确认沙箱正在运行，未执行后台任务操作", ErrInvalid)
	}
	p, err := r.registeredPlacement(sb)
	if err != nil || p.RegistrationID == "" || p.DirectoryID == "" {
		return "", fmt.Errorf("%w: 无法核实任务所属的 WSL 实例，未执行操作", ErrInvalid)
	}
	id := sha256Hex([]byte(strings.ToLower(p.RegistrationID) + "\x00" + p.DirectoryID))
	if expected != "" && expected != id {
		return "", fmt.Errorf("%w: 任务所属的 WSL 实例已变更，未执行操作", ErrInvalid)
	}
	return id, ctx.Err()
}

// Persist only the bounded tail, without overwriting concurrent cancellation.
func (s *Service) flushTaskOutput(id, owner string, rt *taskRuntime, stop <-chan struct{}) {
	tick := time.NewTicker(350 * time.Millisecond)
	defer tick.Stop()
	var written int64
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			rt.mu.Lock()
			total := rt.total
			if total == written {
				rt.mu.Unlock()
				continue
			}
			tail := string(rt.buf)
			rt.mu.Unlock()
			e := s.mutateTaskList(func(all []AITask) []AITask {
				for i := range all {
					if all[i].ID == id && all[i].OwnerInstance == owner && taskIsActive(all[i].Status) {
						all[i].Output = tail
						all[i].OutputBytes = total
						return all
					}
				}
				return nil
			})
			if e == nil {
				written = total
			}
		}
	}
}
func (s *Service) claimCancellation(t AITask) error {
	claimed := false
	err := s.mutateTaskList(func(all []AITask) []AITask {
		for i := range all {
			if all[i].ID == t.ID && all[i].Status == "running" && all[i].CancelToken == t.CancelToken {
				all[i].Status = "cancelling"
				claimed = true
				return all
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !claimed {
		return errors.New("任务状态已变化，请重新查询")
	}
	return nil
}
func (s *Service) waitCancelDecision(id string) bool {
	deadline := time.Now().Add(12 * time.Second)
	for {
		t, e := s.GetTask(id)
		if e != nil {
			return false
		}
		if t.Status != "cancelling" {
			return t.Status == "cancelled"
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (s *Service) taskLaunchAllowed() error {
	raw, err := os.ReadFile(s.updateLockPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	meta, err := parseUpdateLockFile(raw)
	if err != nil {
		return err
	}
	if lockOwnerAlive(meta) {
		return fmt.Errorf("%w: 更新期间不能启动后台任务", ErrUpdateAlreadyRunning)
	}
	return nil
}

// Destructive transitions must never silently lose a live worker's writes.
func (s *Service) requireIdleTasks(sandboxID string) error {
	if s.Store == nil {
		return nil
	}
	raw, err := s.Store.Setting(tasksKey)
	if err != nil || raw == "" {
		return err
	}
	var all []AITask
	if err := json.Unmarshal([]byte(raw), &all); err != nil {
		return fmt.Errorf("无法确认后台任务状态: %w", err)
	}
	for _, task := range all {
		if (sandboxID == "" || task.SandboxID == sandboxID) && taskIsActive(task.Status) {
			return fmt.Errorf("%w: 请先等待后台任务 %s 结束或取消任务", ErrInvalid, task.ID)
		}
	}
	return nil
}
