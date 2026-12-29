package sbx

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// AITask is one background Claude/shell task running inside a sandbox.
type AITask struct {
	WorkerClaimed bool   `json:"worker_claimed,omitempty"`
	ID            string `json:"id"`
	SandboxID     string `json:"sandbox_id"`
	SandboxName   string `json:"sandbox_name,omitempty"`
	Kind          string `json:"kind"` // claude | continue | shell
	Title         string `json:"title"`
	Command       string `json:"command"`
	Cwd           string `json:"cwd"`
	SessionID     string `json:"session_id,omitempty"`
	ProjectID     string `json:"project_id,omitempty"`
	Status        string `json:"status"` // running | done | failed | cancelled | interrupted
	ExitCode      int    `json:"exit_code"`
	StartedAt     string `json:"started_at"`
	CreatedAt     string `json:"created_at"`
	EndedAt       string `json:"ended_at,omitempty"`
	Output        string `json:"output,omitempty"`
	OutputBytes   int64  `json:"output_bytes"`
	// OwnerInstance identifies the service process that owns the live task.
	// Cancel from another process must additionally verify the guest process
	// identity (LEE_TASK_TOKEN) before signalling a PID.
	OwnerInstance string `json:"owner_instance,omitempty"`
	OwnerCreated  int64  `json:"owner_created,omitempty"`
	CancelToken   string `json:"cancel_token,omitempty"`
	// Internal fingerprint of the specific WSL registration and directory.
	// Recreating the sandbox under the same name must not inherit its tasks.
	GuestRuntimeID string `json:"guest_runtime_id,omitempty"`
	// EventsIncomplete is set when the durable event journal could not be
	// appended. It is a best-effort observability marker; the task status and
	// output remain authoritative.
	EventsIncomplete bool   `json:"events_incomplete,omitempty"`
	EventError       string `json:"event_error,omitempty"`
	KillError        string `json:"kill_error,omitempty"`
}

type taskRuntime struct {
	completion sync.Mutex
	mu         sync.Mutex
	buf        []byte
	total      int64
	cancel     context.CancelFunc
	cmd        *exec.Cmd
	pidFile    string
	done       chan struct{}
	killFn     func() error
}

func (rt *taskRuntime) killProcess() error {
	if rt == nil {
		return nil
	}
	if rt.killFn != nil {
		return rt.killFn()
	}
	if rt.cmd != nil && rt.cmd.Process != nil {
		return rt.cmd.Process.Kill()
	}
	return nil
}

const (
	tasksKey       = "ai_tasks"
	maxTaskHistory = 60
	maxTaskOutput  = 64 << 10
	maxLiveOutput  = 128 << 10
)

// taskManager holds live output buffers for this process. mu guards live and
// serialises read-modify-write of the persisted task list so finishing one
// task can never overwrite another task's state.
type taskManager struct {
	mu   sync.Mutex
	live map[string]*taskRuntime
}

var taskRe = regexp.MustCompile(`^[a-z0-9_]+$`)

func (s *Service) taskMgr() *taskManager {
	s.taskMu.Lock()
	defer s.taskMu.Unlock()
	if s.tasks == nil {
		s.tasks = &taskManager{live: map[string]*taskRuntime{}}
	}
	return s.tasks
}

// ListTasks returns stored tasks (newest first) with live output merged.
func (s *Service) ListTasks(sandboxID string, activeOnly bool) []AITask {
	m := s.taskMgr()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []AITask{}
	if raw, err := s.Store.Setting(tasksKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	merged := make([]AITask, 0, len(out))
	for _, t := range out {
		if sandboxID != "" && t.SandboxID != sandboxID {
			continue
		}
		if rt, ok := m.live[t.ID]; ok {
			rt.mu.Lock()
			t.Output = string(rt.buf)
			t.OutputBytes = rt.total
			rt.mu.Unlock()
		}
		if activeOnly && !taskIsActive(t.Status) {
			continue
		}
		if t.CreatedAt == "" {
			t.CreatedAt = t.StartedAt
		}
		if sb, err := s.Store.GetSandbox(t.SandboxID); err == nil {
			t.SandboxName = sb.Name
		}
		merged = append(merged, t)
	}
	return merged
}

func taskIsActive(status string) bool {
	return status == "running" || status == "queued" || status == "cancelling"
}
func trimTaskHistory(tasks []AITask) []AITask {
	out := make([]AITask, 0, len(tasks))
	left := maxTaskHistory
	for _, t := range tasks {
		if !taskIsActive(t.Status) && t.Status != "interrupted" {
			if left == 0 {
				continue
			}
			left--
		}
		out = append(out, t)
	}
	return out
}
func (s *Service) saveTasksLocked(tasks []AITask) error {
	return s.mutateTaskList(func([]AITask) []AITask { return tasks })
}

// Acquire the SQLite write reservation before reading the list. A CLI and
// the desktop can complete tasks independently without losing each other.
func (s *Service) mutateTaskList(f func([]AITask) []AITask) error {
	if err := s.Store.beginStateWrite(); err != nil {
		return err
	}
	defer s.Store.endStateWrite()
	tx, err := s.Store.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE settings SET value=value WHERE key=?", tasksKey); err != nil {
		return err
	}
	var raw string
	var all []AITask
	err = tx.QueryRow("SELECT value FROM settings WHERE key=?", tasksKey).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if raw != "" {
		if err = json.Unmarshal([]byte(raw), &all); err != nil {
			return err
		}
	}
	next := f(all)
	if next == nil {
		return nil
	}
	b, err := json.Marshal(trimTaskHistory(next))
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at", tasksKey, string(b), now())
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) updateTask(t AITask) error {
	m := s.taskMgr()
	m.mu.Lock()
	defer m.mu.Unlock()
	return s.mutateTaskList(func(all []AITask) []AITask {
		for i, prev := range all {
			if prev.ID != t.ID {
				continue
			}
			if !taskIsActive(prev.Status) && prev.Status != "interrupted" && (taskIsActive(t.Status) || prev.Status == "cancelled") {
				return nil
			}
			t.EventsIncomplete = t.EventsIncomplete || prev.EventsIncomplete
			if t.EventError == "" {
				t.EventError = prev.EventError
			}
			if t.KillError == "" {
				t.KillError = prev.KillError
			}
			if !taskIsActive(t.Status) {
				if rt := m.live[t.ID]; rt != nil {
					rt.mu.Lock()
					tail := rt.buf
					if len(tail) > maxTaskOutput {
						tail = tail[len(tail)-maxTaskOutput:]
					}
					t.Output = string(tail)
					t.OutputBytes = rt.total
					rt.mu.Unlock()
				} else if t.Output == "" {
					t.Output = prev.Output
					t.OutputBytes = prev.OutputBytes
				}
			}
			all[i] = t
			return all
		}
		return append([]AITask{t}, all...)
	})
}

func (s *Service) registerTaskRuntime(id string, rt *taskRuntime) {
	m := s.taskMgr()
	m.mu.Lock()
	m.live[id] = rt
	m.mu.Unlock()
}

func (s *Service) taskRuntimeOf(id string) *taskRuntime {
	m := s.taskMgr()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.live[id]
}

func (s *Service) removeTaskRuntime(id string) {
	m := s.taskMgr()
	m.mu.Lock()
	delete(m.live, id)
	m.mu.Unlock()
}

// GetTask returns one task with current output.
func (s *Service) GetTask(id string) (AITask, error) {
	for _, t := range s.ListTasks("", false) {
		if t.ID == id {
			return t, nil
		}
	}
	return AITask{}, ErrNotFound
}

// StartTaskRequest is the API payload for starting a background task.
type StartTaskRequest struct {
	Kind      string `json:"kind"` // claude | continue | shell
	Prompt    string `json:"prompt,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	ProjectID string `json:"project_id,omitempty"`
	Command   string `json:"command,omitempty"`
	Title     string `json:"title,omitempty"`
}

// StartTask launches a task in the sandbox as the workspace user. Claude kinds
// use the official CLI (`claude -p` / `claude --resume <id> -p`), never a
// private protocol. The working directory is always explicit.
func (s *Service) StartTask(ctx context.Context, sandboxID string, req StartTaskRequest) (AITask, error) {
	if s.launchDisabled {
		return AITask{}, ErrDesktopRequired
	}
	sb, err := s.get(sandboxID)
	if err != nil {
		return AITask{}, err
	}
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "start-task", "")
	if lockErr != nil {
		return AITask{}, lockErr
	}
	defer unlock()
	if usesLima || sb.webOnly() {
		cur, err := s.Store.GetSandbox(sb.ID)
		if err != nil || cur.CreatedAt != sb.CreatedAt || cur.Mode != sb.Mode {
			return AITask{}, ErrLineRevisionConflict
		}
		if cur.webOnly() {
			return AITask{}, errFullSandboxRequired
		}
		sb = cur
	}
	if sb.Status != StatusRunning {
		return AITask{}, fmt.Errorf("%w: 沙箱未运行，无法启动任务", ErrInvalid)
	}
	guestID, err := s.runtime.taskGuestIdentity(ctx, sb, "")
	if err != nil {
		return AITask{}, err
	}
	cwd := strings.TrimSpace(req.Cwd)
	var boundProject Project
	if strings.TrimSpace(req.ProjectID) != "" {
		p, err := s.resolveTaskProject(sb.ID, req.ProjectID)
		if err != nil {
			return AITask{}, err
		}
		boundProject = p
		if cwd == "" {
			cwd = p.GuestPath
		}
	}
	if cwd == "" {
		cwd = ClaudeWorkDir
	}
	// When a project is bound, the task working directory must be that project
	// root or a descendant; otherwise the task could run in the wrong repo.
	if boundProject.ID != "" && !cwdWithinProject(cwd, boundProject.GuestPath) {
		return AITask{}, fmt.Errorf("%w: 工作目录必须位于项目 %s 内（%s）", ErrInvalid, boundProject.Name, boundProject.GuestPath)
	}
	if err := s.requireWorkspaceDirectory(ctx, sb, cwd); err != nil {
		return AITask{}, err
	}
	var cmdline, title, kind string
	kind = req.Kind
	if kind == "" {
		kind = "claude"
	}
	sessionID := strings.TrimSpace(req.SessionID)
	switch kind {
	case "claude":
		prompt := strings.TrimSpace(req.Prompt)
		if prompt == "" {
			return AITask{}, fmt.Errorf("%w: 提示词不能为空", ErrInvalid)
		}
		cmdline = ClaudeBinary + " -p --output-format stream-json --verbose " + shQuote(prompt)
		title = firstNonEmpty(req.Title, "Claude: "+truncateRunes(prompt, 40))
	case "continue":
		if !sessionIDRe.MatchString(sessionID) {
			return AITask{}, fmt.Errorf("%w: 会话 ID 无效", ErrInvalid)
		}
		prompt := strings.TrimSpace(req.Prompt)
		if prompt == "" {
			prompt = "继续上一个会话，简要说明当前进度并继续未完成的工作。"
		}
		cmdline = ClaudeBinary + " --resume " + shQuote(sessionID) + " -p --output-format stream-json --verbose " + shQuote(prompt)
		title = firstNonEmpty(req.Title, "继续会话 "+sessionID)
	case "shell":
		cmdline = strings.TrimSpace(req.Command)
		if cmdline == "" {
			return AITask{}, fmt.Errorf("%w: 命令不能为空", ErrInvalid)
		}
		if len(cmdline) > 4000 {
			return AITask{}, fmt.Errorf("%w: 命令过长", ErrInvalid)
		}
		title = firstNonEmpty(req.Title, "命令: "+truncateRunes(cmdline, 40))
	default:
		return AITask{}, fmt.Errorf("%w: 任务类型无效（%s）", ErrInvalid, kind)
	}
	id := "task_" + randomHex(8)
	// Cancel token is an unguessable per-task identity embedded in the guest
	// process environment; cross-process cancellation verifies it before
	// signalling the recorded PID (which may have been recycled).
	token := randomHex(24)
	task := AITask{ID: id, SandboxID: sb.ID, SandboxName: sb.Name, Kind: kind, Title: title, Command: cmdline, Cwd: cwd, SessionID: sessionID, ProjectID: boundProject.ID, Status: "queued", CreatedAt: now(), OwnerInstance: s.instanceID, OwnerCreated: processCreationUnix(os.Getpid()), CancelToken: token}
	task.GuestRuntimeID = guestID
	if err := s.updateTask(task); err != nil {
		return AITask{}, err
	}
	// Publish queued before checking the update lock. The updater publishes
	// its own lock before reading this queue, so neither side can miss both.
	if err := s.taskLaunchAllowed(); err != nil {
		return AITask{}, s.failUnclaimedTask(task, err)
	}
	s.recordTaskEvent(&task, "created", "queued", "已记录后台任务")
	return s.launchTaskWorker(ctx, task)
}

func (s *Service) executeWorkerTask(sb *Sandbox, task AITask) (AITask, error) {
	id, token, cwd, kind, cmdline, title := task.ID, task.CancelToken, task.Cwd, task.Kind, task.Command, task.Title
	pidPath := "/tmp/lee-task-" + id + ".pid"
	tctx, cancel := context.WithCancel(context.Background())
	rt := &taskRuntime{cancel: cancel, pidFile: pidPath, done: make(chan struct{})}
	runLine := cmdline
	if kind == "shell" {
		// A shell task may contain pipes/&&/semicolons. "exec echo a; sleep 1"
		// would replace bash with echo and silently skip the rest, so run the
		// whole command in a child bash and leave marker cleanup to its parent.
		runLine = "/bin/bash -c " + shQuote(cmdline)
	}
	// WSL can report a failed --cd on stderr yet execute in /. Check again in
	// the login shell in case the directory changed after the worker claimed it.
	// Remove the marker in the originating guest. Running a second wsl.exe
	// after Wait would reboot a stopped guest or touch a replacement distro.
	leader := "set -C; echo $$ > " + shQuote(pidPath) + " || exit 125; trap " +
		shQuote("rm -f -- "+shQuote(pidPath)) + " EXIT; " + runLine
	exe, xerr := wsl2.NewCommand("-d", sb.DistroName(), "-u", WorkspaceUser, "--cd", "/", "--exec", "/bin/bash", "-lc",
		taskDirectoryGuard(cwd)+"umask 077; export LEE_TASK_TOKEN="+shQuote(token)+"; exec setsid --wait /bin/bash -c "+shQuote(leader))
	if xerr != nil {
		cancel()
		task.Status = "failed"
		task.EndedAt = now()
		_ = s.updateTask(task)
		s.recordTaskEvent(&task, "failed", "failed", "启动命令构造失败")
		return AITask{}, xerr
	}
	// Preserve wsl2.NewCommand’s CREATE_NO_WINDOW and redirected pipes.
	stdout, oerr := exe.StdoutPipe()
	stderr, serr := exe.StderrPipe()
	if oerr != nil || serr != nil {
		cancel()
		task.Status = "failed"
		task.EndedAt = now()
		err := s.updateTask(task)
		s.recordTaskEvent(&task, "failed", "failed", "创建任务输出管道失败")
		return AITask{}, errors.Join(fmt.Errorf("创建任务输出管道失败"), err)
	}
	if err := exe.Start(); err != nil {
		cancel()
		task.Status = "failed"
		task.EndedAt = now()
		_ = s.updateTask(task)
		s.recordTaskEvent(&task, "failed", "failed", "进程启动失败")
		return AITask{}, fmt.Errorf("启动任务失败：%w", err)
	}
	task.Status = "running"
	task.StartedAt = now()
	rt.cmd = exe
	s.registerTaskRuntime(id, rt)
	if err := s.updateTask(task); err != nil {
		cancel()
		_ = exe.Process.Kill()
		_ = exe.Wait()
		return AITask{}, err
	}
	s.recordTaskEvent(&task, "started", "running", "guest 进程已启动")
	func(task AITask) {
		defer close(rt.done)
		defer cancel()
		var wg sync.WaitGroup
		wg.Add(2)
		read := func(r io.Reader) {
			defer wg.Done()
			buf := make([]byte, 4096)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					rt.mu.Lock()
					rt.buf = append(rt.buf, buf[:n]...)
					rt.total += int64(n)
					if len(rt.buf) > maxLiveOutput {
						rt.buf = rt.buf[len(rt.buf)-maxLiveOutput:]
					}
					rt.mu.Unlock()
				}
				if err != nil {
					return
				}
			}
		}
		go read(stdout)
		go read(stderr)
		flushDone := make(chan struct{})
		stopFlush := make(chan struct{})
		go func() { defer close(flushDone); s.flushTaskOutput(id, task.OwnerInstance, rt, stopFlush) }()
		wg.Wait()
		close(stopFlush)
		<-flushDone
		werr := exe.Wait()
		rt.completion.Lock()
		defer rt.completion.Unlock()
		code := 0
		status := "done"
		if werr != nil {
			if ee, ok := werr.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
			if tctx.Err() != nil {
				status = "cancelled"
			} else {
				status = "failed"
			}
		}
		select {
		case <-tctx.Done():
			if status == "done" {
				status = "cancelled"
			}
		default:
		}
		if s.waitCancelDecision(id) {
			s.removeTaskRuntime(id)
			return
		}
		task.Status = status
		task.ExitCode = code
		task.EndedAt = now()
		_ = s.updateTask(task)
		s.recordTaskEvent(&task, status, status, fmt.Sprintf("exit_code=%d", code))
		s.removeTaskRuntime(id)
		s.AddNotice(noticeLevel(status), "AI 任务"+taskStatusLabel(status), title, sb.ID)
	}(task)
	return task, nil
}

func noticeLevel(status string) string {
	if status == "failed" || status == "cancelled" {
		return "warning"
	}
	return "info"
}

func taskStatusLabel(status string) string {
	switch status {
	case "done":
		return "完成"
	case "failed":
		return "失败"
	case "cancelled":
		return "已取消"
	default:
		return "更新"
	}
}

// CancelTask stops a running task by its recorded PID inside the guest and
// kills its Windows wsl.exe process. It never kills other tasks.
func (s *Service) CancelTask(ctx context.Context, id string) error {
	task, err := s.GetTask(id)
	if err != nil {
		return err
	}
	if task.Status != "running" && task.Status != "interrupted" {
		return fmt.Errorf("%w: 任务已结束", ErrInvalid)
	}
	rt := s.taskRuntimeOf(id)
	if !safeSessionID(task.ID) || strings.TrimSpace(task.CancelToken) == "" {
		return fmt.Errorf("任务缺少进程身份，拒绝终止")
	}
	sb, err := s.Store.GetSandbox(task.SandboxID)
	if err != nil {
		return err
	}
	// Serialize the running-state check and the guest signal with Stop and
	// Rebuild. Do not claim cancellation if we cannot verify the target.
	unlock, err := s.acquireSandboxOpLock(sb.ID, "cancel-task", "")
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.runtime.taskGuestIdentity(ctx, sb, task.GuestRuntimeID); err != nil {
		return err
	}
	if rt != nil {
		select {
		case <-rt.done:
			if cur, e := s.GetTask(id); e == nil && taskIsActive(cur.Status) {
				s.recordTaskKillFailure(&cur, errors.New("本地进程已结束，未重复发送终止信号；来宾终态待核实"))
			}
			return nil
		default:
		}
		rt.completion.Lock()
	}
	pidPath := "/tmp/lee-task-" + task.ID + ".pid"
	if rt == nil && task.Status == "running" {
		if e := s.claimCancellation(task); e != nil {
			return e
		}
	}
	// An unresponsive guest must not hold the lifecycle lock indefinitely
	// while the worker waits for the cancelling state to be resolved.
	check, cancel := context.WithTimeout(ctx, guestQueryBudget)
	out, killErr := s.runtime.RootExecContext(check, sb, cancelIdentityScript(pidPath, task.CancelToken))
	cancel()
	if killErr != nil || strings.TrimSpace(out) == "GONE" || cancelOutcome(out) != "killed" {
		if rt != nil {
			rt.completion.Unlock()
		}
		if killErr == nil {
			killErr = fmt.Errorf("无法确认任务组身份或退出状态（%s）", strings.TrimSpace(out))
		}
		s.recordTaskKillFailure(&task, killErr)
		return killErr
	}
	if rt == nil {
		if cur, e := s.GetTask(id); e == nil {
			task = cur
		}
		task.Status = "cancelled"
		task.ExitCode = 143
		task.EndedAt = now()
		if err := s.updateTask(task); err != nil {
			return err
		}
		s.recordTaskEvent(&task, "cancelled", "cancelled", "任务组已确认退出")
		return nil
	}
	rt.cancel()
	rt.completion.Unlock()
	select {
	case <-rt.done:
		cur, e := s.GetTask(id)
		if e != nil {
			return e
		}
		if cur.Status != "cancelled" {
			return fmt.Errorf("任务已退出，取消状态尚未保存")
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(4 * time.Second):
		return fmt.Errorf("等待进程退出超时，请刷新任务状态")
	}
}

func truncateRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

var sessionIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// Unlike a project being created, a task needs an existing, traversable
// directory. Check the physical working directory after cd, in the same shell.
func taskDirectoryGuard(cwd string) string {
	return "builtin cd -P -e -- " + shQuote(cwd) + " || exit 125; " +
		"case \"$PWD\" in /workspace|/workspace/*) ;; *) echo '任务目录越出 /workspace' >&2; exit 125 ;; esac; "
}

// Terminal launch differs from creating a project: the physical destination
// must already exist and be traversable by the workspace account.
func (s *Service) requireWorkspaceDirectory(ctx context.Context, sb *Sandbox, cwd string) error {
	if err := validateGuestCwd(cwd); err != nil {
		return err
	}
	check, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	if _, err := s.runtime.ScriptContext(check, sb, taskDirectoryGuard(cwd)); err != nil {
		return fmt.Errorf("%w: 工作目录不存在、不可访问或越出 /workspace：%w", ErrInvalid, err)
	}
	return nil
}

func validateGuestCwd(cwd string) error {
	if (cwd != "/workspace" && !strings.HasPrefix(cwd, "/workspace/")) || strings.ContainsAny(cwd, "\x00\r\n") {
		return fmt.Errorf("%w: 工作目录必须位于 /workspace 下", ErrInvalid)
	}
	for _, part := range strings.Split(cwd, "/") {
		if part == ".." {
			return fmt.Errorf("%w: 工作目录不能包含 ..", ErrInvalid)
		}
	}
	return nil
}

// validateGuestCwdReal verifies a guest path lexically and, when the sandbox
// is running, resolves symlinks with realpath so a link inside /workspace
// cannot escape to an unauthorized host/guest directory.
func (s *Service) validateGuestCwdReal(sb *Sandbox, path string) error {
	return s.validateGuestCwdRealContext(context.Background(), sb, path)
}

func (s *Service) validateGuestCwdRealContext(ctx context.Context, sb *Sandbox, path string) error {
	return s.checkGuestPathContext(ctx, sb, path, false)
}

func (s *Service) checkGuestPathContext(ctx context.Context, sb *Sandbox, path string, mustExist bool) error {
	if err := validateGuestCwd(path); err != nil {
		return err
	}
	if sb == nil || sb.Status != StatusRunning {
		return nil
	}
	check, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	// realpath accepts FIFOs and sockets. Check the target without opening
	// it so a host editor cannot block on a pipe. Only a path being copied
	// may refer to an entry that does not exist yet.
	script := "entry=" + shQuote(path) + "\n"
	mode := "-m"
	if mustExist {
		mode = "-e"
	} else {
		script += `[ ! -e "$entry" ] || `
	}
	script += `[ -f "$entry" ] || [ -d "$entry" ] || exit 1
realpath ` + mode + " -- " + shQuote(path)
	out, err := s.runtime.ScriptContext(check, sb, script)
	if err != nil {
		return fmt.Errorf("%w: 无法核实路径，请选择可访问的普通文件或目录：%w", ErrInvalid, err)
	}
	// Strip only realpath's delimiter. A trailing space or newline can be
	// part of a distinct Linux directory name next to /workspace.
	if err := validateEditorPath(strings.TrimSuffix(out, "\n")); err != nil {
		return fmt.Errorf("工作区真实路径不可用：%w", err)
	}
	return nil
}
