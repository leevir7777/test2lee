package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// WorkspaceUser is the account the guest is entered as and sshd admits.
const WorkspaceUser = "workspace"

// Runtime manages the WSL2 distribution of a sandbox. Code Sandbox keeps one
// distribution per sandbox, imported straight from the rootfs tar; nothing
// else stands between the host program and the guest.
type Runtime struct {
	limaService        *Service
	Paths              Paths
	wslStore           *Store
	wslRegistrationsFn func() ([]wsl2.Distro, error)

	// Test-only seams. Production leaves them nil and every method falls back
	// to the real wsl2 implementation.
	installedDistroFn  func(distroName string) (bool, error)
	runningFn          func(distroName string) (bool, error)
	guestInventoryFn   func(context.Context) ([]string, error)
	runningContextFn   func(context.Context, string) (bool, error)
	guestContextFn     func(context.Context, *Sandbox, string, string) (string, error)
	createHook         func(ctx context.Context, sb *Sandbox, ports Ports, log io.Writer) error
	deleteHook         func(sb *Sandbox, removePersistent bool) error
	unregisterFn       func(distro string) error
	removeAllFn        func(path string) error
	guestStatsHook     func(sb *Sandbox) (Stats, error)
	startFn            func(ctx context.Context, sb *Sandbox, log io.Writer) error
	publishLoginFn     func(sb *Sandbox) error
	holdFn             func(sb *Sandbox) error
	stopFn             func(sb *Sandbox) error
	rootExecFn         func(sb *Sandbox, script string) (string, error)
	scriptFn           func(sb *Sandbox, script string) (string, error)
	execFn             func(sb *Sandbox, args ...string) (string, error)
	ensureGuestAgentFn func(sb *Sandbox, peerPorts ...int) error
	stopGuestAgentFn   func(sb *Sandbox) error
}

// RuntimeState is the explicit runtime registration state. Unlike the legacy
// Registered bool, a WSL query failure is reported as Unknown instead of being
// folded into "absent". Destructive operations must refuse on Unknown.
type RuntimeState string

const (
	// RuntimeInstalled: the distribution is registered.
	RuntimeInstalled RuntimeState = "installed"
	// RuntimeAbsent: the distribution is not registered (query succeeded).
	RuntimeAbsent RuntimeState = "absent"
	// RuntimeUnknown: the registration query failed; the real state cannot be
	// determined and destructive actions must not assume absence.
	RuntimeUnknown RuntimeState = "unknown"
	// RuntimePreparing: the DB records a create in progress and the distro is
	// absent (a half-finished creation), or an explicit preparation phase.
	RuntimePreparing RuntimeState = "preparing"
	// RuntimeDegraded: registered (or absent) but the last operation left the
	// instance in an error/degraded state that needs recovery.
	RuntimeDegraded RuntimeState = "degraded"
)

// QueryRuntimeState asks WSL whether the distribution is registered. A query
// error returns RuntimeUnknown together with the error; callers must not treat
// Unknown as Absent.
func (r *Runtime) QueryRuntimeState(sb *Sandbox) (RuntimeState, error) {
	if r == nil || sb == nil {
		return RuntimeUnknown, errors.New("运行时不可用或沙箱为空")
	}
	if usesLima && r.limaService != nil {
		if sb.webOnly() {
			if fresh, err := r.limaService.webOnlyUnprovisioned(sb); err != nil {
				return RuntimeUnknown, err
			} else if fresh {
				return RuntimeAbsent, nil
			}
		}
		return r.limaState(sb)
	}
	fn := r.installedDistroFn
	if fn == nil {
		fn = wsl2.InstalledDistro
	}
	ok, err := fn(sb.DistroName())
	if err != nil {
		return RuntimeUnknown, fmt.Errorf("查询 WSL 发行版 %s 状态失败：%w", sb.DistroName(), err)
	}
	if ok {
		return RuntimeInstalled, nil
	}
	return RuntimeAbsent, nil
}

// SandboxRuntimeState layers the persisted sandbox phase on top of the WSL
// query: creating/absent is Preparing, a persisted error is Degraded. Query
// failures still win as Unknown.
func (r *Runtime) SandboxRuntimeState(sb *Sandbox) RuntimeState {
	if sb == nil {
		return RuntimeUnknown
	}
	state, err := r.QueryRuntimeState(sb)
	if err != nil {
		return RuntimeUnknown
	}
	if sb.Status == StatusCreating && state == RuntimeAbsent {
		return RuntimePreparing
	}
	if sb.Status == StatusError {
		return RuntimeDegraded
	}
	return state
}

// ConfirmRuntimeGone reports whether the distribution is both unregistered and
// not running. It returns false (with a nil error) when the entity is still
// present or a process may still be alive; a non-nil error means the query
// itself failed and the caller cannot confirm removal.
func (r *Runtime) ConfirmRuntimeGone(sb *Sandbox) (bool, error) {
	if r == nil || sb == nil {
		return false, errors.New("运行时不可用或沙箱为空")
	}
	state, err := r.QueryRuntimeState(sb)
	if err != nil {
		return false, err
	}
	if state != RuntimeAbsent {
		return false, nil
	}
	running, err := r.Observe(sb)
	if err != nil {
		return false, fmt.Errorf("发行版已注销但运行状态查询失败，不能确认无进程：%w", err)
	}
	return !running, nil
}

// NewRuntime returns the WSL2 runtime. It fails on a host that cannot run a
// distribution at all: no wsl.exe, or no WSL2 kernel and compute service.
func NewRuntime(p Paths) (*Runtime, error) {
	if usesLima {
		if !limaAvailable() {
			return nil, errors.New("内置 Lima 不可用")
		}
		return &Runtime{Paths: p}, nil
	}
	if !wsl2.Available() {
		return nil, wsl2.ErrUnavailable
	}
	return &Runtime{Paths: p}, nil
}

// Observe reports the runtime state without hiding command failures. A query
// error is Unknown, not Stopped.
func (r *Runtime) Observe(sb *Sandbox) (bool, error) {
	return r.ObserveContext(context.Background(), sb)
}

// ObserveContext preserves the distinction between a stopped distribution
// and a failed query, including when a caller supplies a shorter deadline.
func (r *Runtime) ObserveContext(ctx context.Context, sb *Sandbox) (bool, error) {
	if r == nil || sb == nil {
		return false, errors.New("运行时不可用或沙箱为空")
	}
	if usesLima && r.limaService != nil && sb.webOnly() {
		if ctx != nil && ctx.Err() != nil {
			return false, ctx.Err()
		}
		if fresh, err := r.limaService.webOnlyUnprovisioned(sb); err != nil || fresh {
			return false, err
		}
	}
	return r.runningSnapshotContext(ctx)(sb.DistroName())
}

// Collect one lazily evaluated WSL result per list operation.
func (r *Runtime) runningSnapshot() func(string) (bool, error) {
	return r.runningSnapshotContext(context.Background())
}

const guestQueryBudget = 8 * time.Second

func (r *Runtime) runningSnapshotContext(ctx context.Context) func(string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var queried bool
	var names []string
	var limaStates limaObservations
	var err error
	return func(name string) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if r.runningFn != nil || r.runningContextFn != nil {
			check, cancel := context.WithTimeout(ctx, guestQueryBudget)
			defer cancel()
			var up bool
			var e error
			if r.runningContextFn != nil {
				up, e = r.runningContextFn(check, name)
			} else {
				up, e = r.runningFn(name)
			}
			if check.Err() != nil {
				return false, check.Err()
			}
			return up, e
		}
		if !queried {
			if usesLima && r.limaService != nil {
				limaStates, err = queryLima(ctx, "")
			} else {
				names, err = wsl2.RunningContext(ctx)
			}
			queried = true
		}
		if err != nil {
			return false, err
		}
		if limaStates != nil {
			state, found := limaStates[name]
			if !found {
				// A single missing result can also mean a concurrent
				// removal or a skipped, damaged directory.
				if vacant, e := wsl2.LimaInstanceVacant(name); e != nil || !vacant {
					return false, errors.New("虚拟机目录与运行清单不一致")
				}
			}
			return state.running, state.err
		}
		for _, n := range names {
			if wsl2.SameWSLDistroName(n, name) {
				return true, nil
			}
		}
		return false, nil
	}
}

// Running reports whether the sandbox's distribution is up.
func (r *Runtime) Running(sb *Sandbox) bool {
	ok, err := r.Observe(sb)
	return err == nil && ok
}

// Registered reports whether the sandbox's distribution exists.
//
// Legacy boolean semantics: a WSL query error is collapsed to false. New
// destructive paths MUST use QueryRuntimeState/SandboxRuntimeState and refuse
// on RuntimeUnknown instead of treating the error as "not registered".
func (r *Runtime) Registered(sb *Sandbox) bool {
	state, err := r.QueryRuntimeState(sb)
	return err == nil && state == RuntimeInstalled
}

// ErrWSLNotInstalled is returned by operations that need a guest when WSL2
// has not been installed/enabled on this Windows machine yet.
var ErrWSLNotInstalled = errors.New("WSL2 尚未安装或未启用：请到设置页的「环境安装向导」完成安装（如刚装完，请先手动重启 Windows）")

// requireWSL reports ErrWSLNotInstalled when this host cannot run a
// distribution yet.
func (r *Runtime) requireWSL() error {
	if !wsl2.Available() {
		return ErrWSLNotInstalled
	}
	return nil
}

// Create imports the sandbox's distribution from the rootfs tar and
// provisions it: hostname, the workspace account and its passwords, and an
// sshd configuration reserved for the sandbox's own port.
func (r *Runtime) Create(ctx context.Context, sb *Sandbox, ports Ports, log io.Writer) error {
	return r.createWithWSLImage(ctx, sb, ports, log, nil)
}

func (r *Runtime) createWithWSLImage(ctx context.Context, sb *Sandbox, ports Ports, log io.Writer, prepared *rebuildWSLImage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if usesLima && r.limaService != nil {
		return r.createLima(ctx, sb, ports, log)
	}
	if r.createHook != nil {
		return r.createHook(ctx, sb, ports, log)
	}
	if err := r.requireWSL(); err != nil {
		return err
	}
	distro := sb.DistroName()
	// A query error is Unknown: never treat it as "not installed" and continue
	// to import/prepare directories, which could overwrite an existing distro.
	state, qerr := r.QueryRuntimeState(sb)
	if qerr != nil {
		return fmt.Errorf("无法确认发行版 %s 的注册状态，已取消创建：%w", distro, qerr)
	}
	if state == RuntimeInstalled {
		return fmt.Errorf("sbx: distribution %s is already registered", distro)
	}
	var importPath string
	if prepared != nil {
		if err := prepared.verifyPath(ctx); err != nil {
			return err
		}
		importPath = prepared.path
	} else {
		rootfs, err := r.Paths.Rootfs()
		if err != nil {
			return fmt.Errorf("sbx: no rootfs under %s: %w", r.Paths.RootfsDir(), err)
		}
		importPath, err = PrepareImportTar(ctx, r.Paths, rootfs, func(s string) { fmt.Fprintln(log, s) })
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fmt.Fprintf(log, "importing %s from %s\n", distro, filepath.Base(importPath))
	if err := r.importWSLAt(sb, importPath); err != nil {
		return err
	}
	if err := r.waitSystemd(ctx, sb); err != nil {
		return err
	}
	return r.provision(ctx, sb, ports, log)
}

// waitSystemd boots the distribution and waits for systemd to be its service
// manager. Services are enabled and restarted through it.
func (r *Runtime) waitSystemd(ctx context.Context, sb *Sandbox) error {
	distro := sb.DistroName()
	deadline := time.Now().Add(90 * time.Second)
	for {
		if out, err := wsl2.DistroCommand(distro, "sh", "-c", wsl2.SystemdReadyProbe); err == nil && strings.TrimSpace(out) == "" {
			return nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fmt.Errorf("sbx: systemd did not come up in %s", distro)
		}
		time.Sleep(time.Second)
	}
}

// provisionTemplate turns a freshly imported rootfs into this sandbox's
// guest: systemd with the workspace account as default, a stable host name,
// passwordless sudo, the two account passwords, and sshd on the sandbox's own
// port. The values are hex or host names, so they need no shell quoting.
const provisionTemplate = `set -euo pipefail
cat >/etc/wsl.conf <<'EOF'
[boot]
systemd=true

[user]
default={{.User}}

[network]
hostname={{.Hostname}}
EOF
echo {{.Hostname}} >/etc/hostname
hostname {{.Hostname}} 2>/dev/null || true
id {{.User}} >/dev/null 2>&1 || useradd -m -s /bin/bash {{.User}}
printf '%s ALL=(ALL) NOPASSWD:ALL\n' {{.User}} >/etc/sudoers.d/{{.User}}
chmod 440 /etc/sudoers.d/{{.User}}
printf 'root:{{.RootPassword}}\n' | chpasswd
printf '{{.User}}:{{.WorkspacePassword}}\n' | chpasswd
mkdir -p /workspace /etc/systemd/system/ssh.socket.d
chown {{.User}}:{{.User}} /workspace
printf '[Socket]\nListenStream=\nListenStream=127.0.0.1:{{.SSHPort}}\n' >/etc/systemd/system/ssh.socket.d/sandbox.conf
ssh-keygen -A >/dev/null 2>&1 || true
` + installSSHGate + `
systemctl daemon-reload
systemctl stop ssh.socket ssh.service
`

func renderProvision(hostname, rootPassword, workspacePassword string, sshPort int) string {
	t := template.Must(template.New("provision").Parse(provisionTemplate))
	var b strings.Builder
	t.Execute(&b, map[string]any{
		"User": WorkspaceUser, "Hostname": hostname, "RootPassword": rootPassword,
		"WorkspacePassword": workspacePassword, "SSHPort": sshPort,
	})
	return b.String()
}

func (r *Runtime) provision(ctx context.Context, sb *Sandbox, ports Ports, log io.Writer) error {
	script := renderProvision(hostnameFor(sb), sb.RootPassword, sb.WorkspacePassword, ports.SSH)
	if out, err := wsl2.RunAsRoot(sb.DistroName(), script); err != nil {
		return fmt.Errorf("sbx: provision guest: %v: %s", err, strings.TrimSpace(out))
	}
	fmt.Fprintf(log, "guest provisioned: user %s, ssh port %d reserved until start\n", WorkspaceUser, ports.SSH)
	return nil
}

// hostnameFor is the guest's host name: the sandbox name when it is plain,
// otherwise its id.
func hostnameFor(sb *Sandbox) string {
	if len(sb.Name) <= 63 && isHostname(sb.Name) {
		return sb.Name
	}
	return "sbx-" + strings.TrimPrefix(sb.ID, "sbx_")
}

func isHostname(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
		default:
			return false
		}
	}
	return true
}

// Start brings the sandbox up: it keeps a session open on the distribution
// so that WSL does not stop it while idle, waits for systemd, and makes sure
// sshd answers on the sandbox's port. This low-level entry point does not
// manage host proxies or guest policy. User launches go through Service.Start,
// which provisions both before opening SSH.
func (r *Runtime) Start(ctx context.Context, sb *Sandbox, log io.Writer) error {
	return r.startWithReceipt(ctx, sb, log, new(bool), nil)
}

func (r *Runtime) startWithReceipt(ctx context.Context, sb *Sandbox, log io.Writer, createdHold *bool, beforeLogin func(context.Context, *Sandbox) error) error {
	var a startAttempt
	err := r.startWithAttempt(ctx, sb, log, &a, beforeLogin)
	*createdHold = a.holdCreated
	return err
}

func (r *Runtime) startWithAttempt(ctx context.Context, sb *Sandbox, log io.Writer, a *startAttempt, beforeLogin func(context.Context, *Sandbox) error) error {
	a.holdCreated, a.wasRunning = false, false
	if usesLima && r.limaService != nil {
		return r.startLima(ctx, sb, log, a, beforeLogin)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var ports Ports
	var initial holdOwnerRecord
	if r.startFn == nil {
		if err := r.requireWSL(); err != nil {
			return err
		}
		if !r.Registered(sb) {
			return fmt.Errorf("sbx: sandbox %s has no distribution; create it again", sb.Name)
		}
		if err := r.verifyBoundWSLRegistration(sb); err != nil {
			return err
		}
	}
	// A missing sleep process does not prove WSL is down. Other shells
	// or background jobs may already be keeping the distribution alive.
	if r.startFn == nil || r.runningFn != nil || r.runningContextFn != nil {
		up, err := r.ObserveContext(ctx, sb)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("启动前无法核实 WSL 运行状态，已取消启动")
		}
		a.wasRunning = up
	}
	if r.startFn != nil {
		if err := r.startFn(ctx, sb, log); err != nil {
			return err
		}
		a.holdCreated = true
	} else {
		// 已有完整且仍存活的 hold 归属记录时，重复 Start 不再创建第二个 sleep。
		created, err := r.ensureHoldSession(sb)
		if err != nil {
			return err
		}
		a.holdCreated = created
		initial, err = r.liveHoldRecord(sb)
		if err != nil {
			return err
		}
		if initial.PID == 0 {
			return errors.New("无法确认 WSL 保活进程，未开启 SSH 登录")
		}
		if err := r.waitSystemd(ctx, sb); err != nil {
			return err
		}
		if err := r.verifyStartupHold(sb, initial); err != nil {
			return err
		}
		if added, err := r.ensureGuestSelfName(ctx, sb); err != nil && log != nil {
			fmt.Fprintln(log, err)
		} else if added && log != nil {
			fmt.Fprintln(log, "已补全 WSL 自动生成的本机名映射。")
		}
		ports, err = r.Paths.LookupPorts(sb.ID)
		if err != nil {
			return err
		}
	}
	if beforeLogin != nil {
		if err := beforeLogin(ctx, sb); err != nil {
			return err
		}
	}
	// A cancellation during the final readiness check must not publish
	// the SSH marker, even when the guest operation completed successfully.
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.startFn != nil {
		if r.publishLoginFn != nil {
			return r.publishLoginFn(sb)
		}
		return nil
	}
	// The startup gate can include a lengthy proxy check. Never expose a
	// listener if its reservation changed while that check was in progress.
	current, err := r.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	if current != ports {
		return errors.New("启动期间沙箱端口记录已变更，未开启 SSH 登录")
	}
	if err := r.verifyStartupHold(sb, initial); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.setupLogin(sb, ports.SSH); err != nil {
		return err
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if portsOpen(ports.SSH) {
			return r.verifyStartupHold(sb, initial)
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return fmt.Errorf("sbx: sshd did not answer on port %d", ports.SSH)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// holdOwnerRecord is the complete ownership evidence for a detached hold
// session. The plain PID file remains for legacy Stop paths; the sidecar
// prevents a recycled PID from being treated as the current holder.
type holdOwnerRecord struct {
	PID          int    `json:"pid"`
	CreatedAtMS  int64  `json:"created_at_ms,omitempty"`
	SandboxID    string `json:"sandbox_id"`
	Distribution string `json:"distribution"`
	Command      string `json:"command,omitempty"`
}

func (r *Runtime) holdPIDPath(sb *Sandbox) string {
	return filepath.Join(r.Paths.RuntimeDir(sb.ID), "hold.pid")
}

func (r *Runtime) holdOwnerPath(sb *Sandbox) string {
	return r.holdPIDPath(sb) + ".owner"
}

// A legacy plain PID remains usable only if the sidecar is absent. A
// contradictory or unreadable record is never evidence of a managed hold.
func (r *Runtime) holdSessionOwned(sb *Sandbox) bool {
	owned, _ := r.inspectHoldSession(sb)
	return owned
}

func (r *Runtime) inspectHoldSession(sb *Sandbox) (bool, error) {
	if usesLima && r.limaService != nil {
		state, e := r.limaState(sb)
		if e != nil || state != RuntimeInstalled {
			return false, e
		}
		return r.Observe(sb)
	}
	rec, err := r.liveHoldRecord(sb)
	return rec.PID != 0, err
}

func (r *Runtime) verifyStartupHold(sb *Sandbox, initial holdOwnerRecord) error {
	current, err := r.liveHoldRecord(sb)
	if err != nil {
		return err
	}
	if initial.PID == 0 || current != initial {
		return errors.New("启动期间 WSL 保活进程已退出或归属发生变化")
	}
	return nil
}

func (r *Runtime) liveHoldRecord(sb *Sandbox) (holdOwnerRecord, error) {
	pidBytes, err := os.ReadFile(r.holdPIDPath(sb))
	if errors.Is(err, os.ErrNotExist) {
		return holdOwnerRecord{}, nil
	}
	if err != nil {
		return holdOwnerRecord{}, fmt.Errorf("读取 WSL 保活进程记录失败：%w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	// Windows process IDs are DWORDs. Do not truncate an out-of-range PID
	// to the ID of an unrelated live process.
	if err != nil || pid <= 0 || uint64(pid) > 1<<32-1 || !processAlive(pid) {
		return holdOwnerRecord{}, nil
	}
	ownerBytes, err := os.ReadFile(r.holdOwnerPath(sb))
	if errors.Is(err, os.ErrNotExist) {
		return holdOwnerRecord{PID: pid}, nil
	}
	if err != nil {
		return holdOwnerRecord{}, fmt.Errorf("读取 WSL 保活进程归属失败：%w", err)
	}
	var owner holdOwnerRecord
	if json.Unmarshal(ownerBytes, &owner) != nil || owner.PID != pid || owner.CreatedAtMS < 0 {
		return holdOwnerRecord{}, nil
	}
	if owner.SandboxID != sb.ID || !wsl2.SameWSLDistroName(owner.Distribution, sb.DistroName()) ||
		(owner.Command != "" && owner.Command != "sleep infinity") {
		return holdOwnerRecord{}, nil
	}
	if owner.CreatedAtMS > 0 {
		actual := processCreationMS(pid)
		if actual <= 0 {
			return holdOwnerRecord{}, errors.New("无法核实 WSL 保活进程创建时间")
		}
		if actual != owner.CreatedAtMS {
			return holdOwnerRecord{}, nil
		}
	}
	return owner, nil
}

// ensureHoldSession starts a hold only when no owned live hold exists. It
// returns true when this call created the session.
func (r *Runtime) ensureHoldSession(sb *Sandbox) (bool, error) {
	if owned, err := r.inspectHoldSession(sb); err != nil || owned {
		return false, err
	}
	if err := r.hold(sb); err != nil {
		return false, err
	}
	return true, nil
}

// hold starts a detached session on the distribution. WSL stops a
// distribution some seconds after its last session ends; an idle sleep in a
// session of its own keeps the guest running until it is stopped.
func (r *Runtime) hold(sb *Sandbox) error {
	if r.holdFn != nil {
		return r.holdFn(sb)
	}
	if err := os.MkdirAll(r.Paths.RuntimeDir(sb.ID), 0o755); err != nil {
		return err
	}
	if err := r.checkHoldDestination(sb); err != nil {
		return err
	}
	distro := sb.DistroName()
	cmd, err := wsl2.NewCommand("-d", distro, "-u", "root", "--", "sleep", "infinity")
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("sbx: start distribution %s: %w", distro, err)
	}
	if err := r.publishHoldSession(sb, cmd.Process.Pid); err != nil {
		// Only reap the child returned by Start. No PID read from disk
		// authorizes stopping a process or the distribution.
		if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			_ = cmd.Process.Release()
			return errors.Join(err, killErr)
		}
		_ = cmd.Wait()
		return err
	}
	return cmd.Process.Release()
}

func (r *Runtime) checkHoldDestination(sb *Sandbox) error {
	for _, path := range []string{r.holdOwnerPath(sb), r.holdPIDPath(sb)} {
		st, e := os.Lstat(path)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil || !st.Mode().IsRegular() {
			return errors.New("WSL 保活进程记录位置不可用")
		}
	}
	data, err := os.ReadFile(r.holdOwnerPath(sb))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var prior holdOwnerRecord
	if err != nil || json.Unmarshal(data, &prior) != nil || prior.SandboxID != sb.ID ||
		!wsl2.SameWSLDistroName(prior.Distribution, sb.DistroName()) {
		return errors.New("无法核实原有 WSL 保活记录的归属，未覆盖")
	}
	return nil
}

// Service.Start, Stop and Rebuild hold the same per-sandbox operation lock.
// Publish the complete owner first so a concurrent reader never sees a new
// PID with a missing sidecar and treats it as an older, PID-only record.
func (r *Runtime) publishHoldSession(sb *Sandbox, pid int) error {
	if err := r.checkHoldDestination(sb); err != nil {
		return err
	}
	if owned, err := r.inspectHoldSession(sb); err != nil {
		return err
	} else if owned {
		return ErrSandboxOpBusy
	}
	owner := holdOwnerRecord{
		PID:          pid,
		CreatedAtMS:  processCreationMS(pid),
		SandboxID:    sb.ID,
		Distribution: sb.DistroName(),
		Command:      "sleep infinity",
	}
	if owner.CreatedAtMS <= 0 || !processAlive(pid) {
		return errors.New("无法核实新建的 WSL 保活进程")
	}
	if err := writeJSONAtomic(r.holdOwnerPath(sb), owner); err != nil {
		return fmt.Errorf("保存 WSL 保活进程归属失败：%w", err)
	}
	// A JSON integer retains the plain decimal format used by legacy builds.
	if err := writeJSONAtomic(r.holdPIDPath(sb), pid); err != nil {
		return fmt.Errorf("保存 WSL 保活进程编号失败：%w", err)
	}
	return nil
}

// RuntimeObserve returns one consistent registration+running evidence pair.
// Any WSL query error (registration OR process state) yields RuntimeUnknown
// and a non-nil error; callers must treat it as "cannot confirm", never as
// Absent/Stopped, and must not delete directories, release ports or remove DB
// rows on that evidence.
func (r *Runtime) RuntimeObserve(sb *Sandbox) (state RuntimeState, running bool, err error) {
	if r == nil || sb == nil {
		return RuntimeUnknown, false, errors.New("运行时不可用或沙箱为空，无法确认状态")
	}
	state, err = r.QueryRuntimeState(sb)
	if err != nil {
		return RuntimeUnknown, false, err
	}
	if state != RuntimeInstalled {
		// Absent (or a preparing placeholder) cannot have a live guest process.
		return state, false, nil
	}
	running, err = r.Observe(sb)
	if err != nil {
		return RuntimeUnknown, false, err
	}
	return state, running, nil
}

// Existing installations without a placement record retain their original
// start/stop behavior. Deletion and rebuilding pin a verified legacy location
// first, so an intervening replacement cannot inherit the stop request.
func (r *Runtime) verifyBoundWSLRegistration(sb *Sandbox) error {
	if usesLima && r.limaService != nil {
		_, err := r.limaPlacement(sb)
		return err
	}
	if r.wslStore == nil {
		return nil
	}
	_, bound, err := r.storedWSLPlacement(sb.ID)
	if err != nil || !bound {
		return err
	}
	_, err = r.registeredPlacement(sb)
	return err
}

// Keep the stopped generation's file contents for comparison. Rechecking a
// live PID here would fail for a normal stop, when the process has exited.
type stoppedHoldFiles struct{ pid, owner string }

func (r *Runtime) stopHoldFiles(sb *Sandbox) (stoppedHoldFiles, error) {
	var f stoppedHoldFiles
	for path, out := range map[string]*string{r.holdPIDPath(sb): &f.pid, r.holdOwnerPath(sb): &f.owner} {
		st, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return f, errors.New("WSL 保活记录位置异常，已保留原记录")
		}
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) == 0 {
			return f, errors.New("无法读取 WSL 保活记录，已保留原记录")
		}
		*out = string(raw)
	}
	var pid int
	if f.pid != "" {
		var err error
		pid, err = strconv.Atoi(strings.TrimSpace(f.pid))
		if err != nil || pid <= 0 || uint64(pid) > 1<<32-1 {
			return f, errors.New("WSL 保活进程编号无效，已保留原记录")
		}
	}
	if f.owner != "" {
		var o holdOwnerRecord
		if json.Unmarshal([]byte(f.owner), &o) != nil || o.PID <= 0 || uint64(o.PID) > 1<<32-1 ||
			(pid != 0 && pid != o.PID) || o.CreatedAtMS < 0 || o.SandboxID != sb.ID ||
			!wsl2.SameWSLDistroName(o.Distribution, sb.DistroName()) ||
			(o.Command != "" && o.Command != "sleep infinity") {
			return f, errors.New("WSL 保活记录归属不匹配，已保留原记录")
		}
	}
	return f, nil
}

func (r *Runtime) clearStoppedHold(sb *Sandbox, before stoppedHoldFiles) error {
	if before == (stoppedHoldFiles{}) {
		return nil
	}
	current, err := r.stopHoldFiles(sb)
	if err != nil {
		return err
	}
	if current != before {
		return errors.New("停止期间 WSL 保活记录已变化，未清理新记录")
	}
	if before.pid != "" {
		if err := os.Remove(r.holdPIDPath(sb)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("删除 WSL 保活进程编号失败，已保留归属记录：%w", err)
		}
	}
	// Never strand a plain PID: older releases would trust it as a legacy
	// session. A failed sidecar removal can be retried while WSL is stopped.
	remaining, err := r.stopHoldFiles(sb)
	if err != nil {
		return err
	}
	if remaining.pid != "" || remaining.owner != before.owner {
		return errors.New("无法确认 WSL 保活进程编号已移除或归属已变化，已保留记录")
	}
	if before.owner != "" {
		if err := os.Remove(r.holdOwnerPath(sb)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("清理 WSL 保活归属记录失败：%w", err)
		}
	}
	return nil
}

// Stop terminates the sandbox's distribution. The hold session ends with it.
// A query failure is propagated: the caller must not mark the sandbox stopped
// or proceed to delete resources on an unknown runtime.
func (r *Runtime) Stop(sb *Sandbox) error {
	if r == nil {
		return nil
	}
	if sb == nil {
		return errors.New("沙箱为空，无法确认停止目标")
	}
	if usesLima && r.limaService != nil {
		if fresh, err := r.limaService.webOnlyUnprovisioned(sb); err != nil || fresh {
			return err
		}
		return r.stopLima(sb)
	}
	files, err := r.stopHoldFiles(sb)
	if err != nil {
		return err
	}
	if r.stopFn != nil {
		if err := r.stopFn(sb); err != nil {
			return err
		}
	} else {
		running, err := r.Observe(sb)
		if err != nil {
			return fmt.Errorf("无法确认发行版运行状态，未执行停止：%w", err)
		}
		if running || files != (stoppedHoldFiles{}) {
			if err := r.verifyBoundWSLRegistration(sb); err != nil {
				return err
			}
		}
		if running {
			if out, err := wsl2.Terminate(sb.DistroName()); err != nil {
				return fmt.Errorf("sbx: stop distribution: %v: %s", err, strings.TrimSpace(out))
			}
		}
	}
	return r.clearStoppedHold(sb, files)
}

// DeleteRuntime unregisters the sandbox's distribution and removes all its files.
func (r *Runtime) Delete(sb *Sandbox) error {
	return r.DeleteRuntime(sb, true)
}

// DeleteRuntimeResult describes a delete attempt so callers can distinguish
// "unregistered but host cleanup failed" from "the old entity is still here".
type DeleteRuntimeResult struct {
	// Dirs are the host directories the delete touched. When KeepHostDirs was
	// requested they are left on disk (moved aside by the caller) instead of
	// removed.
	Dirs []string
	// QueryError is non-nil when the initial registration query failed. The
	// legacy delete still attempts unregister/cleanup, but callers must not
	// treat this as a confirmed absence.
	QueryError error
	// DeleteError is the first unregister/removal error.
	DeleteError error
	// GoneUnconfirmed is true when registration is gone but the guest process
	// state could not be confirmed or the distro is still running. Directories
	// were NOT removed in that case.
	GoneUnconfirmed bool
}

// DeleteRuntime unregisters the sandbox's distribution. When removePersistent
// is false the host-side persistent data directory is kept.
func (r *Runtime) DeleteRuntime(sb *Sandbox, removePersistent bool) error {
	return r.DeleteRuntimeEx(sb, removePersistent, false).DeleteError
}

// DeleteRuntimeEx is the explicit form of DeleteRuntime. When keepHostDirs is
// true the runtime/browser/ssh directories are not removed; the caller moves
// them aside for diagnostics and removes them only after the replacement
// generation is healthy.
func (r *Runtime) DeleteRuntimeEx(sb *Sandbox, removePersistent, keepHostDirs bool) DeleteRuntimeResult {
	if r.deleteHook != nil {
		return DeleteRuntimeResult{DeleteError: r.deleteHook(sb, removePersistent)}
	}
	var res DeleteRuntimeResult
	distro := sb.DistroName()
	// Step 1: one registration observation. A query error is Unknown: do not
	// terminate/unregister/remove anything; the caller retains the row, ports
	// and directories and can retry after WSL recovers.
	state, qerr := r.QueryRuntimeState(sb)
	if qerr != nil {
		res.QueryError = qerr
		res.DeleteError = fmt.Errorf("无法确认发行版 %s 状态，已拒绝删除：%w", distro, qerr)
		return res
	}
	mac := usesLima && r.limaService != nil
	if mac && sb.webOnly() {
		if fresh, err := r.limaService.webOnlyUnprovisioned(sb); err != nil || !fresh {
			res.DeleteError = errors.New("未确认仅浏览器沙箱无虚拟机，已保留数据")
			return res
		}
	} else if mac {
		if err := r.removeLima(sb); err != nil {
			res.DeleteError = err
			return res
		}
	} else if state == RuntimeInstalled {
		// Step 2: best-effort stop request. Unregister is still attempted when
		// terminate reports the distro already gone, but an unregister failure
		// blocks all directory removal.
		if r.wslStore != nil {
			if _, err := r.preflightWSLRemoval(sb, true); err != nil {
				res.DeleteError = err
				return res
			}
		}
		if r.unregisterFn == nil {
			_, _ = wsl2.Terminate(distro)
		}
		if r.wslStore != nil {
			if _, err := r.preflightWSLRemoval(sb, true); err != nil {
				res.DeleteError = err
				return res
			}
		}
		var unregisterErr error
		if r.unregisterFn != nil {
			unregisterErr = r.unregisterFn(distro)
		} else if out, err := wsl2.Unregister(distro); err != nil {
			unregisterErr = fmt.Errorf("sbx: unregister distribution: %v: %s", err, strings.TrimSpace(out))
		}
		if unregisterErr != nil {
			res.DeleteError = unregisterErr
			return res
		}

		// Positive post-unregister registration confirmation. A transient
		// query error or a still-registered distro must block host cleanup.
		postState, postErr := r.QueryRuntimeState(sb)
		if postErr != nil || postState != RuntimeAbsent {
			res.QueryError = postErr
			res.GoneUnconfirmed = true
			res.DeleteError = fmt.Errorf("注销后仍无法确认发行版已移除（state=%s），拒绝清理目录", postState)
			return res
		}
	}
	dirs := []string{r.Paths.RuntimeDir(sb.ID), r.Paths.BrowserDir(sb.ID), filepath.Join(r.Paths.SSHAccessDir(), sb.ID)}
	if removePersistent {
		dirs = append(dirs, r.Paths.PersistentDir(sb.ID))
	}
	res.Dirs = dirs

	// Step 3: confirm the guest process is actually gone before any host
	// cleanup. Unknown/error or still-running blocks removal.
	running, oerr := r.Observe(sb)
	if oerr != nil {
		res.QueryError = oerr
		res.GoneUnconfirmed = true
		res.DeleteError = fmt.Errorf("注销后无法确认进程已退出，拒绝清理目录：%w", oerr)
		return res
	}
	if running {
		res.GoneUnconfirmed = true
		res.DeleteError = errors.New("发行版仍在运行或进程状态未知，拒绝清理目录")
		return res
	}

	if r.wslStore != nil && !mac {
		p, err := r.preflightWSLRemoval(sb, false)
		if err != nil {
			res.DeleteError = err
			return res
		}
		if err := r.finishWSLRemoval(sb, p); err != nil {
			res.DeleteError = err
			return res
		}
	}
	if keepHostDirs {
		// Leave the directories in place; the caller renames them aside.
		return res
	}
	var first error
	for _, dir := range dirs {
		var err error
		if r.removeAllFn != nil {
			err = r.removeAllFn(dir)
		} else {
			err = os.RemoveAll(dir)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	res.DeleteError = first
	return res
}

// HostKey returns the guest's public host key, as sshd presents it.
func (r *Runtime) HostKey(sb *Sandbox) (string, error) {
	return r.hostKeyContext(context.Background(), sb)
}

func (r *Runtime) hostKeyContext(ctx context.Context, sb *Sandbox) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if usesLima && r.limaService != nil {
		return (limaBootstrap{r: r, sb: sb}).step(ctx, "读取 SSH 主机公钥", "cat /etc/ssh/ssh_host_ed25519_key.pub", 15)
	}
	out, err := wsl2.DistroCommand(sb.DistroName(), "cat", "/etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		return "", fmt.Errorf("sbx: read host key: %v: %s", err, strings.TrimSpace(out))
	}
	return strings.TrimSpace(out), nil
}

// Exec runs a command in the guest as the workspace user and returns its
// output. It is how the guest is inspected without going through SSH.
func (r *Runtime) Exec(sb *Sandbox, args ...string) (string, error) {
	guestArgs := guestExecEnvArgs(sb, args)
	if r != nil && r.execFn != nil {
		return r.execFn(sb, guestArgs...)
	}
	return wsl2.RunCommandOutput(wsl2.Exec(sb.DistroName(), guestArgs...)...)
}

// RootExec runs a shell script in the guest as root.
func (r *Runtime) RootExec(sb *Sandbox, script string) (string, error) {
	script = wrapGuestLocaleScript(sb, script)
	if r != nil && r.rootExecFn != nil {
		return r.rootExecFn(sb, script)
	}
	return wsl2.RunAsRoot(sb.DistroName(), script)
}

// Script runs a multi-line shell script in the guest as the workspace account.
// The script goes in on standard input: wsl.exe re-parses its own command line,
// so a script with newlines or quotes must not travel as an argument.
func (r *Runtime) Script(sb *Sandbox, script string) (string, error) {
	script = wrapGuestLocaleScript(sb, script)
	if r != nil && r.scriptFn != nil {
		return r.scriptFn(sb, script)
	}
	return wsl2.Run(sb.DistroName(), script)
}

// Shell returns the command that opens an interactive shell in the sandbox,
// with the caller's terminal.
func (r *Runtime) Shell(sb *Sandbox) *exec.Cmd {
	cmd, _ := wsl2.StdioCommand("-d", sb.DistroName(), "--cd", "~")
	return cmd
}

// SSH returns the command that enters the sandbox over SSH, with the caller's
// terminal. access is the record written when the sandbox was started.
func (r *Runtime) SSH(access SSHAccessConfig) *exec.Cmd {
	cmd := exec.Command("ssh", "-F", access.Config, access.Alias)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd
}
