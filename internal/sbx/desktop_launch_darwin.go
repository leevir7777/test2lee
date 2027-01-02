package sbx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"golang.org/x/sys/unix"
)

type macIsolationResult string

const (
	macIsolationOK      macIsolationResult = "available"
	macIsolationDenied  macIsolationResult = "policy rejected"
	macIsolationTimeout macIsolationResult = "timeout"
	macIsolationTempDir macIsolationResult = "temporary storage unavailable"
	macIsolationFailed  macIsolationResult = "probe unavailable"
)

type macIsolationCache struct {
	mu     sync.Mutex
	result macIsolationResult
	until  time.Time
}

// Concurrent status reads share a single probe. A timeout, interrupted command
// or temporary disk error must never lock out a later retry or admit a launch.
func (c *macIsolationCache) check(now func() time.Time, probe func() macIsolationResult) macIsolationResult {
	requested := now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if requested.Before(c.until) {
		return c.result
	}
	c.result = probe()
	c.until = now()
	if c.result == macIsolationOK || c.result == macIsolationDenied {
		c.until = c.until.Add(time.Minute)
	}
	return c.result
}

var desktopIsolationCache macIsolationCache

func macDesktopIsolation() macIsolationResult {
	return desktopIsolationCache.check(time.Now, probeMacDesktopIsolation)
}

func macDesktopIsolationAvailable() bool {
	return macDesktopIsolation() == macIsolationOK
}

// Exercise two inert commands before downloading or creating a profile.
// A successful probe never replaces the real launch policy and peer checks.
func probeMacDesktopIsolation() macIsolationResult {
	return probeMacDesktopIsolationContext(context.Background())
}

func probeMacDesktopIsolationContext(parent context.Context) macIsolationResult {
	ctx, stop := context.WithTimeout(parent, 4*time.Second)
	defer stop()
	if ctx.Err() != nil {
		return macIsolationFailed
	}
	// Identical nested profiles can succeed when the real policies cannot.
	// Exercise the actual outer policy and an inert, distinct inner policy.
	root, err := os.MkdirTemp("/private/tmp", "lee-isolation-")
	if err != nil {
		return macIsolationTempDir
	}
	defer os.RemoveAll(root)
	local := filepath.Join(root, "local")
	home := macDesktopHome(Paths{Local: local}, "test")
	if os.MkdirAll(home, 0700) != nil {
		return macIsolationTempDir
	}
	args := macDesktopPolicyArgs(local, filepath.Join(root, "roaming"), home, "test", filepath.Join(root, "claude"), 1)
	run := func(argv ...string) macIsolationResult {
		cmd := exec.CommandContext(ctx, macSandboxTool, argv...)
		cmd.Dir = home
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + home}
		cmd.WaitDelay = time.Second
		var err error
		if runtime.GOARCH == "arm64" {
			cmd.Env = append(cmd.Env, "LC_ALL=C")
			// Output keeps bounded stderr on ExitError. Never log it.
			_, err = cmd.Output()
		} else {
			err = cmd.Run()
		}
		if ctx.Err() != nil {
			return macIsolationTimeout
		}
		if err == nil {
			return macIsolationOK
		}
		var exited *exec.ExitError
		if errors.As(err, &exited) && exited.Exited() &&
			(runtime.GOARCH != "arm64" || macSandboxPermissionDenied(exited.Stderr)) {
			return macIsolationDenied
		}
		return macIsolationFailed
	}
	if runtime.GOARCH == "arm64" {
		return macArmIsolationControls(args, run)
	}
	return run(append(args, macSandboxTool, "-p", macDesktopChildProbe, "/usr/bin/true")...)
}

func macSandboxPermissionDenied(stderr []byte) bool {
	switch strings.TrimSpace(string(stderr)) {
	case "sandbox-exec: sandbox_apply: Operation not permitted", "sandbox-exec: sandbox_apply: Permission denied",
		"sandbox-exec: sandbox_init: Operation not permitted", "sandbox-exec: sandbox_init: Permission denied":
		return true
	}
	return false
}

// Only a verified pair of working controls can establish a nested denial.
// A broken standalone policy is inconclusive and always blocks launch.
func macArmIsolationControls(outer []string, run func(...string) macIsolationResult) macIsolationResult {
	inner := []string{"-p", macDesktopChildProbe, "/usr/bin/true"}
	for _, control := range [][]string{inner, append(outer, "/usr/bin/true")} {
		switch run(control...) {
		case macIsolationOK:
		case macIsolationTimeout:
			return macIsolationTimeout
		default:
			return macIsolationFailed
		}
	}
	return run(append(append(outer, macSandboxTool), inner...)...)
}

func (s *Service) requireMacDesktopIsolation() error {
	switch macDesktopIsolation() {
	case macIsolationOK:
		return nil
	case macIsolationDenied:
		return errors.New(s.restartMessage(macDesktopIsolationMessage, "This Mac could not apply both app and network isolation. Launch blocked."))
	default:
		return errors.New(s.restartMessage(macIsolationRetry, "The isolation check did not finish. Launch blocked. Check again."))
	}
}

// An explicit OS egress boundary is required in addition to the Electron
// flag and HTTP environment. In particular a component ignoring those proxy
// settings must not be able to open an Internet connection on its own.
// No fallback to an unconstrained process if sandbox-exec is unavailable.
const macDesktopPolicy = `(version 1)
(allow default)
(deny network-outbound (remote ip "*:*"))
(deny network-inbound (local ip "*:*"))
(deny network-bind (local ip "*:*"))
(allow network-outbound (remote tcp "localhost:%d"))
(deny file-read* file-write* (subpath (param "LEE_LOCAL")) (subpath (param "LEE_ROAMING")) (subpath (param "HOST_CLAUDE")))
; realpath(3) needs the metadata of each directory leading to the application and its own profile.
; No directory enumeration, sibling data or writes are granted on these ancestors.
(allow file-read-metadata (literal (param "LEE_LOCAL")) (literal (param "LEE_ASSETS")) (literal (param "LEE_VERSION")) (literal (param "LEE_BROWSERS")) (literal (param "LEE_BOX")))
(allow file-read* (subpath (param "LEE_APP")))
(allow file-read* file-write* (subpath (param "LEE_HOME")))
`

func macDesktopHome(p Paths, id string) string {
	return claudeinject.DefaultManagedDir(p.BrowserDir(id))
}

const macSandboxTool = "/usr/bin/sandbox-exec"
const macDesktopChildProbe = "(version 1)(allow default)(deny network*)"

func macDesktopPolicyArgs(local, roaming, home, id, hostClaude string, port int) []string {
	canon := Paths{Local: local}
	return []string{
		"-D", "LEE_LOCAL=" + local, "-D", "LEE_ROAMING=" + roaming, "-D", "LEE_HOME=" + home,
		"-D", "LEE_ASSETS=" + filepath.Dir(macDesktopRoot(local)), "-D", "LEE_VERSION=" + macDesktopRoot(local),
		"-D", "LEE_BROWSERS=" + canon.BrowsersDir(), "-D", "LEE_BOX=" + canon.BrowserDir(id),
		"-D", "LEE_APP=" + filepath.Join(macDesktopRoot(local), "Claude.app"), "-D", "HOST_CLAUDE=" + hostClaude,
		"-p", fmt.Sprintf(macDesktopPolicy, port),
	}
}

func macDesktopCommand(p Paths, id string, st DesktopStatus, settings *desktopLaunchSettings, t *desktopTunnel) (*exec.Cmd, string, error) {
	return macDesktopCommandForMode(p, id, st, settings, t, false)
}

// macDesktopInstallForLaunch resolves the Claude bundle to stage and inject.
//
// The Code Sandbox alignment starts from the system installation at
// /Applications/Claude.app (claudeinject.Locate). When the sandbox's own
// code-sign-verified pinned package is ready (the download/import flow under
// desktop-assets, used by CI and isolated installs), it is used as the
// fallback so the launch stays verifiable and the per-sandbox private copy
// is still staged from a trusted original.
func macDesktopInstallForLaunch(st DesktopStatus) (*claudeinject.DesktopInstall, error) {
	if install, err := claudeinject.Locate(); err == nil && install != nil && install.Exe != "" {
		return install, nil
	}
	if st.packageReady() && st.Exe != "" {
		// st.Exe = <root>/Claude.app/Contents/MacOS/Claude
		resources := filepath.Join(filepath.Dir(filepath.Dir(st.Exe)), "Resources")
		if info, err := os.Stat(resources); err == nil && info.IsDir() {
			return &claudeinject.DesktopInstall{
				Exe:          st.Exe,
				ResourcesDir: resources,
				Asar:         claudeinject.DefaultASAR(resources),
				Version:      st.Version,
			}, nil
		}
	}
	return nil, errDesktopInventoryChanged
}

// G1: macOS launch is the injected private copy. The sandbox-exec Seatbelt
// wrapper and the direct official-proxy exec are both replaced by
// claudeinject.Launch (VerifyOriginal -> StageInstall -> PrepareStaged ->
// Deploy). The proxy tunnel, process-ownership proof and route validation
// are unchanged; the command line still carries the exact
// --user-data-dir / --proxy-server switches desktopRelayArgs requires.
func macDesktopCommandForMode(p Paths, id string, st DesktopStatus, settings *desktopLaunchSettings, t *desktopTunnel, officialProxy bool) (*exec.Cmd, string, error) {
	_ = officialProxy
	if !desktopProfileSafe(p, id) || settings == nil || t == nil || t.listener == nil || t.ctx.Err() != nil {
		return nil, "", errDesktopProfile
	}
	local, e := filepath.EvalSymlinks(p.Local)
	if e != nil || local == "/" {
		return nil, "", errDesktopProfile
	}
	canon := Paths{Local: local}
	home := macDesktopHome(canon, id)
	profile := filepath.Join(home, "user-data")
	library := filepath.Join(home, "Library")
	for _, path := range []string{home, profile, library, filepath.Join(library, "Application Support"), filepath.Join(library, "Application Support", "Claude"), filepath.Join(library, "Caches"), filepath.Join(library, "Logs"), filepath.Join(library, "Preferences")} {
		if os.MkdirAll(path, 0700) != nil {
			return nil, "", errDesktopProfile
		}
		real, e := filepath.EvalSymlinks(path)
		if e != nil || real != path {
			return nil, "", errDesktopProfile
		}
	}
	if !desktopProfileSafe(p, id) {
		return nil, "", errDesktopProfile
	}
	install, e := macDesktopInstallForLaunch(st)
	if e != nil {
		return nil, "", e
	}
	if settings.socks <= 0 {
		return nil, "", errDesktopRouteChanged
	}

	endpoint := t.endpoint()
	// NewProfile derives the same managed directory as macDesktopHome from
	// the canonical browser root.
	sandboxRoot := canon.BrowserDir(id)
	managedDir := claudeinject.DefaultManagedDir(sandboxRoot)
	launchID := settings.launchID
	if launchID == "" {
		launchID = claudeinject.NewLaunchID()
	}
	proxyURL := fmt.Sprintf("socks5://127.0.0.1:%d", settings.socks)
	self, se := os.Executable()
	if se != nil {
		return nil, "", fmt.Errorf("%w: %v", errDesktopProfile, se)
	}
	split := claudeinject.NewSplitConfig(
		"claude", // the Claude Code CLI the Desktop spawns for Code tools
		[]string{self, "worker", "--sandbox", id},
		nil,
		launchID,
		DesktopVersion,
		filepath.Join(managedDir, "usage"),
	)
	prof, e := claudeinject.NewProfile(sandboxRoot, proxyURL, launchID, split)
	if e != nil {
		return nil, "", fmt.Errorf("%w: %v", errDesktopProfile, e)
	}
	prof.UserDataDir = profile
	if settings.timezone != "" {
		prof.Timezone = settings.timezone
	}
	if settings.lang != "" {
		prof.Language = settings.lang
		accept := settings.lang
		if base, _, ok := strings.Cut(settings.lang, "-"); ok {
			accept = settings.lang + "," + base
		}
		prof.AcceptLanguages = accept
		prof.Languages = desktopProfileLanguages(settings.lang, accept)
	}

	// extraArgs are appended verbatim after the staged executable. The HTTP
	// tunnel endpoint is the same value desktopRelayArgs checks against
	// t.endpoint(); --lang preserves the locale switch.
	cmd, e := claudeinject.Launch(install, managedDir, prof,
		"--user-data-dir="+profile,
		"--proxy-server="+endpoint,
		"--lang="+settings.lang)
	if e != nil {
		return nil, "", fmt.Errorf("%w: %v", errDesktopInventoryChanged, e)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	locale := strings.ReplaceAll(settings.lang, "-", "_") + ".UTF-8"
	// Keep the loopback HTTP proxy and POSIX locale in the process
	// environment. Launch already injects ALL_PROXY (socks5h), the CS_*
	// contract variables and TZ; these entries are appended last so they win.
	cmd.Env = append(cmd.Env,
		"CS_WORKER_GRANT="+split.WorkerGrant,
		"HTTP_PROXY="+endpoint,
		"HTTPS_PROXY="+endpoint,
		"http_proxy="+endpoint,
		"https_proxy="+endpoint,
		"LANG="+locale,
		"LC_ALL="+locale)
	return cmd, profile, nil
}

func ownsDesktopProcess(pid int, started int64, profile, exe string) bool {
	return ownsMacDesktopRelay(pid, started, profile, exe, "")
}

func ownsMacDesktopRelay(pid int, started int64, profile, exe, endpoint string) bool {
	if pid < 2 || started <= 0 || processCreationMS(pid) != started || !filepath.IsAbs(profile) || !filepath.IsAbs(exe) {
		return false
	}
	actual, args, e := macArgs(pid)
	if e != nil || actual != exe || processCreationMS(pid) != started {
		return false
	}
	return desktopRelayArgs(args, profile, endpoint)
}

// lsof returns both endpoints. Only the exact client->relay tuple counts,
// and its process must still belong to our same-user signed process tree.
func macDesktopPeerPID(out []byte, client, relay string) int {
	pid, owner := 0, 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "p") {
			pid, _ = strconv.Atoi(line[1:])
		}
		if line == "n"+client+"->"+relay {
			if pid <= 1 || owner != 0 && owner != pid {
				return 0
			}
			owner = pid
		}
	}
	return owner
}

type macDesktopIdentity struct {
	pid            int
	started        int64
	profile, image string
	endpoint       string
	releaseTemp    func()
	peerAudit      *desktopTunnel
}

var macCheckRunning func(pid int, requirement string) bool

func (i macDesktopIdentity) acceptsPeer(peer int, epoch int64) bool {
	if epoch <= 0 || macStart(peer) != epoch || !i.owns() {
		return false
	}
	if !limaARMGuest {
		return true
	}
	if macCheckRunning == nil {
		return false
	}
	image := processExecutablePath(peer)
	requirement := macDesktopRequirement
	if peer != i.pid {
		if !desktopEmbeddedHelper(i.image, image) {
			return false
		}
		requirement = macDesktopPublisher
	} else if image != i.image {
		return false
	}
	return macCheckRunning(peer, requirement) && macStart(peer) == epoch &&
		processExecutablePath(peer) == image && i.owns()
}

func (i macDesktopIdentity) owns() bool {
	if limaARMGuest && i.endpoint == "" {
		return false
	}
	return ownsMacDesktopRelay(i.pid, i.started, i.profile, i.image, i.endpoint)
}
func (i macDesktopIdentity) peer(ctx context.Context, client, relay string) bool {
	host, port, e := net.SplitHostPort(client)
	if e != nil || host != "127.0.0.1" || limaARMGuest && i.endpoint != "http://"+relay || !i.owns() {
		return false
	}
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, e := exec.CommandContext(query, "/usr/sbin/lsof", "-nP", "-iTCP:"+port, "-sTCP:ESTABLISHED", "-Fpn").Output()
	if e != nil {
		if i.peerAudit != nil {
			i.peerAudit.peerLookupFailed.Add(1)
		}
		return false
	}
	peer := macDesktopPeerPID(out, client, relay)
	if peer < 2 {
		if i.peerAudit != nil {
			i.peerAudit.peerTupleMissing.Add(1)
		}
		return false
	}
	epoch := macStart(peer)
	for pid, n := peer, 0; pid > 1 && n < 24; n++ {
		if pid == i.pid {
			ok := i.acceptsPeer(peer, epoch)
			if !ok && i.peerAudit != nil {
				i.peerAudit.peerIdentityFailed.Add(1)
			}
			return ok
		}
		info, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if e != nil || int(info.Proc.P_pid) != pid || info.Eproc.Ucred.Uid != uint32(os.Geteuid()) {
			break
		}
		pid = int(info.Eproc.Ppid)
	}
	if i.peerAudit != nil {
		i.peerAudit.peerAncestryFailed.Add(1)
	}
	return false
}

// Electron's Unix-domain socket paths must fit even for deep sandbox roots.
// Hold a private, per-process directory and never remove a substituted path.
func macDesktopTemp(cmd *exec.Cmd) (func(), error) {
	dir, e := os.MkdirTemp("/private/tmp", "lee-")
	if e != nil {
		return nil, errDesktopCache
	}
	original, e := os.Lstat(dir)
	if e != nil || !original.IsDir() || original.Mode().Perm() != 0700 {
		return nil, errDesktopCache
	}
	cmd.Env = append(cmd.Env, "TMPDIR="+dir+"/")
	return func() {
		st, e := os.Lstat(dir)
		if e == nil && st.IsDir() && os.SameFile(st, original) {
			_ = os.RemoveAll(dir)
		}
	}, nil
}

func startMacDesktop(ctx context.Context, cmd *exec.Cmd, profile, exe string, relay *desktopTunnel) (macDesktopIdentity, error) {
	var endpoint string
	if limaARMGuest {
		if relay == nil || relay.listener == nil || relay.ctx.Err() != nil {
			return macDesktopIdentity{}, errDesktopRouteChanged
		}
		endpoint = relay.endpoint()
	}
	if ctx.Err() != nil {
		return macDesktopIdentity{}, ctx.Err()
	}
	release, e := macDesktopTemp(cmd)
	if e != nil {
		return macDesktopIdentity{}, e
	}
	// Capture the injected client's stderr beside the managed profile so the
	// audit/log dump on a silent startup failure can show the real JS/exit
	// reason instead of the fixed route-changed wording.
	if cmd.Stderr == nil {
		if stderr, se := os.OpenFile(filepath.Join(filepath.Dir(profile), "stderr.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); se == nil {
			cmd.Stderr = stderr
			defer stderr.Close()
		}
	}
	if cmd.Start() != nil {
		release()
		return macDesktopIdentity{}, errors.New("无法启动受限 Claude Desktop，未切换为直接启动")
	}
	// PID belongs to this unreaped exec.Cmd even while sandbox-exec is
	// entering the profile. Never signal any PID obtained by process name.
	limit := time.Now().Add(4 * time.Second)
	for time.Now().Before(limit) && ctx.Err() == nil {
		id := macDesktopIdentity{pid: cmd.Process.Pid, started: processCreationMS(cmd.Process.Pid), profile: profile, image: exe, endpoint: endpoint, releaseTemp: release}
		if id.owns() && (!limaARMGuest || id.acceptsPeer(id.pid, macStart(id.pid))) {
			return id, nil
		}
		time.Sleep(30 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	release()
	if ctx.Err() != nil {
		return macDesktopIdentity{}, ctx.Err()
	}
	return macDesktopIdentity{}, errors.New("未确认 Claude Desktop 独立进程，已取消启动")
}

// Evaluate the local consent while holding the same sandbox lock as the
// mode editor.
//
// G1: the Seatbelt sandbox-exec launch wrapper is no longer used. Both
// persisted consent modes start the injected private copy; the proxy
// tunnel, process-ownership and route checks remain the isolation boundary.
// The returned bool only selects legacy UX branches (authorization wait,
// startup-error wording) and the persisted mode is still validated here.
func (s *Service) macLaunchUsesOfficialProxy(sb *Sandbox) (bool, error) {
	if limaARMGuest {
		mode, err := s.desktopMode(sb)
		if err != nil {
			return false, err
		}
		return mode == desktopModeOfficialProxy, nil
	}
	return false, nil
}

func (s *Service) macDesktopModeMatches(sb *Sandbox, officialProxy bool) bool {
	if !limaARMGuest {
		return !officialProxy
	}
	mode, err := s.desktopMode(sb)
	return err == nil && (officialProxy && mode == desktopModeOfficialProxy || !officialProxy && mode == desktopModeStrict)
}

func (s *Service) macDesktopSessionMatches(id string, session *DesktopSession, officialProxy bool) bool {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	if session == nil || s.desktops[id] != session || session.cmd == nil || session.relay == nil || session.relay.ctx.Err() != nil {
		return false
	}
	// G1: every Mac launch is the injected staged executable, never the
	// sandbox-exec wrapper, so the command path is always the session image.
	// The officialProxy argument is retained for call-site compatibility.
	_ = officialProxy
	return session.image != "" && session.cmd.Path == session.image
}

func (s *Service) macDesktopAwaitingExit(id string) bool {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()
	sess := s.desktops[id]
	return sess != nil && desktopStateActive(sess.State) && sess.relay != nil && sess.relay.ctx.Err() != nil
}

func (s *Service) macDesktopExitPendingMessage() string {
	return s.restartMessage("此沙箱的 Claude Desktop 已断开代理，仍在等待退出。请在「窗口与会话」中完全退出后再打开。", "Claude Desktop in this sandbox is disconnected and still waiting to exit. Quit it in Windows and Sessions before reopening.")
}

func (s *Service) openMacDesktop(ctx context.Context, original *Sandbox, log func(string)) (func() error, error) {
	id := original.ID
	unlock, e := s.acquireSandboxOpLock(id, "claude-desktop", "")
	if e != nil {
		return nil, e
	}
	defer unlock()
	sb, e := s.get(id)
	if e != nil {
		return nil, e
	}
	if sb.webOnly() {
		return nil, errFullSandboxRequired
	}
	if sb.CreatedAt != original.CreatedAt || !desktopProfileSafe(s.Paths, id) {
		return nil, s.desktopRouteError(errDesktopProfile)
	}
	if limaARMGuest && s.macDesktopAwaitingExit(id) {
		return nil, errors.New(s.macDesktopExitPendingMessage())
	}
	officialProxy, e := s.macLaunchUsesOfficialProxy(sb)
	if e != nil {
		return nil, e
	}
	ports, e := s.Paths.LookupPorts(id)
	if e != nil {
		return nil, e
	}
	if sb.Status != StatusRunning || sb.CustomEgressID == "" || !ProxyRunning(ports) {
		return nil, errors.New(s.restartMessage("请先启动沙箱并选择代理出口。", "Start the sandbox and select a proxy first."))
	}
	launch := settingsForDesktop(sb, ports)
	launch.launchID = claudeinject.NewLaunchID()
	var ok bool
	launch.routeKey, ok = s.desktopRouteKey(ctx, sb, ports)
	if !ok {
		return nil, s.desktopRouteError(errDesktopRouteChanged)
	}
	if e = s.verifyLaunchRoute(sb, ports); e != nil {
		return nil, e
	}
	if sess := s.activeDesktop(id); sess != nil {
		if limaARMGuest && !s.macDesktopSessionMatches(id, sess, officialProxy) {
			return nil, s.desktopRouteError(errDesktopRouteChanged)
		}
		if e = s.checkDesktopSettings(sess, sb, ports); e != nil {
			return nil, e
		}
		ev := s.watchDesktopRoute(ctx, sb, "", 0)
		if e = desktopLaunchCheck(ev, sb); e != nil {
			return nil, s.desktopRouteError(e)
		}
		if !s.restoreDesktopWindow(sb, ev) {
			return nil, s.desktopRouteError(errDesktopOwnerActive)
		}
		return sess.wait, nil
	}
	if target, e := s.desktopForExit(ctx, sb); e != nil {
		return nil, e
	} else if target != nil {
		return nil, s.desktopRouteError(errDesktopOwnerActive)
	}
	// st remains the pinned-package audit used for version display and the
	// install/signature status. The injected launch can use either the system
	// /Applications install (claudeinject.Locate) or the verified package under
	// desktop-assets; only block when neither is usable.
	st := auditMacDesktop(ctx, macDesktopRoot(s.Paths.Local))
	install, installErr := macDesktopInstallForLaunch(st)
	if install == nil {
		if limaARMGuest && macAuditMessage(st.Issue, false) != "" {
			return nil, errors.New(macAuditMessage(st.Issue, s.Prefs().Language == "en-US"))
		}
		if installErr != nil && !errors.Is(installErr, errDesktopInventoryChanged) {
			return nil, errors.New(s.restartMessage("无法定位可用的 Claude Desktop 安装，请重新检测或安装。", "Could not locate a usable Claude Desktop installation. Re-check or install it."))
		}
		return nil, errors.New(s.restartMessage("请先安装已核验的 macOS 版 Claude Desktop。", "Install the verified macOS Claude Desktop package first."))
	}
	if st.Version == "" {
		st.Version = install.Version
	}
	if st.Exe == "" {
		st.Exe = install.Exe
	}
	if !s.verifyBrowserSOCKSDataPlane(ctx, sb, ports).OK() {
		return nil, errors.New(s.restartMessage("沙箱代理未通过连接检测，已取消启动。", "Sandbox proxy check failed. Launch cancelled."))
	}
	if e = s.confirmDesktopRoute(ctx, sb, ports, launch.routeKey); e != nil {
		return nil, s.desktopRouteError(e)
	}
	session := s.reserveDesktopSettings(id, launch)
	if session == nil {
		return nil, s.desktopRouteError(errDesktopOwnerActive)
	}
	tunnel, e := newDesktopTunnel(ports.BrowserSocks)
	if e != nil {
		s.finishDesktopStartFailure(id, e)
		return nil, e
	}
	fail := func(err error) (func() error, error) {
		_ = tunnel.Close()
		s.finishDesktopStartFailure(id, err)
		return nil, err
	}
	cmd, profile, e := macDesktopCommandForMode(s.Paths, id, st, launch, tunnel, officialProxy)
	if e != nil {
		return fail(e)
	}
	// The ownership proof compares the live process image against the staged
	// copy's executable (cmd.Path), which is exactly what Launch execs.
	image := cmd.Path
	if !s.macDesktopModeMatches(sb, officialProxy) {
		return fail(errDesktopRouteChanged)
	}
	authWait := armLaunchWait{eligible: limaARMGuest && officialProxy && macDesktopAuthorization() == 0}
	owner, e := startMacDesktop(ctx, cmd, profile, image, tunnel)
	if e != nil {
		return fail(e)
	}
	if e = s.rememberDesktopStart(id, launch, owner.pid, owner.started); e != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		owner.releaseTemp()
		return fail(errDesktopInventoryChanged)
	}
	s.desktopMu.Lock()
	session.PID, session.StartedMS = owner.pid, owner.started
	session.cmd, session.image, session.Profile, session.relay = cmd, image, profile, tunnel
	session.LaunchID, session.StagedPath = launch.launchID, image
	session.StartedAt = time.Now().UTC()
	s.desktopMu.Unlock()
	if limaARMGuest {
		owner.peerAudit = tunnel
	}
	go func() { defer owner.releaseTemp(); s.waitDesktop(id, session, cmd, tunnel) }()
	current := func(ctx context.Context) bool {
		return owner.owns() && s.macDesktopModeMatches(sb, officialProxy) && s.sameDesktopRoute(ctx, sb, ports, launch.routeKey) && s.verifyLaunchRoute(sb, ports) == nil
	}
	startFailure := func(ctx context.Context) string {
		if !owner.owns() {
			return "owner-lost (process exited)"
		}
		if !s.macDesktopModeMatches(sb, officialProxy) {
			return "mode-mismatch"
		}
		if !s.sameDesktopRoute(ctx, sb, ports, launch.routeKey) {
			return "route-key-mismatch"
		}
		if e := s.verifyLaunchRoute(sb, ports); e != nil {
			return "route-verify: " + e.Error()
		}
		return "none"
	}
	baseline := desktopRelayBaseline{relay: tunnel, received: tunnel.observedBytes()}
	tunnel.start(owner.peer, current)
	failReason := make(chan string, 1)
	go func() {
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-tunnel.ctx.Done():
				return
			case <-ticker.C:
				if !current(tunnel.ctx) {
					reason := startFailure(tunnel.ctx)
					select {
					case failReason <- reason:
					default:
					}
					if log != nil {
						log(s.restartMessage("启动巡检未通过："+reason+"。", "startup check failed: "+reason))
					}
					// Drop active streams immediately. Keep the port reserved
					// until this client exits so a second process cannot reuse it.
					tunnel.cancel()
					if officialProxy && owner.owns() {
						// Request a graceful exit of only this instance. Do not
						// signal another launch, even if the ID was reused.
						target := &workbenchDesktop{rec: desktopStartRecord{Sandbox: id, PID: owner.pid, CreatedMS: owner.started}, exe: owner.image}
						if e := s.closeMacDesktop(context.Background(), id, target, workbenchExitProgress{}); e != nil {
							message := s.macDesktopExitPendingMessage()
							s.desktopMu.Lock()
							if s.desktops[id] == session && desktopStateActive(session.State) && session.relay == tunnel {
								session.LastError = message
							}
							s.desktopMu.Unlock()
						}
					}
					return
				}
			}
		}
	}()
	// A running main process does not prove that Electron managed to
	// start a renderer. Verify both a real window and traffic from this
	// signed process tree before reporting a successful launch.
	startupError := func(reason error) (func() error, error) {
		tunnel.cancel()
		target := &workbenchDesktop{rec: desktopStartRecord{Sandbox: id, PID: owner.pid, CreatedMS: owner.started}, exe: owner.image}
		if err := s.closeMacDesktop(context.Background(), id, target, workbenchExitProgress{}); err != nil {
			if officialProxy && s.macDesktopAwaitingExit(id) {
				return nil, errors.Join(reason, errors.New(s.macDesktopExitPendingMessage()))
			}
			return nil, errors.Join(reason, err)
		}
		return nil, reason
	}
	ready := time.NewTicker(300 * time.Millisecond)
	defer ready.Stop()
	timeout := time.NewTimer(45 * time.Second)
	defer timeout.Stop()
	noticeAt := time.Now().Add(6 * time.Second)
	showNotice := officialProxy && log != nil
waitReady:
	for {
		select {
		case <-session.done:
			if session.waitErr != nil {
				return nil, errors.New(s.restartMessage("Claude Desktop 已在启动期间退出："+session.waitErr.Error()+"。", "Claude Desktop exited during startup: "+session.waitErr.Error()))
			}
			return nil, errors.New(s.restartMessage("Claude Desktop 已在启动期间退出。", "Claude Desktop exited during startup."))
		case <-ready.C:
			if owner.owns() && macDesktopWindow(owner.pid, 3)&3 == 1 && tunnel.observedBytes() > 0 {
				break waitReady
			}
			if showNotice && time.Now().After(noticeAt) {
				showNotice = false
				if owner.owns() && macDesktopWindow(owner.pid, 3)&1 == 0 {
					log(s.restartMessage("等待 Claude Desktop 显示窗口，请查看 macOS 是否有待处理的授权提示。", "Waiting for the Claude Desktop window. Check for pending macOS permission prompts."))
				}
			}
		case <-timeout.C:
			if officialProxy && owner.owns() {
				window := macDesktopWindow(owner.pid, 3)
				pending := authWait.eligible && macDesktopAuthorization() == 1
				if authWait.extend(pending, window, tunnel.accepted.Load()) {
					if log != nil {
						log(s.restartMessage("macOS 有待处理的授权窗口，请核对请求来源。", "A macOS authorization dialog is open. Check which app requested it."))
					}
					// Preserve all owner, proxy and route checks during this wait.
					timeout.Reset(75 * time.Second)
					continue
				}
				if authWait.extended && pending && window&1 == 0 && tunnel.accepted.Load() == 0 {
					return startupError(errors.New(s.restartMessage("macOS 授权窗口仍在显示，客户端未连接代理。本次连接已停止，请核对请求来源后重试。", "A macOS authorization dialog is still open. The app did not connect to the proxy. Connection stopped. Verify the request before retrying.")))
				}
				return startupError(s.macProxyStartupError(window, tunnel))
			}
			if owner.owns() && macDesktopWindow(owner.pid, 3)&3 == 1 {
				return startupError(errors.New(s.restartMessage("未能确认 Claude Desktop 经沙箱代理收到响应，已停止连接。", "No application response verified through the sandbox proxy. Connection stopped.")))
			}
			return startupError(errors.New(s.restartMessage("未能确认 Claude Desktop 窗口已正常打开，已停止连接。", "No usable Claude Desktop window was detected. Connection stopped.")))
		case <-tunnel.ctx.Done():
			reason := "unknown"
			select {
			case reason = <-failReason:
			default:
			}
			return startupError(fmt.Errorf("%w: %s", s.desktopRouteError(errDesktopRouteChanged), reason))
		case <-ctx.Done():
			return startupError(ctx.Err())
		}
	}
	if !current(ctx) || tunnel.ctx.Err() != nil {
		return startupError(s.desktopRouteError(errDesktopRouteChanged))
	}
	s.desktopMu.Lock()
	if s.desktops[id] != session || session.State != DesktopStateStarting || !s.desktopProcessOwnsLocked(session) {
		s.desktopMu.Unlock()
		tunnel.cancel()
		return nil, errors.New(s.restartMessage("Claude Desktop 启动已中止。", "Claude Desktop startup was interrupted."))
	}
	session.State = DesktopStateRunning
	s.desktopMu.Unlock()
	if limaARMGuest {
		selection := *sb
		s.sampleDesktopLaunch(selection, session, func(ctx context.Context) desktopRouteEvidence {
			return s.watchMacDesktopRoute(ctx, &selection, profile, 8*time.Second, &baseline)
		})
	} else {
		s.beginDesktopLaunchSample(*sb, session)
	}
	if log != nil {
		if officialProxy {
			log(s.restartMessage("已打开 Claude Desktop，已收到沙箱代理转发的应用响应。", "Claude Desktop opened and received application traffic through this sandbox’s proxy."))
		} else {
			log(launch.startMessage(s.Prefs().Language, st.Version, sb.Name, true))
		}
	}
	return session.wait, nil
}

func (s *Service) macProxyStartupError(window int, t *desktopTunnel) error {
	var zh, en string
	switch {
	case window&2 != 0:
		zh, en = "Claude Desktop 显示错误窗口。", "Claude Desktop displayed an error window."
	case t.rejectedPeer.Load() > 0 && t.observedBytes() == 0:
		zh, en = "无法确认代理连接来自此沙箱的签名客户端。", "Could not verify that the signed client in this sandbox made the proxy connection."
	case t.failedUpstream.Load() > 0 && t.observedBytes() == 0:
		zh, en = "已收到客户端请求，但所选沙箱代理无法连接应用服务。", "The client reached the relay, but the sandbox proxy could not connect to the application service."
	case window&1 == 0 && t.accepted.Load() == 0:
		zh, en = "客户端未显示窗口，代理尚未接受连接。请检查 macOS 是否有待处理的授权提示。", "No client window or accepted proxy connection. Check for pending macOS permission prompts."
	case window&1 == 0:
		zh, en = "代理已接受连接，但未检测到可用的 Claude Desktop 窗口。", "The relay accepted a connection but no usable Claude Desktop window appeared."
	default:
		zh, en = "已显示窗口，但未确认应用服务通过所选沙箱代理返回数据。", "The client window appeared but no application response was verified through the selected proxy."
	}
	return errors.New(s.restartMessage(zh+"已停止本次连接。", en+" Connection stopped."))
}
