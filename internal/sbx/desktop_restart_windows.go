//go:build windows

package sbx

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

var (
	errDesktopMainChanged = errors.New("无法确认此沙箱的 Claude Desktop 主进程、启动参数或 Windows 会话，请保存工作并手动完全退出此客户端后重试。")
	errDesktopStillBusy   = errors.New("无法确认此沙箱的 Claude Desktop 及辅助进程已全部退出，未重新启动。请从系统托盘完全退出此客户端后重试。")
)

// Electron asks Windows for both standard folders before opening the
// redirected profile. A private APPDATA value alone cannot repair a broken
// Windows known-folder mapping. Check before closing a usable client.
func (s *Service) checkDesktopHostFolders() error {
	return s.checkDesktopFolderPaths(func(id *windows.KNOWNFOLDERID) (string, error) {
		return windows.KnownFolderPath(id, 0)
	})
}

func (s *Service) checkDesktopFolderPaths(folder func(*windows.KNOWNFOLDERID) (string, error)) error {
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_RoamingAppData, windows.FOLDERID_LocalAppData} {
		dir, e := folder(id)
		if e == nil && filepath.IsAbs(dir) {
			if st, statErr := os.Stat(dir); statErr == nil && st.IsDir() {
				continue
			}
		}
		return errors.New(s.restartMessage("Windows 无法读取当前用户的 AppData 目录，已取消启动。请检查用户资料目录和访问权限。", "Windows could not access the current user's AppData folders. Launch cancelled. Check the profile directories and permissions."))
	}
	return nil
}

// A process object can outlive its process while another handle is open.
// Query liveness and identity on the same handle. A missing or signaled
// process is gone (0). An inconclusive observation (-1) vetoes reuse.
func liveDesktopStartMS(pid int) int64 {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return -1
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return 0
	}
	if err != nil {
		return -1
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &creation, &exit, &kernel, &user) != nil {
		return -1
	}
	state, err := windows.WaitForSingleObject(h, 0)
	if err != nil {
		return -1
	}
	if state == windows.WAIT_OBJECT_0 {
		return 0
	}
	if state != uint32(windows.WAIT_TIMEOUT) || creation.Nanoseconds() < int64(time.Millisecond) {
		return -1
	}
	return creation.Nanoseconds() / int64(time.Millisecond)
}

// Only the original main process is a target. A helper can veto a restart
// but is never sent a window message or opened for termination.
type restartMain struct {
	h            windows.Handle
	pid          int
	started      int64
	exe, profile string
}

func (p restartMain) matchesHandle() bool {
	id, err := windows.GetProcessId(p.h)
	if err != nil || int(id) != p.pid || p.pid == os.Getpid() {
		return false
	}
	var c, x, k, u windows.Filetime
	if windows.GetProcessTimes(p.h, &c, &x, &k, &u) != nil || c.Nanoseconds()/int64(time.Millisecond) != p.started {
		return false
	}
	image := make([]uint16, 32768)
	size := uint32(len(image))
	if windows.QueryFullProcessImageName(p.h, 0, &image[0], &size) != nil || !strings.EqualFold(windows.UTF16ToString(image[:size]), p.exe) {
		return false
	}
	var session, mine uint32
	if windows.ProcessIdToSessionId(id, &session) != nil || session == 0 ||
		windows.ProcessIdToSessionId(uint32(os.Getpid()), &mine) != nil || session != mine {
		return false
	}
	var token windows.Token
	if windows.OpenProcessToken(p.h, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	state, waitErr := windows.WaitForSingleObject(p.h, 0)
	return err == nil && user.User.Sid.Equals(me.User.Sid) && waitErr == nil && state == uint32(windows.WAIT_TIMEOUT)
}

// Compare the complete argument list with the signed launcher, including
// the previous SOCKS port and language. Newly edited settings need not agree.
func (p restartMain) launchMatches(line string, rec desktopStartRecord) bool {
	args, err := windows.DecomposeCommandLine(line)
	if err != nil || len(args) != 8 || !strings.EqualFold(args[0], p.exe) || rec.SOCKS < 1 || rec.SOCKS > 65535 || rec.Language == "" {
		return false
	}
	accept := rec.Language
	if base, _, ok := strings.Cut(accept, "-"); ok {
		accept += "," + base
	}
	return strings.EqualFold(args[1], "--user-data-dir="+p.profile) &&
		args[2] == "--proxy-server=socks5://127.0.0.1:"+strconv.Itoa(rec.SOCKS) &&
		args[3] == "--disable-quic" &&
		args[4] == "--webrtc-ip-handling-policy="+claudeinject.SignedDesktopWebRTCPolicy &&
		args[5] == "--force-webrtc-ip-handling-policy="+claudeinject.SignedDesktopWebRTCPolicy &&
		args[6] == "--lang="+rec.Language && args[7] == "--accept-lang="+accept
}

func (p restartMain) uniqueRoot(rows []winprocess.Command, rec desktopStartRecord) bool {
	found := false
	for _, row := range rows {
		if !desktopDeleteProfileMatch(row.CommandLine, p.profile) {
			continue
		}
		if row.ProcessId == 0 || !strings.EqualFold(row.ExecutablePath, p.exe) {
			return false
		}
		if int(row.ProcessId) != p.pid {
			// Even an old installation sharing this profile vetoes a restart.
			if browserFlagValues(splitWindowsCommandLine(row.CommandLine))["type"] == "" {
				return false
			}
			continue
		}
		if found || !p.launchMatches(row.CommandLine, rec) {
			return false
		}
		found = true
	}
	return found
}

func (p restartMain) recheck(ctx context.Context, s *Service, sb *Sandbox) error {
	return p.recheckInventory(ctx, s, sb, winprocess.ManagedDesktopCommands)
}

func (p restartMain) recheckInventory(ctx context.Context, s *Service, sb *Sandbox, scan func(context.Context, string) ([]winprocess.Command, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.matchesHandle() || !desktopProfileSafe(s.Paths, sb.ID) {
		return errDesktopMainChanged
	}
	st, err := os.Lstat(p.profile)
	if err != nil || !st.IsDir() {
		return errDesktopMainChanged
	}
	rec, err := s.desktopRestartRecord(sb.ID)
	if err != nil || rec.Sandbox != sb.ID || rec.PID != p.pid || rec.CreatedMS != p.started {
		return errDesktopMainChanged
	}
	// A renderer may disappear between WMI enumeration and property
	// retrieval. Retry only unreadable inventories, on the same handle.
	// A readable but conflicting inventory is always a veto.
	rows, err := scan(ctx, p.profile)
	for attempt := 0; err != nil && attempt < 2 && ctx.Err() == nil; attempt++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
		if !p.matchesHandle() || !desktopProfileSafe(s.Paths, sb.ID) {
			return errDesktopMainChanged
		}
		if current, e := s.desktopRestartRecord(sb.ID); e != nil || current != rec {
			return errDesktopMainChanged
		}
		rows, err = scan(ctx, p.profile)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !p.uniqueRoot(rows, rec) || !p.matchesHandle() {
		return errDesktopMainChanged
	}
	return nil
}

func (s *Service) checkedRestartMain(ctx context.Context, sb *Sandbox, exe string, pid int, started int64, access uint32) (restartMain, error) {
	if err := ctx.Err(); err != nil {
		return restartMain{}, err
	}
	if s == nil || s.Store == nil || sb == nil || pid <= 0 || uint64(pid) > math.MaxUint32 || pid == os.Getpid() || started <= 0 ||
		!filepath.IsAbs(exe) || filepath.Clean(exe) != exe || !strings.EqualFold(filepath.Base(exe), "claude.exe") || !desktopProfileSafe(s.Paths, sb.ID) {
		return restartMain{}, errDesktopMainChanged
	}
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|access, false, uint32(pid))
	if err != nil {
		return restartMain{}, errDesktopMainChanged
	}
	p := restartMain{h: h, pid: pid, started: started, exe: exe, profile: profile}
	if err = p.recheck(ctx, s, sb); err != nil {
		windows.CloseHandle(h)
		return restartMain{}, err
	}
	return p, nil
}

func (s *Service) verifyDesktopRestartTarget(ctx context.Context, sb *Sandbox, exe string, pid int, started int64) error {
	p, err := s.checkedRestartMain(ctx, sb, exe, pid, started, 0)
	if err == nil {
		windows.CloseHandle(p.h)
	}
	return s.desktopProcessError(err)
}

func (s *Service) desktopProcessError(err error) error {
	if err == nil || s == nil || s.Store == nil || s.Prefs().Language != "en-US" {
		return err
	}
	switch err {
	case errDesktopMainChanged:
		return errors.New("Could not verify this sandbox’s Claude Desktop process, launch arguments or Windows session. Save your work and quit this instance before retrying.")
	case errDesktopStillBusy:
		return errors.New("Could not confirm that Claude Desktop and its helpers exited for this sandbox. No new instance was started. Quit this client from the system tray and retry.")
	}
	return err
}

func (p restartMain) wait(ctx context.Context, timeout time.Duration) (bool, error) {
	end := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		state, err := windows.WaitForSingleObject(p.h, 80)
		if err != nil {
			return false, errDesktopStillBusy
		}
		if state == windows.WAIT_OBJECT_0 {
			return true, nil
		}
		if state != uint32(windows.WAIT_TIMEOUT) {
			return false, errDesktopStillBusy
		}
		if !time.Now().Before(end) {
			return false, nil
		}
	}
}

// Keep the exact verified handle open from WM_CLOSE through the final wait.
// A vanished or changed target never authorizes opening a replacement PID.
func (p restartMain) stop(ctx context.Context, s *Service, sb *Sandbox, log func(string)) error {
	if err := p.requestClose(ctx); err != nil {
		return err
	}
	exited, err := p.wait(ctx, 3*time.Second)
	if err != nil {
		return err
	}
	if !exited {
		if log != nil {
			log(s.restartMessage("客户端未正常退出，正在重新核验此沙箱的主进程。", "Claude Desktop has not exited. Checking the main process for this sandbox again."))
		}
		if err = p.recheck(ctx, s, sb); err != nil {
			return err
		}
		if err = p.terminatePinned(ctx); err != nil {
			return err
		}
	}
	return waitDesktopProfileIdle(ctx, p.profile, winprocess.ManagedDesktopCommands)
}

// Closing a window may just hide it in the tray. This step never escalates.
func (p restartMain) requestClose(ctx context.Context) error {
	win := findDesktopWindow(p.pid, p.started)
	if win.state == "multiple" || win.state == "unknown" {
		return errDesktopMainChanged
	}
	if win.handle != 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !p.matchesHandle() || !desktopWindowMatches(win.handle, p.pid) {
			return errDesktopMainChanged
		}
		if sent, _, _ := browserPostClose.Call(win.handle, 0x0010, 0, 0); sent == 0 {
			return errDesktopStillBusy
		}
	}
	return ctx.Err()
}

func (p restartMain) terminatePinned(ctx context.Context) error {
	if !p.matchesHandle() {
		return errDesktopMainChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := windows.TerminateProcess(p.h, 1); err != nil {
		if state, e := windows.WaitForSingleObject(p.h, 0); e != nil || state != windows.WAIT_OBJECT_0 {
			return errDesktopStillBusy
		}
	}
	exited, err := p.wait(ctx, 2*time.Second)
	if err != nil {
		return err
	}
	if !exited {
		return errDesktopStillBusy
	}
	return nil
}

func waitDesktopProfileIdle(ctx context.Context, profile string, scan func(context.Context, string) ([]winprocess.Command, error)) error {
	limit, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	empty := false
	for {
		rows, err := scan(limit, profile)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || limit.Err() != nil {
			return errDesktopStillBusy
		}
		idle := true
		for _, row := range rows {
			if desktopDeleteProfileMatch(row.CommandLine, profile) {
				idle = false
				break
			}
		}
		if idle && empty {
			return nil
		}
		empty = idle
		select {
		case <-limit.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errDesktopStillBusy
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (s *Service) stopConfirmedDesktop(ctx context.Context, sb *Sandbox, exe string, pid int, started int64, log func(string)) error {
	p, err := s.checkedRestartMain(ctx, sb, exe, pid, started, windows.PROCESS_TERMINATE)
	if err != nil {
		return s.desktopProcessError(err)
	}
	defer windows.CloseHandle(p.h)
	return s.desktopProcessError(p.stop(ctx, s, sb, log))
}
