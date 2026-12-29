package sbx

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func hideWindow() *syscall.SysProcAttr { return nil }
func jsonUnmarshal(s string, v any)    { _ = json.Unmarshal([]byte(s), v) }
func debugPortOwnerPID(port int) int { return darwinListenerPID(port) }
func processAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}
func processSessionID(pid int) (uint32, bool) {
	if pid <= 1 {
		return 0, false
	}
	info, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if e != nil || int(info.Proc.P_pid) != pid {
		return 0, false
	}
	// WKWebView's cookie is checked separately. Browser/engine children must
	// belong to this user as well as matching the saved start time and image.
	return info.Eproc.Ucred.Uid, true
}
func macStart(pid int) int64 {
	if pid <= 1 {
		return 0
	}
	i, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if e != nil || int(i.Proc.P_pid) != pid || i.Eproc.Ucred.Uid != uint32(os.Geteuid()) {
		return 0
	}
	t := i.Proc.P_starttime
	return int64(t.Sec)*1000000 + int64(t.Usec)
}
func processCreationUnix(pid int) int64 { return macStart(pid) / 1000000 }
func processCreationMS(pid int) int64   { return macStart(pid) / 1000 }

func macArgs(pid int) (string, []string, error) {
	start := macStart(pid)
	if start == 0 {
		return "", nil, os.ErrPermission
	}
	buf, e := unix.SysctlRaw("kern.procargs2", pid)
	if e != nil {
		return "", nil, e
	}
	defer clear(buf)
	if len(buf) < 6 || start != macStart(pid) {
		return "", nil, os.ErrPermission
	}
	argc := int(binary.LittleEndian.Uint32(buf[:4]))
	exe, buf, ok := bytes.Cut(buf[4:], []byte{0})
	if !ok || !filepath.IsAbs(string(exe)) || argc < 1 || argc > 8192 {
		return "", nil, os.ErrInvalid
	}
	buf = bytes.TrimLeft(buf, "\x00")
	args := make([]string, 0, argc)
	for len(args) < argc {
		a, rest, found := bytes.Cut(buf, []byte{0})
		if !found {
			return "", nil, os.ErrInvalid
		}
		args = append(args, string(a))
		buf = rest
	}
	return string(exe), args, nil
}
func processExecutablePath(pid int) string { exe, _, _ := macArgs(pid); return exe }
func probeProxyProcess(pid int) proxyProcessProbe {
	if !processAlive(pid) {
		return proxyProcessProbe{}
	}
	start := macStart(pid)
	exe, _, e := macArgs(pid)
	if start <= 0 || macStart(pid) != start || e != nil {
		return proxyProcessProbe{Exists: true, OpenErr: os.ErrPermission}
	}
	return proxyProcessProbe{Exists: true, Alive: true, ExePath: exe, ExeOK: true, CreatedOK: true, CreatedAtMS: start / 1000}
}
func probeProxyCommandLine(pid int) (string, bool, error) {
	_, argv, e := macArgs(pid)
	if e != nil {
		return "", true, e
	}
	for i, a := range argv {
		if strings.ContainsAny(a, "\r\n\"") {
			return "", true, os.ErrInvalid
		}
		argv[i] = "\"" + a + "\""
	}
	return strings.Join(argv, " "), true, nil
}
func rc7ProcessCommandLine(pid int) string { s, _, _ := probeProxyCommandLine(pid); return s }
func processProfileStateAt(pid int, profile string, created int64) int {
	if !processAlive(pid) {
		return 0
	}
	start := macStart(pid)
	if start == 0 {
		return -1
	}
	if created != 0 && start/1000000 != created {
		return 0
	}
	exe, argv, e := macArgs(pid)
	if e != nil || macStart(pid) != start {
		return -1
	}
	if browserBinary(exe) == "" || profile == "" || !filepath.IsAbs(profile) {
		return 0
	}
	seen := false
	for _, a := range argv {
		if strings.HasPrefix(a, "--type=") {
			return 0
		}
		if strings.HasPrefix(a, "--user-data-dir=") {
			if seen || strings.TrimPrefix(a, "--user-data-dir=") != profile {
				return 0
			}
			seen = true
		}
	}
	if seen {
		return 1
	}
	return 0
}
func processProfileState(pid int, p string) int { return processProfileStateAt(pid, p, 0) }
func processMatchesProfileAt(pid int, p string, c int64) bool {
	return processProfileStateAt(pid, p, c) == 1
}
func processMatchesProfile(pid int, p string) bool { return processProfileState(pid, p) == 1 }
func killPID(pid int) error {
	if pid <= 1 || pid == os.Getpid() || macStart(pid) == 0 {
		return os.ErrPermission
	}
	return syscall.Kill(pid, syscall.SIGTERM)
}
