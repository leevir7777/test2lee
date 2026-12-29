//go:build windows

package sbx

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

// procProcessIdToSessionID is kernel32!ProcessIdToSessionId: which Windows
// session a process runs in (0 is the services session, with no desktop).
var procProcessIdToSessionID = syscall.NewLazyDLL("kernel32.dll").NewProc("ProcessIdToSessionId")

// processSessionID returns the session a process runs in. Session 0 is the
// services session: it has no visible desktop, so a window created there is
// never seen by the user (an SSH-started `serve` or scheduled task without
// "run only when user is logged on" ends up there).
func processSessionID(pid int) (uint32, bool) {
	var sid uint32
	r, _, _ := procProcessIdToSessionID.Call(uintptr(pid), uintptr(unsafe.Pointer(&sid)))
	if r == 0 {
		return 0, false
	}
	return sid, true
}

// debugPortOwnerPID is the owner of the exact IPv4 endpoint used for DevTools,
// the proxy or a sidecar. No process is attributed on a failed/ambiguous read.
func debugPortOwnerPID(port int) int {
	if port < 1 || port > 65535 {
		return 0
	}
	raw, err := (ownerTable{}).read()
	if err != nil {
		return 0
	}
	return loopbackOwnerPID(raw, port)
}

func loopbackOwnerPID(raw []byte, port int) int {
	rows, err := (ownerTable{}).tcpListeners(raw, port)
	if err != nil {
		return 0
	}
	want := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	pid := 0
	for _, row := range rows {
		// Guest proxies also listen on the WSL gateway. An explicit bind
		// there neither proves nor invalidates a separate loopback bind.
		if row.local.Addr().IsUnspecified() {
			return 0
		}
		if row.local.Addr() == want {
			if row.pid <= 0 || (pid != 0 && pid != row.pid) {
				return 0
			}
			pid = row.pid
		}
	}
	return pid
}

// Inspect all owners of this port, unlike clientSockets which requires known
// PIDs. Decode only the local endpoint and PID of matching TCP LISTEN rows.
func (tab ownerTable) tcpListeners(raw []byte, port int) ([]clientSocket, error) {
	// MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID. The port is in
	// network byte order, whereas the other DWORDs are little-endian.
	size, stateAt, addrAt, addrLen, portAt := 24, 0, 4, 4, 8
	if tab.ipv6 {
		size, stateAt, addrAt, addrLen, portAt = 56, 48, 0, 16, 20
	}
	if tab.udp || len(raw) < 4 || port < 1 || port > 65535 {
		return nil, errors.New("invalid TCP listener query")
	}
	count := binary.LittleEndian.Uint32(raw)
	raw = raw[4:]
	if uint64(count) > uint64(len(raw)/size) {
		return nil, errors.New("incomplete TCP listener table")
	}
	var result []clientSocket
	for range count {
		row := raw[:size]
		raw = raw[size:]
		if binary.LittleEndian.Uint32(row[stateAt:]) != tcpListening || int(binary.BigEndian.Uint16(row[portAt:])) != port {
			continue
		}
		addr, _ := netip.AddrFromSlice(row[addrAt : addrAt+addrLen])
		result = append(result, clientSocket{
			local: netip.AddrPortFrom(addr, uint16(port)),
			pid:   int(binary.LittleEndian.Uint32(row[size-4:])),
			state: tcpListening,
		})
	}
	return result, nil
}

// createNoWindow is the process creation flag that starts a console program
// without a console window.
const createNoWindow = 0x08000000

// hideWindow keeps a started process from flashing a console window.
func hideWindow() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: createNoWindow, HideWindow: true}
}

// jsonUnmarshal decodes JSON, ignoring malformed input: columns that were
// never written decode to their zero value.
func jsonUnmarshal(text string, v any) {
	json.Unmarshal([]byte(text), v)
}

// processAlive reports whether the recorded core process is still running.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := syscall.OpenProcess(0x1000, false, uint32(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

// killPID ends a process the program recorded the id of, together with its
// children. A process that already exited is not an error.
func killPID(pid int) error {
	cmd := exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(pid))
	cmd.SysProcAttr = hideWindow()
	return cmd.Run()
}

// splitWindowsCommandLine tokenises a Windows command line into arguments.
// It follows the CommandLineToArgvW rules for double quotes and backslash
// escapes, so quoted values such as --user-data-dir="C:\a b\profile" and
// "--user-data-dir=C:\a b\profile" both yield the same logical argument.
func splitWindowsCommandLine(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	hasToken := false
	flush := func() {
		if hasToken {
			args = append(args, cur.String())
			cur.Reset()
			hasToken = false
		}
	}
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\\' {
			n := 0
			for i < len(line) && line[i] == '\\' {
				n++
				i++
			}
			if i < len(line) && line[i] == '"' {
				for j := 0; j < n/2; j++ {
					cur.WriteByte('\\')
				}
				if n%2 == 1 {
					cur.WriteByte('"')
					hasToken = true
				} else {
					inQuote = !inQuote
					hasToken = true
				}
			} else {
				for j := 0; j < n; j++ {
					cur.WriteByte('\\')
				}
				if i < len(line) {
					i--
				}
				hasToken = true
			}
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			hasToken = true
			continue
		}
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') && !inQuote {
			flush()
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	flush()
	return args
}

// commandLineMatchesProfile reports whether a process command line carries an
// exact --user-data-dir argument equal to profileDir. Both the
// --user-data-dir=<value> and --user-data-dir <value> forms are accepted.
func commandLineMatchesProfile(line, profileDir string) bool {
	want := strings.ToLower(filepath.Clean(strings.TrimSpace(profileDir)))
	if want == "" || want == "." {
		return false
	}
	args := splitWindowsCommandLine(line)
	for i := 0; i < len(args); i++ {
		a := args[i]
		lower := strings.ToLower(a)
		val := ""
		if strings.HasPrefix(lower, "--user-data-dir=") {
			val = a[len("--user-data-dir="):]
		} else if lower == "--user-data-dir" && i+1 < len(args) {
			val = args[i+1]
		} else {
			continue
		}
		val = strings.TrimSpace(strings.Trim(val, `"`))
		if val != "" && strings.ToLower(filepath.Clean(val)) == want {
			return true
		}
	}
	return false
}

func isBrowserExecutable(exe string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(exe)))
	switch base {
	case "chrome.exe", "msedge.exe", "brave.exe", "chromium.exe", "chrome.engine.exe":
		return true
	}
	return false
}

// processProfileState is a three-state ownership check for a PID:
//   - 1: proven own (browser executable + exact --user-data-dir match)
//   - 0: proven foreign / exited (different exe, different profile, no process)
//   - -1: unknown (process is alive but its command line could not be read)
func processProfileState(pid int, profileDir string) int {
	if pid <= 0 || strings.TrimSpace(profileDir) == "" {
		return 0
	}
	// Check the executable before requesting any arguments. An access
	// error is not proof that this profile has been released.
	before := probeProxyProcess(pid)
	if !before.Exists {
		return 0
	}
	if !before.ExeOK || !before.CreatedOK {
		return -1
	}
	if !isBrowserExecutable(before.ExePath) {
		return 0
	}
	row, err := winprocess.ByPID(context.Background(), pid)
	after := probeProxyProcess(pid)
	if !after.Exists {
		return 0
	}
	if err != nil || !after.CreatedOK || before.CreatedAtMS != after.CreatedAtMS ||
		!strings.EqualFold(row.ExecutablePath, before.ExePath) || !strings.EqualFold(after.ExePath, before.ExePath) {
		return -1
	}
	if commandLineMatchesProfile(row.CommandLine, profileDir) {
		return 1
	}
	return 0
}

// processExecutablePath returns the full image path of a live process, "" if
// it cannot be determined.
func processExecutablePath(pid int) string {
	if pid <= 0 {
		return ""
	}
	const processQueryLimitedInformation = 0x1000
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

var procQueryFullProcessImageNameW = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryFullProcessImageNameW")

// processCreationUnix returns the creation time of a process (Unix seconds),
// used to detect a reused PID. 0 when unknown.
func processCreationUnix(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	const processQueryLimitedInformation = 0x1000
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return 0
	}
	defer syscall.CloseHandle(h)
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	return creation.Nanoseconds() / int64(time.Second)
}

// processProfileStateAt is processProfileState with an optional recorded
// process creation time: when created is non-zero the live process must have
// been created at (about) that time, otherwise its PID was reused and it is
// treated as foreign (0).
func processProfileStateAt(pid int, profileDir string, created int64) int {
	if created > 0 {
		live := processCreationUnix(pid)
		if live == 0 {
			if probeProxyProcess(pid).Exists {
				return -1
			}
			return 0
		}
		diff := live - created
		if diff < 0 {
			diff = -diff
		}
		if diff > 2 {
			return 0
		}
	}
	return processProfileState(pid, profileDir)
}

// processMatchesProfile checks that a PID is really a Chromium process started
// for this sandbox profile. Only a proven own process returns true.
func processMatchesProfile(pid int, profileDir string) bool {
	return processProfileState(pid, profileDir) == 1
}

// processMatchesProfileAt is processMatchesProfile with recorded creation time.
func processMatchesProfileAt(pid int, profileDir string, created int64) bool {
	return processProfileStateAt(pid, profileDir, created) == 1
}

// processCreationMS returns the process creation time as Windows FILETIME
// milliseconds. 0 when the process cannot be queried (callers must treat that
// as unknown, not as a valid zero creation time).
func processCreationMS(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	const processQueryLimitedInformation = 0x1000
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return 0
	}
	defer syscall.CloseHandle(h)
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	return creation.Nanoseconds() / int64(time.Millisecond)
}

// probeProxyProcess is the Windows implementation of the strict identity
// probe used by the proxy PID record state machine. Unlike processAlive it
// distinguishes "definitely gone" (ERROR_INVALID_PARAMETER / exit code) from
// "cannot open / access denied" (Unknown), and reports creation time and image
// path query errors separately.
func probeProxyProcess(pid int) proxyProcessProbe {
	if pid <= 0 {
		return proxyProcessProbe{Exists: false}
	}
	const processQueryLimitedInformation = 0x1000
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		if errors.Is(err, syscall.Errno(87)) { // ERROR_INVALID_PARAMETER: no such PID
			// No such process: the PID is free.
			return proxyProcessProbe{Exists: false}
		}
		// Access denied / other open failure: the process may be alive and
		// must not be treated as exited or reused.
		return proxyProcessProbe{Exists: true, OpenErr: err}
	}
	defer syscall.CloseHandle(h)

	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return proxyProcessProbe{Exists: true, Alive: true, OpenErr: err}
	}
	if code != 259 { // STILL_ACTIVE
		return proxyProcessProbe{Exists: false, Alive: false}
	}

	info := proxyProcessProbe{Exists: true, Alive: true}

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(uintptr(h), 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 && size > 0 {
		info.ExePath = syscall.UTF16ToString(buf[:size])
		info.ExeOK = strings.TrimSpace(info.ExePath) != ""
	}

	var creation, exitT, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exitT, &kernel, &user); err == nil {
		info.CreatedAtMS = creation.Nanoseconds() / int64(time.Millisecond)
		info.CreatedOK = info.CreatedAtMS > 0
	}
	return info
}

// Windows supports command line queries. Failures must remain Unknown in
// the proxy state machine, even when the WMI service is unavailable.
func probeProxyCommandLine(pid int) (string, bool, error) {
	row, err := winprocess.ByPID(context.Background(), pid)
	return row.CommandLine, true, err
}
