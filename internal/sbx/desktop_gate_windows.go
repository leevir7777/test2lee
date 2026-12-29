//go:build windows

package sbx

import (
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This host creates exactly one WebView. Capture its browser PID after Embed
// and before the first navigation. A reused browser from another process, an
// unexpected profile, ambiguous parentage or a debug-enabled process is fatal.
func (s *Server) BindDesktopWebView(profile string) error {
	denied := errors.New("无法核实工作台的 WebView2 进程或已启用外部调试，请退出后重新打开")
	if s.desktop == nil || profile == "" {
		return denied
	}
	roots := webViewChildren(os.Getpid())
	if len(roots) != 1 {
		return errors.New("工作台无法独占 WebView2 进程，请退出后重新打开")
	}
	root := roots[0]
	born := processCreationMS(root)
	exe := processExecutablePath(root)
	line := rc7ProcessCommandLine(root)
	if line == "" {
		return errors.New("无法读取工作台 WebView2 启动参数")
	}
	if !safeWorkbenchCommand(line, profile) {
		return errors.New("工作台检测到 WebView2 调试参数或资料路径不匹配")
	}
	if born <= 0 || !strings.EqualFold(filepath.Base(exe), "msedgewebview2.exe") || processCreationMS(root) != born {
		return denied
	}
	peer := &desktopPeer{accepts: func(r *http.Request) bool {
		from, e := netip.ParseAddrPort(r.RemoteAddr)
		if e != nil || from.Addr() != netip.MustParseAddr("127.0.0.1") || processCreationMS(root) != born {
			return false
		}
		to := netip.AddrPortFrom(from.Addr(), uint16(s.port))
		// WebView2 may open the connection in the browser process or its
		// network service. Never grant access to another application's WebView.
		owners := map[int]int64{root: born}
		for _, pid := range webViewChildren(root) {
			owners[pid] = 1
		}
		table := ownerTable{}
		raw, err := table.read()
		if err != nil {
			return false
		}
		rows, err := table.parse(raw, owners)
		if err != nil {
			return false
		}
		for _, x := range rows {
			if x.state == tcpConnected && x.local == from && x.peer == to {
				return processCreationMS(root) == born && processCreationMS(x.pid) >= born && strings.EqualFold(processExecutablePath(x.pid), exe)
			}
		}
		return false
	}}
	if !s.desktop.peer.CompareAndSwap(nil, peer) {
		return denied
	}
	return nil
}

func safeWorkbenchCommand(line, profile string) bool {
	tokens := tokenizeBrowserCommandLine(line)
	for _, arg := range tokens {
		flag, _, _ := strings.Cut(strings.TrimLeft(strings.ToLower(arg), "-/"), "=")
		if strings.HasPrefix(flag, "remote-debugging") || flag == "auto-open-devtools-for-tabs" || flag == "disable-web-security" || flag == "load-extension" {
			return false
		}
	}
	flags := browserFlagValues(tokens)
	return flags["type"] == "" && flags["user-data-dir"] != "" && (sameBrowserProfilePath(flags["user-data-dir"], profile) || sameBrowserProfilePath(flags["user-data-dir"], filepath.Join(profile, "EBWebView")))
}

func webViewChildren(parent int) []int {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	var ids []int
	for err = windows.Process32First(h, &p); err == nil; err = windows.Process32Next(h, &p) {
		if int(p.ParentProcessID) == parent && strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), "msedgewebview2.exe") {
			ids = append(ids, int(p.ProcessID))
		}
	}
	if err != windows.ERROR_NO_MORE_FILES {
		return nil
	}
	return ids
}
