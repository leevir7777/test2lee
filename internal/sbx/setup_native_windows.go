//go:build windows

package sbx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func systemWindowsPowerShell() (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe"), nil
}

// No child process is needed to check the pending reboot flags.
func machineKeyExists(path string) bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Layout of SHELLEXECUTEINFOW. No user-supplied command line is accepted.
type installShellInfo struct {
	size, mask                        uint32
	hwnd                              windows.Handle
	verb, file, parameters, directory *uint16
	show                              int32
	instance                          windows.Handle
	idList                            uintptr
	class                             *uint16
	classKey                          windows.Handle
	hotkey                            uint32
	icon, process                     windows.Handle
}

const wslInstallArgs = "--install --no-distribution"

func startWSLInstaller() (int, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return -1, err
	}
	path := filepath.Join(system, "wsl.exe")
	if _, err := os.Stat(path); err != nil {
		return -1, fmt.Errorf("无法找到系统 WSL 安装程序，请先通过 Windows 功能或 Microsoft Store 安装 WSL: %w", err)
	}
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return -1, err
	}
	args, _ := windows.UTF16PtrFromString(wslInstallArgs)
	verb, _ := windows.UTF16PtrFromString("runas")
	cwd, _ := windows.UTF16PtrFromString(system)
	// SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC. Windows displays the UAC
	// prompt and installer. Wait for the actual exit code, including 3010.
	info := installShellInfo{mask: 0x40 | 0x100, verb: verb, file: file, parameters: args, directory: cwd, show: windows.SW_SHOWNORMAL}
	info.size = uint32(unsafe.Sizeof(info))
	invoke := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	ok, _, why := invoke.Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(&info)
	if ok == 0 {
		if errors.Is(why, windows.ERROR_CANCELLED) {
			return -1, errors.New("已取消 Windows 安装授权")
		}
		return -1, fmt.Errorf("启动 Windows WSL 安装程序失败: %w", why)
	}
	if info.process == 0 {
		return -1, errors.New("系统未返回 WSL 安装进程句柄")
	}
	defer windows.CloseHandle(info.process)
	if _, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err != nil {
		return -1, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return -1, err
	}
	return int(code), nil
}
