//go:build windows

package sbx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Use the system tool directly where possible. Never resolve a batch file
// or invoke a shell to expand an SSH alias, a title or a workspace path.
func visibleTerminalTool(name string) (string, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	switch {
	case strings.EqualFold(name, filepath.Join(system, "OpenSSH", "ssh.exe")),
		strings.EqualFold(name, "ssh"), strings.EqualFold(name, "ssh.exe"):
		return terminalSSHBinary()
	case !strings.EqualFold(name, "wsl.exe"):
		return "", errors.New("不支持此终端程序")
	}
	exe := filepath.Join(system, "wsl.exe")
	if fi, err := os.Stat(exe); err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("未找到可用的终端程序")
	}
	return exe, nil
}

type visibleProcess struct {
	file, command string
	dir           string
	flags         uint32
	startup       windows.StartupInfo
}

func visibleExecutable(file string) bool {
	return filepath.IsAbs(file) && len(filepath.VolumeName(file)) == 2 &&
		strings.EqualFold(filepath.Ext(file), ".exe") && !strings.ContainsAny(file[2:], "\x00\r\n\":")
}

func openVisibleTerminal(title, tool string, args []string, wt string, start func(visibleProcess) error) error {
	if !visibleExecutable(tool) {
		return errors.New("终端程序路径无效")
	}
	useWT := visibleExecutable(wt) && strings.EqualFold(filepath.Base(wt), "wt.exe")
	for _, arg := range append([]string{title, tool}, args...) {
		if !utf8.ValidString(arg) || strings.ContainsAny(arg, "\x00\r\n") {
			return errors.New("终端参数无效")
		}
		// WT parses semicolons as additional commands and rebuilds the
		// child command line. Pass complex arguments directly to Win32.
		if strings.ContainsAny(arg, ";\"%") {
			useWT = false
		}
	}
	switch strings.ToLower(filepath.Base(tool)) {
	case "ssh.exe", "wsl.exe":
	case "sandbox.exe":
		if len(args) != 2 || args[0] != "__lee-terminal" || !validTerminalTicket(args[1]) {
			return errors.New("终端启动参数无效")
		}
	default:
		return errors.New("不支持此终端程序")
	}
	var startup windows.StartupInfo
	startup.Cb = uint32(unsafe.Sizeof(startup))
	if useWT {
		argv := append([]string{wt, "new-tab", "--title", title, "--suppressApplicationTitle", "--", tool}, args...)
		if err := start(visibleProcess{file: wt, command: windows.ComposeCommandLine(argv), startup: startup}); err == nil {
			return nil
		}
	}
	if strings.EqualFold(filepath.Base(tool), "sandbox.exe") {
		// The session launcher retries with a visible system shell instead.
		return errors.New("Windows Terminal 不可用")
	}
	// os/exec installs STARTF_USESTDHANDLES for three NUL descriptors
	// when the GUI has no standard streams. CREATE_NEW_CONSOLE alone on
	// exec.Cmd cannot fix that. Let Windows provide fresh console handles.
	startup.Title, _ = windows.UTF16PtrFromString(title)
	argv := append([]string{tool}, args...)
	if err := start(visibleProcess{
		file: tool, command: windows.ComposeCommandLine(argv), startup: startup,
		flags: windows.CREATE_NEW_CONSOLE,
	}); err != nil {
		return fmt.Errorf("无法打开可见终端：%w", err)
	}
	return nil
}

func startVisibleProcess(p visibleProcess) error {
	exe, err := windows.UTF16PtrFromString(p.file)
	if err != nil {
		return err
	}
	command, err := windows.UTF16PtrFromString(p.command)
	if err != nil {
		return err
	}
	var dir *uint16
	if p.dir != "" {
		dir, err = windows.UTF16PtrFromString(p.dir)
		if err != nil {
			return err
		}
	}
	var child windows.ProcessInformation
	if err := windows.CreateProcess(exe, command, nil, nil, false, p.flags, nil, dir, &p.startup, &child); err != nil {
		return err
	}
	windows.CloseHandle(child.Thread)
	windows.CloseHandle(child.Process)
	return nil
}
