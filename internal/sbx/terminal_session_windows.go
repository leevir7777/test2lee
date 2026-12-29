//go:build windows

package sbx

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func windowsTerminalPath() string {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return ""
	}
	path := filepath.Join(dir, "Microsoft", "WindowsApps", "wt.exe")
	if fi, e := os.Lstat(path); e != nil || fi.IsDir() {
		return ""
	}
	return path
}

func openTerminalStore() error {
	link, _ := windows.UTF16PtrFromString("https://aka.ms/terminal")
	return windows.ShellExecute(0, nil, link, nil, nil, windows.SW_SHOWNORMAL)
}

// Keep the shell command constant apart from a random ticket. Neither the
// sandbox name, guest path, argv nor the installation path is shell source.
func startTerminalHost(mode, title, worker, ticket string, start func(visibleProcess) error) error {
	if !validTerminalTicket(ticket) || !visibleExecutable(worker) || !strings.EqualFold(filepath.Base(worker), "sandbox.exe") {
		return errors.New("终端启动参数无效")
	}
	if mode == "wt" {
		return openVisibleTerminal(title, worker, []string{"__lee-terminal", ticket}, windowsTerminalPath(), start)
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	var p visibleProcess
	p.dir = filepath.Dir(worker)
	p.flags = windows.CREATE_NEW_CONSOLE
	p.startup.Cb = uint32(unsafe.Sizeof(p.startup))
	p.startup.Title, err = windows.UTF16PtrFromString(title)
	if err != nil {
		return err
	}
	switch mode {
	case "powershell":
		p.file = filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
		p.command = windows.ComposeCommandLine([]string{p.file, "-NoLogo", "-NoProfile", "-Command", "& '.\\sandbox.exe' __lee-terminal " + ticket})
	case "cmd":
		p.file = filepath.Join(system, "cmd.exe")
		p.command = windows.ComposeCommandLine([]string{p.file, "/d", "/q", "/v:off", "/c", ".\\sandbox.exe", "__lee-terminal", ticket})
	default:
		return errors.New("请选择终端")
	}
	return start(p)
}

func terminalHostOrder(mode string, wt bool) []string {
	if mode == "cmd" {
		return []string{"cmd", "powershell"}
	}
	if mode == "auto" && wt {
		return []string{"wt", "powershell", "cmd"}
	}
	return []string{"powershell", "cmd"}
}

type terminalSession struct {
	Scope string
	Tool  string
	Args  []string
}

// Mark only the interactive guest login created by localTerminalArgs. Decide
// after handoff so a failed WT attempt also gets the classic prompt on retry.
func terminalHostArgs(host, tool string, args []string) []string {
	if (host == "cmd" || host == "powershell") && strings.EqualFold(tool, "wsl.exe") &&
		(len(args) == 11 || len(args) == 12 && args[9] == "LEE_PROXY_UNVERIFIED=1") &&
		args[6] == "--exec" && args[7] == "/usr/bin/env" &&
		args[8] == "LEE_LOCAL_TERMINAL=1" && args[len(args)-1] == "-il" {
		args = slices.Clone(args)
		args[8] = "LEE_LOCAL_TERMINAL=classic"
	}
	return args
}

func validTerminalTicket(ticket string) bool {
	if len(ticket) != 64 {
		return false
	}
	_, err := hex.DecodeString(ticket)
	return err == nil
}

func terminalPipe(ticket string) string { return "\\\\.\\pipe\\lee-terminal-" + ticket }

func listenTerminal(ticket string) (net.Listener, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(terminalPipe(ticket), &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;" + user.User.Sid.String() + ")",
	})
}

// An untrusted program cannot supply a launch request by impersonating the
// workbench. A ticket is single use and bound to this user and installation.
func terminalPeer(c net.Conn, client bool, self string) error {
	file, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("无法验证终端连接")
	}
	var pid uint32
	lookup := windows.GetNamedPipeServerProcessId
	if client {
		lookup = windows.GetNamedPipeClientProcessId
	}
	if err := lookup(windows.Handle(file.Fd()), &pid); err != nil {
		return err
	}
	path := processExecutablePath(int(pid))
	if !sameBrowserWorkerInstall(self, path) || (client && !strings.EqualFold(filepath.Base(path), "sandbox.exe")) {
		return errors.New("终端启动器与工作台版本不一致，请修复安装")
	}
	return nil
}

func launchVisibleTerminal(paths Paths, id, mode, title, name string, args []string) error {
	tool, err := visibleTerminalTool(name)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	worker := filepath.Join(filepath.Dir(self), "sandbox.exe")
	if !sameBrowserWorkerInstall(self, worker) {
		return errors.New("未找到配套的 Lee 终端启动器，请修复安装")
	}
	for _, host := range terminalHostOrder(mode, windowsTerminalPath() != "") {
		ticket := randomHex(32)
		listener, e := listenTerminal(ticket)
		if e != nil {
			return e
		}
		if err = startTerminalHost(host, title, worker, ticket, startVisibleProcess); err != nil {
			listener.Close()
			continue
		}
		// Retry only before handoff. A late WT process cannot consume a ticket
		// belonging to a fallback, and lost acknowledgements never duplicate a shell.
		timer := time.AfterFunc(10*time.Second, func() { listener.Close() })
		conn, e := listener.Accept()
		timer.Stop()
		listener.Close()
		if e != nil {
			err = errors.New("终端启动超时")
			continue
		}
		defer conn.Close()
		if err = terminalPeer(conn, true, self); err != nil {
			return err
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		base := filepath.Base(tool)
		if err = json.NewEncoder(conn).Encode(terminalSession{terminalScope(paths, id), base, terminalHostArgs(host, base, args)}); err != nil {
			return err
		}
		var reply string
		if err = json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&reply); err != nil {
			return fmt.Errorf("终端启动未确认：%w", err)
		}
		if reply != "" {
			return errors.New(reply)
		}
		return nil
	}
	return fmt.Errorf("无法打开终端：%w", err)
}

// RunTerminalSession is an interactive console client. It never starts a
// sandbox, edits its state or accepts a command from its own command line.
func RunTerminalSession(ticket string) error {
	if !validTerminalTicket(ticket) {
		return errors.New("终端启动参数无效")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(ctx, terminalPipe(ticket))
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = terminalPeer(conn, false, self); err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var session terminalSession
	if err = json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&session); err != nil {
		return err
	}
	tool, err := visibleTerminalTool(session.Tool)
	if err != nil {
		return err
	}
	// Set only this launcher's console output encoding. Leave keyboard input,
	// shell profiles and the guest locale alone.
	if strings.EqualFold(session.Tool, "wsl.exe") {
		const utf8CP = 65001
		if cp, e := windows.GetConsoleOutputCP(); e == nil && cp != 0 && cp != utf8CP && windows.SetConsoleOutputCP(utf8CP) == nil {
			defer windows.SetConsoleOutputCP(cp)
		}
	}
	stop, err := registerTerminal(session.Scope)
	if err != nil {
		return err
	}
	defer stop.close()
	disconnect, err := windows.CreateEvent(nil, 1, 0, terminalEvent("disconnect."+session.Scope, os.Getpid()))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(disconnect)
	cmd := exec.Command(tool, session.Args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	if err = cmd.Start(); err != nil {
		_ = json.NewEncoder(conn).Encode(err.Error())
		return err
	}
	_ = json.NewEncoder(conn).Encode("")
	conn.Close()
	// A selected-session disconnect affects only our own console client.
	// Never broadcast Ctrl+C or close the WT host and its unrelated tabs.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case err := <-done:
			return stop.result(err)
		case <-time.After(200 * time.Millisecond):
			if state, e := windows.WaitForSingleObject(disconnect, 0); e == nil && state == windows.WAIT_OBJECT_0 {
				if cmd.Process.Kill() == nil {
					_ = windows.SetEvent(stop.stop)
				}
				return stop.result(<-done)
			}
		}
	}
}
