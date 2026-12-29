package sbx

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

var (
	errCLIInspectorPeer = errors.New("无法确认复核进程与工作台属于同一账户、登录会话和安装目录，已停止复核")
	errCLIInspectorPipe = errors.New("无法建立本次复核的本机专用连接")
	cliElevationSlot    = make(chan struct{}, 1)
)

type cliPipeOwner struct {
	pid     uint32
	created uint64
}

// The ticket locates a single local pipe. It is not an authorization
// credential. Bind the server's PID and full 100 ns process creation time
// to a fresh 160-bit nonce, using a fixed alphabet for the only argument.
func (owner cliPipeOwner) ticket() string {
	var b [32]byte
	binary.LittleEndian.PutUint32(b[:4], owner.pid)
	binary.LittleEndian.PutUint64(b[4:12], owner.created)
	rand.Read(b[12:])
	return hex.EncodeToString(b[:])
}

func parseCLIInspectorTicket(s string) (cliPipeOwner, bool) {
	if len(s) != 64 || s != strings.ToLower(s) {
		return cliPipeOwner{}, false
	}
	raw, e := hex.DecodeString(s)
	if e != nil {
		return cliPipeOwner{}, false
	}
	o := cliPipeOwner{binary.LittleEndian.Uint32(raw[:4]), binary.LittleEndian.Uint64(raw[4:12])}
	return o, o.pid != 0 && o.created != 0 && strings.Trim(s[24:], "0") != ""
}

func cliInspectorPipe(ticket string) string { return "\\\\.\\pipe\\LeeSandbox-CLI-check-" + ticket }

type cliPeerIdentity struct {
	cliPipeOwner
	sid, exe string
	session  uint32
	elevated bool
}

func cliPeerIdentityOf(h windows.Handle) (cliPeerIdentity, error) {
	var p cliPeerIdentity
	pid, e := windows.GetProcessId(h)
	if e != nil || pid == 0 {
		return p, errCLIInspectorPeer
	}
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return p, errCLIInspectorPeer
	}
	defer token.Close()
	user, e := token.GetTokenUser()
	if e != nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return p, errCLIInspectorPeer
	}
	field := func(key uint32, out *uint32) bool {
		var n uint32
		return windows.GetTokenInformation(token, key, (*byte)(unsafe.Pointer(out)), 4, &n) == nil && n == 4
	}
	var elevation uint32
	if !field(windows.TokenSessionId, &p.session) || !field(windows.TokenElevation, &elevation) || elevation > 1 {
		return p, errCLIInspectorPeer
	}
	p.sid = user.User.Sid.String()
	p.elevated = elevation == 1
	var start, exit, kernel, usr windows.Filetime
	if windows.GetProcessTimes(h, &start, &exit, &kernel, &usr) != nil {
		return p, errCLIInspectorPeer
	}
	p.cliPipeOwner = cliPipeOwner{pid, uint64(start.HighDateTime)<<32 | uint64(start.LowDateTime)}
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil || n == 0 || n >= uint32(len(buf)) {
		return p, errCLIInspectorPeer
	}
	p.exe = cliCorePath(windows.UTF16ToString(buf[:n]))
	if p.sid == "" || p.exe == "" || p.created == 0 || !cliInspectorLive(h) {
		return p, errCLIInspectorPeer
	}
	return p, nil
}

func cliInspectorLive(handle windows.Handle) bool {
	w, e := windows.WaitForSingleObject(handle, 0)
	return e == nil && w == uint32(windows.WAIT_TIMEOUT)
}

func cliSameInspectorPair(parent, child cliPeerIdentity) bool {
	return !parent.elevated && child.elevated && parent.pid != 0 && child.pid != 0 && parent.pid != child.pid &&
		parent.created > 0 && parent.created <= child.created && parent.session == child.session && parent.sid != "" && parent.sid == child.sid &&
		parent.exe != "" && strings.EqualFold(parent.exe, child.exe)
}

func cliInspectorEndpoint(c net.Conn, client bool) (uint32, error) {
	fd, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return 0, errCLIInspectorPeer
	}
	var pid uint32
	lookup := windows.GetNamedPipeServerProcessId
	if client {
		lookup = windows.GetNamedPipeClientProcessId
	}
	if lookup(windows.Handle(fd.Fd()), &pid) != nil || pid == 0 {
		return 0, errCLIInspectorPeer
	}
	return pid, nil
}

// go-winio creates an exclusive first instance with FILE_PIPE_REJECT_REMOTE_CLIENTS.
// No generic administrator, interactive-user or network ACE is needed.
func listenCLIInspector(self cliPeerIdentity, ticket string) (net.Listener, error) {
	if owner, ok := parseCLIInspectorTicket(ticket); !ok || owner != self.cliPipeOwner || self.sid == "" {
		return nil, errCLIInspectorPeer
	}
	listener, err := winio.ListenPipe(cliInspectorPipe(ticket), &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;" + self.sid + ")",
	})
	if err != nil {
		return nil, errCLIInspectorPipe
	}
	return listener, nil
}

func dialCLIInspector(ctx context.Context, ticket string) (net.Conn, error) {
	if _, ok := parseCLIInspectorTicket(ticket); !ok {
		return nil, errCLIInspectorPeer
	}
	// The unelevated server must not be able to impersonate the elevated
	// client. go-winio sets SECURITY_SQOS_PRESENT when opening this handle.
	c, e := winio.DialPipeAccessImpLevel(ctx, cliInspectorPipe(ticket), windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelAnonymous)
	if e != nil {
		return nil, errCLIInspectorPipe
	}
	return c, nil
}

// Keep the actual process object pinned through the protocol. Cancellation
// also unblocks a peer which connected but never sent its first message.
type cliInspectorConn struct {
	net.Conn
	peer windows.Handle
	once sync.Once
	stop func() bool
}

func (c *cliInspectorConn) release() {
	c.once.Do(func() { c.Conn.Close(); windows.CloseHandle(c.peer) })
}
func (c *cliInspectorConn) Close() error { c.stop(); c.release(); return nil }

func pinCLIInspector(ctx context.Context, c net.Conn, peer windows.Handle) (net.Conn, error) {
	if ctx.Err() != nil || !cliInspectorLive(peer) || c.SetDeadline(time.Now().Add(2*time.Minute)) != nil {
		c.Close()
		windows.CloseHandle(peer)
		return nil, errCLIInspectorPeer
	}
	p := &cliInspectorConn{Conn: c, peer: peer}
	p.stop = context.AfterFunc(ctx, p.release)
	return p, nil
}

// ShellExecuteEx can wait on the secure desktop. Do not kill the process or
// the UAC prompt on cancellation. If it returns late there is no pipe and
// the child cannot receive a request.
func launchCLIInspector(ctx context.Context, exe, ticket, action string) (windows.Handle, error) {
	if _, ok := parseCLIInspectorTicket(ticket); !ok || ctx.Err() != nil {
		return 0, errCLIInspectorPeer
	}
	select {
	case cliElevationSlot <- struct{}{}:
	default:
		return 0, errors.New("已有一次 Windows 授权正在等待处理")
	}
	type reply struct {
		h   windows.Handle
		err error
	}
	done := make(chan reply)
	go func() {
		defer func() { <-cliElevationSlot }()
		h, e := runCLIInspectorUAC(ctx, exe, ticket, action)
		select {
		case done <- reply{h, e}:
		case <-ctx.Done():
			if h != 0 {
				windows.CloseHandle(h)
			}
		}
	}()
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case r := <-done:
		return r.h, r.err
	}
}

func runCLIInspectorUAC(ctx context.Context, exe, ticket, action string) (windows.Handle, error) {
	if action != "__lee-cli-inspector" && action != cliNetworkInstallArg && action != cliNetworkRemoveArg {
		return 0, errCLIInspectorPeer
	}
	self, e := cliPeerIdentityOf(windows.CurrentProcess())
	owner, ok := parseCLIInspectorTicket(ticket)
	if e != nil || self.elevated || !ok || owner != self.cliPipeOwner || self.exe != exe || !strings.EqualFold(filepath.Base(exe), "LeeSandbox.exe") {
		return 0, errCLIInspectorPeer
	}
	system, e := windows.GetSystemDirectory()
	if e != nil {
		return 0, errCLIInspectorPeer
	}
	file, _ := windows.UTF16PtrFromString(self.exe)
	dir, _ := windows.UTF16PtrFromString(system)
	verb, _ := windows.UTF16PtrFromString("runas")
	args, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{action, ticket}))
	lock, e := windows.CreateFile(file, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return 0, errCLIInspectorPeer
	}
	defer windows.CloseHandle(lock)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if e = windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); e != nil && e != syscall.Errno(1) {
		return 0, errors.New("Windows 未能准备授权窗口")
	}
	defer windows.CoUninitialize()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	info := installShellInfo{mask: 0x40 | 0x100, verb: verb, file: file, parameters: args, directory: dir, show: windows.SW_SHOWNORMAL}
	info.size = uint32(unsafe.Sizeof(info))
	success, _, _ := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(&info)
	if success == 0 || info.process == 0 {
		if info.process != 0 {
			windows.CloseHandle(info.process)
		}
		return 0, errors.New("Windows 未授予复核权限或无法启动复核进程")
	}
	return info.process, nil
}

// Called only after the user accepts the native confirmation. No elevated
// protocol data may be sent until the pipe client is the returned UAC child.
func openCLIInspector(ctx context.Context) (net.Conn, error) {
	return openCLIHelper(ctx, "__lee-cli-inspector")
}

func openCLIHelper(ctx context.Context, action string) (net.Conn, error) {
	parent, e := cliPeerIdentityOf(windows.CurrentProcess())
	if e != nil || parent.elevated || ctx.Err() != nil {
		return nil, errCLIInspectorPeer
	}
	ticket := parent.cliPipeOwner.ticket()
	listener, e := listenCLIInspector(parent, ticket)
	if e != nil {
		return nil, e
	}
	defer listener.Close()
	launch, cancel := context.WithTimeout(ctx, 90*time.Second)
	h, e := launchCLIInspector(launch, parent.exe, ticket, action)
	cancel()
	if e != nil {
		return nil, e
	}
	child, e := cliPeerIdentityOf(h)
	if e != nil || !cliSameInspectorPair(parent, child) {
		windows.CloseHandle(h)
		return nil, errCLIInspectorPeer
	}
	handshake, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	c, e := acceptCLIChild(handshake, listener, child.pid)
	if e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	return pinCLIInspector(ctx, c, h)
}

func acceptCLIChild(ctx context.Context, listener net.Listener, childPID uint32) (net.Conn, error) {
	cancel := context.AfterFunc(ctx, func() { listener.Close() })
	defer cancel()
	c, e := listener.Accept()
	listener.Close()
	if e != nil {
		return nil, errCLIInspectorPipe
	}
	pid, e := cliInspectorEndpoint(c, true)
	if e != nil || pid != childPID || ctx.Err() != nil {
		c.Close()
		return nil, errCLIInspectorPeer
	}
	return c, nil
}

// The UAC broker can be the apparent OS parent. The actual workbench is
// identified by the pipe kernel PID and the creation time in the ticket.
func acceptCLIWorkbench(ctx context.Context, ticket string) (net.Conn, error) {
	owner, valid := parseCLIInspectorTicket(ticket)
	if !valid || ctx.Err() != nil {
		return nil, errCLIInspectorPeer
	}
	child, e := cliPeerIdentityOf(windows.CurrentProcess())
	if e != nil || !child.elevated || !strings.EqualFold(filepath.Base(child.exe), "LeeSandbox.exe") {
		return nil, errCLIInspectorPeer
	}
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, owner.pid)
	if e != nil {
		return nil, errCLIInspectorPeer
	}
	parent, e := cliPeerIdentityOf(h)
	if e != nil || parent.cliPipeOwner != owner || !cliSameInspectorPair(parent, child) {
		windows.CloseHandle(h)
		return nil, errCLIInspectorPeer
	}
	handshake, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	c, e := dialCLIInspector(handshake, ticket)
	if e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	pid, e := cliInspectorEndpoint(c, false)
	if e != nil || pid != parent.pid {
		c.Close()
		windows.CloseHandle(h)
		return nil, errCLIInspectorPeer
	}
	return pinCLIInspector(ctx, c, h)
}
