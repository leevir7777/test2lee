package sbx

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// The broker has no socket, subprocess launcher protocol or user-specified
// configuration. It handles one authenticated WSL repair at a time.
type cliNetworkHandler struct{ binding cliNetworkBinding }

func runCLINetworkService() error {
	valid, err := svc.IsWindowsService()
	if err != nil || !valid {
		return errNetworkBinding
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errNetworkBinding
	}
	dir, err := cliNetworkServiceDir()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(cliCorePath(exe), filepath.Join(dir, cliNetworkBinaryName)) {
		return errNetworkBinding
	}
	b, err := cliReadNetworkBinding()
	if err != nil {
		return err
	}
	pin := cliPinNetworkImage(exe, b.Digest)
	if pin == nil {
		return errNetworkBinding
	}
	defer pin.Close()
	return svc.Run(cliNetworkServiceName, cliNetworkHandler{binding: b})
}

// FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE. Grant only
// data/attribute access to the approved account. go-winio rejects remote
// clients and requests FILE_FLAG_FIRST_PIPE_INSTANCE for its first handle.
const cliPipeData = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE

func cliServicePipeACL(b cliNetworkBinding) string {
	return "D:P(A;;GA;;;SY)(A;;0x00100083;;;" + b.SID + ")"
}

func cliServiceListener(name string, b cliNetworkBinding) (net.Listener, error) {
	if !b.valid() {
		return nil, errNetworkBinding
	}
	return winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: cliServicePipeACL(b)})
}

func (h cliNetworkHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	return h.serve(requests, changes, cliServiceListener)
}

func (h cliNetworkHandler) serve(requests <-chan svc.ChangeRequest, changes chan<- svc.Status, listen func(string, cliNetworkBinding) (net.Listener, error)) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending, WaitHint: 15000}
	listener, err := listen(cliNetworkPipe, h.binding)
	if err != nil {
		return true, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			h.handle(ctx, c)
		}
	}()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	changes <- running
	for {
		select {
		case <-done:
			return true, 2
		case cmd, ok := <-requests:
			if !ok || cmd.Cmd == svc.Stop || cmd.Cmd == svc.Shutdown {
				cancel()
				listener.Close()
				// Let any transaction restore its changes before SCM sees Stopped.
				timer := time.NewTicker(2 * time.Second)
				defer timer.Stop()
				for i := uint32(1); ; i++ {
					changes <- svc.Status{State: svc.StopPending, CheckPoint: i, WaitHint: 15000}
					select {
					case <-done:
						return false, 0
					case <-timer.C:
					}
				}
			}
			if cmd.Cmd == svc.Interrogate {
				changes <- running
			}
		}
	}
}

func cliAuthorizedCaller(b cliNetworkBinding, p cliPeerIdentity) bool {
	return b.valid() && p.pid != 0 && p.created != 0 && !p.elevated && p.session != 0 && p.session != ^uint32(0) && p.sid == b.SID && strings.EqualFold(p.exe, b.Workbench)
}

func (h cliNetworkHandler) handle(parent context.Context, c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(parent, 80*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	pid, err := cliInspectorEndpoint(c, true)
	if err != nil || pid == 0 {
		return
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(process)
	peer, err := cliPeerIdentityOf(process)
	if err != nil || !cliAuthorizedCaller(h.binding, peer) || cliServiceLogon(process) == "" {
		return
	}
	image := cliPinWorkbench(h.binding)
	if image == nil {
		return
	}
	defer image.Close()
	guard := func(g cliGrant) bool {
		return ctx.Err() == nil && cliInspectorLive(process) && cliServiceGuard(h.binding, peer, g) &&
			cliHostChallenge(ctx, GuestProxySpec{Host: g.host, Port: g.port})
	}
	ops := cliNetworkOps(guard)
	_ = cliServeInspection(ctx, c, ops)
}

func cliServiceScope(g cliGrant) bool {
	// Never infer Domain permission from an unknown/combined network profile.
	return !g.inspect && (g.profiles == "public" || g.profiles == "private")
}

func cliServicePolicy(status string) string {
	switch status {
	case "eligible":
		// NAT frequently has no NLA record. A bare eligible is returned only
		// after all profiles and both stores were checked. Try Public alone,
		// never the LAN profile, and roll back unless WSL itself gets a 407.
		return "eligible:public"
	case "eligible:domain":
		return "policy"
	}
	return status
}

func cliNetworkOps(guard func(cliGrant) bool) cliInspectorOps {
	ops := cliNativeInspector()
	ops.guard = guard
	ops.publicID = func(ctx context.Context, g cliGrant) string {
		if !isElevated() || !guard(g) {
			return ""
		}
		return cliCheckedPublicBlock(ctx, g)
	}
	ops.policy = func(ctx context.Context, g cliGrant) string {
		return cliServicePolicy(nativeCLIPolicy(ctx, g))
	}
	// Administrator approval at setup covers ONLY the exact bundled core and
	// WSL endpoint. The same scope is rechecked immediately before each write.
	ops.confirm = func(g, rule cliGrant) bool {
		return cliServiceScope(g) && guard(g) && rule.profiles == g.profiles
	}
	ops.confirmPort = func(g, rule cliGrant, id string) bool {
		return cliServiceScope(g) && g.profiles == "public" && guard(g) && cliPublicValidID(id) && rule.profiles == "public"
	}
	ops.apply = func(rule cliGrant, remove bool) error {
		if !cliServiceScope(rule) {
			return errNetworkBinding
		}
		return applyInspectedRule(rule, remove)
	}
	return ops
}

// Trust the pipe only when its kernel-reported server PID agrees with SCM.
// Do not give a pipe server the right to impersonate the workbench.
func dialCLINetworkService(ctx context.Context) (net.Conn, error) {
	status, e := cliSCMStatus()
	if e != nil || status.State != svc.Running || status.ProcessId == 0 {
		return nil, errNetworkBinding
	}
	c, e := winio.DialPipeAccessImpLevel(ctx, cliNetworkPipe, cliPipeData, winio.PipeImpLevelAnonymous)
	if e != nil {
		return nil, errors.New("网络服务暂无响应，请稍后重新检测")
	}
	pid, e := cliInspectorEndpoint(c, false)
	now, err := cliSCMStatus()
	if e != nil || err != nil || pid != status.ProcessId || now.ProcessId != pid || now.State != svc.Running {
		c.Close()
		return nil, errNetworkBinding
	}
	return c, nil
}
