package sbx

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestCLIInspectorTicket(t *testing.T) {
	self, err := cliPeerIdentityOf(windows.CurrentProcess())
	if err != nil || self.pid != uint32(os.Getpid()) || self.elevated != windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("self identity")
	}
	ticket := self.ticket()
	if owner, ok := parseCLIInspectorTicket(ticket); !ok || owner != self.cliPipeOwner || ticket == self.ticket() {
		t.Fatal("ticket")
	}
	for _, bad := range []string{"", ticket[1:], ticket + "0", "A" + ticket[1:], ticket[:63] + "\n", ticket[:63] + " ", ticket[:62] + "\\x", strings.Repeat("0", 24) + ticket[24:], ticket[:24] + strings.Repeat("0", 40)} {
		if _, ok := parseCLIInspectorTicket(bad); ok {
			t.Fatal("invalid ticket accepted")
		}
		if c, e := acceptCLIWorkbench(t.Context(), bad); e == nil || c != nil {
			t.Fatal("unexpected IPC")
		}
	}
	if c, e := acceptCLIWorkbench(t.Context(), ticket); e == nil || c != nil {
		t.Fatal("test process accepted as elevated helper")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c, e := openCLIInspector(ctx); e == nil || c != nil {
		t.Fatal("cancellation ignored")
	}
}

func TestCLIInspectorIdentity(t *testing.T) {
	parent := cliPeerIdentity{cliPipeOwner: cliPipeOwner{1, 1000}, exe: `C:\Lee Sandbox\LeeSandbox.exe`, sid: "fixture", session: 1}
	child := parent
	child.pid = 2
	child.created = 2000
	child.elevated = true
	child.exe = strings.ToLower(child.exe)
	if !cliSameInspectorPair(parent, child) {
		t.Fatal("valid pair")
	}
	for _, mutate := range []func(*cliPeerIdentity){
		func(c *cliPeerIdentity) { c.pid = parent.pid },
		func(c *cliPeerIdentity) { c.created = parent.created - 1 },
		func(c *cliPeerIdentity) { c.exe = `C:\other\LeeSandbox.exe` },
		func(c *cliPeerIdentity) { c.sid = "other" },
		func(c *cliPeerIdentity) { c.session++ },
		func(c *cliPeerIdentity) { c.elevated = false },
	} {
		bad := child
		mutate(&bad)
		if cliSameInspectorPair(parent, bad) {
			t.Fatal("unexpected peer")
		}
	}
}

func TestCLIInspectorRejectOtherPID(t *testing.T) {
	self, e := cliPeerIdentityOf(windows.CurrentProcess())
	if e != nil {
		t.Fatal(e)
	}
	ticket := self.ticket()
	l, e := listenCLIInspector(self, ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	if second, err := listenCLIInspector(self, ticket); err == nil {
		second.Close()
		t.Fatal("second listener")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		c, err := dialCLIInspector(ctx, ticket)
		if err == nil {
			defer c.Close()
		}
		done <- err
	}()
	if c, e := acceptCLIChild(ctx, l, self.pid+1); !errors.Is(e, errCLIInspectorPeer) || c != nil {
		t.Fatal("unexpected peer accepted", e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if c, e := dialCLIInspector(ctx, ticket); e == nil {
		c.Close()
		t.Fatal("ticket reused")
	}
	ticket = self.ticket()
	second, e := listenCLIInspector(self, ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	wait, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if c, e := acceptCLIChild(wait, second, self.pid); e == nil || c != nil || wait.Err() == nil {
		t.Fatal("accept did not time out")
	}
}

// Both endpoints are ordinary Go test processes. The caller does not invoke
// ShellExecute, UAC, a shell, or any firewall-changing operation.
func TestCLIInspectorLocalPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	const flag = "LEE_TEST_PRIVATE_INSPECTOR_TICKET"
	if ticket, ok := os.LookupEnv(flag); ok {
		owner, ok := parseCLIInspectorTicket(ticket)
		if !ok || owner.pid != uint32(os.Getppid()) {
			t.Fatal("wrong workbench")
		}
		c, e := dialCLIInspector(ctx, ticket)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(8 * time.Second))
		if pid, e := cliInspectorEndpoint(c, false); e != nil || pid != owner.pid {
			t.Fatal("wrong server PID")
		}
		if _, e = c.Write([]byte{42}); e != nil {
			t.Fatal("write")
		}
		var b [1]byte
		if _, e = c.Read(b[:]); e == nil {
			t.Fatal("server did not disconnect")
		}
		return
	}
	self, e := cliPeerIdentityOf(windows.CurrentProcess())
	if e != nil {
		t.Fatal(e)
	}
	ticket := self.ticket()
	l, e := listenCLIInspector(self, ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	cmd := exec.CommandContext(ctx, self.exe, "-test.run=^TestCLIInspectorLocalPipe$")
	cmd.Env = append(os.Environ(), flag+"="+ticket)
	if e = cmd.Start(); e != nil {
		t.Fatal("start test child")
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	c, e := acceptCLIChild(ctx, l, uint32(cmd.Process.Pid))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	fd := windows.Handle(c.(interface{ Fd() uintptr }).Fd())
	sd, e := windows.GetSecurityInfo(fd, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		t.Fatal("read DACL", e)
	}
	acl, _, e := sd.DACL()
	var ace *windows.ACCESS_ALLOWED_ACE
	if e != nil || acl == nil || acl.AceCount != 1 || windows.GetAce(acl, 0, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() != self.sid {
		t.Fatal("not limited to caller SID")
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if e != nil {
		t.Fatal(e)
	}
	peer, e := cliPeerIdentityOf(h)
	if e != nil || peer.pid != uint32(cmd.Process.Pid) || peer.sid != self.sid || peer.session != self.session || !strings.EqualFold(peer.exe, self.exe) || cliSameInspectorPair(self, peer) {
		windows.CloseHandle(h)
		t.Fatal("peer identity")
	}
	transport, stop := context.WithCancel(ctx)
	defer stop()
	pinned, e := pinCLIInspector(transport, c, h)
	if e != nil {
		t.Fatal(e)
	}
	defer pinned.Close()
	var b [1]byte
	if _, e = io.ReadFull(pinned, b[:]); e != nil || b[0] != 42 {
		t.Fatal("handshake")
	}
	stop()
	if e = cmd.Wait(); e != nil {
		t.Fatal("test child did not observe cancellation")
	}
}
