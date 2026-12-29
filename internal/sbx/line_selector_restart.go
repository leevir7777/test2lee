package sbx

import (
	"context"
	"fmt"
	"path/filepath"
	"time"
)

// A sing-box switch replaces the process while the database still points
// at the original row. Pin that row, the ports and both process records.
// A valid replacement belonging to the same sandbox is still a different
// instance and must not be stopped by a losing writer.
type singboxLineSwitch struct {
	s        *Service
	original *Sandbox
	before   liveExitRoute
	ports    Ports
}

type singboxLineOwner struct {
	proxy       liveProxyIdentity
	main, relay ProxyPIDRecord
}

func (c *singboxLineSwitch) check(ctx context.Context) error {
	r, ok := c.s.liveRoute(ctx, c.original)
	if err := ctx.Err(); err != nil {
		return err
	}
	// A restart necessarily changes the PID. The process check is separate.
	r.Proxy = c.before.Proxy
	if !ok || r != c.before {
		return ErrLineRevisionConflict
	}
	if p, err := c.s.Paths.LookupPorts(r.ID); err != nil || p != c.ports {
		return ErrProxyIdentityUnknown
	}
	return ctx.Err()
}

// Inspect only this sandbox's sing-box and its optional single Xray relay.
// A vacant slot is admissible only for repair/restore after a failed start.
func (c *singboxLineSwitch) owner() (o singboxLineOwner, err error) {
	sb := c.original
	dir := c.s.Paths.BrowserDir(sb.ID)
	files, err := filepath.Glob(filepath.Join(dir, "host-xray-*.pid"))
	if err != nil {
		return o, err
	}
	files = append(files, proxyPIDPath(dir), clashPIDPath(dir))
	for _, file := range files {
		rec, err := readProxyPIDRecord(file)
		if err != nil {
			return o, ErrProxyIdentityUnknown
		}
		if rec == nil {
			continue
		}
		state, _ := classifyProxyPIDBasic(rec, file)
		if state == proxyStateExited {
			continue
		}
		if state != proxyStateOwn || rec.SandboxID != sb.ID || rec.Generation != proxyGeneration(sb) || rec.Role != proxyRoleFromPath(file) ||
			rec.ConfigPath != file[:len(file)-len(".pid")]+".json" {
			return o, ErrProxyIdentityUnknown
		}
		switch file {
		case proxyPIDPath(dir):
			o.main = *rec
		case filepath.Join(dir, "host-xray-1.pid"):
			o.relay = *rec
		default:
			return o, ErrProxyIdentityUnknown
		}
	}
	if o.main.PID == 0 {
		if o.relay.PID == 0 && !idleEditPorts(c.ports) {
			return o, errLinePortsBusy
		}
		if o.relay.PID != 0 {
			return o, ErrProxyIdentityUnknown
		}
		return o, nil
	}
	o.proxy, err = ownedEditProxy(c.s, sb)
	if err != nil || o.proxy.ActualKernel != KernelSingbox || o.proxy.Process.PID != o.main.PID ||
		o.proxy.Socks != c.ports.BrowserSocks || o.main.ProcessCreatedAtMS > 0 && o.proxy.Process.StartedMS != o.main.ProcessCreatedAtMS {
		return o, ErrProxyIdentityUnknown
	}
	return o, nil
}

func (c *singboxLineSwitch) confirm(ctx context.Context, pinned singboxLineOwner) error {
	current, err := c.owner()
	if err != nil || current != pinned {
		return ErrProxyIdentityUnknown
	}
	return c.check(ctx)
}

func (c *singboxLineSwitch) stop(ctx context.Context, pinned singboxLineOwner) error {
	if err := c.confirm(ctx, pinned); err != nil {
		return err
	}
	if pinned.main.PID == 0 {
		return nil
	}
	dir := c.s.Paths.BrowserDir(c.original.ID)
	mainPath := proxyPIDPath(dir)
	relayPath := filepath.Join(dir, "host-xray-1.pid")
	// Validate all commands before stopping either component.
	if state, _ := classifyProxyPID(&pinned.main, mainPath); state != proxyStateOwn {
		return ErrProxyIdentityUnknown
	}
	if pinned.relay.PID != 0 {
		if state, _ := classifyProxyPID(&pinned.relay, relayPath); state != proxyStateOwn {
			return ErrProxyIdentityUnknown
		}
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	if pinned.relay.PID != 0 {
		if err := stopProxyPIDIfMatches(relayPath, &pinned.relay); err != nil {
			return err
		}
	}
	return stopProxyPIDIfMatches(mainPath, &pinned.main)
}

// Windows may report a listener for a short time after its process has
// definitely exited. Only retry a non-vacant port table with no live PID
// records. Never stop a new owner or proceed on an unreadable table.
var errLinePortsBusy = fmt.Errorf("代理监听端口尚未释放: %w", ErrProxyIdentityUnknown)

func (c *singboxLineSwitch) waitVacant(ctx context.Context) error {
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		if err := c.check(ctx); err != nil {
			return err
		}
		current, err := c.owner()
		if err != errLinePortsBusy {
			if err != nil || current != (singboxLineOwner{}) {
				return ErrProxyIdentityUnknown
			}
			return c.check(ctx)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errLinePortsBusy
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (c *singboxLineSwitch) restore(candidate singboxLineOwner) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if candidate.main.PID != 0 {
		if err := c.stop(ctx, candidate); err != nil {
			return err
		}
	}
	// A failed start cleans up its own children. Never sweep the directory:
	// a new instance may already be serving a different operation.
	if err := c.waitVacant(ctx); err != nil {
		return err
	}
	old := *c.original
	if err := c.s.startProxyForKernel(ctx, &old, KernelSingbox, nil); err != nil {
		return err
	}
	if err := c.s.verifySingboxRuntime(c.s.proxySnapshot(&old, old.CustomEgressID), &ProxyMaterialization{}); err != nil {
		return err
	}
	return c.check(ctx)
}

func (c *singboxLineSwitch) run(ctx context.Context, next *Sandbox, egress *Egress, mode string, probe func(context.Context, *Sandbox) ExitIPInfo) (ExitIPInfo, error) {
	old, err := c.owner()
	if err != nil || c.before.Proxy.ActualKernel != KernelSingbox || old.main.PID != 0 && old.proxy != c.before.Proxy {
		return ExitIPInfo{}, ErrProxyIdentityUnknown
	}
	c.s.invalidateSandboxExit(c.original.ID)
	if err := c.stop(ctx, old); err != nil {
		return ExitIPInfo{}, fmt.Errorf("原代理未确认停止，未切换线路：%w", err)
	}
	var candidate singboxLineOwner
	rollback := func(cause error) (ExitIPInfo, error) {
		if rerr := c.restore(candidate); rerr != nil {
			return ExitIPInfo{}, fmt.Errorf("切线未生效，原线路恢复未确认（degraded：%w）：%w", rerr, cause)
		}
		return ExitIPInfo{}, fmt.Errorf("已切回原线路：%w", cause)
	}
	if err := c.waitVacant(ctx); err != nil {
		return rollback(err)
	}
	if err := c.s.startProxyForKernel(ctx, next, KernelSingbox, nil); err != nil {
		return rollback(err)
	}
	pinned, err := c.owner()
	if err != nil || pinned.main.PID == 0 {
		return rollback(ErrProxyIdentityUnknown)
	}
	candidate = pinned
	verify := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.s.verifySingboxCandidateBeforeCommit(next, egress); err != nil {
			return err
		}
		return c.confirm(ctx, candidate)
	}
	if err := verify(); err != nil {
		return rollback(err)
	}
	result := probe(ctx, next)
	if err := ctx.Err(); err != nil {
		return rollback(err)
	}
	if !result.OK {
		return rollback(fmt.Errorf("新线路真实代理探测失败：%s", result.Error))
	}
	if err := verify(); err != nil {
		return rollback(err)
	}
	if err := c.s.commitLineSelection(next, mode, int(c.before.Revision)); err != nil {
		return rollback(fmt.Errorf("线路选择写入失败：%w", err))
	}
	return result, nil
}
