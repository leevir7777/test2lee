package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// The controller persists a successful PUT even if its response or the next
// GET is lost. Pin both endpoints, the original row and this exact process
// while holding the per-sandbox selector lock. Never replay a PUT on timeout.
type lineSelector struct {
	s         *Service
	sb        *Sandbox
	ports     Ports
	route     liveExitRoute
	old, next string
}

var errSelectorRefused = errors.New("控制口拒绝请求或要求跳转")

func (s *Service) bindLineSelector(ctx context.Context, sb, next *Sandbox, p Ports, revision int) (*lineSelector, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	route, ok := s.liveRoute(ctx, sb)
	if !ok || route.Revision != int64(revision) {
		return nil, ErrLineRevisionConflict
	}
	c := &lineSelector{s: s, sb: sb, ports: p, route: route}
	if err := c.check(ctx); err != nil {
		return nil, err
	}
	var err error
	if c.old, err = s.confirmClashOutbound(sb, p); err != nil {
		return nil, err
	}
	if c.next, err = s.confirmClashOutbound(next, p); err != nil {
		return nil, err
	}
	if err := validateBypassRulesJSON(sb.BypassRulesJSON); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *lineSelector) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cur, ok := c.s.liveRoute(ctx, c.sb)
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ok || cur != c.route {
		return ErrLineRevisionConflict
	}
	p, e := c.s.Paths.LookupPorts(c.sb.ID)
	if e != nil || p != c.ports || p.ClashAPI <= 0 || cur.Proxy.ActualKernel != KernelClash || cur.Proxy.Process.PID <= 0 || !c.s.proxyIdentityMatches(p, c.sb, KernelClash) {
		return errors.New("代理实例或端口归属无法确认")
	}
	return nil
}

// Empty selection requests a GET. Each call checks ownership before sending
// the credential, declines redirects and uses the caller's bounded lifetime.
func (c *lineSelector) request(ctx context.Context, selection string) (string, error) {
	if err := c.check(ctx); err != nil {
		return "", err
	}
	method := http.MethodGet
	var body []byte
	if selection != "" {
		method = http.MethodPut
		body, _ = json.Marshal(map[string]string{"name": selection})
	}
	path := fmt.Sprintf("http://127.0.0.1:%d/proxies/%s", c.ports.ClashAPI, url.PathEscape(clashGroup))
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+clashSecret(c.sb))
	if method == http.MethodPut {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := controllerClient(3 * time.Second).Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("控制口请求失败或超时")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 500 {
		return "", fmt.Errorf("%w（HTTP %d）", errSelectorRefused, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("控制口返回 HTTP %d", resp.StatusCode)
	}
	if method == http.MethodPut {
		return "", nil
	}
	var reply struct{ Now string }
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(data) >= 1<<20 || json.Unmarshal(data, &reply) != nil || reply.Now == "" {
		return "", errors.New("选择器回读无效")
	}
	return reply.Now, c.check(ctx)
}

func (c *lineSelector) selectNext(ctx context.Context) error {
	current, err := c.request(ctx, "")
	if err != nil {
		return fmt.Errorf("无法确认原线路，未切换：%w", err)
	}
	if current != c.old {
		return errors.New("运行线路与原记录不一致，未切换，请在总览中重启网络组件")
	}
	if c.old == c.next {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.s.invalidateSandboxExit(c.sb.ID)
	// Once the write has started, don't race the caller's cancellation
	// against a still executing PUT. The next read honors cancellation
	// and rolls back independently.
	writeCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	_, err = c.request(writeCtx, c.next)
	done()
	if err != nil {
		if errors.Is(err, errSelectorRefused) {
			return fmt.Errorf("切线写入被拒绝，未确认运行线路（degraded）：%w", err)
		}
		return c.compensate(fmt.Errorf("切线写入未确认：%w", err))
	}
	current, err = c.request(ctx, "")
	if err != nil {
		return c.compensate(fmt.Errorf("切线后回读失败：%w", err))
	}
	if current != c.next {
		if current == c.old {
			return c.compensate(errors.New("切线后回读仍为原节点"))
		}
		return errors.New("切线后发现其他选择（degraded），未覆盖，请重新核实运行线路")
	}
	return nil
}

func (c *lineSelector) compensate(cause error) error {
	defer c.s.invalidateSandboxExit(c.sb.ID)
	if errors.Is(cause, errSelectorRefused) {
		return fmt.Errorf("%w，原线路恢复未确认（degraded），请重新核实运行线路", cause)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.restore(ctx); err != nil {
		return fmt.Errorf("%w；原线路恢复未确认（degraded：%w），请重新核实运行线路", cause, err)
	}
	return fmt.Errorf("%w，已切回原节点并确认", cause)
}

func (c *lineSelector) restore(ctx context.Context) error {
	if err := c.check(ctx); err != nil {
		return err
	}
	if old, err := c.s.confirmClashOutbound(c.sb, c.ports); err != nil || old != c.old {
		return errors.New("原节点配置已变化")
	}
	current, err := c.request(ctx, "")
	if errors.Is(err, errSelectorRefused) {
		return err
	}
	if err == nil {
		if current == c.old && c.old == c.next {
			return nil
		}
		if current != c.next && current != c.old {
			return errors.New("检测到其他选择，未覆盖")
		}
	}
	// A broken read endpoint cannot rule out a completed write. With the
	// original DB revision and process still pinned, restore the previous
	// selection exactly once. Only a subsequent read can confirm recovery.
	_, writeErr := c.request(ctx, c.old)
	current, err = c.request(ctx, "")
	if err != nil {
		return errors.Join(writeErr, fmt.Errorf("恢复后回读失败：%w", err))
	}
	if current != c.old {
		return errors.Join(writeErr, errors.New("恢复后回读未指向原节点"))
	}
	return nil
}
