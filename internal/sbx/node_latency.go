package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Keep credential-bearing requests on the loopback controller. A 204 probe
// is useful for timing, never evidence of an application's login or exit IP.
func clashDelayContext(ctx context.Context, ports Ports, secret, node string, budget time.Duration) (int, string) {
	if budget <= 0 {
		budget = 8 * time.Second
	}
	if ports.ClashAPI <= 0 || ports.ClashAPI > 65535 || node == "" || secret == "" {
		return -1, "unavailable"
	}
	target := fmt.Sprintf("http://127.0.0.1:%d/proxies/%s/delay?timeout=%d&url=%s&expected=204", ports.ClashAPI, url.PathEscape(node), budget.Milliseconds(), url.QueryEscape(delayProbeURL))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return -1, "failed"
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := controllerClient(budget + time.Second).Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return -1, "timeout"
		}
		if ctx.Err() != nil {
			return -1, "cancelled"
		}
		return -1, "failed"
	}
	defer resp.Body.Close()
	if resp.StatusCode == 408 || resp.StatusCode == 504 {
		return -1, "timeout"
	}
	if resp.StatusCode != 200 {
		return -1, "failed"
	}
	var reply struct {
		Delay int `json:"delay"`
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &reply) != nil || reply.Delay <= 0 {
		return -1, "failed"
	}
	return reply.Delay, "ok"
}

// A bounded, read-only check never touches the selector or writes line health.
// Results remain in pool order, even when a slower probe finishes last.
func measurePool(ctx context.Context, nodes []Node, measure func(context.Context, Node) (int, string)) error {
	ctxAll, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	jobs := make(chan int)
	var group sync.WaitGroup
	for worker := 0; worker < min(len(nodes), 3); worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := range jobs {
				if ctxAll.Err() != nil {
					continue
				}
				delay, state := measure(ctxAll, nodes[i])
				if ctxAll.Err() != nil {
					delay, state = -1, "timeout"
				}
				nodes[i].Delay, nodes[i].ProbeState = delay, state
			}
		}()
	}
send:
	for i := range nodes {
		select {
		case <-ctxAll.Done():
			break send
		case jobs <- i:
		}
	}
	close(jobs)
	group.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for i := range nodes {
		if nodes[i].ProbeState == "" {
			nodes[i].Delay, nodes[i].ProbeState = -1, "skipped"
		}
	}
	return nil
}

func (s *Service) TestNodes(ctx context.Context, id string, log func(string)) (NodesReport, error) {
	if err := ctx.Err(); err != nil {
		return NodesReport{}, err
	}
	report, err := s.Nodes(id)
	if err != nil {
		return NodesReport{}, err
	}
	if len(report.Nodes) == 0 {
		return report, fmt.Errorf("%w: 线路池没有可检测的节点", ErrInvalid)
	}
	sb, err := s.get(id)
	if err != nil {
		return NodesReport{}, err
	}
	var ports Ports
	if report.Kernel == KernelClash {
		if !report.Running {
			return report, fmt.Errorf("%w: 请先启动沙箱再测试节点延迟", ErrInvalid)
		}
		ports, err = s.Paths.LookupPorts(sb.ID)
		if err != nil {
			return NodesReport{}, err
		}
		if !s.proxyIdentityMatches(ports, sb, KernelClash) {
			return report, fmt.Errorf("%w: 无法核对沙箱代理，请重新启动该沙箱", ErrInvalid)
		}
	}
	err = measurePool(ctx, report.Nodes, func(ctx context.Context, n Node) (int, string) {
		if n.EgressID == "" || s.EgressUsable(n.EgressID) != nil {
			return -1, "unavailable"
		}
		if report.Kernel == KernelClash {
			if !s.proxyIdentityMatches(ports, sb, KernelClash) {
				return -1, "unavailable"
			}
			return clashDelayContext(ctx, ports, clashSecret(sb), n.selectorName, 10*time.Second)
		}
		// The single-route mode has no per-node delay API. Probe a temporary
		// isolated egress without changing the running sandbox's selected route.
		start := time.Now()
		out, e := s.CheckEgress(ctx, n.EgressID)
		if e != nil || !out.OK || out.IP == "" {
			if out.ErrorClass == ErrClassTimeout {
				return -1, "timeout"
			}
			return -1, "failed"
		}
		return max(1, int(time.Since(start).Milliseconds())), "ok"
	})
	if err != nil {
		return NodesReport{}, err
	}
	ok := 0
	for _, n := range report.Nodes {
		if n.ProbeState == "ok" {
			ok++
		}
	}
	report.Message = fmt.Sprintf("本次检测通过 %d/%d", ok, len(report.Nodes))
	if log != nil {
		log(report.Message)
	}
	return report, nil
}
