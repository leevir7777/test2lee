package sbx

import (
	"context"
	"strings"
	"time"
)

// Serialize repairs across sandboxes for the same workbench. There is no
// elevation here. A missing, old or untrusted broker leaves manual review
// available. Terminal launch still performs its normal pinned checks.
var cliServiceQueue = make(chan struct{}, 1)

func cliServiceReviewable(decision string) bool {
	switch decision {
	case "block", "block-scoped", "profiles-unreadable", "profile-values", "inventory", "provider":
		return true
	}
	if !strings.HasPrefix(decision, "inventory:") || cliInventoryMessage(decision) == "" {
		return false
	}
	return strings.HasSuffix(decision, ":read") || strings.HasSuffix(decision, ":missing") || strings.HasSuffix(decision, ":denied")
}

func cliAutomaticCandidate(c *cliCheck) bool {
	return c != nil && c.grant != nil && cliInspectorScope(*c.grant) && c.proof.source != "" && c.proof.route.live == c.route &&
		c.grant.host == c.proof.host && c.grant.port == c.proof.port && c.grant.process == c.route.Proxy.Process &&
		c.result.OpenFirewall && c.result.State == "guest_proxy_unreachable" && c.result.ErrorClass == ErrClassTimeout
}

func (s *Service) autoCLIService(ctx context.Context, id string, c *cliCheck) {
	if !cliAutomaticCandidate(c) || isElevated() || s.Store == nil || s.Store.writeBlocked.Load() || s.launchDisabled || cliNetworkStatus().State != "ready" {
		return
	}
	select {
	case cliServiceQueue <- struct{}{}:
	case <-ctx.Done():
		return
	}
	original := *c.grant
	err := func() error {
		defer func() { <-cliServiceQueue }()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		release, e := s.acquireSandboxOpLock(id, "cli-firewall", "")
		if e != nil {
			return e
		}
		defer release()
		sb, e := s.Store.GetSandbox(id)
		if e != nil || sb.Status != StatusRunning {
			return errCLIRepairChanged
		}
		current, ok := s.cliChecks.Load(id)
		key, e := s.cliKey(ctx, sb)
		if !ok || current != c || e != nil || key != c.key || s.Store.writeBlocked.Load() {
			return errCLIRepairChanged
		}
		child, done := context.WithTimeout(ctx, 85*time.Second)
		defer done()
		return s.verifyCLIInspection(child, sb, c, original, true)
	}()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		// Do not silently turn a service refusal into a UAC request. A new
		// manual check must obtain fresh evidence before any further action.
		c.result.Detail = "网络服务未完成修复。" + err.Error()
		c.result.FirewallScope = ""
		c.grant = nil
		c.automatic = &cliCheckReply{ClaudeNetworkProbe: c.result, RepairError: true}
		return
	}
	before := &cliCheck{route: c.route, key: c.key, proof: c.proof, grant: &original}
	repairedAt := time.Now()
	c.start = time.Now()
	c.proof = cliProof{}
	c.result, c.grant = s.inspectCLI(ctx, id, c.route, &c.proof)
	reply := cliRepairReply(before, c, repairedAt)
	c.automatic = &reply
}
