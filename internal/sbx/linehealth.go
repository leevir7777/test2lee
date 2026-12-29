package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// LineHealth is the last known probe result for one egress.
type LineHealth struct {
	EgressID            string `json:"egress_id"`
	CheckedAt           string `json:"checked_at"`
	OK                  bool   `json:"ok"`
	IP                  string `json:"ip,omitempty"`
	LatencyMs           int    `json:"latency_ms,omitempty"`
	Error               string `json:"error,omitempty"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
}

func lineHealthKey(id string) string { return "line_health:" + id }

// LineHealthOf returns the stored health for an egress (zero value if never checked).
func (s *Service) LineHealthOf(id string) LineHealth {
	h := LineHealth{EgressID: id}
	if raw, err := s.Store.Setting(lineHealthKey(id)); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &h)
	}
	h.EgressID = id
	return h
}

// A probe may finish after the user has replaced or deleted its node. Match
// the original route before publishing either copy of the measurement.
func (s *Service) saveLineHealth(before *Egress, h LineHealth) error {
	return s.commitLineHealth(before, h, nil)
}

// The health row is shared by desktop, CLI and background checks. An old
// in-flight failure must not overwrite a success or count twice.
func (s *Service) commitLineHealth(before *Egress, h LineHealth, expected *string) error {
	if before == nil || before.ID != h.EgressID {
		return errEditChanged
	}
	if err := s.Store.beginStateWrite(); err != nil {
		return err
	}
	defer s.Store.endStateWrite()
	tx, err := s.Store.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var same bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM custom_egresses WHERE id=? AND created_at=? AND
node_link=? AND proxy_config_json=?)`, before.ID, before.CreatedAt, before.NodeLink, before.ProxyConfigJSON).Scan(&same)
	if err != nil {
		return err
	}
	if !same {
		return errEditChanged
	}
	if expected != nil {
		var current string
		if err := tx.QueryRow("SELECT coalesce((SELECT value FROM settings WHERE key=?),'')", lineHealthKey(h.EgressID)).Scan(&current); err != nil {
			return err
		}
		if current != *expected {
			return errEditChanged
		}
	}
	m, err := readEgressEditMeta(tx, h.EgressID)
	if err != nil {
		return err
	}
	m.LastCheckedAt, m.LastCheckOK, m.LastCheckError, m.LastExitIP = h.CheckedAt, h.OK, h.Error, h.IP
	if err := setEditJSON(tx, lineHealthKey(h.EgressID), h); err != nil {
		return err
	}
	if err := setEditJSON(tx, egressMetaKey(h.EgressID), m); err != nil {
		return err
	}
	return tx.Commit()
}

// CheckLineHealth probes one egress, stores the result and returns it.
func (s *Service) CheckLineHealth(ctx context.Context, egressID string) LineHealth {
	return s.measureLineHealth(ctx, egressID, s.CheckEgress)
}

func (s *Service) measureLineHealth(ctx context.Context, egressID string, probe func(context.Context, string) (EgressResult, error)) LineHealth {
	return s.measureLineHealthWithin(ctx, egressID, nodeDiagnosticBudget, probe)
}

func (s *Service) measureLineHealthWithin(ctx context.Context, egressID string, budget time.Duration, probe func(context.Context, string) (EgressResult, error)) LineHealth {
	if ctx.Err() != nil {
		return LineHealth{EgressID: egressID, Error: cancelledExitProbe(egressID, ctx.Err()).Error}
	}
	before, err := s.Store.GetEgress(egressID)
	if err != nil {
		return LineHealth{EgressID: egressID, CheckedAt: now(), Error: "无法读取待检测的出口"}
	}
	raw, err := s.Store.Setting(lineHealthKey(egressID))
	if err != nil {
		return LineHealth{EgressID: egressID, Error: "无法读取线路状态"}
	}
	var prev LineHealth
	if json.Unmarshal([]byte(raw), &prev) != nil || prev.EgressID != egressID || prev.ConsecutiveFailures < 0 {
		prev = LineHealth{}
	}
	cctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	start := time.Now()
	res, err := probe(cctx, egressID)
	h := LineHealth{EgressID: egressID, CheckedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if ctx.Err() != nil {
		h.Error = cancelledExitProbe(egressID, ctx.Err()).Error
		return h
	}
	if cctx.Err() != nil {
		h.Error = cancelledExitProbe(egressID, cctx.Err()).Error
	} else if err != nil {
		h.Error = err.Error()
	} else if res.OK && publicGuardIP(res.IP) != "" {
		h.OK, h.IP = true, res.IP
		h.LatencyMs = max(1, int(time.Since(start).Milliseconds()))
	} else {
		h.Error = firstNonEmpty(res.Error, "未确认出口地址")
	}
	if h.OK {
		h.ConsecutiveFailures = 0
	} else {
		h.ConsecutiveFailures = prev.ConsecutiveFailures + 1
	}
	if err := s.commitLineHealth(before, h, &raw); err != nil {
		return LineHealth{EgressID: egressID, CheckedAt: now(), Error: "线路已变更或检测结果无法保存，请重新检测"}
	}
	return h
}

// SandboxLineHealth describes health for every line in one sandbox's pool.
type SandboxLineHealth struct {
	SandboxID string                `json:"sandbox_id"`
	Mode      string                `json:"mode"`
	Active    string                `json:"active"`
	Lines     map[string]LineHealth `json:"lines"`
}

// SandboxLinesHealth returns stored health for the pool without probing.
func (s *Service) SandboxLinesHealth(id string) (SandboxLineHealth, error) {
	sb, err := s.get(id)
	if err != nil {
		return SandboxLineHealth{}, err
	}
	ids, _ := s.Store.listLineIDs(sb.ID)
	mode, _ := s.Store.lineMode(sb.ID)
	out := SandboxLineHealth{SandboxID: sb.ID, Mode: mode, Active: sb.CustomEgressID, Lines: map[string]LineHealth{}}
	for _, eid := range ids {
		out.Lines[eid] = s.LineHealthOf(eid)
	}
	return out, nil
}

// ProbeSandboxLines probes every line in the sandbox pool in parallel and
// returns fresh results. At most four probes run at once so the host stays calm.
func (s *Service) ProbeSandboxLines(ctx context.Context, id string) (SandboxLineHealth, error) {
	sb, err := s.get(id)
	if err != nil {
		return SandboxLineHealth{}, err
	}
	ids, _ := s.Store.listLineIDs(sb.ID)
	mode, _ := s.Store.lineMode(sb.ID)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	result := map[string]LineHealth{}
	for _, eid := range ids {
		wg.Add(1)
		go func(eid string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			h := s.CheckLineHealth(ctx, eid)
			mu.Lock()
			result[eid] = h
			mu.Unlock()
		}(eid)
	}
	wg.Wait()
	return SandboxLineHealth{SandboxID: sb.ID, Mode: mode, Active: sb.CustomEgressID, Lines: result}, nil
}

// StartLineHealthMonitor runs background health checks for running sandboxes
// until ctx is cancelled. An active line that fails twice in auto mode triggers
// failover to the next healthy line; in manual mode it only records the
// failure and a notification, never switching silently.
func (s *Service) StartLineHealthMonitor(ctx context.Context, interval time.Duration) {
	if interval < 15*time.Second {
		interval = 60 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.lineHealthTick(ctx)
			}
		}
	}()
}

func (s *Service) lineHealthTick(ctx context.Context) {
	s.checkRunningLines(ctx, func(ctx context.Context, id string) LineHealth {
		return s.measureLineHealthWithin(ctx, id, 25*time.Second, s.checkAutomaticEgress)
	}, s.probeSandboxProxyStrict)
}

// A shared node and a sandbox's actual proxy path can fail independently.
// Count only consecutive transport failures of the same running instance.
// Never switch on an HTTP denial, quota, certificate or identity problem.
func switchableLineFailure(r ExitIPInfo) bool {
	if r.OK || r.Diagnostics != nil && (r.Diagnostics.HTTPStatus != 0 || r.Diagnostics.ProviderLimited) {
		return false
	}
	switch r.ErrorClass {
	case ErrClassTimeout, ErrClassUpstream, ErrClassDNS, ErrClassProxyAbsent:
		return true
	}
	return false
}

func (s *Service) checkRunningLines(ctx context.Context, check func(context.Context, string) LineHealth, path func(context.Context, *Sandbox) ExitIPInfo) {
	if !s.lineTickMu.TryLock() {
		return
	}
	defer s.lineTickMu.Unlock()
	prev := s.lineFailures
	s.lineFailures = make(map[liveExitRoute]int)
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return
	}
	checked := make(map[string]LineHealth)
	for _, sb := range all {
		if ctx.Err() != nil {
			return
		}
		if sb.Status != StatusRunning || sb.CustomEgressID == "" {
			continue
		}
		route, ok := s.liveRoute(ctx, sb)
		if !ok || route.Revision < 0 {
			continue
		}
		ids, err := s.Store.listLineIDs(sb.ID)
		if err != nil || len(ids) == 0 {
			continue
		}
		inPool := false
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			inPool = inPool || id == route.Egress
			if _, seen := checked[id]; !seen {
				checked[id] = check(ctx, id)
			}
		}
		active := checked[route.Egress]
		if !inPool || !s.healthStillCurrent(ctx, sb, route, active) {
			continue
		}
		result := path(ctx, sb)
		if !switchableLineFailure(result) || !s.healthStillCurrent(ctx, sb, route, active) {
			continue
		}
		n := prev[route] + 1
		s.lineFailures[route] = n
		if n < 2 {
			continue
		}
		mode, err := s.Store.lineMode(sb.ID)
		if err != nil {
			continue
		}
		if mode == LineModeManual {
			if n == 2 {
				s.AddNotice("warning", "线路异常", "当前沙箱的代理路径连续探测失败："+result.ErrorClass, sb.ID)
			}
			continue
		}
		// Confirm immediately on this same proxy, outside the mutation lock.
		if !switchableLineFailure(path(ctx, sb)) {
			delete(s.lineFailures, route)
			continue
		}
		s.switchFailedLine(ctx, sb, route, ids, checked, n)
	}
}
func (s *Service) healthStillCurrent(ctx context.Context, sb *Sandbox, route liveExitRoute, active LineHealth) bool {
	current, ok := s.liveRoute(ctx, sb)
	return ok && current == route && active.EgressID == route.Egress && active.CheckedAt != "" &&
		active == s.LineHealthOf(route.Egress) && ctx.Err() == nil
}

// Only consume observations committed for this tick and this selection.
// A manual selection, edit or restart during network I/O wins.
func (s *Service) switchFailedLine(ctx context.Context, sb *Sandbox, route liveExitRoute, ids []string, checked map[string]LineHealth, failures int) {
	s.egressMu.Lock()
	defer s.egressMu.Unlock()
	active := checked[route.Egress]
	current := func() bool {
		mode, err := s.Store.lineMode(route.ID)
		return err == nil && mode == LineModeAuto && s.healthStillCurrent(ctx, sb, route, active)
	}
	if failures < 2 || !current() {
		return
	}
	var lastErr error
	for _, id := range ids {
		h := checked[id]
		if id == route.Egress || h.EgressID != id || !h.OK || h.IP == "" || h.CheckedAt == "" || s.EgressUsable(id) != nil {
			continue
		}
		node, err := s.Store.GetEgress(id)
		if err != nil || s.LineHealthOf(id) != h {
			continue
		}
		if !current() {
			if lastErr != nil {
				break
			}
			return
		}
		// applyLineSwitch verifies the real runtime path before committing.
		if _, err = s.applyLineSwitchAt(ctx, sb, node, LineModeAuto, int(route.Revision), nil); err != nil {
			lastErr = err
			// Rollback can legitimately replace the proxy process. Follow
			// that change only if the original selection still owns it.
			now, ok := s.liveRoute(ctx, sb)
			prior := route
			prior.Proxy = now.Proxy
			if !ok || now != prior {
				break
			}
			p, err := s.Paths.LookupPorts(sb.ID)
			if err != nil || s.verifyLaunchRoute(sb, p) != nil {
				break
			}
			route = now
			continue
		}
		msg := "已从故障线路 " + route.Egress + " 切换到 " + id
		op := s.BeginOp("failover", sb.ID, "自动故障转移")
		s.AddNotice("warning", "线路故障转移", msg, sb.ID)
		s.FinishOp(op, nil, msg)
		return
	}
	if lastErr == nil {
		if !current() {
			return
		}
		lastErr = fmt.Errorf("本轮没有可用备用线路，保留当前线路")
	}
	msg := fmt.Sprintf("线路 %s 连续失败 %d 次，切换失败：%v", route.Egress, failures, lastErr)
	op := s.BeginOp("failover", sb.ID, "自动故障转移")
	s.AddNotice("warning", "线路故障转移失败", msg, sb.ID)
	s.FinishOp(op, lastErr, msg)
}
