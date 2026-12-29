package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// BrowserCheck is a point-in-time check of a separate Chromium profile.
// Do not publish exit addresses, traffic contents or debugger identifiers.
type BrowserCheck struct {
	OK                   bool               `json:"ok"`
	State                string             `json:"state"`
	Phase                string             `json:"phase,omitempty"`
	ErrorClass           string             `json:"error_class,omitempty"`
	FailedPage           int                `json:"failed_page,omitempty"`
	DocumentReason       string             `json:"document_reason,omitempty"`
	NavigationErrorClass string             `json:"navigation_error_class,omitempty"`
	NavigationMS         int64              `json:"navigation_ms,omitempty"`
	Error                string             `json:"error,omitempty"`
	Engine               string             `json:"engine"`
	BaselineOK           bool               `json:"baseline_ok"`
	BaselineError        string             `json:"baseline_error,omitempty"`
	BaselineAttempts     int                `json:"baseline_attempts"`
	BaselineDiagnostics  *NodeDiagnostics   `json:"baseline_diagnostics,omitempty"`
	Pages                []BrowserCheckPage `json:"pages"`
	CheckedAt            string             `json:"checked_at"`
	ElapsedMS            int64              `json:"elapsed_ms"`
}

type BrowserCheckPage struct {
	Retried        bool   `json:"retried,omitempty"`
	FirstTimeoutMS int64  `json:"first_timeout_ms,omitempty"`
	Site           string `json:"site"`
	State          string `json:"state"`
	HTTP           int    `json:"http,omitempty"`
	FirstMS        int64  `json:"first_ms,omitempty"`
	Phase          string `json:"phase,omitempty"`
	ErrorClass     string `json:"error_class,omitempty"`
	NavigationMS   int64  `json:"navigation_ms,omitempty"`
}

type checkDocument struct {
	Origin           float64
	Status           int
	FirstMS          int64
	Plain, Loading   bool
	IP, Locale, Zone string
}

func verifiedBrowserIP(s string) net.IP {
	return net.ParseIP(publicGuardIP(s))
}

func browserCheckSummary(baseline ExitIPInfo, docs []*checkDocument, lang, tz string) BrowserCheck {
	addr := verifiedBrowserIP(baseline.IP)
	result := BrowserCheck{State: "incomplete", BaselineOK: baseline.OK && !baseline.Degraded && baseline.Source == "sandbox-strict" && addr != nil, BaselineAttempts: baseline.Attempts, BaselineDiagnostics: baseline.Diagnostics}
	if !result.BaselineOK {
		result.BaselineError = firstNonEmpty(baseline.ErrorClass, ErrClassUnavailable)
	}
	result.Pages = make([]BrowserCheckPage, len(docs))
	matched := 0
	var seen net.IP
	different, mixed := false, false
	for i, d := range docs {
		p := &result.Pages[i]
		if d == nil || d.Loading || d.Status == 0 {
			p.State = "no_document"
			continue
		}
		if d.Status >= 100 && d.Status <= 599 {
			p.HTTP = d.Status
		}
		if d.FirstMS > 0 {
			p.FirstMS = d.FirstMS
		}
		ip := verifiedBrowserIP(d.IP)
		switch {
		case d.Status != 200:
			p.State = "http_error"
		case !d.Plain || ip == nil:
			p.State = "invalid_document"
		case d.Locale != lang || d.Zone != tz:
			p.State = "settings_changed"
		default:
			compare := func(other net.IP) {
				if other == nil {
					return
				}
				if (ip.To4() == nil) != (other.To4() == nil) {
					mixed = true
				} else if !ip.Equal(other) {
					different = true
				}
			}
			compare(seen)
			seen = ip
			switch {
			case !result.BaselineOK:
				p.State = "no_baseline"
			case ip.Equal(addr):
				p.State = "matched"
				matched++
			case (ip.To4() == nil) != (addr.To4() == nil):
				mixed = true
				p.State = "mixed_family"
			default:
				different = true
				p.State = "different"
			}
		}
	}
	switch {
	case different:
		result.State = "different"
	case mixed:
		result.State = "mixed_family"
	case (len(docs) == 2 || len(docs) == 5) && matched == len(docs):
		result.State = "matched"
		result.OK = true
	}
	return result
}

// Keep the browser and relay identities with the selection. A restart is
// significant even when the next process receives the original port.
type browserCheckBinding struct {
	Config             [32]byte
	Route              liveExitRoute
	Relay              trafficInstance
	Engine             Engine
	Debug, API         int
	Locale, Zone, Seed string
}

func (s *Service) browserCheckBinding(ctx context.Context, sb *Sandbox, p Ports) (browserCheckBinding, string, error) {
	var zero browserCheckBinding
	if err := ctx.Err(); err != nil {
		return zero, "check", err
	}
	if sb.Status != StatusRunning || sb.CustomEgressID == "" {
		return zero, "settings", fmt.Errorf("%w: 请先启动已配置出口的沙箱", ErrInvalid)
	}
	engine, err := s.selectedEngine(sb)
	if err != nil {
		return zero, "engine", err
	}
	if err = checkBrowserLaunchEngine(engine); err != nil {
		return zero, "engine", err
	}
	route, ok := s.liveRoute(ctx, sb)
	if !ok || route.Proxy.Socks != p.BrowserSocks || route.Proxy.Process.PID <= 0 || route.Proxy.Process.StartedMS <= 0 {
		return zero, "route", errors.New("无法核对沙箱代理和所选线路")
	}
	if err := s.verifyLaunchRoute(sb, p); err != nil {
		return zero, "route", err
	}
	node, err := s.Store.GetEgress(sb.CustomEgressID)
	if err != nil {
		return zero, "egress", err
	}
	relay, ok := s.desktopRelayInstance(sb, route.Proxy.ActualKernel, node)
	if !ok {
		return zero, "relay", errors.New("无法核对所选线路的转发进程")
	}
	data, _ := json.Marshal([]string{sb.ProxyConfigJSON, sb.BypassRulesJSON, node.NodeLink, node.ProxyConfigJSON, node.CreatedAt})
	return browserCheckBinding{Config: sha256.Sum256(data), Route: route, Relay: relay, Engine: *engine, Debug: p.Debug, API: p.ClashAPI, Locale: sb.Locale, Zone: sb.Timezone, Seed: sb.FingerprintSeed}, "", nil
}

var checkingBrowsers sync.Map

// CheckBrowser opens only the two fixed IP services, never URLs supplied
// by an API caller. Its temporary directory and port are not reused.
func (s *Service) CheckBrowser(ctx context.Context, id string) (BrowserCheck, error) {
	return s.checkBrowserSources(ctx, id, false)
}

func (s *Service) CheckBrowserExtended(ctx context.Context, id string) (BrowserCheck, error) {
	return s.checkBrowserSources(ctx, id, true)
}

func (s *Service) checkBrowserSources(ctx context.Context, id string, extended bool) (BrowserCheck, error) {
	if s.launchDisabled {
		return BrowserCheck{}, ErrDesktopRequired
	}
	start := time.Now()
	fail := func(phase string, cause error) (BrowserCheck, error) {
		if err := ctx.Err(); err != nil && !errors.Is(cause, err) {
			cause = errors.Join(err, cause)
		}
		return failedBrowserCheck(start, phase, cause)
	}
	if ctx.Err() != nil {
		return fail("check", ctx.Err())
	}
	if runtime.GOOS != "windows" {
		return fail("platform", fmt.Errorf("%w: 浏览器页面实测仅支持 Windows", ErrInvalid))
	}
	sb, err := s.get(id)
	if err != nil {
		return fail("sandbox", err)
	}
	if _, busy := checkingBrowsers.LoadOrStore(sb.ID, true); busy {
		return fail("busy", fmt.Errorf("%w: 当前沙箱正在实测浏览器，请稍后再试", ErrInvalid))
	}
	defer checkingBrowsers.Delete(sb.ID)
	ctx, stop := context.WithTimeout(ctx, 70*time.Second)
	defer stop()
	p, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return fail("ports", err)
	}
	before, phase, err := s.browserCheckBinding(ctx, sb, p)
	if err != nil {
		return fail(phase, err)
	}
	valid := func() bool {
		current, e := s.Store.GetSandbox(sb.ID)
		if e != nil {
			return false
		}
		ports, e := s.Paths.LookupPorts(sb.ID)
		if e != nil {
			return false
		}
		after, _, e := s.browserCheckBinding(ctx, current, ports)
		return e == nil && after == before && ctx.Err() == nil
	}
	stale := fmt.Errorf("%w: 检查期间浏览器设置或线路发生变化，请重新检查", ErrLineRevisionConflict)
	dir, err := os.MkdirTemp("", "lee-page-check-")
	if err != nil {
		return fail("profile", err)
	}
	orig, err := os.Lstat(dir)
	if err != nil {
		return fail("profile", err)
	}
	defer func() {
		if fi, e := os.Lstat(dir); e == nil && fi.IsDir() && os.SameFile(orig, fi) {
			for i := 0; i < 8; i++ {
				if os.RemoveAll(dir) == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
	seed := sb.FingerprintSeed
	if seed == "" {
		seed = newFingerprintSeed()
	}
	lang, accept := browserLanguage(sb.Locale)
	profile := filepath.Join(dir, "fingerprint-profile")
	cfg := guardRuntimeConfigFor(seed, sb.Locale, sb.Timezone, fingerprintDeviceForSeed(seed))
	if err := installBrowserExtensions(dir, &cfg); err != nil {
		return fail("extensions", err)
	}
	if err := ensureBrowserPreferences(profile, filepath.Join(dir, "Downloads"), accept); err != nil {
		return fail("preferences", err)
	}
	bp := p
	proxy := fmt.Sprintf("socks5://127.0.0.1:%d", p.BrowserSocks)
	args := []string{"--headless=new", "--disable-gpu"}
	for _, flag := range buildFingerprintArgs(dir, profile, bp.Debug, proxy, seed, &before.Engine, lang, accept, sb.Timezone) {
		if strings.HasPrefix(flag, "--") {
			args = append(args, flag)
		}
	}
	targets := browserCheckTargets(extended)
	args = append(args, targets...)
	_, owner, err := prepareBrowserLaunch(args, bp, dir)
	if err != nil {
		return fail("launch_settings", err)
	}
	if !valid() {
		return fail("before_launch", stale)
	}
	reports := make(chan browserPageEvent, len(targets))
	app, err := launchBrowserObserved(ctx, &before.Engine, args, bp, dir, reports)
	if err != nil {
		return fail("launch", err)
	}
	owner.PID = app.cmd.Process.Pid
	owner.Created = processCreationMS(owner.PID)
	owner.Exe = before.Engine.Exe
	if err := owner.verify(); err != nil {
		app.Stop()
		return fail("ownership", err)
	}
	session := app.control.session
	defer finishBrowserCheck(app, owner, session)
	if !valid() {
		return fail("after_launch", stale)
	}
	manual := s.captureManualGuard(sb, p.BrowserSocks, valid)
	probeCtx, cancel := context.WithCancel(ctx)
	baseline := make(chan ExitIPInfo, 1)
	plan, _ := s.manualBrowserPlan(probeCtx, sb)
	go func() {
		defer close(baseline)
		baseline <- s.measureSandboxProxyBaselineWithin(probeCtx, sb, plan, plan(probeCtx).budget)
	}()
	defer func() { cancel(); <-baseline }()
	watch := browserDocumentWatch{session: session, targets: targets, zone: sb.Timezone, reports: reports}
	err = watch.wait(ctx)
	if err != nil {
		return fail("navigation", err)
	}
	if err := watch.retryTimedOut(ctx, func() bool { return owner.ownsPipe() && owner.verify() == nil && valid() }); err != nil {
		return fail("retry", err)
	}
	strict := <-baseline
	if ctx.Err() != nil {
		return fail("baseline", ctx.Err())
	}
	if !valid() {
		return fail("after_navigation", stale)
	}
	if err := owner.verify(); err != nil {
		return fail("ownership", errors.Join(stale, err))
	}
	if !browserLocaleReady(dir, owner.PID, owner.Debug) {
		return fail("locale", stale)
	}
	docs, err := watch.snapshot(ctx)
	if err != nil {
		return fail("snapshot", err)
	}
	if !owner.ownsPipe() {
		return fail("ownership", stale)
	}
	if !valid() {
		return fail("before_report", stale)
	}
	result := browserCheckSummary(strict, docs, lang, sb.Timezone)
	if err := watch.applyDiagnostics(&result); err != nil {
		return fail("report", err)
	}
	for i, target := range targets {
		result.Pages[i].Site = strings.SplitN(strings.TrimPrefix(target, "https://"), "/", 2)[0]
	}
	if result.OK && manual.generation != "" && valid() {
		manual.complete(sb, strict)
	}
	result.CheckedAt = now()
	result.Engine = before.Engine.Version
	result.ElapsedMS = time.Since(start).Milliseconds()
	return result, nil
}

func finishBrowserCheck(app *Browser, owner browserLocaleRequest, session *tzCDP) {
	if owner.ownsPipe() {
		// Own connection, launched process handle and temporary profile only.
		_, _ = session.request("", "Browser.close", nil)
	}
	session.close()
	done := make(chan struct{})
	go func() { _ = app.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		_ = app.cmd.Process.Kill()
		<-done
	}
}

// Pin each target and document to this browser. Each snapshot is fresh.
// One disappeared page cannot lend its result to a later successful page.
type browserDocumentWatch struct {
	zone          string
	session       *tzCDP
	targets       []string
	ids, attached [5]string
	first         [5]*checkDocument
	reports       <-chan browserPageEvent
	events        [5]browserPageEvent
	retried       [5]bool
	firstTimeout  [5]int64
	inspecting    [5]bool
	headers       [5]int
	expired       bool
	commitRecheck bool
}
type checkTab struct{ Type, TargetID, URL string }

var errCheckDocumentChanged = errors.New("实测页面已关闭、跳转或被替换，请重新检查")

func (w *browserDocumentWatch) index(list []checkTab) ([]bool, error) {
	seen := make([]bool, len(w.targets))
	if len(seen) != 2 && len(seen) != 5 {
		return nil, errCheckDocumentChanged
	}
	used := make(map[string]bool, len(seen))
	for _, tab := range list {
		if tab.Type != "page" || tab.TargetID == "" {
			continue
		}
		if used[tab.TargetID] {
			return seen, w.documentIssue(w.pinnedIndex(tab.TargetID), docDuplicateTarget)
		}
		used[tab.TargetID] = true
	}
	// Identify a pinned page that left its URL before matching any replacement
	// by URL. The target list order must not decide which site gets blamed.
	for _, tab := range list {
		if tab.Type == "page" && tab.TargetID != "" {
			if i := w.pinnedIndex(tab.TargetID); i >= 0 && tab.URL != w.targets[i] {
				return seen, w.documentIssue(i, docTargetChanged)
			}
		}
	}
	next := w.ids
	for _, tab := range list {
		if tab.Type != "page" || tab.TargetID == "" {
			continue
		}
		for i, target := range w.targets {
			if tab.URL != target {
				continue
			}
			if seen[i] || (w.ids[i] != "" && w.ids[i] != tab.TargetID && used[w.ids[i]]) {
				return seen, w.documentIssue(i, docDuplicateTarget)
			}
			if w.ids[i] != "" && w.ids[i] != tab.TargetID {
				return seen, w.documentIssue(i, docTargetReplaced)
			}
			next[i] = tab.TargetID
			seen[i] = true
		}
	}
	for i, id := range w.ids[:len(seen)] {
		if id != "" && !seen[i] {
			return seen, w.documentIssue(i, docTargetMissing)
		}
	}
	w.ids = next
	return seen, nil
}

func (w *browserDocumentWatch) observe(i int, d *checkDocument) error {
	if d == nil {
		return nil
	}
	if d.Origin <= 0 {
		return w.documentIssue(i, docInvalid)
	}
	if w.first[i] != nil && *w.first[i] != *d {
		return w.documentIssue(i, docChanged)
	}
	w.first[i] = d
	return nil
}

func (w *browserDocumentWatch) call(ctx context.Context, sessionID, method string, params, reply any) bool {
	if ctx.Err() != nil {
		return false
	}
	wait, err := w.session.request(sessionID, method, params)
	if err != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	if maxWait := time.Now().Add(1200 * time.Millisecond); !ok || maxWait.Before(deadline) {
		deadline = maxWait
	}
	raw, err := wait(deadline)
	return err == nil && json.Unmarshal(raw, reply) == nil
}

func (w *browserDocumentWatch) attachTab(ctx context.Context, i int) bool {
	if w.attached[i] == "" {
		if _, ok := w.session.ws.(*browserPipe); ok {
			w.session.mu.Lock()
			defer w.session.mu.Unlock()
			for id, page := range w.session.pages {
				if page.targetID == w.ids[i] {
					w.attached[i] = id
					return true
				}
			}
			return false
		}
		var reply struct{ SessionID string }
		if !w.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": w.ids[i], "flatten": true}, &reply) || reply.SessionID == "" {
			return false
		}
		w.attached[i] = reply.SessionID
	}
	return true
}

// The diagnostic worker already has a Page.navigate request for each of
// these targets. Chromium can advertise the requested URL while its previous
// blank document is still active and Runtime.evaluate cannot run yet.
func (w *browserDocumentWatch) readDocument(ctx context.Context, i int) (*checkDocument, bool) {
	if !w.attachTab(ctx, i) {
		return nil, false
	}
	var read struct {
		Result           struct{ Value json.RawMessage }
		ExceptionDetails json.RawMessage
	}
	var doc *checkDocument
	if !w.call(ctx, w.attached[i], "Runtime.evaluate", map[string]any{"expression": checkDocumentExpression(w.targets[i], w.zone), "returnByValue": true, "silent": true}, &read) ||
		len(read.ExceptionDetails) > 0 || json.Unmarshal(read.Result.Value, &doc) != nil {
		return nil, false
	}
	// An explicit null is a successful read of an unavailable document.
	return doc, true
}

func (w *browserDocumentWatch) snapshot(ctx context.Context) ([]*checkDocument, error) {
	docs := make([]*checkDocument, len(w.targets))
	w.inspecting = [5]bool{}
	w.collectEvents()
	if w.session.isClosed() {
		return docs, errCheckBrowserExited
	}
	var list struct{ TargetInfos []checkTab }
	if !w.call(ctx, "", "Target.getTargets", nil, &list) || list.TargetInfos == nil {
		for i := range docs {
			w.inspecting[i] = true
		}
		return docs, nil
	}
	seen, err := w.indexReadableTabs(ctx, list.TargetInfos)
	if err != nil {
		return docs, err
	}
	// Each goroutine owns exactly one slot in this bounded two/five-page
	// snapshot. Keep the target and document identity checks serial.
	var reads sync.WaitGroup
	for i, found := range seen {
		code := w.events[i].Code
		if !found || (w.reports != nil && code != pageCommitted && code != pageHTTP) {
			continue
		}
		reads.Go(func() {
			d, ok := w.readDocument(ctx, i)
			docs[i], w.inspecting[i] = d, !ok
		})
	}
	reads.Wait()
	for i, d := range docs {
		if d != nil && d.Status >= 100 && d.Status <= 599 {
			if w.headers[i] != 0 && w.headers[i] != d.Status {
				return docs, w.documentIssue(i, docHTTPStatusChanged)
			}
			w.headers[i] = d.Status
		}
		if d != nil && (d.Loading || d.Status == 0) {
			docs[i] = nil
			continue
		}
		if err := w.observe(i, d); err != nil {
			return docs, err
		}
	}
	return docs, nil
}

func (w *browserDocumentWatch) wait(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 32*time.Second)
	defer cancel()
	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()
	for {
		docs, err := w.snapshot(ctx)
		w.collectEvents()
		complete := true
		for i, d := range docs {
			code := w.events[i].Code
			if d == nil && (code == 0 || code == pageCommitted || code == pageHTTP) {
				complete = false
				break
			}
		}
		if err != nil || complete {
			return err
		}
		select {
		case <-ctx.Done():
			w.expired = true
			return parent.Err()
		case <-tick.C:
		}
	}
}

// Limit the result in the renderer before crossing the process boundary.
// Never extract HTML, cookies, links or arbitrary page text.
func checkDocumentExpression(target, zone string) string {
	tz, _ := json.Marshal(zone)
	want, _ := json.Marshal(target)
	return `(()=>{if (location.href!==` + string(want) + `)return null;
 const n=performance.getEntriesByType("navigation")[0];
 if(!n||n.name!==location.href)return null;
 if(document.readyState==="loading")return {Loading:true,Status:n.responseStatus||0};
 const expected=` + string(tz) + `;
 const actual=Intl.DateTimeFormat().resolvedOptions().timeZone;
 let same=false;
 try {same=actual===new Intl.DateTimeFormat("en-US",{timeZone:expected}).resolvedOptions().timeZone} catch {}
 const plain=document.contentType==="text/plain" && n.redirectCount===0;
 const raw=plain && n.responseStatus===200 ? (document.body?.textContent||"").trim() : "";
 return {IP:/^[0-9a-fA-F.:]{2,45}$/.test(raw)?raw:"",Plain:plain,Status:n.responseStatus||0,
   Origin:performance.timeOrigin,Locale:navigator.language,Zone:same?expected:"",FirstMS:Math.round(n.responseStart||0)}
 })()`
}

func (s *Server) checkBrowserPages(w http.ResponseWriter, r *http.Request) {
	checker, ok := s.backend.(interface {
		CheckBrowser(context.Context, string) (BrowserCheck, error)
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持浏览器页面实测")
		return
	}
	var req struct {
		Confirm  bool `json:"confirm"`
		Extended bool `json:"extended"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "请确认通过沙箱访问两个出口查询页面")
		return
	}
	check := checker.CheckBrowser
	if req.Extended {
		extended, ok := s.backend.(interface {
			CheckBrowserExtended(context.Context, string) (BrowserCheck, error)
		})
		if !ok {
			writeError(w, http.StatusNotImplemented, "当前服务不支持五页实测")
			return
		}
		check = extended.CheckBrowserExtended
	}
	start := time.Now()
	out, err := check(r.Context(), r.PathValue("id"))
	if err == nil && out.OK && len(out.Pages) != len(browserCheckTargets(req.Extended)) {
		out, err = failedBrowserCheck(start, "report", errors.New("检测页面数量不符"))
	}
	if err != nil {
		// An alternate backend can return raw errors or a partial report.
		// Only publish a failure created by the bounded diagnostic builder.
		var failure *browserCheckFailure
		if errors.As(err, &failure) {
			out, err = failure.report, failure
		} else {
			out, err = failedBrowserCheck(start, "check", err)
		}
		status, _ := classify(err)
		writeJSON(w, status, out)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
