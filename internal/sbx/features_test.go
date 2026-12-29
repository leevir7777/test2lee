package sbx

// features_test.go 覆盖 0.4.22 新增部分里能在宿主侧独立验证的逻辑：流量分桶、
// 用量汇总、会话列表解析、会话组、线路模式。需要 WSL 的部分在虚拟机上验证。

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newFeatureService(t *testing.T) *Service {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	// Both roots must stay inside the fixture. An empty roaming path leaves
	// bookmark exports and the update journal in the package source directory.
	svc := &Service{Paths: Paths{Local: dir, Roaming: dir}, Store: store}
	// Service.Close also releases the lazy update database before TempDir cleanup.
	t.Cleanup(func() {
		if err := svc.Close(); err != nil {
			t.Errorf("test service cleanup: %v", err)
		}
	})
	return svc
}

func newFeatureSandbox(t *testing.T, svc *Service, egressID string) *Sandbox {
	t.Helper()
	sb := &Sandbox{ID: "sbx_test0001", Name: "测试沙箱", Status: StatusStopped, Timezone: "Asia/Shanghai", CustomEgressID: egressID, EgressLabel: "家庭宽带", CreatedAt: now(), UpdatedAt: now()}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if egressID != "" {
		if err := svc.Store.addLine(sb.ID, egressID, 0); err != nil {
			t.Fatal(err)
		}
	}
	return sb
}

// 采样器要能处理三种情况：第一次采样（没有基线）、累计值增长、代理重启后归零。
func TestTrafficSamplerDelta(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "egr_1")
	samples := []struct {
		pid                          int
		up, down, totalUp, totalDown uint64
	}{
		{1, 100, 200, 100, 200}, {1, 150, 260, 150, 260}, {2, 10, 20, 160, 280}, {2, 10, 20, 160, 280}, {3, 5, 5, 165, 285},
	}
	for _, sample := range samples {
		if err := svc.recordProxyTraffic(sb, sample.up, sample.down, trafficInstance{sample.pid, int64(sample.pid)}); err != nil {
			t.Fatal(err)
		}
		report, err := svc.Traffic(sb.ID)
		if err != nil || report.Today.UpBytes != sample.totalUp || report.Today.DownBytes != sample.totalDown {
			t.Fatal(sample, err, report.Today)
		}
	}
}

func TestTrafficBucketsAccumulate(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "egr_1")
	today := trafficDay(sb)
	for _, step := range []struct{ up, down uint64 }{{100, 200}, {50, 25}} {
		if err := svc.Store.addTraffic(sb.ID, sb.CustomEgressID, today, step.up, step.down); err != nil {
			t.Fatal(err)
		}
	}
	buckets, err := svc.Store.trafficBuckets("sandbox_id = ?", sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	report := buildTrafficReport(today, buckets, 7)
	if report.Today.UpBytes != 150 || report.Today.DownBytes != 225 {
		t.Fatalf("today should be the sum of both samples, got %+v", report.Today)
	}
	if report.Total.UpBytes != 150 || report.Total.DownBytes != 225 {
		t.Fatalf("total should be the sum of every bucket, got %+v", report.Total)
	}
	if len(report.Days) != 7 || report.Days[6].Day != today {
		t.Fatalf("the series should end with today: %+v", report.Days)
	}
	if report.Days[0].UpBytes != 0 {
		t.Fatalf("days without traffic should be zero-filled, got %+v", report.Days[0])
	}
}

// 记录代理流量只记增量：同一份累计值读两次只有第一次算数。
func TestRecordProxyTraffic(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "egr_1")
	if e := svc.recordProxyTraffic(sb, 1000, 2000, trafficInstance{1, 1}); e != nil {
		t.Fatal(e)
	}
	if e := svc.recordProxyTraffic(sb, 1400, 2600, trafficInstance{1, 1}); e != nil {
		t.Fatal(e)
	}
	buckets, err := svc.Store.trafficBuckets("sandbox_id = ?", sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	report := buildTrafficReport(trafficDay(sb), buckets, 7)
	if report.Today.UpBytes != 1400 || report.Today.DownBytes != 2600 {
		t.Fatalf("the two samples should add up to the second total, got %+v", report.Today)
	}
}

func TestAggregateUsage(t *testing.T) {
	sb := &Sandbox{ID: "sbx_test0001", Timezone: "Asia/Shanghai"}
	lines := []string{
		`{"type":"assistant","timestamp":"2026-12-20T02:00:00.000Z","sessionId":"s1","message":{"id":"m1","model":"claude-opus-4-5","usage":{"input_tokens":10,"output_tokens":20,"cache_creation_input_tokens":30,"cache_read_input_tokens":40}}}`,
		// 同一条消息的重复行（会话包导入后会出现）只算一次。
		`{"type":"assistant","timestamp":"2026-12-20T02:00:00.000Z","sessionId":"s1","message":{"id":"m1","model":"claude-opus-4-5","usage":{"input_tokens":10,"output_tokens":20,"cache_creation_input_tokens":30,"cache_read_input_tokens":40}}}`,
		// UTC 的 20 日 18:00 在东八区已经是 21 日。
		`{"type":"assistant","timestamp":"2026-12-20T18:00:00.000Z","sessionId":"s2","message":{"id":"m2","model":"claude-sonnet-4-5","usage":{"input_tokens":1,"output_tokens":2}}}`,
		// 没有用量的行（工具结果等）不参与统计。
		`{"type":"user","timestamp":"2026-12-20T18:00:00.000Z","sessionId":"s2","message":{"content":"hi"}}`,
		`不是 JSON`,
	}
	sampled := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	report := aggregateUsageAt(sb, lines, 2, "", "", sampled, mustLocation(t, "Asia/Shanghai"))
	if report.Sessions != 2 {
		t.Fatalf("two sessions should be counted, got %d", report.Sessions)
	}
	if report.Totals.Messages != 2 || report.Totals.TotalTokens != 103 {
		t.Fatalf("totals should count both messages once: %+v", report.Totals)
	}
	if len(report.Models) != 2 || report.Models[0].Model != "claude-opus-4-5" {
		t.Fatalf("models should be sorted by tokens: %+v", report.Models)
	}
	today := sampled.In(mustLocation(t, "Asia/Shanghai")).Format("2006-01-02")
	if report.Daily[len(report.Daily)-1].Day != today {
		t.Fatalf("the series should end today, got %+v", report.Daily[len(report.Daily)-1])
	}
}

func mustLocation(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestParseSessionList(t *testing.T) {
	now := time.Now()
	out := strings.Join([]string{
		"-workspace-demo\x1fabc123\x1f" + itoa(now.Unix()) + "\x1f2048\x1f/workspace/.claude/projects/-workspace-demo/abc123.jsonl\x1f" + `{"type":"user","message":{"content":[{"type":"text","text":"帮我修一个 bug"}]}}`,
		"-workspace-demo\x1fdef456\x1f" + itoa(now.Add(-time.Hour).Unix()) + "\x1f0\x1f/workspace/.claude/projects/-workspace-demo/def456.jsonl\x1f",
		"",
	}, "\n")
	groups := map[string]*SessionGroup{"sgrp_1": {ID: "sgrp_1", Name: "修 bug"}}
	sessions := parseSessionList(out, map[string]string{"abc123": "sgrp_1"}, groups)
	if len(sessions) != 2 {
		t.Fatalf("two sessions should be parsed, got %d", len(sessions))
	}
	first := sessions[0]
	if first.ID != "abc123" || first.Project != "-workspace-demo" || first.Title != "帮我修一个 bug" {
		t.Fatalf("unexpected session: %+v", first)
	}
	if first.GroupID != "sgrp_1" || first.Group != "修 bug" {
		t.Fatalf("the link should carry the group name: %+v", first)
	}
	if sessions[1].Title != "" || sessions[1].Bytes != 0 {
		t.Fatalf("a session without a user message has no title: %+v", sessions[1])
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestSessionTitleVariants(t *testing.T) {
	cases := map[string]string{
		`{"message":{"content":"直接是字符串"}}`:                         "直接是字符串",
		`{"message":{"content":[{"type":"text","text":"块里的文字"}]}}`: "块里的文字",
		`{"message":{"content":[]}}`:                               "",
		`{"message":{"content":[{"type":"tool_result"}]}}`:         "",
		`{"message":{"content":"多行\n内容"}}`:                         "多行 内容",
	}
	for line, want := range cases {
		if got := sessionTitle(line); got != want {
			t.Fatalf("sessionTitle(%s) = %q, want %q", line, got, want)
		}
	}
	long := strings.Repeat("字", 100)
	if got := sessionTitle(`{"message":{"content":"` + long + `"}}`); len([]rune(got)) != 81 {
		t.Fatalf("a long title should be cut to 80 runes plus an ellipsis, got %d", len([]rune(got)))
	}
}

func TestSessionGroups(t *testing.T) {
	svc := newFeatureService(t)
	newFeatureSandbox(t, svc, "egr_1")
	group, err := svc.CreateSessionGroup("sbx_test0001", "修 bug", "#22c55e")
	if err != nil {
		t.Fatal(err)
	}
	if group.ID == "" || group.Color != "#22c55e" {
		t.Fatalf("unexpected group: %+v", group)
	}
	if _, err := svc.CreateSessionGroup("sbx_test0001", "修 bug", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a duplicate name should be refused, got %v", err)
	}
	if _, err := svc.RenameSessionGroup("sbx_test0001", group.ID, "调样式", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.AssignSession("sbx_test0001", "abc123", group.ID); err != nil {
		t.Fatal(err)
	}
	report, err := svc.Sessions("sbx_test0001", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Groups) != 1 || report.Groups[0].Name != "调样式" {
		t.Fatalf("rename should stick: %+v", report.Groups)
	}
	if _, err := svc.RenameSessionGroup("sbx_test0001", "sgrp_nope", "x", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unknown group id should be invalid, got %v", err)
	}
	if err := svc.DeleteSessionGroup("sbx_test0001", group.ID); err != nil {
		t.Fatal(err)
	}
	links, err := svc.Store.sessionLinks("sbx_test0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 0 {
		t.Fatalf("deleting a group should drop its links, got %v", links)
	}
}

func TestLineModeAndPool(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "egr_1")
	if _, err := svc.SetLineMode(sb.ID, "weird"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unknown mode should be refused, got %v", err)
	}
	report, err := svc.SetLineMode(sb.ID, LineModeAuto)
	if err != nil || report.Mode != LineModeAuto {
		t.Fatalf("auto mode should stick: %+v %v", report, err)
	}
	if _, err := svc.AddLine(sb.ID, "egr_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown egress should be not-found, got %v", err)
	}
	if _, err := svc.AddLine(sb.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an empty egress should be invalid, got %v", err)
	}
	if _, err := svc.RemoveLine(sb.ID, "egr_1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the last line must not be removed, got %v", err)
	}
	if _, err := svc.SelectLine(t.Context(), sb.ID, "egr_other", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a line outside the pool should be refused, got %v", err)
	}
}

func TestNormalizeGroupColor(t *testing.T) {
	cases := map[string]string{"#22C55E": "#22c55e", "22c55e": "#6b7280", "#zzzzzz": "#6b7280", "": "#6b7280"}
	for in, want := range cases {
		if got := normalizeGroupColor(in); got != want {
			t.Fatalf("normalizeGroupColor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEngineSource(t *testing.T) {
	if engineSource("cloakbrowser") != "CloakHQ/CloakBrowser" {
		t.Fatal("cloakbrowser should report its upstream")
	}
	if engineSource("fingerprint-chromium") != "adryfish/fingerprint-chromium" {
		t.Fatal("fingerprint-chromium should report its upstream")
	}
}

// 内核目录是 browser-engines/<provider>/<version>/<包名>/chrome.exe；旧版本
// 可能少了 provider 那一层，身份要能从包名里认出来。
func TestEngineIdentity(t *testing.T) {
	cases := []struct {
		path              string
		provider, version string
	}{
		{"fingerprint-chromium/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_windows_x64/chrome.exe", "fingerprint-chromium", "148.0.7778.215"},
		{"148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_windows_x64/chrome.exe", "ungoogled-chromium", "148.0.7778.215"},
		{"cloakbrowser/140.0.7339.186/cloakbrowser_140.0.7339.186-1_windows_x64/chrome.exe", "cloakbrowser", "140.0.7339.186"},
	}
	for _, c := range cases {
		provider, version := engineIdentity(strings.Split(c.path, "/"))
		if provider != c.provider || version != c.version {
			t.Fatalf("engineIdentity(%s) = %q %q, want %q %q", c.path, provider, version, c.provider, c.version)
		}
	}
	if !looksVersion("148.0.7778.215") || looksVersion("fingerprint-chromium") || looksVersion("148") {
		t.Fatal("looksVersion should only accept dotted numeric versions")
	}
}

// 控制口给的字段名（uploadTotal/downloadTotal）不能想当然，用假的控制口钉住。
func TestReadClashTotals(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			t.Errorf("path = %s", r.URL.Path)
		}
		io.WriteString(w, `{"connections":[],"downloadTotal":5807,"memory":2932736,"uploadTotal":486}`)
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := readClashTotals(port, "")
	if !ok || up != 486 || down != 5807 {
		t.Fatalf("totals = %d/%d ok=%v, want 486/5807", up, down, ok)
	}
	// 端口不通要报没读到，不能当成 0 字节悄悄记一笔。
	if _, _, ok := readClashTotals(1, ""); ok {
		t.Error("dead port reported totals")
	}
	// 答 200 但不是那份 JSON 时同样不算。
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "not json")
	}))
	defer bad.Close()
	if bu, err := url.Parse(bad.URL); err == nil {
		if p, err := strconv.Atoi(bu.Port()); err == nil {
			if _, _, ok := readClashTotals(p, ""); ok {
				t.Error("garbage answer reported totals")
			}
		}
	}
}

// 生成的 mihomo 配置要能被内核自己认下：端口、secret、节点组、兜底规则都不能丢。
// 用 `mihomo -t -f` 校验时读的是同一份输出，所以这里把它写到测试目录留给手工跑。
func TestRenderClashConfig(t *testing.T) {
	ports := Ports{BrowserSocks: 19001, VMSocks: 19002, ClashAPI: 19003}
	proxies := []map[string]any{
		{"name": "节点-甲", "type": "socks5", "server": "1.2.3.4", "port": 1080},
		{"name": "节点-乙", "type": "socks5", "server": "5.6.7.8", "port": 1081},
		{"name": "节点-丙", "type": "socks5", "server": "node.example.com", "port": 1082},
		{"name": "节点-丁", "type": "socks5", "server": "node.example.com", "port": 1083},
	}
	config := string(renderClashConfig(ports, proxies, []string{"节点-甲", "节点-乙", "节点-丙", "节点-丁"},
		"sbx", "rootpw", "s3cret", []string{"internal.example"}, []string{"telemetry.example"}))

	for _, want := range []string{
		"socks-port: 19001",
		"port: 19002",
		"external-controller: 127.0.0.1:19003",
		"secret: s3cret",
		"username: sbx",
		"password: rootpw",
		"type: select",
		"- 节点-甲",
		"- 节点-乙",
		"DOMAIN-SUFFIX,telemetry.example,REJECT",
		"IP-CIDR,1.2.3.4/32,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,node.example.com,DIRECT",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"MATCH,线路",
	} {
		if !strings.Contains(config, want) {
			t.Errorf("config misses %q:\n%s", want, config)
		}
	}
	// 节点在公网、走代理会自环；顺序必须在兜底规则之前。
	if strings.Index(config, "IP-CIDR,1.2.3.4/32") > strings.Index(config, "MATCH,线路") {
		t.Error("self-loop rule comes after the fallback rule")
	}
	if strings.Index(config, "DOMAIN-SUFFIX,node.example.com,DIRECT") > strings.Index(config, "MATCH,线路") {
		t.Error("domain node self-loop rule comes after the fallback rule")
	}
	// 两个节点共用一个域名只写一条规则。
	if n := strings.Count(config, "DOMAIN-SUFFIX,node.example.com,DIRECT"); n != 1 {
		t.Errorf("domain node rule written %d times, want 1", n)
	}
	dir := t.TempDir()
	// mihomo -t -f 要读真文件：给个固定目录就能在壳里校验这份输出。
	if fixed := os.Getenv("LEE_CLASH_DUMP"); fixed != "" {
		dir = fixed
	}
	if path := filepath.Join(dir, "host-clash.yaml"); os.WriteFile(path, []byte(config), 0o600) == nil {
		t.Logf("config written to %s", path)
	}
}
