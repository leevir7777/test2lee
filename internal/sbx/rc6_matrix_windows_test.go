package sbx

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRC6ProbeTargets(t *testing.T) {
	for raw, want := range map[string]string{"": "https://api.anthropic.com/v1/messages", "https://service.invalid/team/": "https://service.invalid/team/v1/messages", "https://service.invalid/v1": "https://service.invalid/v1/messages", "http://invalid": "", "https://a:b@service.invalid": "", "https://service.invalid?q=1": ""} {
		cfg := NewClaudeConfig()
		cfg.EnvVars = []ClaudeEnvVar{{Key: "ANTHROPIC_BASE_URL", Value: raw}}
		got, e := claudeProbeURL(cfg)
		if got != want || (want == "") != (e != nil) {
			t.Fatalf("unexpected probe URL %q %v", got, e)
		}
	}
	t.Log("E02 probe respects HTTPS API base without query strings or credentials")
}
func TestRC6TransientWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	// A single local test service stalls the first idempotent probe, then
	// replies without consuming an API request or using real credentials.
	cmd := claudeCheckCommand("http://127.0.0.1:$port", "http://lee.invalid/v1/messages", 1)
	cmd = strings.ReplaceAll(cmd, "'http://127.0.0.1:$port'", "\"http://127.0.0.1:$port\"")
	out, e := s.runtime.Script(sb, `set -eu
tmp=$(mktemp -d)
python3 - "$tmp" <<'PY' &
import sys,threading,time,pathlib,http.server
root=pathlib.Path(sys.argv[1])
n=0
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def do_GET(self):
  global n
  n+=1
  (root/'count').write_text(str(n))
  if n==1: time.sleep(1.6);return
  self.send_response(401);self.end_headers()
sv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
(root/'port').write_text(str(sv.server_port))
sv.serve_forever()
PY
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -f "$tmp/port" "$tmp/count"; rmdir "$tmp"' EXIT
for i in $(seq 1 80); do if test -s "$tmp/port"; then break; fi; sleep .1; done
port=$(cat "$tmp/port")
# The command itself starts with a subshell. Keep the tokens separate
# so bash never interprets the nested command as arithmetic expansion.
code=$( `+cmd+` )
test "$(cat "$tmp/count")" = 2
test "${code%% *}" = 401
echo retry-ok
`)
	if e != nil || !strings.Contains(out, "retry-ok") {
		t.Fatalf("probe retry %v %.210s", e, out)
	}
	t.Log("C04 E01 real curl in WSL recovered after timed out probe; second request got HTTP 401 from local fixture")
}
func TestRC6DesktopPresence(t *testing.T) {
	for _, v := range []string{"4.23118.1", "18.35363.2"} {
		c, e := claudeinject.LoadContract(v)
		r34must(t, e)
		if c.Version != v || c.CLIVersion == "" {
			t.Fatal("version mismatch")
		}
		t.Logf("E03 local desktop contract %s CLI %s", c.Version, c.CLIVersion)
	}
	st := ClaudeDesktopStatus()
	if !st.Installed && (st.Ready || st.Error == "") {
		t.Fatal("missing app shown as ready")
	}
	if st.Installed && !st.Ready {
		t.Logf("E04: %s", st.Error)
	}
	t.Logf("E04 Claude Desktop installed=%t ready=%t. No user model session launched", st.Installed, st.Ready)
}
func TestRC6DeleteBusyAndAliasConflict(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("ab")
	other := NewSandbox("cd")
	opt := accessOf(other)
	opt.ShortName = "stable"
	other.SSHAccessJSON = jsonText(opt)
	for _, v := range []*Sandbox{sb, other} {
		r34must(t, s.Store.CreateSandbox(v))
	}
	if e := s.updateLogin(sb, opt); e == nil || !strings.Contains(e.Error(), "别名") {
		t.Fatal("duplicate")
	}
	opt.ShortName = "x\nHost other"
	if e := s.updateLogin(sb, opt); e == nil {
		t.Fatal("invalid alias")
	}
	r34must(t, s.updateTask(AITask{ID: "task_sample", SandboxID: sb.ID, Status: "running"}))
	e := s.Delete(context.Background(), sb.ID, nil)
	if e == nil || !strings.Contains(e.Error(), "task_sample") {
		t.Fatalf("busy gate: %v", e)
	}
	_, e = s.Store.GetSandbox(sb.ID)
	r34must(t, e)
	t.Log("B07 active task prevents deletion and keeps sandbox row; duplicate and malformed SSH names rejected")
}
func TestRC6BrowserLifecycle(t *testing.T) {
	real := os.Getenv("LEE_SANDBOX_TEST_BROWSER")
	if real == "" {
		t.Skip("requires local browser")
	}
	if browserBinary(real) == "" {
		t.Fatal("requires independent Chromium")
	}
	s := newV030Service(t)
	sb := NewSandbox("browser-fixture")
	sb.Status = StatusStopped
	r34must(t, s.Store.CreateSandbox(sb))
	p := s.Paths
	folder := filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", "148.0.7778.215")
	r34must(t, os.MkdirAll(folder, 0700))
	target := filepath.Join(folder, "chrome.exe")
	r34must(t, copyFileBytes(real, target))
	report, e := s.SelectEngine(sb.ID, "fingerprint-chromium", "148.0.7778.215")
	r34must(t, e)
	if report.Version != "148.0.7778.215" {
		t.Fatalf("selected %s", report.Version)
	}
	if _, e = s.SelectEngine(sb.ID, report.Provider, "0.0.0"); e == nil {
		t.Fatal("unknown version selected")
	}
	again, e := s.Engines(sb.ID)
	r34must(t, e)
	if again.Version != report.Version {
		t.Fatal("lost last engine")
	}
	t.Log("E12 installed executable discovered, persisted real 148 selection, rejected unknown version")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<body>lee-browser-live</body>") }))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, real, "--headless", "--no-first-run", "--disable-background-networking", "--user-data-dir="+browserProfileDir(p, sb.ID), "--dump-dom", srv.URL).Output()
	if e != nil || !bytes.Contains(out, []byte("lee-browser-live")) {
		t.Fatalf("browser: %v", e)
	}
	t.Log("A07 Chromium opened controlled HTTP endpoint using Lee profile, rendered DOM and exited")
	html := "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p><DT><A HREF=\"https://example.invalid/rc6\">Lee sample</A></DL>"
	report1, e := s.ImportBookmarks(ctx, sb.ID, html)
	r34must(t, e)
	if report1.Added != 1 {
		t.Fatalf("added=%d", report1.Added)
	}
	report2, e := s.ImportBookmarks(ctx, sb.ID, html)
	r34must(t, e)
	if report2.Added != 0 || report2.Duplicates == 0 {
		t.Fatal("duplicate bookmark")
	}
	content, file, e := s.ExportBookmarks(ctx, sb.ID)
	r34must(t, e)
	if !strings.Contains(content, "example.invalid/rc6") || !pathExists(file) {
		t.Fatal("bookmark missing")
	}
	if !pathExists(filepath.Join(browserProfileDir(p, sb.ID), "Default", "History")) {
		t.Fatal("missing history db")
	}
	for _, kind := range []string{"downloads", "history"} {
		_, e := s.browserActivity(ctx, sb.ID, kind)
		r34must(t, e)
	}
	t.Log("E13 real Chromium history DB and bookmark import/deduplicate/export checked")
}
func TestRC6LoopbackEngines(t *testing.T) {
	root := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if root == "" {
		t.Skip("requires Lee runtime assets")
	}
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "lee-test-response") }))
	defer service.Close()
	free := func() int {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		r34must(t, e)
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	for _, kernel := range []string{"sing-box", "mihomo"} {
		t.Run(kernel, func(t *testing.T) {
			dir := t.TempDir()
			control, listen := free(), free()
			file := filepath.Join(dir, "local.json")
			cfg := fmt.Sprintf(`{"log":{"level":"warn"},"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"direct","tag":"local"}],"route":{"final":"local"}}`, listen)
			args := []string{"run", "-c", file}
			secret := randomHex(16)
			if kernel == "mihomo" {
				cfg = fmt.Sprintf(`{"allow-lan":true,"bind-address":"127.0.0.1","lan-allowed-ips":["127.0.0.1/32"],"ipv6":false,"mixed-port":%d,"external-controller":"127.0.0.1:%d","secret":"%s","proxy-groups":[{"name":"%s","type":"select","proxies":["DIRECT","REJECT"]}],"rules":["MATCH,%s"]}`, listen, control, secret, clashGroup, clashGroup)
				args = []string{"-d", dir, "-f", file}
			}
			r34must(t, os.WriteFile(file, []byte(cfg), 0600))
			cmd := exec.Command(filepath.Join(root, kernel+"-windows-amd64.exe"), args...)
			cmd.Dir = dir
			r34must(t, cmd.Start())
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			addr := fmt.Sprintf("127.0.0.1:%d", listen)
			for i := 0; i < 100; i++ {
				if conn, e := net.DialTimeout("tcp4", addr, 100*time.Millisecond); e == nil {
					conn.Close()
					break
				}
				time.Sleep(80 * time.Millisecond)
			}
			endpoint, _ := url.Parse("http://" + addr)
			transport := &http.Transport{Proxy: http.ProxyURL(endpoint), DisableKeepAlives: true}
			client := &http.Client{Timeout: 3 * time.Second, Transport: transport}
			check := func() bool {
				res, e := client.Get(service.URL)
				if e != nil {
					return false
				}
				defer res.Body.Close()
				data, e := io.ReadAll(res.Body)
				return e == nil && string(data) == "lee-test-response"
			}
			if kernel == "mihomo" {
				ports := Ports{ClashAPI: control}
				r34must(t, ClashSelect(ports, secret, "REJECT"))
				if check() {
					t.Fatal("reject selector still passed")
				}
				r34must(t, ClashSelect(ports, secret, "DIRECT"))
				t.Log("C03 selected REJECT and DIRECT with readback, local data exchange blocked on REJECT")
			}
			if !check() {
				t.Fatalf("data plane failed for %s", kernel)
			}
			t.Logf("C01 C04 C07 C11 %s ran on loopback with owned process, response verified", kernel)
		})
	}
}

func TestRC6CacheAndActivity(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("activity")
	r34must(t, s.Store.CreateSandbox(sb))
	root := s.Paths.RootfsDir()
	r34must(t, os.MkdirAll(root, 0700))
	keep := filepath.Join(root, "saved.tar")
	tmp := filepath.Join(root, "broken.part")
	for _, p := range []string{keep, tmp} {
		r34must(t, os.WriteFile(p, []byte("fixture"), 0600))
	}
	if _, e := PrepareImportTar(context.Background(), s.Paths, tmp, func(string) {}); e == nil {
		t.Fatal("bad rootfs accepted")
	}
	n, e := s.ClearEnvCache("partials")
	r34must(t, e)
	if n < 7 || pathExists(tmp) || !pathExists(keep) {
		t.Fatal("cache selection")
	}
	t.Log("B02 rejected damaged archive, cleared partial data and kept completed asset")
	dbFile := filepath.Join(browserProfileDir(s.Paths, sb.ID), "Default", "History")
	r34must(t, os.MkdirAll(filepath.Dir(dbFile), 0700))
	db, e := sql.Open("sqlite", dbFile)
	r34must(t, e)
	_, e = db.Exec("CREATE TABLE urls(url,last_visit_time,visit_count,hidden); INSERT INTO urls VALUES('https://example.invalid/private?a=secret',13400000000000000,2,0); CREATE TABLE downloads(target_path,start_time,received_bytes); INSERT INTO downloads VALUES('/private/report.txt',13400000000000000,430);")
	r34must(t, e)
	r34must(t, db.Close())
	for kind, expected := range map[string]string{"history": "example.invalid", "downloads": "report.txt"} {
		rows, e := s.browserActivity(context.Background(), sb.ID, kind)
		r34must(t, e)
		if len(rows) != 1 || rows[0].Name != expected || rows[0].Stamp == "" {
			t.Fatal("unexpected activity result")
		}
	}
	t.Log("E13 per-profile SQLite read-only queries omit local paths and URL parameters")
}

func TestRC6VersionOrdering(t *testing.T) {
	if !versionNewer("0.2.33-rc.6", "0.2.33-rc.5") || sameVersionNormalized("0.2.33-rc.5", "0.2.33-rc.6") || !versionNewer("0.2.34", "0.2.34-rc.1") || versionNewer("0.2.34-rc.1", "0.2.34") {
		t.Fatal("prerelease ordering")
	}
}

func TestRC6RecoverBackupPrerelease(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, backupAppDirName)
	r34must(t, os.MkdirAll(app, 0700))
	commit := strings.Repeat("a", 40)
	r34must(t, writeJSONAtomic(filepath.Join(app, "build-info.json"), map[string]string{"version": "0.2.34-rc.1", "git_commit": commit}))
	r34must(t, writeBackupMetadata(root, &BackupMetadata{Version: "0.2.34", GitCommit: commit}))
	meta, e := migrateBackupLayout(root)
	r34must(t, e)
	if meta.Version != "0.2.34-rc.1" {
		t.Fatal(meta.Version)
	}
	if backupMatchesID(root, "0.2.34-rc.2") {
		t.Fatal("different prerelease matched")
	}
}
