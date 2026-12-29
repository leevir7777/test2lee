package sbx

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func r34Sandbox(t *testing.T) (*Service, *Sandbox) {
	t.Helper()
	id := os.Getenv("LEE_INTEGRATION_BOX")
	if id == "" {
		t.Skip("opt-in disposable WSL2 distribution")
	}
	if id != "sbx_76fd2132d392ea81" || filepath.Base(os.Getenv("LEE_SANDBOX_ROAMING")) != "task-roaming" || filepath.Base(os.Getenv("LEE_SANDBOX_LOCAL")) != "task-local" {
		t.Fatal("unexpected test paths")
	}
	s, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	sb := &Sandbox{ID: id, Name: "Lee disposable integration", Timezone: "Asia/Shanghai", Status: StatusRunning, CreatedAt: now(), UpdatedAt: now()}
	if !s.runtime.Running(sb) {
		t.Fatal("WSL instance is not running")
	}
	marker, e := s.runtime.Script(sb, "cat /workspace/.lee-disposable")
	if e != nil || strings.TrimSpace(marker) != "lee-review-76fd2132" {
		t.Fatal("missing disposable marker", e)
	}
	if _, e := s.Store.GetSandbox(id); e != nil {
		if e = s.Store.CreateSandbox(sb); e != nil {
			t.Fatal(e)
		}
	} else if e = s.Store.SaveSandbox(sb); e != nil {
		t.Fatal(e)
	}
	return s, sb
}

const r34TaskDir = "/workspace/projects/demo 中文 'test'"

func r34MakeTaskDir(t *testing.T, s *Service, sb *Sandbox) {
	t.Helper()
	_, err := s.runtime.Script(sb, "mkdir -p -- "+shQuote(r34TaskDir))
	r34must(t, err)
}

func TestR34BackgroundWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	r34MakeTaskDir(t, s, sb)
	invalid, err := s.runtime.Script(sb, "mktemp -d /workspace/task-invalid.XXXXXX")
	r34must(t, err)
	invalid = strings.TrimSpace(invalid)
	if !strings.HasPrefix(invalid, "/workspace/task-invalid.") || strings.ContainsAny(strings.TrimPrefix(invalid, "/workspace/task-invalid."), "/\n\r") {
		t.Fatal("unexpected task test directory")
	}
	t.Cleanup(func() {
		// Don't leave the intentionally invalid link in a later backup fixture.
		_, err := s.runtime.Script(sb, "cd -- "+shQuote(invalid)+" && rm -f -- outside file && rmdir -- "+shQuote(invalid))
		if err != nil {
			t.Errorf("remove invalid directory fixture: %v", err)
		}
	})
	_, err = s.runtime.Script(sb, "cd -- "+shQuote(invalid)+" && touch file && ln -s / outside")
	r34must(t, err)
	for _, name := range []string{"missing", "file", "outside"} {
		bad := invalid + "/" + name
		if _, e := exec.Command(os.Getenv("LEE_INTEGRATION_CLI"), "tasks", "start", sb.ID, "--kind", "shell", "--cwd", bad, "--prompt", "pwd").CombinedOutput(); e == nil {
			t.Fatalf("accepted invalid task directory %s", name)
		}
		if out, e := s.runtime.Script(sb, taskDirectoryGuard(bad)+"echo reached"); e == nil || strings.Contains(out, "reached") {
			t.Fatalf("execution guard failed for %s", name)
		}
	}
	t.Log("nonexistent directory, regular file and outside symlink rejected at submission and execution")
	cli := func(args ...string) string {
		t.Helper()
		b, e := exec.Command(os.Getenv("LEE_INTEGRATION_CLI"), args...).CombinedOutput()
		if e != nil {
			t.Fatalf("cli %s: %s %v", args[0], b, e)
		}
		return strings.TrimSpace(string(b))
	}
	get := func(id string) AITask {
		t.Helper()
		var task AITask
		raw := cli("tasks", "show", id)
		if json.Unmarshal([]byte(raw), &task) != nil || task.ID != id {
			t.Fatal("bad task response")
		}
		return task
	}
	start := func(line string) string {
		t.Helper()
		out := strings.Fields(cli("tasks", "start", sb.ID, "--kind", "shell", "--cwd", r34TaskDir, "--prompt", line))
		if len(out) < 2 || !taskRe.MatchString(out[0]) {
			t.Fatal("no task id", out)
		}
		return out[0]
	}
	a := start("echo first; sleep 9; echo after-reconnect; pwd")
	b := start("echo second; sleep 35 & echo child=$!; wait")
	time.Sleep(1250 * time.Millisecond)
	ta, tb := get(a), get(b)
	t.Logf("after both submitting processes exited: A=%s B=%s", ta.Status, tb.Status)
	if ta.Status != "running" || tb.Status != "running" || !strings.Contains(ta.Output, "first") || !strings.Contains(tb.Output, "child=") {
		t.Fatalf("detached jobs: %s %s, output %q %q", ta.Status, tb.Status, ta.Output, tb.Output)
	}
	if ta.CancelToken != "" || tb.CancelToken != "" {
		t.Fatal("private cancellation value returned")
	}
	cli("tasks", "cancel", b)
	tb = get(b)
	if tb.Status != "cancelled" {
		t.Fatal("failed cancel", tb.Status)
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		ta = get(a)
		if !taskIsActive(ta.Status) {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	t.Logf("final A=%s B=%s output=%q", ta.Status, tb.Status, ta.Output)
	if ta.Status != "done" || ta.ExitCode != 0 || strings.TrimSpace(strings.ReplaceAll(ta.Output, "\r\n", "\n")) != "first\nafter-reconnect\n"+r34TaskDir {
		t.Fatal("sibling failed", ta.Status, ta.Output)
	}
	if get(b).Status != "cancelled" {
		t.Fatal("cancellation not durable")
	}
}

func TestR34SessionWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	script := func(cmd string) string {
		t.Helper()
		out, e := s.runtime.Script(sb, cmd)
		if e != nil {
			t.Fatalf("guest: %s %v", out, e)
		}
		return strings.TrimSpace(out)
	}
	const prefix = "/workspace/.claude/projects/r34-audit"
	script(`set -eu
test "$(id -un)" = workspace
mkdir -p ` + prefix + `
cd ` + prefix + `
python3 - <<'PY'
import json,datetime,pathlib
for n in range(102):
 sid="r34-"+str(n)
 with pathlib.Path(sid+".jsonl").open("w") as f:
  for m in [{"type":"user","message":{"content":"audit fixture"}},{"type":"assistant","sessionId":sid,"timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat(),"cwd":"/workspace/projects/demo","message":{"id":"m"+str(n),"usage":{"input_tokens":10,"output_tokens":3},"model":"r34-test"}}]:
   f.write(json.dumps(m,separators=(",",":"))+"\n")
PY`)
	report, e := s.Sessions(sb.ID, true)
	r34must(t, e)
	if len(report.Sessions) < 102 {
		t.Fatalf("index too small: %d", len(report.Sessions))
	}
	before := script("sha256sum " + prefix + "/r34-0.jsonl")
	ids := []string{"r34-0", "r34-1"}
	pack, e := s.ExportSessions(sb.ID, ids)
	r34must(t, e)
	check, e := s.PreviewSessionPack(sb.ID, pack.ID)
	r34must(t, e)
	if check.Conflicted != 2 {
		t.Fatalf("conflicts %d", check.Conflicted)
	}
	script("rm -- " + prefix + "/r34-1.jsonl")
	if _, e = s.ImportSessionPackSelected(sb.ID, pack.ID, ids, check.PreviewRevision); e == nil {
		t.Fatal("stale preview accepted")
	}
	check, e = s.PreviewSessionPack(sb.ID, pack.ID)
	r34must(t, e)
	if check.Conflicted != 1 {
		t.Fatal("conflict did not refresh")
	}
	applied, e := s.ImportSessionPackSelected(sb.ID, pack.ID, ids, check.PreviewRevision)
	r34must(t, e)
	if applied.Conflicted != 1 || applied.Imported != 2 || applied.Failed != 0 || script("sha256sum "+prefix+"/r34-0.jsonl") != before {
		t.Fatalf("import %+v", applied.Results)
	}
	report, e = s.Sessions(sb.ID, true)
	r34must(t, e)
	if len(report.Sessions) < 103 {
		t.Fatal("conflict copy missing")
	}
	live, e := s.UsageOrSnapshot(7, "", "r34-test")
	r34must(t, e)
	if live.Totals.TotalTokens != 1326 {
		t.Fatalf("usage tokens: %d", live.Totals.TotalTokens)
	}
	t.Logf("sessions %d, imported %d incl. %d conflict, marker unchanged, tokens %d", len(report.Sessions), applied.Imported, applied.Conflicted, live.Totals.TotalTokens)
	if os.Getenv("LEE_INTEGRATION_STOP") != sb.DistroName() {
		t.Fatal("set exact disposable distro name to test shutdown")
	}
	if _, e = wsl2.RunCommand("--terminate", sb.DistroName()); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 20 && s.runtime.Running(sb); i++ {
		time.Sleep(200 * time.Millisecond)
	}
	if ok, e := s.runtime.Observe(sb); e != nil || ok {
		t.Fatal("not stopped", e)
	}
	sb.Status = StatusStopped
	r34must(t, s.Store.SaveSandbox(sb))
	offline, e := s.Sessions(sb.ID, true)
	r34must(t, e)
	if !offline.Stale || len(offline.Sessions) != len(report.Sessions) {
		t.Fatal("lost offline index")
	}
	cached, e := s.UsageOrSnapshot(7, "", "r34-test")
	r34must(t, e)
	if !cached.Stale || cached.Totals.TotalTokens != live.Totals.TotalTokens {
		t.Fatal("lost usage")
	}
	t.Log(fmt.Sprintf("WSL stopped, stale sessions=%d, stale tokens=%d", len(offline.Sessions), cached.Totals.TotalTokens))
}

func TestR34DesktopTaskWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	r34MakeTaskDir(t, s, sb)
	exe := os.Getenv("LEE_INTEGRATION_DESKTOP")
	if exe == "" {
		t.Skip("desktop integration binary not provided")
	}
	root := t.TempDir()
	stop := filepath.Join(root, "stop")
	start := func(old string) (r34Instance, func()) {
		t.Helper()
		p := exec.Command(exe)
		// Keep frontend scratch files removable even when a WSL helper outlives
		// the desktop. The launcher uses the persistent per-user data directory.
		p.Dir = s.Paths.Local
		p.Env = append(os.Environ(), "LEE_SANDBOX_TEST_SHUTDOWN_FILE="+stop, "LEE_SANDBOX_TEST_HEADLESS=1", "WEBVIEW2_USER_DATA_FOLDER="+filepath.Join(root, "webview"))
		r34must(t, p.Start())
		done := make(chan error, 1)
		go func() { done <- p.Wait() }()
		closed := false
		closeApp := func() {
			t.Helper()
			if closed {
				return
			}
			closed = true
			r34must(t, os.WriteFile(stop, []byte("exit"), 0600))
			select {
			case err := <-done:
				r34must(t, err)
			case <-time.After(20 * time.Second):
				_ = p.Process.Kill()
				t.Fatal("desktop refused clean shutdown")
			}
		}
		t.Cleanup(closeApp)
		return r34waitDesktop(t, s.Paths.Roaming, old), closeApp
	}
	get := func(c r34Instance, method, path, body string) AITask {
		t.Helper()
		r, e := c.call(method, path, body)
		r34must(t, e)
		b, e := json.Marshal(r["task"])
		r34must(t, e)
		var task AITask
		r34must(t, json.Unmarshal(b, &task))
		if task.CancelToken != "" || !taskRe.MatchString(task.ID) {
			t.Fatal("invalid public task")
		}
		return task
	}
	c, stopFirst := start("")
	body, err := json.Marshal(map[string]string{"kind": "shell", "command": "echo from-desktop; sleep 12; echo desktop-reconnected; pwd", "cwd": r34TaskDir})
	r34must(t, err)
	job := get(c, "POST", "/api/sandboxes/"+sb.ID+"/tasks", string(body))
	if job.Status != "running" || s.requireIdleTasks("") == nil {
		t.Fatalf("job not active: %s", job.Status)
	}
	stopFirst()
	time.Sleep(1400 * time.Millisecond)
	after, err := s.GetTask(job.ID)
	r34must(t, err)
	if after.Status != "running" || !strings.Contains(after.Output, "from-desktop") {
		t.Fatalf("after close: %s %q", after.Status, after.Output)
	}
	t.Log("desktop process exited, live worker persisted its output with no frontend")
	second, stopSecond := start(c.base)
	for end := time.Now().Add(25 * time.Second); ; {
		cur := get(second, "GET", "/api/tasks/"+job.ID, "")
		if cur.Status == "done" && cur.ExitCode == 0 && strings.TrimSpace(strings.ReplaceAll(cur.Output, "\r\n", "\n")) == "from-desktop\ndesktop-reconnected\n"+r34TaskDir {
			t.Logf("desktop task pwd verified: %s", r34TaskDir)
			break
		}
		if !taskIsActive(cur.Status) || time.Now().After(end) {
			t.Fatalf("after reopening: %s %q", cur.Status, cur.Output)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if _, e := second.call("GET", "/api/tasks/"+job.ID+"/events", ""); e != nil {
		t.Fatal(e)
	}
	events, e := s.TaskEvents(job.ID)
	r34must(t, e)
	if len(events) < 3 {
		t.Fatal("incomplete events", len(events))
	}
	r34must(t, s.requireIdleTasks(""))
	stopSecond()
	t.Logf("second desktop recovered completed job, %d events, live-task gate released", len(events))
}

func TestR34WorkspaceWSL(t *testing.T) {
	if os.Getenv("LEE_INTEGRATION_STOP") != "lee-sandbox-sbx-76fd2132d392ea81" {
		t.Skip("disposable workspace only")
	}
	s, sb := r34Sandbox(t)
	ctx := context.Background()
	run := func(script string) string {
		t.Helper()
		v, e := s.runtime.Script(sb, script)
		if e != nil {
			t.Fatalf("guest: %v %.220s", e, v)
		}
		return strings.TrimSpace(v)
	}
	project, e := s.CreateProject(ctx, sb.ID, "Disposable R34", "/workspace/projects/restoretest", "")
	r34must(t, e)
	run("echo snapshot > /workspace/projects/restoretest/proof")
	if _, e := s.CreateProject(ctx, sb.ID, "Duplicate", project.GuestPath, ""); e == nil {
		t.Fatal("accepted duplicate project")
	}
	cliPath := run("if [ -L /workspace/.local/bin/claude ]; then realpath -e /workspace/.local/bin/claude; fi")
	cliLink := run("readlink /workspace/.local/bin/claude || true")
	bk, e := s.Backup(ctx, sb.ID, nil)
	r34must(t, e)
	if run("readlink /workspace/.local/bin/claude || true") != cliLink {
		t.Fatal("capture modified live symlink")
	}
	if bk.Bytes == 0 || len(bk.SHA256) != 64 {
		t.Fatal("missing backup")
	}
	run("echo changed > /workspace/projects/restoretest/proof")
	r34must(t, s.RestoreBackup(ctx, sb.ID, bk.ID, nil))
	if run("cat /workspace/projects/restoretest/proof") != "snapshot" {
		t.Fatal("not restored")
	}
	if cliPath != "" {
		if run("realpath -e /workspace/.local/bin/claude") != cliPath || strings.HasPrefix(run("readlink /workspace/.local/bin/claude"), "/") {
			t.Fatal("invalid restored CLI link")
		}
		t.Log("managed CLI target preserved with a relative link, live link unchanged during capture")
	}
	backups, e := s.ListBackups(sb.ID)
	r34must(t, e)
	if len(backups) < 2 {
		t.Fatal("missing pre-restore backup")
	}
	t.Logf("real project, archive integrity, restore and pre-restore snapshot OK, total backups=%d", len(backups))
	sb.Status = StatusRunning
	r34must(t, s.Store.SaveSandbox(sb))
	r34must(t, s.DeleteProject(ctx, project.ID, true))
	run("test ! -e /workspace/projects/restoretest")
	host := t.TempDir()
	r34must(t, os.WriteFile(filepath.Join(host, "probe.txt"), []byte("original"), 0600))
	// Each ephemeral directory is distinct. Authorize this test fixture alone.
	_, e = s.AddDirectoryGrant(sb.ID, host)
	r34must(t, e)
	mounts, e := s.SetDirMounts(sb.ID, []DirMount{{HostPath: host, GuestPath: "/workspace/mount-r34", ReadOnly: true}})
	r34must(t, e)
	defer func() { _, _ = s.SetDirMounts(sb.ID, nil) }()
	if len(mounts) != 1 {
		t.Fatal("missing mount")
	}
	t.Logf("read-only mount status: %s %s", mounts[0].Status, mounts[0].Detail)
	if run("cat /workspace/mount-r34/probe.txt") != "original" {
		t.Fatal("unavailable mapped data")
	}
	run("if echo changed > /workspace/mount-r34/probe.txt 2>/dev/null; then exit 1; fi")
	b, e := os.ReadFile(filepath.Join(host, "probe.txt"))
	r34must(t, e)
	if string(b) != "original" {
		t.Fatal("host data changed")
	}
	_, e = s.SetDirMounts(sb.ID, nil)
	r34must(t, e)
	run("test ! -e /workspace/mount-r34/probe.txt")
	t.Log("verified read-only bind, denied write, host unchanged and explicit unmount")
}

func TestR34PortWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	ip, e := s.guestIP(sb)
	r34must(t, e)
	// This short-lived guest responder serves a single fixed test string.
	script := `import socket,sys,time
s=socket.socket()
s.bind((sys.argv[1],0))
s.listen()
print(s.getsockname()[1],flush=True)
end=time.monotonic()+45
while time.monotonic()<end:
 s.settimeout(max(0.1,end-time.monotonic()))
 try: c,_=s.accept()
 except TimeoutError: break
 with c:
  try: c.sendall(b"lee-disposable-port")
  except OSError: pass
`
	cmd := exec.Command("wsl.exe", "-d", sb.DistroName(), "-u", WorkspaceUser, "--cd", "/workspace", "--exec", "python3", "-c", script, ip)
	out, e := cmd.StdoutPipe()
	r34must(t, e)
	r34must(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	line, e := bufio.NewReader(out).ReadString('\n')
	r34must(t, e)
	port, e := strconv.Atoi(strings.TrimSpace(line))
	r34must(t, e)
	temp, e := net.Listen("tcp", "127.0.0.1:0")
	r34must(t, e)
	host := temp.Addr().(*net.TCPAddr).Port
	r34must(t, temp.Close())
	defer s.StopPortMaps(sb.ID)
	m, e := s.SetPortMaps(sb.ID, []PortMap{{HostPort: host, GuestPort: port, Proto: "tcp"}})
	r34must(t, e)
	if len(m) != 1 || m[0].Status != "listening" {
		t.Fatal("port not listening")
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(host))
	for i := 0; i < 2; i++ {
		if i == 1 {
			_, e = s.ReapplyPortMaps(sb.ID)
			r34must(t, e)
		}
		conn, e := net.DialTimeout("tcp", addr, 3*time.Second)
		r34must(t, e)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		data := make([]byte, len("lee-disposable-port"))
		_, e = io.ReadFull(conn, data)
		_ = conn.Close()
		r34must(t, e)
		if string(data) != "lee-disposable-port" {
			t.Fatal("unexpected forwarding response")
		}
	}
	_, e = s.SetPortMaps(sb.ID, nil)
	r34must(t, e)
	ln, e := net.Listen("tcp", addr)
	r34must(t, e)
	_ = ln.Close()
	t.Log("guest TCP responder reached twice through Windows loopback, re-apply successful and port reclaimed")
}
