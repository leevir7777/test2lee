package sbx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r33Fixture(t *testing.T, op string) (*Service, *UpdateControlDB, string) {
	t.Helper()
	s, ctl, old := a01Setup(t, op, 17)
	cand := filepath.Join(s.Paths.Roaming, dbGenerationsDir, "gen-"+op, candidateDBSubdir, "state.db")
	if err := os.MkdirAll(filepath.Dir(cand), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(old, cand); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_STATE_DB", cand)
	BuildCommit = strings.Repeat("a", 40)
	for _, q := range []struct {
		sql string
		v   []any
	}{
		{"UPDATE deployment_generations SET candidate_db_path=?,db_path=?", []any{cand, cand}},
		{"UPDATE app_update_jobs SET target_commit=?,candidate_db_path=?,lease_until=?,release_seq=17,source_version='0.2.33'", []any{BuildCommit, cand, time.Now().Add(time.Hour).Format(time.RFC3339)}},
		{"UPDATE job_release_identities SET git_commit=?", []any{BuildCommit}},
	} {
		if _, e := ctl.db.Exec(q.sql, q.v...); e != nil {
			t.Fatal(e)
		}
	}
	if err := writeUpdateLock(s.updateLockPath(), updateLockRecord{PID: os.Getpid(), OperationID: op, Epoch: 7, OwnerIdentity: "owner-" + op}); err != nil {
		t.Fatal(err)
	}
	return s, ctl, cand
}

func TestR33CandidateWithActiveAndHTTP(t *testing.T) { runCandidateHTTP(t, false) }
func TestR33PreviousUpdaterHTTP(t *testing.T)        { runCandidateHTTP(t, true) }
func runCandidateHTTP(t *testing.T, legacy bool) {
	const op = "r33-next"
	s, ctl, cand := r33Fixture(t, op)
	if legacy {
		if _, e := ctl.db.Exec("UPDATE app_update_jobs SET kind='download',source_version='0.2.32'"); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := ctl.CommitActiveDeployment("prior-app", "prior-db", "prior-gen", 0); e != nil {
		t.Fatal(e)
	}
	if err := s.bindCandidate("wrong"); err == nil {
		t.Fatal("unbound operation")
	}
	if err := s.bindCandidate(op); err != nil {
		t.Fatal(err)
	}
	res, e := s.ResolveStateDBForService()
	if e != nil || res.Path != cand || res.GenerationID != "gen-"+op {
		t.Fatalf("%+v %v", res, e)
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	srv := NewServer(s)
	srv.SetUpdateReadyToken("ready")
	srv.SetReadyIdentity(ln.Addr().(*net.TCPAddr).Port, op)
	if legacy {
		srv.SetCandidateCommitToken("")
	} else {
		srv.SetCandidateCommitToken("commit")
	}
	_, nonce, _ := s.readySnapshot(0, "", "")
	srv.SetReadyChecker(func() UpdateReadyStatus { return UpdateReadyStatus{OK: true, OperationID: op, Nonce: nonce} })
	go func() { _ = srv.Serve(ln) }()
	defer ln.Close()
	body := fmt.Sprintf(`{"operation_id":"%s","nonce":"%s","lease_epoch":7}`, op, nonce)
	post := func(token, payload string, want int) string {
		t.Helper()
		req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/api/update/commit", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("X-Lee-Token", token)
		resp, e := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		var result struct {
			Receipt CommitReceipt
			Error   string
		}
		if e = json.NewDecoder(resp.Body).Decode(&result); e != nil || resp.StatusCode != want {
			t.Fatalf("HTTP %d expected %d: %v %s", resp.StatusCode, want, e, result.Error)
		}
		if want == 200 && (!result.Receipt.PointerMaterialized || result.Receipt.OperationID != op || result.Receipt.ActiveRevision != 2) {
			t.Fatalf("%+v", result)
		}
		return result.Receipt.DecisionID
	}
	if legacy {
		old := fmt.Sprintf(`{"operation_id":"%s"}`, op)
		post("commit", old, 401)
		if _, err := ctl.db.Exec("UPDATE app_update_jobs SET lease_until='2000-01-01T00:00:00Z'"); err != nil {
			t.Fatal(err)
		}
		post("ready", old, 409)
		if _, err := ctl.db.Exec("UPDATE app_update_jobs SET lease_until=?", time.Now().UTC().Add(time.Hour).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
		if post("ready", old, 200) == "" {
			t.Fatal("legacy decision missing")
		}
		return
	}
	post(srv.Token(), body, 401)
	post("ready", body, 401)
	post("commit", strings.Replace(body, op, "other", 1), 409)
	post("commit", strings.Replace(body, nonce, "stale", 1), 409)
	post("commit", strings.Replace(body, ":7}", ":6}", 1), 409)
	post("commit", strings.Replace(body, "lease_epoch", "unknown", 1), 400)
	post("commit", body+" {}", 400)
	if _, e := os.Stat(s.Paths.ActiveDBPointer()); !os.IsNotExist(e) {
		t.Fatal("rejected POST changed pointer")
	}
	id := post("commit", body, 200)
	before, _ := os.ReadFile(s.Paths.ActiveDBPointer())
	if id == "" || post("commit", body, 200) != id {
		t.Fatal("receipt changed")
	}
	after, _ := os.ReadFile(s.Paths.ActiveDBPointer())
	if !bytes.Equal(before, after) {
		t.Fatal("replay rewrote pointer")
	}
}

func TestR33SupersededDecision(t *testing.T) {
	s, ctl, _ := a01Setup(t, "a", 10)
	req := CommitRequest{OperationID: "a"}
	r, e := s.CommitCandidateFromReady(req)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = ctl.CommitActiveDeployment("app-b", "db-b", "gen-b", r.ActiveRevision); e != nil {
		t.Fatal(e)
	}
	if e = s.writeActiveDBPointer(&ActiveDBPointer{GenerationID: "gen-b", DBPath: filepath.Join(s.Paths.Roaming, "b.db")}); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(s.Paths.ActiveDBPointer())
	if _, e = s.CommitCandidateFromReady(req); e == nil {
		t.Fatal("superseded replay accepted")
	}
	if _, e = ctl.db.Exec("UPDATE update_commit_decisions SET status='pointer_pending' WHERE op_id='a'"); e != nil {
		t.Fatal(e)
	}
	s.reconcileCommitDecisions()
	after, _ := os.ReadFile(s.Paths.ActiveDBPointer())
	if len(before) == 0 || !bytes.Equal(before, after) {
		t.Fatal("superseded decision rewrote current pointer")
	}
}

func TestR33DownloadToLaunch(t *testing.T) {
	s := newV030Service(t)
	c, e := s.UpdateControl()
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = c.CreateOrGetJob(&UpdateJobRecord{ID: "done", Kind: "download", Phase: jobPhaseVerified, IdempotencyKey: "done"}); e != nil {
		t.Fatal(e)
	}
	info := UpdateInfo{Trusted: true, State: "downloaded", LatestVersion: "0.2.34", GitCommit: "test", ReleaseSeq: 9}
	if e = s.saveUpdateInfo(info); e != nil {
		t.Fatal(e)
	}
	if cap := s.UpdateCapabilities(); !cap.CanApply || cap.CanLaunch {
		t.Fatalf("downloaded: %+v", cap)
	}
	job, _, e := c.CreateOrGetJob(&UpdateJobRecord{ID: "staged", Kind: "download", IdempotencyKey: "staged", Phase: jobPhaseVerified, TargetVersion: info.LatestVersion, TargetCommit: info.GitCommit, ReleaseSeq: 9})
	if e != nil {
		t.Fatal(e)
	}
	job, e = c.CASPhase(job.ID, job.Revision, job.OwnerIdentity, job.LeaseEpoch, jobPhasePrepared, "")
	if e != nil || job.Kind != "apply" {
		t.Fatalf("phase promotion %+v %v", job, e)
	}
	if e = s.saveUpdateOp(&UpdateOperation{ID: "staged", Phase: "staged"}); e != nil {
		t.Fatal(e)
	}
	info.State = "staged"
	info.ApplyOpID = "staged"
	if e = s.saveUpdateInfo(info); e != nil {
		t.Fatal(e)
	}
	if cap := s.UpdateCapabilities(); cap.CanApply || !cap.CanLaunch || cap.CanRollback {
		t.Fatalf("staged: %+v", cap)
	}
	info.ReleaseSeq++
	if e = s.saveUpdateInfo(info); e != nil {
		t.Fatal(e)
	}
	if s.UpdateCapabilities().CanLaunch {
		t.Fatal("wrong release enabled launch")
	}
}

func TestR33GuestCredentialReloadAndRotate(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "")
	if err := s.ensureGuestProxyCredential(sb); err != nil {
		t.Fatal(err)
	}
	first := sb.GuestProxyPassword
	got, e := s.get(sb.ID)
	if e != nil || first == "" || got.GuestProxyPassword != first {
		t.Fatal("credential not loaded")
	}
	next, e := s.RotateGuestProxyCredential(sb.ID)
	if e != nil || next == "" || next == first {
		t.Fatalf("rotate %v", e)
	}
	all, e := s.Store.ListSandboxes()
	if e != nil || len(all) != 1 || all[0].GuestProxyPassword != next {
		t.Fatal("peer not refreshed")
	}
	out, _ := json.Marshal(all)
	if bytes.Contains(out, []byte(next)) {
		t.Fatal("public sandbox projection exposes credential")
	}
}

func TestR33StoppedUsageWindows(t *testing.T) {
	s := newFeatureService(t)
	newFeatureSandbox(t, s, "")
	for _, a := range []UsageAggregate{{Days: 30, Collected: 1, Totals: UsageTotals{TotalTokens: 301}}, {Days: 7, Collected: 1, Project: "alpha", Totals: UsageTotals{TotalTokens: 702}}, {Days: 30, Uncollected: 1}} {
		if e := s.saveUsageSnapshot(a); e != nil {
			t.Fatal(e)
		}
	}
	for _, tc := range []struct {
		d    int
		p    string
		want int64
	}{{30, "", 301}, {7, "alpha", 702}, {7, "", 0}, {30, "beta", 0}} {
		a, e := s.UsageOrSnapshot(tc.d, tc.p, "")
		if e != nil || int64(a.Totals.TotalTokens) != tc.want || a.Stale != (tc.want > 0) || a.Collected != 0 || a.Days != tc.d {
			t.Fatalf("%+v %v", a, e)
		}
	}
}

func TestR33LiveTaskRetentionAndCorruptHistory(t *testing.T) {
	s := newFeatureService(t)
	var items []AITask
	for i := 0; i < 75; i++ {
		items = append(items, AITask{ID: fmt.Sprint(i), Status: "done"})
	}
	for i := 0; i < 72; i++ {
		items = append(items, AITask{ID: fmt.Sprintf("run%d", i), Status: "running", OwnerInstance: fmt.Sprintf("pid-%d-x", os.Getpid())})
	}
	if err := s.saveTasksLocked(items); err != nil {
		t.Fatal(err)
	}
	if s.ReconcileTasks() != 0 || len(s.ListTasks("", true)) != 72 || len(s.ListTasks("", false)) != 72+maxTaskHistory {
		t.Fatal("active tasks pruned or marked interrupted")
	}
	if e := s.Store.SetSetting(tasksKey, "broken"); e != nil {
		t.Fatal(e)
	}
	if e := s.updateTask(AITask{ID: "new"}); e == nil {
		t.Fatal("corrupt history silently overwritten")
	}
}

func TestR33OfflineSessionIndex(t *testing.T) {
	s, sb, _ := taskGuestFixture51(t)
	s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		if strings.Contains(script, "head -n") {
			t.Fatal("session list is truncated")
		}
		var b strings.Builder
		for i := 0; i < 102; i++ {
			fmt.Fprintf(&b, "project\x1fs%d\x1f1234\x1f45\x1f%s/project/s%d.jsonl\x1f\n", i, guestClaudeProjects, i)
		}
		return b.String(), nil
	}
	first, err := s.Sessions(sb.ID, true)
	if err != nil || len(first.Sessions) != 102 {
		t.Fatalf("live %d %v", len(first.Sessions), err)
	}
	sb.Status = StatusStopped
	if e := s.Store.SaveSandbox(sb); e != nil {
		t.Fatal(e)
	}
	second, err := s.Sessions(sb.ID, true)
	if err != nil || len(second.Sessions) != 102 || !second.Stale || second.Running || first.SampledAt != second.SampledAt {
		t.Fatal("offline session list unavailable")
	}
}

func TestR33ProductionAndPrivacy(t *testing.T) {
	old := ProductionBuild
	ProductionBuild = true
	defer func() { ProductionBuild = old }()
	for _, feed := range []string{"http://127.0.0.1/a", "https://localhost/a", "https://[::1]/a", "http://updates.example.org/a", "bogus"} {
		if ProductionTrustStatus(true, feed).Status != "BLOCKED" {
			t.Fatalf("accepted %s", feed)
		}
	}
	if isLoopbackHost("127.example.org") {
		t.Fatal("domain accepted as loopback")
	}
	const secret = "SYNTHETIC_PRIVATE_FIELD_813"
	b, e := json.Marshal(sanitizedReport(DiagnosticsReport{Suggestions: []string{secret}, Components: []DiagComponent{{Detail: secret}}, Sandboxes: []SandboxView{{Name: secret, LastError: secret}}}))
	if e != nil || bytes.Contains(b, []byte(secret)) {
		t.Fatalf("unsafe diagnostic: %s", b)
	}
}

func TestR33LegacySenderThatSkipsCommitCannotPassReady(t *testing.T) {
	s, ctl, _ := r33Fixture(t, "legacy-skip")
	script := filepath.Join(s.Paths.Local, "legacy.ps1")
	if e := os.WriteFile(script, []byte("$kind = 'apply'\nif ($kind -eq 'update') { Invoke-ExplicitCommit }"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := ctl.db.Exec("UPDATE app_update_jobs SET source_version='0.2.32',script_path=?", script); e != nil {
		t.Fatal(e)
	}
	if e := s.bindCandidate("legacy-skip"); e == nil || !strings.Contains(e.Error(), "显式提交") {
		t.Fatal("legacy guard", e)
	}
}

func TestR33GuardStoppedBox(t *testing.T) {
	s := newV030Service(t)
	sb := newFeatureSandbox(t, s, "")
	if err := s.EnterWorkspace(context.Background(), sb.ID, "/workspace", false, false, nil, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("entered stopped instance")
	}
	if err := s.EnterWorkspace(context.Background(), sb.ID, "/workspace/../x", true, false, nil, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("invalid cwd accepted")
	}
	p := Project{ID: "proj", SandboxID: sb.ID, GuestPath: "/workspace/projects/demo"}
	if err := s.saveProjects([]Project{p}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProject(context.Background(), p.ID, true); err == nil || len(s.loadProjects()) != 1 {
		t.Fatal("stopped project lost")
	}
	p.GuestPath = "/workspace/other"
	if err := s.saveProjects([]Project{p}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProject(context.Background(), p.ID, true); err == nil || len(s.loadProjects()) != 1 {
		t.Fatal("unmanaged project lost")
	}
}
func TestR33CheckRealArchives(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		kind  byte
		want  bool
	}{
		{"regular", []string{"./proj/abc.jsonl", "proj/xyz.jsonl"}, tar.TypeReg, true},
		{"duplicate", []string{"proj/abc.jsonl", "other/abc.jsonl"}, tar.TypeReg, false},
		{"link", []string{"proj/abc.jsonl"}, tar.TypeSymlink, false},
		{"outside", []string{"../abc.jsonl"}, tar.TypeReg, false},
		{"damaged", []string{"proj/abc.jsonl"}, tar.TypeReg, false},
	} {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		for _, name := range tc.names {
			if e := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Typeflag: tc.kind}); e != nil {
				t.Fatal(e)
			}
		}
		if e := tw.Close(); e != nil {
			t.Fatal(e)
		}
		if e := gz.Close(); e != nil {
			t.Fatal(e)
		}
		raw := b.Bytes()
		if tc.name == "damaged" {
			raw = raw[:len(raw)-3]
		}
		f := filepath.Join(t.TempDir(), "test.tar.gz")
		if e := os.WriteFile(f, raw, 0600); e != nil {
			t.Fatal(e)
		}
		names, e := verifiedPackNames(f)
		if (e == nil) != tc.want || (tc.want && len(names) != len(tc.names)) {
			t.Fatalf("%s %v %v", tc.name, names, e)
		}
	}
}
