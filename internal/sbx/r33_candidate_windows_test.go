package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This exercises the receiver in a real process. The source job and lock
// are fixtures, not an installed updater. The signed test feed is local.
func TestR33RealCandidateTwoGenerations(t *testing.T) {
	root := t.TempDir()
	paths := Paths{Roaming: filepath.Join(root, "roaming"), Local: filepath.Join(root, "local")}
	for _, dir := range []string{paths.Local, paths.Roaming} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	oldVer, oldCommit, oldTrust := BuildVersion, BuildCommit, TrustedReleaseKeysJSON
	defer func() { BuildVersion, BuildCommit, TrustedReleaseKeysJSON = oldVer, oldCommit, oldTrust }()
	t.Setenv("LEE_SANDBOX_CANDIDATE", "")
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	t.Setenv("LEE_SANDBOX_RELEASE_TRUST", "")
	BuildVersion, BuildCommit = "0.2.32", strings.Repeat("c", 40)
	for n := 1; n <= 2; n++ {
		op := fmt.Sprintf("r33-real-%d", n)
		ver := fmt.Sprintf("0.2.%d", 32+n)
		commit := strings.Repeat(fmt.Sprint(n), 40)
		feed := newV030Feed(t, ver, commit, int64(n))
		TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":%q,"public_key_hex":%q}]}`, feed.keyID, feed.pubHex)
		t.Setenv("LEE_SANDBOX_UPDATE_URL", feed.feedURL())
		app := filepath.Join(root, op)
		exe := buildRealLeeSandboxExe(t, app, ver, commit)
		s, e := OpenAt(paths)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = s.Close() })
		if s.Store == nil {
			t.Fatalf("recovery on step %d: %+v", n, s.StateDBRecoveryInfo())
		}
		if e = s.EnsureDatabaseSchema(); e != nil {
			t.Fatal(e)
		}
		if n > 1 {
			if v, e := s.Store.Setting("test-marker"); e != nil || v != "step-1" {
				t.Fatal("lost marker on step 2", v, e)
			}
		}
		if e = s.Store.SetSetting("test-marker", fmt.Sprintf("step-%d", n)); e != nil {
			t.Fatal(e)
		}
		info, e := s.CheckUpdate(context.Background())
		if e != nil || !info.Trusted {
			t.Fatal("untrusted test feed", e)
		}
		id, e := s.LoadReleaseIdentity()
		if e != nil {
			t.Fatal(e)
		}
		if e = verifyEnvelopePackageBytesFromBytes(feed.zipBytes, id); e != nil {
			t.Fatal(e)
		}
		ctl, e := s.UpdateControl()
		if e != nil {
			t.Fatal(e)
		}
		snapshot, e := s.CreateSwitchDBSnapshot(op)
		if e != nil {
			t.Fatal(e)
		}
		gen, e := s.PrepareCandidateDatabase(op, snapshot)
		if e != nil {
			t.Fatal(e)
		}
		kind := "apply"
		if n == 1 {
			kind = "download"
		}
		j := &UpdateJobRecord{ID: op, IdempotencyKey: op, SourceVersion: BuildVersion, SourceCommit: BuildCommit, TargetVersion: ver, TargetCommit: commit, Kind: kind, Phase: jobPhaseSnapshotVerified, ReleaseSeq: int64(n), KeyID: id.KeyID, ZIPURL: id.ZIPURL, ZIPSHA256: id.ZIPSHA256, ZIPSize: id.ZIPSize, ManifestSHA256: id.ManifestSHA256, LeaseEpoch: 3, LeaseUntil: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), OwnerIdentity: "owner-" + op, CandidateDBPath: gen.CandidateDBPath, DBGenerationID: gen.GenerationID}
		if _, _, e = ctl.CreateOrGetJob(j); e != nil {
			t.Fatal(e)
		}
		if _, e = ctl.BindJobReleaseIdentity(op, id); e != nil {
			t.Fatal(e)
		}
		if e = writeUpdateLock(s.updateLockPath(), updateLockRecord{PID: os.Getpid(), OperationID: op, Epoch: j.LeaseEpoch, OwnerIdentity: j.OwnerIdentity}); e != nil {
			t.Fatal(e)
		}
		ready, shutdown := filepath.Join(app, "ready.json"), filepath.Join(app, "stop")
		token := "ready-test-" + op
		secret := ""
		if n == 2 {
			secret = "commit-test-" + op
		}
		cmd := exec.Command(exe, "--update-ready-file", ready, "--update-ready-token", token, "--update-operation-id", op)
		cmd.Env = append(os.Environ(), "LEE_SANDBOX_LOCAL="+paths.Local, "LEE_SANDBOX_ROAMING="+paths.Roaming, "LEE_SANDBOX_STATE_DB="+gen.CandidateDBPath, "LEE_SANDBOX_CANDIDATE=1", "LEE_SANDBOX_COMMIT_TOKEN="+secret, "LEE_SANDBOX_TEST_SHUTDOWN_FILE="+shutdown, "LEE_SANDBOX_TEST_HEADLESS=1")
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait(); close(done) }()
		t.Cleanup(func() {
			select {
			case <-done:
			default:
				_ = cmd.Process.Kill()
				<-done
			}
		})
		var st UpdateReadyStatus
		deadline := time.After(20 * time.Second)
		for {
			if b, x := os.ReadFile(ready); x == nil && json.Unmarshal(b, &st) == nil {
				break
			}
			select {
			case <-time.After(80 * time.Millisecond):
			case <-deadline:
				t.Fatal("ready timed out")
			case err := <-done:
				t.Fatal("candidate exited before ready", err)
			}
		}
		if !st.OK || !st.CommitRequired || st.CommitCommitted || st.OperationID != op || st.PID != cmd.Process.Pid || st.URL != ReadyURL(st.Port) {
			t.Fatalf("step %d invalid ready %s", n, st.Error)
		}
		st = waitRealReadyHTTP(t, ready, token, op, ver, commit, cmd.Process.Pid)
		params := map[string]any{"operation_id": op}
		if n == 2 {
			runR33RenderedCommit(t, app, gen.CandidateDBPath, st, secret, j.LeaseEpoch)
			token = secret
			params["nonce"] = st.Nonce
			params["lease_epoch"] = j.LeaseEpoch
		}
		b, _ := json.Marshal(params)
		req, e := http.NewRequest("POST", strings.Replace(st.URL, "/ready", "/commit", 1), strings.NewReader(string(b)))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Lee-Token", token)
		resp, e := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		var reply struct {
			Receipt CommitReceipt
			Error   string
		}
		e = json.NewDecoder(resp.Body).Decode(&reply)
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || reply.Receipt.GenerationID != gen.GenerationID || reply.Receipt.AcceptedSeq != int64(n) || reply.Receipt.ActiveRevision != int64(n) || !reply.Receipt.PointerMaterialized {
			t.Fatalf("step %d: HTTP %d %v %+v", n, resp.StatusCode, e, reply)
		}
		if e = os.WriteFile(shutdown, []byte("1"), 0600); e != nil {
			t.Fatal(e)
		}
		select {
		case e = <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("shutdown timed out")
		}
		s.releaseUpdateLock(op)
		if e = s.Close(); e != nil {
			t.Fatal(e)
		}
		BuildVersion, BuildCommit = ver, commit
	}
	restored, e := OpenAt(paths)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if restored.Store == nil {
		t.Fatal("recovery after two updates", restored.StateDBRecoveryInfo())
	}
	if v, e := restored.Store.Setting("test-marker"); v != "step-2" || e != nil {
		t.Fatal("lost final marker", v, e)
	}
}

func runR33RenderedCommit(t *testing.T, dir, db string, st UpdateReadyStatus, secret string, epoch int64) {
	t.Helper()
	ps := renderUpdatePowerShell(updateScriptParams{Kind: "apply", CandidateDBPath: db, ExpectedEpoch: epoch, ExpectedOperationID: st.OperationID})
	snippet := func(a, b string) string {
		i := strings.Index(ps, a)
		if i < 0 {
			t.Fatal("missing script section", a)
		}
		j := strings.Index(ps[i:], b)
		if j < 0 {
			t.Fatal("missing section end", b)
		}
		return ps[i : i+j]
	}
	raw, e := json.Marshal(st)
	if e != nil {
		t.Fatal(e)
	}
	source := "$ErrorActionPreference='Stop'\nfunction Log([string]$m){}\n" +
		snippet("function Invoke-ExplicitCommit", "function Check-ReadyStatus") +
		snippet("$kind = ", "\n") + "\n" + snippet("$expectedEpoch = ", "\n") + "\n" +
		"$expectedOperationId=" + quotePS(st.OperationID) + "\n$url=" + quotePS(st.URL) + "\n$commitToken=" + quotePS(secret) + "\n$status=" + quotePS(string(raw)) + " | ConvertFrom-Json\n" +
		"$durableCommitReceipt=$false\n$allowLegacyReady=$false\n" +
		snippet("$commitReceiptConfirmed = $false", "# The target is healthy") +
		"if(-not $durableCommitReceipt){throw 'commit branch skipped'}"
	file := filepath.Join(dir, "sender.ps1")
	if e = os.WriteFile(file, []byte("\ufeff"+source), 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-File", file)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("sender failed: %v %.230s", e, out)
	}
}
