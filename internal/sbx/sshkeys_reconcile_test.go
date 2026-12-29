package sbx

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func syncFixture32(t *testing.T) (*Service, *Sandbox, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("LEE_SANDBOX_HOST_SSH", dir)
	key, err := ensureAccountKey(filepath.Join(dir, "example"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("test-private-config"), 0600); err != nil {
		t.Fatal(err)
	}
	s := newV030Service(t)
	sb := NewSandbox("temporary")
	sb.Status = StatusStopped
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(string) (bool, error) { return false, nil }}
	return s, sb, key
}

func TestSSHRemoval32PendingOffline(t *testing.T) {
	s, sb, key := syncFixture32(t)
	fail := func(*Sandbox, string) (string, error) { t.Fatal("offline save issued guest command"); return "", nil }
	s.runtime.rootExecFn = fail
	s.runtime.scriptFn = fail
	if err := s.prepareSSHLogin(t.Context(), sb); err != nil {
		t.Fatal(err)
	}
	if err := s.saveSSHSync(sb.ID, sshSyncState{Keys: []string{"example.pub"}, Config: true}); err != nil {
		t.Fatal(err)
	}
	report, err := s.SetSSHSync(sb.ID, nil, false)
	if err != nil || !report.Pending || report.Config.Synced || report.SyncedCount != 0 {
		t.Fatal("no pending revocation", err)
	}
	block := sshBegin + key + "\n" + sshEnd
	personal := "# " + key + "\r\n# comment without final newline"
	st := s.loadSSHSync(sb.ID)
	if !st.ownsKeys(sshDigest(block)) || !st.ownsConfig(sshDigest("test-private-config"), sshDigest("original")) {
		t.Fatal("legacy migration lost evidence")
	}
	raw, _ := s.Store.Setting(sshSyncKey + sb.ID)
	if strings.Contains(raw, "test-private-config") || strings.Contains(raw, key) {
		t.Fatal("user data persisted")
	}
	old := sshFiles{sshDigest(block + personal), sshDigest("test-private-config"), sshDigest("original"), sshDigest(""), block + personal}
	next := sshFiles{sshDigest(personal), sshDigest("original"), sshAbsent, sshAbsent, personal}
	setup := 0
	writes := 0
	current := old
	s.runtime.scriptFn = nil
	s.runtime.rootExecFn = nil
	s.runtime.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing deadline")
		}
		if user == "root" {
			if !strings.Contains(script, "systemctl stop ssh.socket ssh.service") || strings.Contains(script, "authorized_keys") {
				t.Fatal("privileged access to personal files")
			}
			setup++
			return "", nil
		}
		if user != "workspace" || setup == 0 {
			t.Fatal("reconciliation requires workspace and a closed listener")
		}
		if strings.Contains(script, "flock -sn 9") {
			return current.stamp() + "|" + base64.StdEncoding.EncodeToString([]byte(current.authorized)), nil
		}
		if !strings.Contains(script, "flock -n 9") || strings.Count(script, old.stamp()) != 2 || !strings.Contains(script, next.stamp()) || !strings.Contains(script, "mv -fT -- .lee-original-config config") {
			t.Fatal("missing preconditions or restoration")
		}
		writes++
		current = next
		return "test-private-config", errors.New("transient failure")
	}
	if err := s.prepareSSHLogin(t.Context(), sb); err == nil || strings.Contains(err.Error(), "test-private-config") {
		t.Fatal("write failure ignored or leaked")
	}
	if st := s.loadSSHSync(sb.ID); !st.Pending || st.Writing == nil {
		t.Fatal("interrupted publication lost pending state")
	}
	if err := s.prepareSSHLogin(t.Context(), sb); err != nil {
		t.Fatal(err)
	}
	if st := s.loadSSHSync(sb.ID); st.Pending || st.Writing != nil || writes != 1 {
		t.Fatal("replayed completed file operations")
	}
	s.runtime.runningFn = func(string) (bool, error) { return true, nil }
	report, err = s.SSHKeys(sb.ID)
	if err != nil || report.Keys[0].Active || report.Config.Active || report.Pending || report.SyncedCount != 0 {
		t.Fatal("personal files reported active", err)
	}
}

func TestSSHRemoval32OwnershipOffline(t *testing.T) {
	block := sshBegin + "ssh-ed25519 synthetic test\n" + sshEnd
	personal := "ignore\r\n# last record"
	original, managed := "local private bytes", "originally installed"
	f := sshFiles{sshDigest(block + personal), sshDigest(managed), sshDigest(original), sshDigest(""), block + personal}
	st := sshSyncState{Pending: true, Applied: &sshReceipt{Keys: sshDigest(block), Config: sshDigest(managed), Original: sshDigest(original)}}
	p, err := planSSHSync(st, f, "", "")
	if err != nil || p.after.authorized != personal || p.after.config != sshDigest(original) || p.after.marker != sshAbsent {
		t.Fatal("discarded personal contents", err)
	}
	if strings.Contains(p.script(), managed) || strings.Contains(p.script(), original) {
		t.Fatal("personal config in script")
	}
	for name, edit := range map[string]func(*sshFiles){
		"marker":          func(g *sshFiles) { g.marker = sshDigest("changed") },
		"config":          func(g *sshFiles) { g.config = sshDigest("changed") },
		"backup":          func(g *sshFiles) { g.original = sshDigest("changed") },
		"nested":          func(g *sshFiles) { g.authorized = sshBegin + g.authorized },
		"duplicate":       func(g *sshFiles) { g.authorized = block + block + personal },
		"partial":         func(g *sshFiles) { g.authorized = sshBegin + personal },
		"unmatched":       func(g *sshFiles) { g.authorized = sshEnd + personal },
		"manually-edited": func(g *sshFiles) { g.authorized = sshBegin + "added\n" + sshEnd + personal },
	} {
		t.Run(name, func(t *testing.T) {
			changed := f
			edit(&changed)
			if _, err := planSSHSync(st, changed, "", ""); !errors.Is(err, errSSHChanged) {
				t.Fatal("changed file accepted", err)
			}
		})
	}
	if managedKeyPresent("# ssh-ed25519 synthetic\n", "ssh-ed25519 synthetic") || managedKeyPresent("ssh-ed25519 longersynthetic", "ssh-ed25519 synthetic") {
		t.Fatal("false key match")
	}
	if !managedKeyPresent(block, "ssh-ed25519 synthetic second comment") {
		t.Fatal("ignored a managed key")
	}
	empty := sshFiles{sshAbsent, sshAbsent, sshAbsent, sshAbsent, ""}
	p, err = planSSHSync(sshSyncState{Config: true}, empty, block, managed)
	if err != nil || p.next.Original != sshAbsent {
		t.Fatal("new install")
	}
	restore, err := planSSHSync(sshSyncState{Writing: &p.next}, p.after, "", "")
	if err != nil || restore.after.config != sshAbsent || restore.after.authorized != "" {
		t.Fatal("failed to recognize in-flight managed files", err)
	}
}

func TestSSHRemoval32UnsafeStateOffline(t *testing.T) {
	s, sb, _ := syncFixture32(t)
	if err := s.Store.SetSetting(sshSyncKey+sb.ID, "{invalid"); err != nil {
		t.Fatal(err)
	}
	if err := s.prepareSSHLogin(t.Context(), sb); err == nil {
		t.Fatal("damaged request treated as empty")
	}
	if _, err := s.SetSSHSync(sb.ID, nil, false); err == nil {
		t.Fatal("damaged record overwritten")
	}
	if err := s.Store.DeleteSetting(sshSyncKey + sb.ID); err != nil {
		t.Fatal(err)
	}
	s.runtime.runningFn = func(string) (bool, error) { return false, errors.New("runtime unknown") }
	if _, err := s.SetSSHSync(sb.ID, []string{"example.pub"}, true); err == nil || !s.loadSSHSync(sb.ID).Pending {
		t.Fatal("unknown runtime reported successful")
	}
	setup := renderSSHServerSetupScriptForTest(sb, 2233, false, false)
	for _, part := range []string{"for unit in ssh.socket ssh.service", "ConditionPathExists=/run/lee-sandbox-ssh-ready", "install -m 0600 -o root -g root /dev/null /run/lee-sandbox-ssh-ready", "systemctl restart ssh.socket"} {
		if !strings.Contains(setup, part) {
			t.Fatalf("missing gate %q", part)
		}
	}
	if strings.Index(setup, "install -m 0600") > strings.Index(setup, "systemctl restart ssh.socket") || strings.Contains(provisionTemplate, "restart ssh.socket") {
		t.Fatal("SSH listener opened before reconciliation")
	}
}

func TestSSHRemoval32MissingOffline(t *testing.T) {
	s, sb, _ := syncFixture32(t)
	st := sshSyncState{Keys: []string{"example.pub", "missing.pub", "gone.pub"}, Pending: true, Applied: &sshReceipt{Keys: "previous"}}
	if err := s.saveSSHSync(sb.ID, st); err != nil {
		t.Fatal(err)
	}
	report, err := s.SSHKeys(sb.ID)
	if err != nil || report.MissingCount != 2 || !report.Pending || report.SyncedCount != 1 || report.Keys[0].Active {
		t.Fatal("missing selections not distinguished", err)
	}
	report, err = s.SetSSHSync(sb.ID, []string{"example.pub"}, false)
	if err != nil || report.MissingCount != 0 || !report.Pending || report.SyncedCount != 1 {
		t.Fatal("missing selections could not be withdrawn", err)
	}
	if st = s.loadSSHSync(sb.ID); st.Applied == nil || st.Applied.Keys != "previous" {
		t.Fatal("prior ownership evidence lost")
	}
}

func TestSSHRemoval32LegacyOffline(t *testing.T) {
	_, _, pub := syncFixture32(t)
	block := sshBegin + pub + "\n" + sshEnd
	f := sshFiles{auth: sshDigest(block), authorized: block, config: sshDigest("test-private-config"), original: sshDigest("old"), marker: sshDigest("")}
	keys := listHostSSHKeys()
	st := sshSyncState{}
	st.Applied = legacySSHReceipt(st, keys)
	st.recognizeLegacyEmpty(f, keys)
	p, err := planSSHSync(st, f, "", "")
	if err != nil || p.after.config != f.original || p.after.authorized != "" || p.after.marker != sshAbsent {
		t.Fatal("legacy offline empty request not recovered", err)
	}
	st.Applied = &sshReceipt{}
	st.recognizeLegacyEmpty(f, keys)
	if _, err := planSSHSync(st, f, "", ""); !errors.Is(err, errSSHChanged) {
		t.Fatal("unrelated files adopted without prior receipt")
	}
	st.Applied = &sshReceipt{LegacyEmpty: true}
	f.authorized = sshBegin + pub + " user edit\n" + sshEnd
	st.recognizeLegacyEmpty(f, keys)
	if _, err := planSSHSync(st, f, "", ""); !errors.Is(err, errSSHChanged) {
		t.Fatal("edited legacy key accepted")
	}
}

func TestSSHRemoval32InterruptedOffline(t *testing.T) {
	orig, managed := sshDigest("personal"), sshDigest("managed")
	request := sshSyncState{Pending: true, Applied: &sshReceipt{}, Writing: &sshReceipt{Config: managed, Original: orig}}
	f := sshFiles{auth: sshAbsent, marker: sshDigest(""), config: sshAbsent, original: orig}
	for _, marker := range []string{sshAbsent, sshDigest("")} {
		f.marker = marker
		repair := interruptedSSHConfig(request, f)
		if !strings.Contains(repair, "mv -nT -- .lee-original-config config") || !strings.Contains(repair, f.stamp()) {
			t.Fatal("interrupted backup not restored safely")
		}
	}
	f.config = sshDigest("edited-after-crash")
	if interruptedSSHConfig(request, f) != "" {
		t.Fatal("clobber after crash")
	}
	request.Applied, request.Writing = request.Writing, request.Applied
	f.original = sshAbsent
	f.config = orig
	repair := interruptedSSHConfig(request, f)
	if !strings.Contains(repair, "rm -- .lee-config-managed") || strings.Contains(repair, "mv -") {
		t.Fatal("wrong post-restore cleanup")
	}
	f.config = managed
	if interruptedSSHConfig(request, f) != "" {
		t.Fatal("ambiguous restore state accepted")
	}
}
