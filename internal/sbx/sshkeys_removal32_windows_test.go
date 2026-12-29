package sbx

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Exercise the real stopped-save / cold boot path only in r34's marked
// disposable distribution. Personal SSH state is never consulted.
func TestSSHRemoval32WSL(t *testing.T) {
	if os.Getenv("LEE_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("requires isolated integration fixture")
	}
	host := t.TempDir()
	t.Setenv("LEE_SANDBOX_HOST_SSH", host)
	s, sb := r34Sandbox(t)
	rt := s.runtime
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ports, err := s.Paths.EnsurePorts(sb.ID)
	r34must(t, err)
	pub, err := ensureAccountKey(filepath.Join(host, "temporary"))
	r34must(t, err)
	r34must(t, os.WriteFile(filepath.Join(host, "config"), []byte("# host-only test configuration\r\n"), 0600))
	key := sshSyncKey + sb.ID
	previous, err := s.Store.Setting(key)
	r34must(t, err)
	const prelude = `set -eu
test "$(cat /workspace/.lee-disposable)" = lee-review-76fd2132
home=$(getent passwd workspace | cut -d: -f6)
test "$home" = /workspace || test "$home" = /home/workspace
cd "$home"
`
	guest := func(script string) {
		t.Helper()
		if _, err := rt.ScriptContext(ctx, sb, prelude+script); err != nil {
			t.Fatal("test workspace command failed")
		}
	}
	root := func(script string) {
		t.Helper()
		if _, err := rt.RootExecContext(ctx, sb, prelude+script); err != nil {
			t.Fatal("managed SSH gate check failed")
		}
	}
	guest(`test ! -L .ssh
test ! -e .lee-removal32
mkdir -m 700 .lee-removal32
if test -d .ssh; then mv -T .ssh .lee-removal32/original; fi`)
	defer func() {
		if previous != "" {
			r34must(t, s.Store.SetSetting(key, previous))
		} else {
			r34must(t, s.Store.DeleteSetting(key))
		}
		guest(`test -d .lee-removal32
test ! -L .ssh
if test -d .ssh; then
 rm -f -- .ssh/authorized_keys .ssh/config .ssh/.lee-original-config .ssh/.lee-config-managed
 rmdir .ssh
fi
if test -d .lee-removal32/original; then mv -T .lee-removal32/original .ssh; fi
rmdir .lee-removal32`)
	}()
	r34must(t, s.Store.DeleteSetting(key))
	// An unmarked comment containing the identical public key must survive and
	// must never be reported as an active Lee-managed key.
	comment := "# personal " + pub + "\r\n# no trailing newline"
	original := "# guest-only config\r\nHost example.invalid\r\n    User personal"
	guest("mkdir -m 0700 .ssh\numask 077\nprintf '%s' " + shQuote(comment) + " >.ssh/authorized_keys\nprintf '%s' " + shQuote(original) + " >.ssh/config\n")
	_, err = s.SetSSHSync(sb.ID, []string{"temporary.pub"}, true)
	r34must(t, err)
	report, err := s.SSHKeys(sb.ID)
	r34must(t, err)
	if len(report.Keys) != 1 || !report.Keys[0].Active || !report.Config.Active || report.Pending {
		t.Fatal("initial sync not active")
	}
	guest(`printf '\n# local edit' >> .ssh/config`)
	if _, err = s.SetSSHSync(sb.ID, nil, false); err == nil || !s.loadSSHSync(sb.ID).Pending {
		t.Fatal("edited config was not protected")
	}
	guest(`grep -Fxq '# local edit' .ssh/config
printf '# host-only test configuration\r\n' >.ssh/config`)
	_, err = s.SetSSHSync(sb.ID, []string{"temporary.pub"}, true)
	r34must(t, err)
	// Ensure the product gate is installed even if this test is run alone.
	if err := rt.setupLogin(sb, ports.SSH); err != nil {
		t.Fatal("failed to configure test socket")
	}
	root(`test "$(stat -c '%u:%g:%a' /run/lee-sandbox-ssh-ready)" = 0:0:600
systemctl is-active --quiet ssh.socket
test "$(cat /workspace/.lee-disposable)" = lee-review-76fd2132`)
	r34must(t, rt.Stop(sb))
	wait := time.Now().Add(12 * time.Second)
	for {
		up, e := rt.ObserveContext(ctx, sb)
		r34must(t, e)
		if !up {
			break
		}
		if time.Now().After(wait) {
			t.Fatal("test distribution did not stop")
		}
		time.Sleep(300 * time.Millisecond)
	}
	report, err = s.SetSSHSync(sb.ID, nil, false)
	r34must(t, err)
	if !report.Pending || report.SyncedCount != 0 || report.Config.Synced {
		t.Fatal("offline revocation was lost")
	}
	if up, e := rt.ObserveContext(ctx, sb); e != nil || up {
		t.Fatal("offline edit woke the distribution")
	}
	t.Log("D05 offline empty selection persisted without waking the marked WSL distribution")
	checked := false
	var hold bool
	err = rt.startWithReceipt(ctx, sb, io.Discard, &hold, func(ctx context.Context, sb *Sandbox) error {
		root(`test ! -e /run/lee-sandbox-ssh-ready
if systemctl is-active --quiet ssh.socket || systemctl is-active --quiet ssh.service; then exit 1; fi`)
		if err := s.prepareSSHLogin(ctx, sb); err != nil {
			return err
		}
		f, err := s.readSSHFiles(ctx, sb)
		if err != nil {
			return err
		}
		if f.authorized != comment || f.config != sshDigest(original) || f.original != sshAbsent || f.marker != sshAbsent {
			t.Fatal("personal SSH files not restored byte-for-byte")
		}
		root(`if systemctl is-active --quiet ssh.socket || systemctl is-active --quiet ssh.service; then exit 1; fi`)
		checked = true
		return nil
	})
	r34must(t, err)
	if !checked {
		t.Fatal("startup bypassed synchronization")
	}
	root(`test "$(stat -c '%u:%g:%a' /run/lee-sandbox-ssh-ready)" = 0:0:600
systemctl is-active --quiet ssh.socket
systemctl restart ssh.socket
systemctl is-active --quiet ssh.socket`)
	report, err = s.SSHKeys(sb.ID)
	r34must(t, err)
	if len(report.Keys) != 1 || report.Keys[0].Active || report.Config.Active || report.Pending || report.SyncedCount != 0 {
		t.Fatal("false SSH activity or pending state after restart")
	}
	t.Log("D05 protected edits, complete WSL stop/reopen, revocation before socket activation, socket restart and byte-preserving personal config recovery passed")
}
