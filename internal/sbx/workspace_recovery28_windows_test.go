package sbx

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Opt-in only. r34Sandbox verifies the disposable distribution, host data
// paths and marker. The restore target and every bind mount are strictly
// under a new private sibling of /workspace, never inside the live tree.
func TestWorkspaceRecovery28WSL(t *testing.T) {
	if os.Getenv("LEE_INTEGRATION_STOP") != "lee-sandbox-sbx-76fd2132d392ea81" {
		t.Skip("disposable WSL test only")
	}
	s, sb := r34Sandbox(t)
	run := func(t *testing.T, script string) string {
		t.Helper()
		out, err := s.runtime.RootExec(sb, "set -eu\n"+script)
		if err != nil {
			t.Fatalf("isolated test guest: %v %.230s", err, out)
		}
		return strings.TrimSpace(out)
	}
	root := run(t, "mktemp -d /.lee-recovery-test-XXXXXXXXXX")
	if !regexp.MustCompile(`^/\.lee-recovery-test-[a-zA-Z0-9]{10}$`).MatchString(root) {
		t.Fatal("unexpected temporary test root")
	}
	t.Cleanup(func() {
		run(t, "root="+shQuote(root)+"\n"+`test -d "$root" && test ! -L "$root"
test "$(realpath -e -- "$root")" = "$root"
awk -v base="$root" '$5==base || index($5,base "/")==1 {found=1} END {if (NR==0 || found) exit 1}' /proc/self/mountinfo
rm -rf --one-file-system -- "$root"`)
	})
	for _, c := range []struct{ name, marker, reason string }{
		{"before-exchange", "# Exchange boundary.", "simulated-interruption"},
		{"after-exchange", "# Exchange complete.", "simulated-interruption"},
		{"bad-digest", "", "备份暂存副本校验失败"},
		{"read-only", "", "新工作区读写校验失败"},
		{"linked-live", "", "恢复目录缺失或存在链接"},
		{"mounted-root", "", "请先解除工作区挂载"},
		{"mounted-child", "", "请先解除工作区挂载"},
		{"complete", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := root + "/" + c.name
			prefix := "base=" + shQuote(dir) + "\n"
			setup := prefix + `mkdir -p "$base/workspace/sub" "$base/fixture/workspace" "$base/source"
echo original > "$base/workspace/proof"
echo replacement > "$base/fixture/workspace/proof"
chmod 0750 "$base/fixture/workspace"
`
			switch c.name {
			case "read-only":
				setup += "chmod 0555 \"$base/fixture/workspace\"\n"
			case "linked-live":
				setup += `mv "$base/workspace" "$base/original"; ln -s original "$base/workspace"` + "\n"
			}
			digest := run(t, setup+`tar -C "$base/fixture" -czf "$base/backup.tar.gz" workspace
sha256sum "$base/backup.tar.gz" | cut -c1-64`)
			if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(digest) {
				t.Fatal("missing archive digest")
			}
			if c.name == "bad-digest" {
				digest = strings.Repeat("0", 64)
			}
			live := dir + "/workspace"
			if strings.HasPrefix(c.name, "mounted-") {
				mount := live
				if c.name == "mounted-child" {
					mount += "/sub"
				}
				run(t, "mount --bind "+shQuote(dir+"/source")+" "+shQuote(mount))
				defer func() { run(t, "umount -- "+shQuote(mount)) }()
			}
			plan := workspaceRestoreScript(live, dir+"/backup.tar.gz", digest)
			if c.marker != "" {
				if strings.Count(plan, c.marker) != 1 {
					t.Fatal("lost test boundary")
				}
				plan = strings.Replace(plan, c.marker, "echo simulated-interruption; exit 73\n"+c.marker, 1)
			}
			out, err := s.runtime.RootExec(sb, plan)
			if c.reason == "" && err != nil || c.reason != "" && (err == nil || !strings.Contains(out, c.reason)) {
				t.Fatalf("unexpected guest result: %v %.240s", err, out)
			}
			if c.name == "mounted-root" {
				run(t, prefix+`test ! -e "$base/source/proof"; mountpoint -q "$base/workspace"`)
			} else {
				expected := "original"
				if c.name == "after-exchange" || c.name == "complete" {
					expected = "replacement"
				}
				run(t, prefix+`test "$(cat "$base/workspace/proof")" = `+shQuote(expected))
			}
			if c.name == "after-exchange" {
				run(t, prefix+`set -- "$base"/.lee-restore-*/workspace/proof
test "$#" -eq 1
test "$(cat "$1")" = original`)
			} else {
				run(t, prefix+`set -- "$base"/.lee-restore-*
test ! -e "$1"`)
			}
			if c.name == "complete" {
				run(t, prefix+`test "$(stat -c %U "$base/workspace")" = workspace
test "$(stat -c %a "$base/workspace")" = 750`)
			}
		})
	}
	marker, err := s.runtime.Script(sb, "cat /workspace/.lee-disposable")
	if err != nil || strings.TrimSpace(marker) != "lee-review-76fd2132" {
		t.Fatal("disposable marker changed")
	}
	t.Log("B08 isolated exchange, controlled exits, integrity, mode, link and bind mounts verified; live workspace untouched")
}
