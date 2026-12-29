package sbx

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Exercise the real guest implementation, never the real workspace. exec
// of false replaces only this test shell and skips its EXIT trap. No signal
// is delivered to any other process. Each test has its own private parent.
func TestWorkspaceRecovery29WSL(t *testing.T) {
	if os.Getenv("LEE_INTEGRATION_STOP") != "lee-sandbox-sbx-76fd2132d392ea81" {
		t.Skip("disposable WSL test only")
	}
	s, sb := r34Sandbox(t)
	run := func(t *testing.T, script string) string {
		t.Helper()
		out, err := s.runtime.RootExec(sb, "set -euo pipefail\n"+script)
		if err != nil {
			t.Fatalf("isolated recovery check: %v %.250s", err, out)
		}
		return strings.TrimSpace(out)
	}
	reject := func(t *testing.T, script, reason string) {
		t.Helper()
		out, err := s.runtime.RootExec(sb, script)
		if err == nil || !strings.Contains(out, reason) {
			t.Fatalf("expected %q, got %v %.250s", reason, err, out)
		}
	}
	root := run(t, "mktemp -d /.lee-recovery29-test-XXXXXXXXXX")
	if !regexp.MustCompile(`^/\.lee-recovery29-test-[a-zA-Z0-9]{10}$`).MatchString(root) {
		t.Fatal("invalid test root")
	}
	owner := run(t, "stat -c %d:%i -- "+shQuote(root))
	t.Cleanup(func() {
		run(t, "root="+shQuote(root)+"\nowner="+shQuote(owner)+"\n"+`test -d "$root"
test ! -L "$root"
test "$(realpath -e -- "$root")" = "$root"
test "$(stat -c %d:%i -- "$root")" = "$owner"
awk -v base="$root" '$5==base || index($5,base "/")==1 {found=1} END {if (NR==0 || found) exit 1}' /proc/self/mountinfo
rm -rf --one-file-system -- "$root"`)
	})
	for _, name := range []string{"before", "after", "locked", "stage-replaced", "stage-symlink", "record-symlink", "damaged", "changed-live", "mounted-child"} {
		t.Run(name, func(t *testing.T) {
			base := root + "/" + name
			live := base + "/workspace"
			stage := base + "/.lee-restore-active"
			prefix := "base=" + shQuote(base) + "\nlive=" + shQuote(live) + "\nstage=" + shQuote(stage) + "\n"
			check := func(cmd string) string { t.Helper(); return run(t, prefix+cmd) }
			digest := check(`mkdir -p "$live" "$base/archive/workspace" "$base/mount"
for d in "$live" "$base/archive/workspace"; do
  mkdir -p "$d/.hidden/中文 folder" "$d/empty"
  printf '%s\000\001\377\n' "$d" > "$d/.hidden/中文 folder/data"
  chmod 640 "$d/.hidden/中文 folder/data"
  ln "$d/.hidden/中文 folder/data" "$d/hard"
  ln -s '.hidden/中文 folder/data' "$d/relative"
done
echo original > "$live/proof"
echo incoming > "$base/archive/workspace/proof"
tar -C "$base/archive" -czf "$base/backup.tar.gz" workspace
sha256sum "$base/backup.tar.gz" | cut -c1-64`)
			if !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(digest) {
				t.Fatal("invalid fixture archive digest")
			}
			// Normalize only the expected service-account ownership and
			// timestamps. Names, modes, bytes, links and empty dirs remain.
			hash := func(path string) string {
				t.Helper()
				return check(`tar --sort=name --numeric-owner --owner=0 --group=0 --mtime=@0 -C "` + path + `" -cf - . | sha256sum | cut -c1-64`)
			}
			original, desired := hash("$live"), hash("$base/archive/workspace")
			if original == desired {
				t.Fatal("indistinguishable fixtures")
			}
			plan := workspaceRestoreScript(live, base+"/backup.tar.gz", digest)
			if name == "locked" {
				holder := prefix + `exec 7<"$base"
flock -n 7 || exit 9
`
				reject(t, holder+plan, "无法取得来宾操作锁")
				if hash("$live") != original {
					t.Fatal("live changed under lock")
				}
				run(t, plan)
				if hash("$live") != desired {
					t.Fatal("descriptor lock remained after exit")
				}
				return
			}
			interrupt := func(marker, action, expected string) {
				t.Helper()
				if strings.Count(plan, marker) != 1 {
					t.Fatal("missing interruption boundary")
				}
				reject(t, prefix+strings.Replace(plan, marker, action+"\n"+marker, 1), expected)
			}
			if name == "stage-replaced" {
				interrupt("# Exchange boundary.", `mv -T -- "$stage" "$base/displaced"
mkdir -m 700 "$stage"
echo foreign > "$stage/keep"
echo stage-changed
exit 73`, "stage-changed")
				check(`test "$(cat "$stage/keep")" = foreign`)
				if hash("$live") != original || hash("$base/displaced/workspace") != desired {
					t.Fatal("foreign replacement damaged a tree")
				}
				return
			}
			marker := "# Exchange complete."
			current, other := desired, original
			if name == "before" {
				marker = "# Exchange boundary."
				current, other = original, desired
			}
			interrupt(marker, `echo interrupted-without-cleanup; exec /usr/bin/false`, "interrupted-without-cleanup")
			if hash("$live") != current || hash("$stage/workspace") != other {
				t.Fatal("crash lost a tree")
			}
			check(`echo after-interruption > "$live/new-edit"
cp -a -- "$live" "$base/retry-snapshot"`)
			modified := hash("$live")
			if modified == current {
				t.Fatal("missing independent edit")
			}
			switch name {
			case "before", "after":
				reason := "上次恢复已切换"
				if name == "before" {
					reason = "上次恢复在切换前中断"
				}
				reject(t, plan, reason)
				if hash("$live") != modified {
					t.Fatal("automatic replay overwrote newer edits")
				}
				saved := check(`test ! -e "$stage"
set -- "$base"/.lee-preserved-*/transaction/workspace
test "$#" -eq 1
test -d "$1"
printf %s "$1"`)
				if !strings.HasPrefix(saved, base+"/.lee-preserved-") || !regexp.MustCompile(`^\.lee-preserved-[A-Za-z0-9]{10}/transaction/workspace$`).MatchString(strings.TrimPrefix(saved, base+"/")) {
					t.Fatal("invalid recovery location")
				}
				if hash(saved) != other {
					t.Fatal("retained old tree damaged")
				}
				// A new explicit request after inspection must use the source
				// archive, not replay possibly changed prior staging data.
				run(t, plan)
				if hash("$live") != desired || hash(saved) != other || hash("$base/retry-snapshot") != modified {
					t.Fatal("retry corrupted backup, prior tree or snapshot")
				}
				return
			case "stage-symlink":
				check(`mv -T -- "$stage" "$base/displaced"; ln -s displaced "$stage"`)
				reject(t, plan, "恢复目录缺失或存在链接")
				check(`test -L "$stage"`)
			case "record-symlink":
				check(`mv "$stage/.lee-recovery-v1" "$base/record"; ln -s ../record "$stage/.lee-recovery-v1"`)
				reject(t, plan, "无法核验上次恢复记录")
				check(`test -L "$stage/.lee-recovery-v1"`)
			case "damaged":
				check(`printf broken > "$stage/.lee-recovery-v1"`)
				reject(t, plan, "上次恢复记录不完整")
				check(`test "$(cat "$stage/.lee-recovery-v1")" = broken`)
			case "changed-live":
				check(`mv -T -- "$live" "$base/previous-live"; cp -a -- "$base/previous-live" "$live"`)
				reject(t, plan, "上次恢复目录身份不匹配")
			case "mounted-child":
				check(`mount --bind "$base/mount" "$stage/workspace/empty"`)
				func() {
					defer check(`umount -- "$stage/workspace/empty"`)
					reject(t, plan, "请先解除工作区挂载")
					check(`mountpoint -q "$stage/workspace/empty"`)
				}()
			}
			if hash("$live") != modified || hash("$stage/workspace") != other {
				t.Fatal("refusal lost or changed a tree")
			}
		})
	}
	if marker, err := s.runtime.Script(sb, "cat /workspace/.lee-disposable"); err != nil || strings.TrimSpace(marker) != "lee-review-76fd2132" {
		t.Fatal("disposable marker changed")
	}
	if !t.Failed() {
		t.Log("B08/B15 isolated interrupted restores, guarded retries, full tree digests, mounts and lock release verified")
	}
}
