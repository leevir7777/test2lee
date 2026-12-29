package sbx

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Same disposable-distribution, marker and data directory checks as
// TestWorkspace27WSL. No call here launches a host editor or terminal.
func TestProject30WSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(script string) string {
		t.Helper()
		out, err := s.runtime.ScriptContext(ctx, sb, "set -eu\n"+script)
		if err != nil {
			t.Fatalf("project fixture: %v %.140s", err, out)
		}
		return strings.TrimSpace(out)
	}
	root := run("mktemp -d /workspace/lee-project30-XXXXXXXXXX")
	if !regexp.MustCompile(`^/workspace/lee-project30-[0-9a-zA-Z]{10}$`).MatchString(root) {
		t.Fatal("unexpected temporary project root")
	}
	old, newDir := root+"/old 中文 'demo'", root+"/moved 中文 'demo'"
	pre := "base=" + shQuote(root) + "\nold=" + shQuote(old) + "\nnew=" + shQuote(newDir) + "\n"
	t.Cleanup(func() {
		clean, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		_, err := s.runtime.ScriptContext(clean, sb, "set -eu\n"+pre+`test "$(realpath -e "$base")" = "$base"
for dir in "$old" "$new"; do
    if [ -d "$dir" ]; then
      test "$(realpath -e "$dir")" = "$dir"
      cd -P -e -- "$dir"
      rm -f -- .claude/test.jsonl alias big.txt empty.txt nested/hello.txt marker
      rmdir -- .claude .git nested
      cd -P -e -- "$base"
    fi
done
rmdir -- "$new" 2>/dev/null || rmdir -- "$old"
rmdir -- "$base"`)
		if err != nil {
			t.Errorf("clean dedicated fixture: %v", err)
		}
	})
	run(pre + `mkdir -m 0700 "$old"
cd -P -e -- "$old"
mkdir nested .git .claude
printf '中文 hello\r\n' > nested/hello.txt
printf '__LEE_NOT_FILE__' > marker
: > empty.txt
truncate -s 524289 big.txt
echo synthetic > .claude/test.jsonl
ln -s .claude/test.jsonl alias`)
	p, err := s.CreateProject(ctx, sb.ID, "project30", old, "keep description")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.DeleteProject(context.Background(), p.ID, false); err != nil {
			t.Errorf("remove test record: %v", err)
		}
	})
	if mode := run(pre + `stat -c %a -- "$old"`); mode != "700" {
		t.Fatal("existing project permissions changed")
	}
	if _, err := s.CreateProject(ctx, sb.ID, "duplicate", old+"/./", ""); err == nil {
		t.Fatal("project alias accepted twice")
	}
	pinned := true
	if _, err := s.UpdateProject(p.ID, p.Name, p.Description, &pinned); err != nil {
		t.Fatal(err)
	}
	files, err := s.ListGuestFiles(ctx, sb.ID, old)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]GuestFile{}
	for _, f := range files {
		entries[f.Path] = f
	}
	if len(files) != 5 || !entries[old+"/nested"].IsDir || entries[old+"/nested/hello.txt"].Bytes != int64(len("中文 hello\r\n")) || entries[old+"/empty.txt"].Name != "empty.txt" {
		t.Fatalf("wrong directory enumeration: %#v", files)
	}
	for _, name := range []string{"alias", ".claude/test.jsonl", "big.txt", "missing", "nested"} {
		value, err := s.ReadGuestFile(ctx, sb.ID, old+"/"+name)
		if err == nil || value != "" {
			t.Fatalf("invalid preview accepted: %s", name)
		}
	}
	for name, want := range map[string]string{"marker": "__LEE_NOT_FILE__", "empty.txt": "", "nested/hello.txt": "中文 hello\r\n"} {
		value, err := s.ReadGuestFile(ctx, sb.ID, old+"/"+name)
		if err != nil || value != want {
			t.Fatalf("wrong content for %s: %v", name, err)
		}
	}
	run(pre + `mv -T -- "$old" "$new"`)
	if _, err := s.ListGuestFiles(ctx, sb.ID, old); err == nil {
		t.Fatal("missing folder appeared empty")
	}
	if _, err := s.hostPathFor(ctx, sb.ID, old, true); err == nil {
		t.Fatal("missing editor directory accepted")
	}
	if _, err := s.RebindProject(ctx, p.ID, old, old+"/missing"); err == nil {
		t.Fatal("missing destination accepted")
	}
	moved, err := s.RebindProject(ctx, p.ID, old, newDir)
	if err != nil || moved.ID != p.ID || moved.GuestPath != newDir || !moved.Pinned || moved.Description != p.Description {
		t.Fatal("relink lost project", err)
	}
	if _, err := s.RebindProject(ctx, p.ID, old, root); !errors.Is(err, ErrProjectChanged) {
		t.Fatal("stale path accepted", err)
	}
	got, err := s.ReadGuestFile(ctx, sb.ID, moved.GuestPath+"/nested/hello.txt")
	if err != nil || got != "中文 hello\r\n" {
		t.Fatal("moved project content changed", err)
	}
	unc, err := s.hostPathFor(ctx, sb.ID, newDir+"/nested/hello.txt", true)
	if err != nil || !strings.HasSuffix(unc, `\moved 中文 'demo'\nested\hello.txt`) {
		t.Fatal("incorrect editor path after relink", err)
	}
	if run(pre+`test ! -e "$old"; stat -c %a -- "$new"`) != "700" {
		t.Fatal("relink changed our directories")
	}
	t.Log("A11 D03 workspace-only creation, mode preservation, hidden entries, exact text, empty/invalid files, stale and moved project, unchanged metadata and editor path verified")
}
