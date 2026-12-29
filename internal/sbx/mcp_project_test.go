package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mcpTestGuest = "/workspace/project"

func mcpTestProject(t *testing.T) []DirMount {
	t.Helper()
	dir := t.TempDir()
	return []DirMount{{GuestPath: mcpTestGuest, HostPath: dir, RealSource: dir, GrantID: "fixture"}}
}

func TestMCPProjectTools(t *testing.T) {
	grants := mcpTestProject(t)
	seen := map[string]bool{}
	writes := 0
	for _, spec := range mcpProjectTools() {
		name := spec["name"].(string)
		if seen[name] || spec["inputSchema"] == nil {
			t.Fatal(name)
		}
		seen[name] = true
		if mcpProjectMutation(name) {
			writes++
		}
	}
	if len(seen) != 17 || writes != 8 {
		t.Fatal("unexpected tools", len(seen), writes)
	}
	call := func(tool string, a map[string]any) string {
		t.Helper()
		if tool != "host_get_context" {
			a["root"] = mcpTestGuest
		}
		b, _ := json.Marshal(a)
		out, e := mcpProjectCall(t.Context(), grants, tool, b)
		if e != nil || len(out) > mcpTextLimit || !seen[tool] {
			t.Fatal(tool, e)
		}
		delete(seen, tool)
		return out
	}
	if got := call("host_get_context", map[string]any{}); !strings.Contains(got, mcpTestGuest) || strings.Contains(got, "fixture") {
		t.Fatal("context leaked private metadata")
	}
	call("host_project_context", map[string]any{})
	call("host_mkdir", map[string]any{"path": "src"})
	name := "src/测试.txt"
	call("host_write_file", map[string]any{"path": name, "content": "example\nsecond\n"})
	for _, tool := range []string{"host_translate_path", "host_stat", "host_read_file"} {
		got := call(tool, map[string]any{"path": name})
		if tool == "host_read_file" && got != "example\nsecond\n" {
			t.Fatal("read mismatch")
		}
	}
	for _, tool := range []string{"host_list_directory", "host_glob", "host_grep"} {
		a := map[string]any{"path": "src"}
		if tool == "host_glob" {
			a["pattern"] = "*.txt"
		}
		if tool == "host_grep" {
			a["pattern"] = "second"
		}
		if !strings.Contains(call(tool, a), name) {
			t.Fatal("missing file in", tool)
		}
	}
	call("host_edit_file", map[string]any{"path": name, "old_text": "second", "new_text": "next"})
	call("host_apply_patch", map[string]any{"path": name, "edits": []mcpTextEdit{{"example", "示例"}, {"next", "done"}}})
	call("host_copy", map[string]any{"path": name, "destination": "copy.txt"})
	call("host_move", map[string]any{"path": "copy.txt", "destination": "moved.txt"})
	if got := call("host_read_files", map[string]any{"paths": []string{name, "moved.txt"}}); strings.Count(got, "done") != 2 || strings.Count(got, "示例") != 2 {
		t.Fatal("edited data mismatch")
	}
	call("host_delete", map[string]any{"path": "moved.txt"})
	for _, n := range []string{"copy.txt", "moved.txt"} {
		if _, err := os.Stat(filepath.Join(grants[0].HostPath, n)); !os.IsNotExist(err) {
			t.Fatal("unexpected file", n)
		}
	}
	ipynb := filepath.Join(grants[0].HostPath, "sample.ipynb")
	body := []byte(`{"nbformat":4,"cells":[{"source":["old"],"cell_type":"markdown"}]}`)
	if err := os.WriteFile(ipynb, body, 0600); err != nil {
		t.Fatal(err)
	}
	call("host_notebook_edit", map[string]any{"path": "sample.ipynb", "cell": 0, "content": "new markdown"})
	got, e := os.ReadFile(ipynb)
	if e != nil || !json.Valid(got) || !strings.Contains(string(got), "new markdown") || len(seen) != 0 {
		t.Fatal("notebook or coverage", e, seen)
	}
}

func TestMCPProjectRestrictions(t *testing.T) {
	g := mcpTestProject(t)
	base := g[0].HostPath
	write := func(name, value string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(base, name), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("data.txt", "first second second")
	write("existing.txt", "preserve")
	write(".env", "hidden")
	write("credentials.json", "hidden")
	write("plain.txt", "password=sensitive-fixture")
	write("big.txt", strings.Repeat("x", mcpTextLimit+1))
	outside := filepath.Join(t.TempDir(), "outside")
	if e := os.WriteFile(outside, []byte("private fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	_ = os.Symlink(outside, filepath.Join(base, "link.txt"))
	_ = os.Link(outside, filepath.Join(base, "hard.txt"))
	bad := func(m []DirMount, name string, v map[string]any) {
		t.Helper()
		v["root"] = mcpTestGuest
		b, _ := json.Marshal(v)
		out, e := mcpProjectCall(t.Context(), m, name, b)
		if e == nil || out != "" || strings.Contains(e.Error(), base) {
			t.Fatal("unexpected grant", name, v["path"])
		}
	}
	for _, rel := range []string{"", "..", "../outside", "/etc/passwd", "a/../../data.txt", "a//b", "a\\..\\data.txt", "C:/file", "//server/share", "data.txt:ads", "data.txt ", "DATA~1.TXT", ".env", "credentials.json", "plain.txt", "big.txt", "link.txt", "hard.txt", ".git/config", ".ssh/id_rsa"} {
		bad(g, "host_read_file", map[string]any{"path": rel})
	}
	for _, raw := range []string{
		`{"root":"/workspace/other","path":"data.txt"}`,
		`{"root":"/workspace/project","path":"data.txt","Path":"data.txt"}`,
		`{"root":"/workspace/project","path":"data.txt","path":"data.txt"}`,
		`{"root":"/workspace/project","path":"data.txt"}{}`,
	} {
		if _, e := mcpProjectCall(t.Context(), g, "host_read_file", json.RawMessage(raw)); e == nil {
			t.Fatal("bad object accepted")
		}
	}
	bad(append(g, g[0]), "host_read_file", map[string]any{"path": "data.txt"})
	bad(g, "host_delete", map[string]any{"path": "."})
	bad(g, "host_write_file", map[string]any{"path": "existing.txt", "content": "change"})
	bad(g, "host_copy", map[string]any{"path": "data.txt", "destination": "existing.txt"})
	bad(g, "host_move", map[string]any{"path": "data.txt", "destination": "../move"})
	bad(g, "host_apply_patch", map[string]any{"path": "data.txt", "edits": []mcpTextEdit{{"first", "modified"}, {"second", "ambiguous"}}})
	g[0].ReadOnly = true
	bad(g, "host_delete", map[string]any{"path": "data.txt"})
	bad(g, "host_write_file", map[string]any{"path": "new.txt", "content": "write"})
	bad(g, "host_mkdir", map[string]any{"path": "dir"})
	raw := json.RawMessage(`{"root":"/workspace/project","path":"data.txt"}`)
	if data, e := mcpProjectCall(t.Context(), g, "host_read_file", raw); e != nil || data != "first second second" {
		t.Fatal("read-only preservation", e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := mcpProjectCall(ctx, g, "host_read_file", raw); !errors.Is(e, context.Canceled) {
		t.Fatal("lost cancellation", e)
	}
	if b, e := os.ReadFile(filepath.Join(base, "existing.txt")); e != nil || string(b) != "preserve" {
		t.Fatal("destination changed")
	}
	if b, e := os.ReadFile(outside); e != nil || string(b) != "private fixture" {
		t.Fatal("outside project changed")
	}
}

func TestMCPProjectOverlappingRoots(t *testing.T) {
	g := mcpTestProject(t)
	sub := filepath.Join(g[0].HostPath, "docs")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	g = append(g, DirMount{GuestPath: "/workspace/readonly", HostPath: sub, ReadOnly: true})
	raw := json.RawMessage(`{"root":"/workspace/project","path":"docs/wrong","content":"change"}`)
	if _, e := mcpProjectCall(t.Context(), g, "host_write_file", raw); e == nil {
		t.Fatal("bypassed narrower read-only grant")
	}
	if _, e := os.Stat(filepath.Join(sub, "wrong")); !os.IsNotExist(e) {
		t.Fatal("read-only subtree changed")
	}
	if _, e := mcpApplyEdits([]byte("aaaa"), []mcpTextEdit{{"aaa", "new"}}); e == nil {
		t.Fatal("accepted overlapping matches")
	}
	if mcpMountValid(DirMount{GuestPath: mcpTestGuest, HostPath: filepath.Join(sub, ".ssh", "keys")}) {
		t.Fatal("accepted credential directory as project")
	}
}
