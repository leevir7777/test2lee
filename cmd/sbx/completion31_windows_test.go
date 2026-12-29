//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func completion31Fixture(t *testing.T) (string, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	t.Setenv("LEE_SANDBOX_LOCAL", filepath.Join(root, "no-local"))
	t.Setenv("LEE_SANDBOX_ROAMING", filepath.Join(root, "no-roaming"))
	t.Setenv("LEE_SANDBOX_CANDIDATE", "")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")
	t.Setenv("LEE_SANDBOX_STATE_DB", filepath.Join(root, "test.db"))
	repo := filepath.Join(root, "Repo Local")
	for _, name := range []string{"Repo Local/Client O'Brien", "Repo Local/A[1]", "Repo Local/中文 demo", "Not shared", "O'Brien $folder", "unsafe\u2019quotes"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "Repo file"), []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	return root, repo
}

func complete31(t *testing.T, args ...string) []string {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "results")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	old := os.Stdout
	defer func() { os.Stdout = old }()
	os.Stdout = out
	err = run(append([]string{"__complete"}, args...))
	os.Stdout = old
	if err != nil {
		t.Fatal(err)
	}
	if _, err = out.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func TestCompletion31LocalOnly(t *testing.T) {
	root, repo := completion31Fixture(t)
	for _, tc := range []struct {
		prefix string
		want   []string
	}{
		{"", []string{filepath.Join(root, "Not shared"), filepath.Join(root, "O'Brien $folder"), repo}},
		{".\\rep", []string{repo}},
		{"repo local/A[", []string{filepath.Join(root, "repo local", "A[1]")}},
		{repo + "\\中", []string{filepath.Join(repo, "中文 demo")}},
		{"Repo Local\\Cli", []string{filepath.Join(repo, "Client O'Brien")}},
		{"Repo file", nil}, {"unsafe", nil}, {"missing\\none", nil},
	} {
		got := complete31(t, "local-dirs", tc.prefix)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("prefix=%q got=%q want=%q", tc.prefix, got, tc.want)
		}
	}
	if len(complete31(t, "dirs", "/workspace/", "missing")) != 0 {
		t.Fatal("guest data without a state file")
	}
	for _, name := range []string{"no-local", "no-roaming", "test.db", "missing"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("completion created %q", name)
		}
	}
}

func TestCompletion31UnsafePrefix(t *testing.T) {
	completion31Fixture(t)
	// Lexical checks only. Never ask the OS to access remote or guest paths.
	for _, prefix := range []string{"\\\\wsl.localhost\\fake\\workspace\\", "\\\\wsl$\\fake\\", "//host/share/", "\\\\?\\C:\\", "\\\\.\\", "\\absolute", "/workspace/x", "C:relative", "FileSystem::C:\\", "C:\\a:b", "Repo*", "Repo?", "Repo\n", "Repo\u2019", "Repo Local.\\", ".\\NUL\\", "C:\\CON.txt\\"} {
		if _, _, ok := localCompletionPrefix(prefix); ok {
			t.Errorf("unsafe prefix accepted: %q", prefix)
		}
	}
	if err := completeLocalPaths([]string{"one", "two"}); err == nil {
		t.Fatal("extra arguments accepted")
	}
}

func TestCompletion31LinkBoundary(t *testing.T) {
	root, repo := completion31Fixture(t)
	link := filepath.Join(root, "Alias")
	if err := os.Symlink(repo, link); err != nil {
		t.Skip("temporary directory link creation not permitted")
	}
	for _, prefix := range []string{"Ali", "Alias\\", "Alias\\Client O'Brien\\"} {
		if got := complete31(t, "local-dirs", prefix); len(got) != 0 {
			t.Fatalf("link followed from %q", prefix)
		}
	}
}

func TestCompletion31GuestAndMapped(t *testing.T) {
	root, repo := completion31Fixture(t)
	db := os.Getenv("LEE_SANDBOX_STATE_DB")
	st, err := sbx.OpenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"fixture-a", "My Box"}, {"fixture-b", "Other"}, {"fixture-c", "Twin"}, {"fixture-d", "twin"}} {
		box := sbx.NewSandbox(pair[1])
		box.ID = pair[0]
		box.Status = sbx.StatusStopped
		if err := st.CreateSandbox(box); err != nil {
			t.Fatal(err)
		}
	}
	set := func(k string, v any) {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = st.SetSetting(k, string(data)); err != nil {
			t.Fatal(err)
		}
	}
	set("projects", []sbx.Project{
		{SandboxID: "fixture-a", GuestPath: "/workspace/projects/Web App"},
		{SandboxID: "fixture-a", GuestPath: "/workspace/projects/Web App"},
		{SandboxID: "fixture-a", GuestPath: "/workspace/../bad"},
		{SandboxID: "fixture-b", GuestPath: "/workspace/projects/Web Private"},
	})
	set("directory_grants:fixture-a", []map[string]string{
		{"id": "local", "sandbox_id": "fixture-a", "real_root": repo},
		{"id": "peer", "sandbox_id": "fixture-b", "real_root": repo},
	})
	set("mounts:fixture-a", []sbx.DirMount{
		{HostPath: repo, RealSource: repo, GuestPath: "/workspace/shared", GrantID: "local"},
		{HostPath: repo, RealSource: repo, GuestPath: "/workspace/wrong-id", GrantID: "peer"},
		{HostPath: repo, RealSource: repo, GuestPath: "/workspace/missing", GrantID: "revoked"},
		{HostPath: repo, RealSource: repo, GuestPath: "/workspace/../outside", GrantID: "local"},
		{HostPath: repo, RealSource: root, GuestPath: "/workspace/replaced", GrantID: "local"},
		{HostPath: filepath.Join(root, "Not shared"), RealSource: filepath.Join(root, "Not shared"), GuestPath: "/workspace/outside", GrantID: "local"},
	})
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		query []string
		want  []string
	}{
		{[]string{"dirs", "/", "fixture-a"}, []string{"/workspace", "/workspace/projects", "/workspace/projects/Web App", "/workspace/shared"}},
		{[]string{"dirs", "Web", "my box"}, []string{"/workspace/projects/Web App"}},
		{[]string{"dirs", "web", "My Box"}, nil},
		{[]string{"dirs", "projects/W", "Other"}, []string{"/workspace/projects/Web Private"}},
		{[]string{"dirs", ".\\Re", "fixture-a", "--id"}, []string{"/workspace/shared"}},
		{[]string{"dirs", "Repo Local\\C", "My Box"}, []string{"/workspace/shared/Client O'Brien"}},
		{[]string{"dirs", "Repo Local/A[", "My Box"}, []string{"/workspace/shared/A[1]"}},
		{[]string{"dirs", repo + "\\中", "My Box"}, []string{"/workspace/shared/中文 demo"}},
		{[]string{"dirs", ".\\Not", "My Box"}, nil},
		{[]string{"dirs", ".\\Re", "fixture-b"}, nil},
		{[]string{"dirs", ".\\Re", "My Box", "--id"}, nil},
		{[]string{"dirs", ".\\Re", "twin"}, nil},
		{[]string{"dirs", ".\\Re"}, nil},
		{[]string{"dirs", "Web"}, nil},
		{[]string{"dirs", "/workspace/..", "fixture-a"}, nil},
	} {
		got := complete31(t, tc.query...)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("query=%q got=%q want=%q", tc.query, got, tc.want)
		}
	}
	after, err := os.ReadFile(db)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("changed state on Tab")
	}
	for _, name := range []string{"no-local", "no-roaming", "test.db-wal", "test.db-shm"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected %q", name)
		}
	}
}
