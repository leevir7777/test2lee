package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func TestCompletion27ExactTargetsAndProjects(t *testing.T) {
	root := t.TempDir()
	store, err := sbx.OpenStore(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc := &sbx.Service{Paths: sbx.Paths{Local: root, Roaming: root}, Store: store}
	for _, pair := range [][2]string{{"box-01", "My Box"}, {"box-02", "Twin"}, {"box-03", "twin"}, {"box-04", "box-01"}} {
		b := sbx.NewSandbox(pair[1])
		b.ID = pair[0]
		if err := store.CreateSandbox(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetSetting("projects", `[{"sandbox_id":"box-01","guest_path":"/workspace/中文 demo"},{"sandbox_id":"box-01","guest_path":"/workspace/../outside"},{"sandbox_id":"box-04","guest_path":"/workspace/peer"}]`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		query []string
		want  string
	}{
		{"case-insensitive-name", []string{"targets", "my"}, "My Box"},
		{"ambiguous-name", []string{"targets", "Twin"}, ""},
		{"id-shadows-name", []string{"targets", "box-01"}, "box-01"},
		{"valid-unicode-directory", []string{"dirs", "/workspace/中", "My Box"}, "/workspace/中文 demo"},
		{"reject-stale-path", []string{"dirs", "/workspace/..", "box-01"}, ""},
		{"id-only-disallows-name", []string{"dirs", "/workspace/中", "My Box", "--id"}, ""},
		{"id-only-right-box", []string{"dirs", "/workspace/中", "box-01", "--id"}, "/workspace/中文 demo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := os.CreateTemp(root, "stdout")
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			original := os.Stdout
			defer func() { os.Stdout = original }()
			os.Stdout = out
			err = listEnvironments(svc, append([]string{"__complete"}, tc.query...))
			os.Stdout = original
			if err != nil {
				t.Fatal(err)
			}
			if _, err := out.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(out)
			if err != nil || strings.TrimSpace(string(data)) != tc.want {
				t.Fatalf("result %q, want %q (%v)", data, tc.want, err)
			}
		})
	}
}

func TestCompletion27IDOnlySelector(t *testing.T) {
	for shell, marker := range map[string]string{
		"powershell": "$query = @('dirs', $prefix)\n    if ($target) { $query += $target }\n    if ($target -and $idOnly) { $query += '--id' }",
		"bash":       "$selector == --id ]]; then query+=(--id)",
		"zsh":        "$selector == --id ]]; then query+=(--id)",
	} {
		if script := renderedCompletion(t, shell); !strings.Contains(strings.ReplaceAll(script, "\r\n", "\n"), marker) {
			t.Fatalf("%s dropped the ID-only selector before a directory lookup", shell)
		}
	}
}
