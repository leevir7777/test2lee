package sbx

import (
	"errors"
	"strings"
	"testing"
)

func TestEditor53DeviceNames(t *testing.T) {
	for _, name := range []string{
		"CONIN$", "conout$.backup", "COM¹.txt", "CoM²", "com³ .md", "lPt¹", "LPT².txt", "lpt³", "com1", "LPT9", "NUL.txt",
	} {
		for _, dir := range []string{"/workspace/" + name, "/workspace/projects/" + name + "/file"} {
			if !errors.Is(validateEditorPath(dir), ErrInvalid) {
				t.Errorf("accepted device path %q", dir)
			}
			if _, err := cleanProjectPath(dir); !errors.Is(err, ErrInvalid) {
				t.Errorf("accepted device project %q", dir)
			}
		}
	}
	for _, name := range []string{"COM", "LPT", "COM10", "lpt¹t", "COM¹²", "conout$-file", "中文 'folder' & 100%", ".config"} {
		if err := validateEditorPath("/workspace/" + name); err != nil {
			t.Errorf("ordinary name rejected %q: %v", name, err)
		}
	}
}

func TestEditor53PhysicalTarget(t *testing.T) {
	s := rc7TestService(t)
	s.Paths.Roaming = t.TempDir()
	sb := rc7RunningSandbox(t, s, "editor53")
	file := "/workspace/project 'one'/entry"
	for _, opening := range []bool{false, true} {
		for _, tc := range []struct {
			real string
			ok   bool
		}{
			{"/workspace/projects/item\n", true},
			{"/workspace\n", true},
			{"/tmp/other\n", false},
			{"/workspace \n", false},
			{"/workspace\n\n", false},
			{"/workspace/CONOUT$\n", false},
		} {
			calls := 0
			s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
				calls++
				mode := "-m"
				if opening {
					mode = "-e"
				}
				if !strings.Contains(script, "realpath "+mode+" -- "+shQuote(file)) ||
					!strings.Contains(script, `[ -f "$entry" ]`) ||
					!strings.Contains(script, `[ -d "$entry" ]`) ||
					strings.Contains(script, `[ ! -e "$entry" ]`) == opening {
					t.Errorf("missing editor file type or existence check, opening=%t", opening)
				}
				return tc.real, nil
			}
			p, err := s.hostPathFor(t.Context(), sb.ID, file, opening)
			if calls != 1 || tc.ok && (err != nil || p == "") || !tc.ok && (!errors.Is(err, ErrInvalid) || p != "") {
				t.Errorf("target %q (opening=%t), got path=%q err=%v calls=%d", tc.real, opening, p, err, calls)
			}
		}
	}
}
