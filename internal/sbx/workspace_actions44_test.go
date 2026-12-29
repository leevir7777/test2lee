package sbx

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWorkspaceActions44(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node needed for UI tests")
	}
	assets := map[string]string{}
	for _, name := range []string{"app.js", "detail.js"} {
		b, e := workspaceAsset(name, "en-US")
		if e != nil {
			t.Fatal(e)
		}
		assets[name] = string(b)
	}
	body, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"browser_progress44.mjs", "browser_start42.mjs", "browser_retry44.mjs", "line_switch44.mjs", "progress_owner.mjs", "cli_repair.mjs"} {
		t.Run(file, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), node, filepath.Join("testdata", file))
			if file == "line_switch44.mjs" || file == "cli_repair.mjs" {
				cmd.Args = append(cmd.Args, "--served")
				cmd.Stdin = bytes.NewReader(body)
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %.1200s", err, out)
			} else {
				t.Logf("%s", out)
			}
		})
	}
}
