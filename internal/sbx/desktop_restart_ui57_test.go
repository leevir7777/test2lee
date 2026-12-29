package sbx

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
)

// The inputs are the actual translated workbench assets. The harness uses
// only synthetic stream records, and never launches an app or contacts a server.
func TestDesktopRestart57UI(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			fixture := map[string]string{"lang": lang}
			for _, file := range []string{"app.js", "detail.js", "index.html"} {
				data, err := workspaceAsset(file, lang)
				if err != nil {
					t.Fatal(err)
				}
				fixture[file] = string(data)
			}
			data, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "node", filepath.Join("testdata", "desktop_restart57.mjs"))
			cmd.Stdin = bytes.NewReader(data)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %.1600s", err, out)
			} else {
				t.Logf("%s", out)
			}
		})
	}
}
