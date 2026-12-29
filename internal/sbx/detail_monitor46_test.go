package sbx

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDetailMonitor46Actions(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is needed for the browser panel checks")
	}
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			// Exercise the embedded localized scripts, including server replacements.
			assets := map[string]string{"lang": lang}
			for _, name := range []string{"app", "detail"} {
				raw, err := workspaceAsset(name+".js", lang)
				if err != nil {
					t.Fatal(err)
				}
				assets[name] = string(raw)
			}
			data, err := json.Marshal(assets)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), node, filepath.Join("testdata", "detail_monitor46.mjs"), "--served")
			cmd.Stdin = bytes.NewReader(data)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %.1200s", err, out)
			} else {
				t.Logf("%s", out)
			}
		})
	}
}
