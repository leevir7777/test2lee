package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestBrowserCheckFailure46UI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required for the panel test")
	}
	var failures []BrowserCheck
	appendFailure := func(phase string, cause error) {
		report, _ := failedBrowserCheck(time.Now().Add(-1500*time.Millisecond), phase, cause)
		failures = append(failures, report)
	}
	for phase := range browserCheckSteps {
		appendFailure(phase, errors.New("fixture-sensitive"))
	}
	appendFailure("snapshot", errCheckDocumentChanged)
	appendFailure("navigation", errCheckBrowserExited)
	appendFailure("retry", context.DeadlineExceeded)
	appendFailure("check", context.Canceled)
	appendFailure("profile", os.ErrPermission)
	for _, language := range []string{"zh-CN", "en-US"} {
		t.Run(language, func(t *testing.T) {
			fixture := map[string]any{"language": language, "failures": failures}
			for _, name := range []string{"app", "detail"} {
				raw, err := workspaceAsset(name+".js", language)
				if err != nil {
					t.Fatal(err)
				}
				fixture[name] = string(raw)
			}
			b, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), node, filepath.Join("testdata", "browser_failure46.mjs"))
			cmd.Stdin = bytes.NewReader(b)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %.1200s", err, out)
			} else {
				t.Logf("%s", out)
			}
		})
	}
}
