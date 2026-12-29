//go:build windows

package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// Exercise the built entry point, including single-instance handoff. Only
// use a fresh temporary installation, no supplied executable or database.
func TestDesktopGateHeadless(t *testing.T) {
	if os.Getenv("LEE_NATIVE_GATE_TEST") != "1" {
		t.Skip("opt-in native test")
	}
	root := t.TempDir()
	paths := sbx.Paths{Local: filepath.Join(root, "local"), Roaming: filepath.Join(root, "roaming")}
	end := filepath.Join(root, "exit")
	self := filepath.Join(root, "LeeSandbox.exe")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-ldflags=-H=windowsgui", "-o", self, ".")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOTELEMETRY=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	launch := func() *exec.Cmd {
		cmd := exec.CommandContext(ctx, self)
		cmd.Dir = root
		cmd.Env = append(os.Environ(),
			"LEE_SANDBOX_LOCAL="+paths.Local, "LEE_SANDBOX_ROAMING="+paths.Roaming,
			"LEE_SANDBOX_HOST_SSH="+filepath.Join(root, "ssh"), "LEE_SANDBOX_STATE_DB=", "LEE_SANDBOX_DB_PATH=",
			"LEE_SANDBOX_CANDIDATE=", "LEE_SANDBOX_TEST_HEADLESS=1", "LEE_SANDBOX_TEST_SHUTDOWN_FILE="+end)
		return cmd
	}
	proc := launch()
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.WriteFile(end, nil, 0600); err != nil {
			t.Error(err)
			cancel()
		}
		if err := proc.Wait(); err != nil {
			t.Error(err)
		}
	}()
	var base, focus string
	for i := 0; i < 100; i++ {
		record := lockURL(paths)
		if strings.Contains(record, "#focus=") {
			base, focus = focusTarget(record)
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if base == "" || len(focus) != 64 {
		t.Fatal("missing private focus record")
	}
	if err := launch().Run(); err != nil {
		t.Fatal("second launch failed")
	}
	client := http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	for _, path := range []string{"focus", "sandboxes/test/start", "sandboxes/test/browser", "sandboxes/test/restart", "sandboxes/test/browser/restart"} {
		req, err := http.NewRequest("POST", base+"/api/"+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Lee-Token", focus)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		want := http.StatusForbidden
		if path == "focus" {
			want = http.StatusOK
		}
		if res.StatusCode != want {
			t.Errorf("status for %s: %d", path, res.StatusCode)
		}
	}
	data, err := os.ReadFile(logPath(paths))
	if err != nil || strings.Contains(string(data), "token=") || strings.Contains(string(data), focus) {
		t.Fatal("unexpected log or credential disclosure")
	}
}
