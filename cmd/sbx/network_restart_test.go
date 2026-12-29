package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// Only the lookup and the explicit restart may be used. No real runtime or
// store is available, including for SelectLine or SetLineMode.
type networkCLI52 struct {
	*sbx.Service
	t          *testing.T
	lookupErr  error
	restartErr error
	lookups    int
	restarts   int
	state      string
}

func (f *networkCLI52) Sandbox(name string) (*sbx.Sandbox, error) {
	f.lookups++
	if name != "Lab One" {
		f.t.Fatal("wrong target for lookup")
	}
	return &sbx.Sandbox{ID: "sbx_test52"}, f.lookupErr
}

func (f *networkCLI52) RestartSandboxNetwork(ctx context.Context, id, expected string) (sbx.LinesReport, error) {
	f.restarts++
	if id != "sbx_test52" || expected != "eg_test52" {
		f.t.Fatal("missing resolved ID or expected egress")
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < time.Minute || time.Until(deadline) > 2*time.Minute {
		f.t.Fatal("missing bounded restart context")
	}
	return sbx.LinesReport{
		Mode: sbx.LineModeAuto, RouteState: f.state, Active: expected,
		Lines: []sbx.Line{{EgressID: expected, Active: true}},
	}, f.restartErr
}

func TestNetworkCLI52NoImplicitTarget(t *testing.T) {
	root := filepath.Join(t.TempDir(), "no-state")
	t.Setenv("LEE_SANDBOX_LOCAL", filepath.Join(root, "local"))
	t.Setenv("LEE_SANDBOX_ROAMING", filepath.Join(root, "roaming"))
	t.Setenv("LEE_SANDBOX_HOST_SSH", filepath.Join(root, "ssh"))
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")
	t.Setenv("LEE_SANDBOX_CANDIDATE", "")
	for _, tail := range [][]string{
		nil, {"box"}, {"", "eg"}, {"box", ""}, {"   ", "eg"}, {"box", "\t"},
		{"box", "--help"}, {"--id", "eg"}, {"box", "eg", "extra"}, {"box", "eg\n"},
	} {
		args := append([]string{"restart-network"}, tail...)
		if err := runLines(nil, args); err == nil || err.Error() != restartNetworkUsage {
			t.Fatal("missing or malformed restart parameters accepted")
		}
		if err := run(append([]string{"lines"}, args...)); err == nil || err.Error() != restartNetworkUsage {
			t.Fatal("invalid restart reached the service")
		}
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected command touched local state")
	}
}

func TestNetworkCLI52Restart(t *testing.T) {
	args := []string{"restart-network", "Lab One", "eg_test52"}
	for _, tc := range []struct {
		state, label string
		lookupErr    error
		restartErr   error
	}{
		{"verified", "已核验", nil, nil},
		{"unverified", "尚未核验", nil, nil},
		{"stopped", "仅显示保存的配置", nil, nil},
		{"", "", sbx.ErrNotFound, nil},
		{"", "", nil, sbx.ErrLineRevisionConflict},
	} {
		f := &networkCLI52{t: t, state: tc.state, lookupErr: tc.lookupErr, restartErr: tc.restartErr}
		out, err := os.CreateTemp(t.TempDir(), "stdout")
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		original := os.Stdout
		func() {
			os.Stdout = out
			defer func() { os.Stdout = original }()
			err = runLines(f, args)
		}()
		if f.lookups != 1 || (tc.lookupErr == nil && f.restarts != 1) || (tc.lookupErr != nil && f.restarts != 0) {
			t.Fatal("unexpected lookup or restart count")
		}
		if _, seekErr := out.Seek(0, io.SeekStart); seekErr != nil {
			t.Fatal(seekErr)
		}
		b, readErr := io.ReadAll(out)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if tc.label == "" {
			if err == nil || (err != tc.lookupErr && err != tc.restartErr) || len(b) != 0 {
				t.Fatal("lookup/restart failure did not propagate cleanly")
			}
			continue
		}
		if err != nil || strings.Contains(string(b), "生效") {
			t.Fatal("restart failed or claimed an unverified route")
		}
		for _, want := range []string{tc.label, "auto", "eg_test52", "已选"} {
			if !strings.Contains(string(b), want) {
				t.Fatalf("missing %q from report", want)
			}
		}
	}
	for _, shell := range []string{"powershell", "bash", "zsh"} {
		script := renderedCompletion(t, shell)
		if strings.Contains(script, "@LINE_WORDS@") || !strings.Contains(script, "add remove select mode restart-network") {
			t.Fatalf("missing restart command in %s", shell)
		}
	}
}
