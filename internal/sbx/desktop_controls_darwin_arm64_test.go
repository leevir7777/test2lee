package sbx

import (
	"slices"
	"testing"
)

func TestMacDesktopIsolationControls(t *testing.T) {
	for _, tt := range []struct {
		name  string
		steps []macIsolationResult
		want  macIsolationResult
	}{
		{"inner-denied", []macIsolationResult{macIsolationDenied}, macIsolationFailed},
		{"outer-denied", []macIsolationResult{macIsolationOK, macIsolationDenied}, macIsolationFailed},
		{"timeout", []macIsolationResult{macIsolationOK, macIsolationTimeout}, macIsolationTimeout},
		{"nested-error", []macIsolationResult{macIsolationOK, macIsolationOK, macIsolationFailed}, macIsolationFailed},
		{"nested-denied", []macIsolationResult{macIsolationOK, macIsolationOK, macIsolationDenied}, macIsolationDenied},
		{"success", []macIsolationResult{macIsolationOK, macIsolationOK, macIsolationOK}, macIsolationOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checks := [][]string{
				{"-p", macDesktopChildProbe, "/usr/bin/true"},
				{"-p", "outer", "/usr/bin/true"},
				{"-p", "outer", macSandboxTool, "-p", macDesktopChildProbe, "/usr/bin/true"},
			}
			n := 0
			got := macArmIsolationControls([]string{"-p", "outer"}, func(args ...string) macIsolationResult {
				if n >= len(tt.steps) || !slices.Equal(checks[n], args) {
					t.Fatalf("unexpected probe at step %d", n)
				}
				n++
				return tt.steps[n-1]
			})
			if got != tt.want || n != len(tt.steps) {
				t.Fatalf("got %q after %d probes", got, n)
			}
		})
	}
}

func TestMacDesktopIsolationDiagnostic(t *testing.T) {
	for msg, want := range map[string]bool{
		"sandbox-exec: sandbox_apply: Operation not permitted\n": true,
		"sandbox-exec: sandbox_init: Permission denied":          true,
		"sandbox-exec: execvp: Permission denied":                false,
		"sandbox-exec: sandbox_apply: Invalid argument":          false,
		"Operation not permitted":                                false,
		"":                                                       false,
	} {
		if macSandboxPermissionDenied([]byte(msg)) != want {
			t.Fatalf("wrong rejection classification for %q", msg)
		}
	}
}
