package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

func TestMaintenance21CLIRejectsImplicitStop(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	for _, args := range [][]string{
		{"--force-stop"}, {"--audit", "--force-stop"}, {"--revert", "--force-stop"},
		{"--repair-legacy", "--force-stop", "--dry-run"}, {"--repair-legacy", "sandbox-a", "--force-stop"},
	} {
		if _, handled, err := runClaudeDesktopMaintenance(args); !handled || err == nil || !strings.Contains(err.Error(), "--force-stop") {
			t.Fatalf("did not refuse unsafe option combination %v", args)
		}
	}
}

func TestMaintenance21CLIReportsStopScope(t *testing.T) {
	r := &claudeinject.RepairReceipt{
		StoppedPIDs: []int{11, 12},
		DesktopExitReport: claudeinject.DesktopExitReport{
			CloseRequestedPIDs: []int{11, 12}, ExitedWithoutForcePIDs: []int{11}, ForcedPIDs: []int{12},
		},
		Error: "test operation blocked",
	}
	var out strings.Builder
	writeRepairSummary(&out, r)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"close_requested_pids", "exited_without_force_pids", "forced_pids", "stopped_pids"} {
		if !strings.Contains(out.String(), field+":") || !strings.Contains(string(b), "\""+field+"\":") {
			t.Errorf("missing %s in text or JSON receipt", field)
		}
	}
	if !strings.Contains(out.String(), "forced_pids: [12]") || strings.Contains(out.String(), "no eligible") {
		t.Fatal("ambiguous force-stop outcome")
	}
}
