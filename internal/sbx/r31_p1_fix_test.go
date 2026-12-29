package sbx

import (
	"strings"
	"testing"
)

func TestR31ReadyTerminalJobNeverAuthorizesCleanup(t *testing.T) {
	s, ctl, _ := a01Setup(t, "op-terminal", 1)
	job, err := ctl.GetJob("op-terminal")
	if err != nil || job == nil {
		t.Fatalf("get job: %v", err)
	}
	if _, err := ctl.CASPhase(job.ID, job.Revision, job.OwnerIdentity, job.LeaseEpoch, jobPhaseFailed, "injected terminal failure"); err != nil {
		t.Fatalf("mark job failed: %v", err)
	}
	_, phase, committed, required := s.evaluateReadyCommit("op-terminal", true)
	if committed || required {
		t.Fatalf("terminal job must report committed=false required=false, got committed=%v required=%v", committed, required)
	}
	if phase != jobPhaseFailed {
		t.Fatalf("phase=%q, want %q", phase, jobPhaseFailed)
	}
	script := renderUpdatePowerShell(updateScriptParams{})
	for _, want := range []string{
		"strict update has no durable commit receipt",
		"$commitReceiptConfirmed = $false",
		"if ($kind -eq 'update' -and -not $commitReceiptConfirmed)",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("rendered update script is missing fail-closed guard %q", want)
		}
	}
	// A required=false/committed=false response must throw before Set-Phase
	// committed and before any oldDir cleanup in the strict path.
	guardPos := strings.Index(script, "strict update has no durable commit receipt")
	phasePos := strings.Index(script, "Set-Phase 'committed'")
	if guardPos < 0 || phasePos < 0 || guardPos > phasePos {
		t.Fatalf("commit receipt guard must precede Set-Phase committed (guard=%d committed=%d)", guardPos, phasePos)
	}
	// Once the controlled commit has returned a valid receipt, a later local
	// error (for example Set-Phase failing on a locked journal) must not enter
	// the old-app/DB rollback path or stop the committed candidate.
	if !strings.Contains(script, "if ($durableCommitReceipt)") || !strings.Contains(script, "refusing to roll back committed generation") {
		t.Fatal("rendered script lacks post-receipt rollback suppression")
	}
	if strings.Index(script, "if ($durableCommitReceipt)") > strings.Index(script, "if (-not $committed)") {
		t.Fatal("durable receipt guard must be evaluated before old version rollback branch")
	}
}
