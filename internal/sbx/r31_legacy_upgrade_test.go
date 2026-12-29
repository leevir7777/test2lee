package sbx

import (
	"strings"
	"testing"
)

func TestR31LegacyUpdaterAutoCommitOnlyForOldSource(t *testing.T) {
	// Updating from 0.2.30: the old script cannot call /api/update/commit.
	// The healthy 0.2.31 candidate must self-finalize before ready.
	s, ctl, _ := a01Setup(t, "op-legacy-0230", 7)
	if _, err := ctl.db.Exec(`UPDATE app_update_jobs SET source_version='0.2.30' WHERE job_id=?`, "op-legacy-0230"); err != nil {
		t.Fatal(err)
	}
	committed, err := s.FinalizeLegacyUpdateCandidate("op-legacy-0230")
	if err != nil || !committed {
		t.Fatalf("legacy source must auto-commit, committed=%v err=%v", committed, err)
	}
	job, err := ctl.GetJob("op-legacy-0230")
	if err != nil || job == nil || job.Phase != jobPhaseCommitted {
		t.Fatalf("legacy job not committed: %+v err=%v", job, err)
	}
	dec, err := ctl.GetCommitDecision("op-legacy-0230")
	if err != nil || dec == nil || dec.Status != commitDecisionStatusCommitted {
		t.Fatalf("legacy durable decision missing: %+v err=%v", dec, err)
	}

	// Updating from 0.2.31+: the script owns the explicit authenticated
	// commit. Startup must NOT commit on the candidate's behalf.
	s2, ctl2, _ := a01Setup(t, "op-modern-0231", 8)
	if _, err := ctl2.db.Exec(`UPDATE app_update_jobs SET source_version='0.2.31' WHERE job_id=?`, "op-modern-0231"); err != nil {
		t.Fatal(err)
	}
	committed2, err := s2.FinalizeLegacyUpdateCandidate("op-modern-0231")
	if err != nil || committed2 {
		t.Fatalf("modern source must not auto-commit, committed=%v err=%v", committed2, err)
	}
	job2, err := ctl2.GetJob("op-modern-0231")
	if err != nil || job2 == nil || job2.Phase != jobPhaseCandidateReady {
		t.Fatalf("modern job advanced unexpectedly: %+v err=%v", job2, err)
	}
	if dec2, _ := ctl2.GetCommitDecision("op-modern-0231"); dec2 != nil {
		t.Fatalf("modern source must wait for explicit commit, got %+v", dec2)
	}
}

func TestR31NSISInstallerAssetsPreservedAcrossSwap(t *testing.T) {
	script := renderUpdatePowerShell(updateScriptParams{})
	for _, want := range []string{
		"preserved NSIS installer-owned root artifacts across application swap",
		"@('Uninstall.exe','Uninstall.dat','Uninstall.log','LeeSandbox.install-id')",
		"updated NSIS uninstall DisplayVersion=",
		"Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayVersion -Value $expectedVersion",
		// R32-04: copy only when the candidate staging tree is missing the
		// asset, so a candidate-shipped newer uninstaller is never overwritten.
		"$assetDst = Join-Path $stagingDir $assetName",
		"-not (Test-Path -LiteralPath $assetDst)",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("rendered update script missing NSIS preservation marker %q", want)
		}
	}
	// The old unconditional -Force copy of the asset into staging must be gone.
	if strings.Contains(script, "Copy-Item -LiteralPath $assetSrc -Destination (Join-Path $stagingDir $assetName) -Force") {
		t.Fatal("NSIS assets must no longer be copied unconditionally with -Force over candidate files")
	}
	preservePos := strings.Index(script, "preserved NSIS installer-owned root artifacts")
	swapPos := strings.Index(script, "Move-AppDirectoryAsideWithRetry $appDir $oldDir")
	if preservePos < 0 || swapPos < 0 || preservePos > swapPos {
		t.Fatalf("NSIS preservation must copy into staging before old app is moved aside (preserve=%d swap=%d)", preservePos, swapPos)
	}
	committedPos := strings.Index(script, "Set-Phase 'committed'")
	regPos := strings.Index(script, "updated NSIS uninstall DisplayVersion=")
	if committedPos < 0 || regPos < 0 || regPos < committedPos {
		t.Fatalf("NSIS registry DisplayVersion update must occur only after journal commit (committed=%d reg=%d)", committedPos, regPos)
	}
}
