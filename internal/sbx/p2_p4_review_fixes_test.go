package sbx

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP24InvalidClaudeConfigDoesNotSilentlyFallback(t *testing.T) {
	cfg := &ClaudeConfig{
		SettingsJSON: `{"env":{"X":"1"}}`,
		EnvVars: []ClaudeEnvVar{
			{Key: "CLAUDE_CONFIG_DIR", Value: "/workspace/../outside"},
		},
	}
	if _, err := cfg.ConfigDir(); err == nil {
		t.Fatal("invalid CLAUDE_CONFIG_DIR was silently accepted")
	}
	if _, err := cfg.EnvExports(); err == nil {
		t.Fatal("EnvExports returned partial exports for invalid config")
	}
	if diags := cfg.Diagnostics(); len(diags) == 0 {
		t.Fatal("expected diagnostics for invalid CLAUDE_CONFIG_DIR")
	}

	sb := &Sandbox{ID: "sbx_invalid_dir"}
	sb.SetClaudeConfig(cfg)
	view := claudeViewOf(sb, false, "")
	if view.ConfigError == "" || !strings.Contains(view.ConfigError, "CLAUDE_CONFIG_DIR") {
		t.Fatalf("status view did not expose config error: %+v", view)
	}
	if view.Path != "" || view.ConfigDir != "" {
		t.Fatalf("invalid config fell back to a usable path: dir=%q path=%q", view.ConfigDir, view.Path)
	}
	if view.SettingsJSON == "" {
		t.Fatal("raw settings JSON must remain available for repair")
	}

	badEnv := &ClaudeConfig{SettingsJSON: `{}`, EnvVars: []ClaudeEnvVar{{Key: "BAD-KEY", Value: "x"}}}
	if _, err := badEnv.EnvExports(); err == nil {
		t.Fatal("invalid env key was accepted")
	}

	badJSON := &ClaudeConfig{SettingsJSON: `{not-json`}
	sbBad := &Sandbox{ID: "sbx_bad_json"}
	sbBad.SetClaudeConfig(badJSON)
	badView := claudeViewOf(sbBad, false, "")
	if badView.ConfigError == "" || !strings.Contains(badView.ConfigError, "settings.json") {
		t.Fatalf("invalid settings JSON was not diagnostic: %+v", badView)
	}
	if badView.SettingsJSON != `{not-json` {
		t.Fatalf("raw invalid JSON was not preserved: %q", badView.SettingsJSON)
	}
}

func TestP24ClaudeLaunchPrintsConfigurationError(t *testing.T) {
	cfg := &ClaudeConfig{
		SettingsJSON: `{}`,
		EnvVars:      []ClaudeEnvVar{{Key: "CLAUDE_CONFIG_DIR", Value: "/workspace/../outside"}},
	}
	sb := &Sandbox{ID: "sbx_launch_error", Name: "Launch"}
	sb.SetClaudeConfig(cfg)
	cmd := (&Runtime{}).claudeCommand(sb, ClaudeBinary, nil)
	if cmd == nil || len(cmd.Args) == 0 {
		t.Fatal("expected launch command")
	}
	line := strings.Join(cmd.Args, " ")
	if !strings.Contains(line, "Claude 配置警告") || !strings.Contains(line, "CLAUDE_CONFIG_DIR") {
		t.Fatalf("launch line did not surface config error: %s", line)
	}
	if strings.Contains(line, "export CLAUDE_CONFIG_DIR=") {
		t.Fatalf("invalid config produced an export: %s", line)
	}
}

func TestP22ClaudeGuestScriptValidatesPathsAndManagedHook(t *testing.T) {
	cfg := &ClaudeConfig{
		SettingsJSON: `{"permissions":{"defaultMode":"acceptEdits"}}`,
		EnvVars: []ClaudeEnvVar{
			{Key: "CLAUDE_CONFIG_DIR", Value: "/workspace/.claude-custom"},
			{Key: "TEST_VAR", Value: "safe value"},
		},
	}
	script, err := RenderClaudeSettingsScriptFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"lee_validate_guest_path",
		"lee_validate_existing_regular_file",
		"realpath -m",
		"LEE_SANDBOX_CLAUDE_MANAGED_HOOK_BEGIN",
		"LEE_SANDBOX_CLAUDE_MANAGED_HOOK_END",
		"LEE_SANDBOX_CLAUDE_HOOK_VERSION=2",
		"printf '# LEE_SANDBOX_CLAUDE_ENV_FILE=%s\\n' '/workspace/.claude-custom/lee-env.sh'",
		"bash -n",
		"mktemp",
		"mv -f --",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("generated guest script misses %q\n---\n%s", want, script)
		}
	}

	// Empty env must still contain the old-hook cleanup path.
	empty := &ClaudeConfig{SettingsJSON: `{}`}
	emptyScript, err := RenderClaudeSettingsScriptFor(empty)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(emptyScript, "lee_remove_managed_hook_block") ||
		!strings.Contains(emptyScript, "old_env_files") {
		t.Fatal("empty env render did not retain migration cleanup")
	}

	// Shell metacharacters in values stay quoted.
	evil := &ClaudeConfig{SettingsJSON: `{}`, EnvVars: []ClaudeEnvVar{{Key: "X", Value: "a'; rm -rf / #"}}}
	evilScript, err := RenderClaudeSettingsScriptFor(evil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(evilScript, "a'; rm -rf / #") &&
		!strings.Contains(evilScript, `'\''`) {
		t.Fatalf("value was not shell-escaped: %s", evilScript)
	}
}

func TestP21ResidueRegistryDeletesSandboxLinesAndBoundKeys(t *testing.T) {
	svc := newFeatureService(t)
	a := &Sandbox{ID: "sbx_res_a", Name: "A", Status: StatusStopped, Timezone: "Asia/Shanghai"}
	b := &Sandbox{ID: "sbx_res_b", Name: "B", Status: StatusStopped, Timezone: "Asia/Shanghai"}
	for _, sb := range []*Sandbox{a, b} {
		if err := svc.Store.CreateSandbox(sb); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range sandboxResidueSettingKeys(a.ID) {
		if err := svc.Store.SetSetting(key, "a"); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Store.SetSetting("session_cache:"+a.ID+":s1", "cache"); err != nil {
		t.Fatal(err)
	}
	// Same prefix family but a different id must survive.
	if err := svc.Store.SetSetting("session_cache:"+a.ID+"-other:s1", "boundary"); err != nil {
		t.Fatal(err)
	}
	for _, key := range sandboxResidueSettingKeys(b.ID) {
		if err := svc.Store.SetSetting(key, "b"); err != nil {
			t.Fatal(err)
		}
	}

	db := svc.Store.db
	if _, err := db.Exec(`INSERT INTO sandbox_lines(sandbox_id,egress_id,position,created_at) VALUES(?,?,?,?)`, a.ID, "eg-a", 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sandbox_lines(sandbox_id,egress_id,position,created_at) VALUES(?,?,?,?)`, a.ID+"-other", "eg-boundary", 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO claude_session_groups(id,sandbox_id,name,created_at,updated_at) VALUES(?,?,?,?,?)`, "g-a", a.ID, "g", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO claude_session_group_links(sandbox_id,session_id,group_id,updated_at) VALUES(?,?,?,?)`, a.ID, "s1", "g-a", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO egress_traffic_buckets(sandbox_id,egress_id,bucket_day,up_bytes,down_bytes,updated_at) VALUES(?,?,?,?,?,?)`, a.ID, "eg-a", "2026-12-26", 1, 2, ""); err != nil {
		t.Fatal(err)
	}

	browserDir := svc.Paths.BrowserDir(a.ID)
	if err := os.MkdirAll(browserDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(browserDir, "Cookies"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(svc.Paths.BrowsersDir(), "backups", a.ID, "pre-rotate-x")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}

	svc.cleanupSandboxResidue(a.ID, true, func(string) {})

	if problems := svc.verifySandboxResidue(a.ID); len(problems) != 0 {
		t.Fatalf("residue verification failed: %v", problems)
	}
	for _, key := range sandboxResidueSettingKeys(b.ID) {
		if v, err := svc.Store.Setting(key); err != nil || v != "b" {
			t.Fatalf("other sandbox key %s changed: v=%q err=%v", key, v, err)
		}
	}
	var boundaryLines int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sandbox_lines WHERE sandbox_id=?`, a.ID+"-other").Scan(&boundaryLines); err != nil {
		t.Fatal(err)
	}
	if boundaryLines != 1 {
		t.Fatalf("similarly named sandbox lines were deleted: %d", boundaryLines)
	}
	if _, err := os.Stat(browserDir); !os.IsNotExist(err) {
		t.Fatalf("browser dir not removed: %v", err)
	}
	if _, err := os.Stat(backupDir); !os.IsNotExist(err) {
		t.Fatalf("browser backup dir not removed: %v", err)
	}
}

func TestP26FingerprintRotationBackupAndRollback(t *testing.T) {
	svc := newFeatureService(t)
	sb := &Sandbox{ID: "sbx_fp_rollback", Name: "FP", Status: StatusStopped, FingerprintSeed: "old-seed", Timezone: "Asia/Shanghai"}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	dir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(filepath.Join(dir, "fingerprint-profile", "Default"), 0o755); err != nil {
		t.Fatal(err)
	}
	cookie := filepath.Join(dir, "fingerprint-profile", "Default", "Cookies")
	if err := os.WriteFile(cookie, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Successful path keeps a timestamped backup and removes the active data.
	okIO := fingerprintRotationIO{
		writeFingerprint: func(*Sandbox) (bool, error) { return false, nil },
	}
	res, err := svc.rotateBrowserFingerprintWithIO(sb, false, okIO)
	if err != nil {
		t.Fatal(err)
	}
	if res.OldSeed != "old-seed" || res.NewSeed == "" || res.NewSeed == "old-seed" {
		t.Fatalf("bad rotation result: %+v", res)
	}
	if res.BackupDir == "" || !filepath.IsAbs(res.BackupDir) {
		t.Fatalf("missing timestamp backup: %+v", res)
	}
	if _, err := os.Stat(cookie); !os.IsNotExist(err) {
		t.Fatal("active browser data was not moved away")
	}
	if _, err := os.Stat(filepath.Join(res.BackupDir, "fingerprint-profile", "Default", "Cookies")); err != nil {
		t.Fatalf("backup did not retain old data: %v", err)
	}
	got, err := svc.Store.GetSandbox(sb.ID)
	if err != nil || got.FingerprintSeed != res.NewSeed {
		t.Fatalf("seed not persisted: %+v err=%v", got, err)
	}

	// Failure after seed commit restores the old BrowserDir and seed.
	sb.FingerprintSeed = "old-seed"
	if err := os.MkdirAll(filepath.Dir(cookie), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cookie, []byte("secret-again"), 0o600); err != nil {
		t.Fatal(err)
	}
	failIO := fingerprintRotationIO{
		writeFingerprint: func(*Sandbox) (bool, error) { return true, errors.New("fingerprint write injected failure") },
	}
	failRes, err := svc.rotateBrowserFingerprintWithIO(sb, false, failIO)
	if err == nil {
		t.Fatal("expected fingerprint write failure")
	}
	var rotErr *FingerprintRotationError
	if !errors.As(err, &rotErr) {
		t.Fatalf("error is not FingerprintRotationError: %T", err)
	}
	if rotErr.DataReset || !failRes.RolledBack || rotErr.RestoreError != nil || rotErr.SeedRollbackError != nil {
		t.Fatalf("expected restored/rolled-back result, got result=%+v err=%+v", failRes, rotErr)
	}
	if !strings.Contains(err.Error(), "浏览器资料未重置") {
		t.Fatalf("error did not distinguish data not reset: %v", err)
	}
	if _, err := os.Stat(cookie); err != nil {
		t.Fatalf("old browser data was not restored: %v", err)
	}
	got, err = svc.Store.GetSandbox(sb.ID)
	if err != nil || got.FingerprintSeed != "old-seed" {
		t.Fatalf("seed rollback failed: %+v err=%v", got, err)
	}

	// If restoring the moved directory also fails, the error must say the
	// active profile was reset and point at the surviving timestamp backup.
	sb.FingerprintSeed = "old-seed"
	if err := os.WriteFile(cookie, []byte("secret-third"), 0o600); err != nil {
		t.Fatal(err)
	}
	restoreFailIO := fingerprintRotationIO{
		writeFingerprint: func(*Sandbox) (bool, error) { return true, errors.New("fingerprint write injected failure") },
		rename: func(oldPath, newPath string) error {
			if oldPath != dir && strings.HasPrefix(newPath, dir) {
				return errors.New("restore injected failure")
			}
			return os.Rename(oldPath, newPath)
		},
	}
	_, err = svc.rotateBrowserFingerprintWithIO(sb, false, restoreFailIO)
	if err == nil {
		t.Fatal("expected restore failure")
	}
	if !errors.As(err, &rotErr) {
		t.Fatalf("error is not FingerprintRotationError: %T", err)
	}
	if !rotErr.DataReset || rotErr.RestoreError == nil || rotErr.BackupDir == "" {
		t.Fatalf("expected reset/restore-failure diagnosis, got %+v", rotErr)
	}
	if !strings.Contains(err.Error(), "浏览器资料已重置") || !strings.Contains(err.Error(), rotErr.BackupDir) {
		t.Fatalf("error did not identify reset data and backup: %v", err)
	}
	if _, err := os.Stat(cookie); !os.IsNotExist(err) {
		t.Fatalf("active profile should remain absent after failed restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rotErr.BackupDir, "fingerprint-profile", "Default", "Cookies")); err != nil {
		t.Fatalf("timestamp backup should survive failed restore: %v", err)
	}
}

func TestR609BrowserActivitySummaryIsPerSandboxAndSanitized(t *testing.T) {
	svc := newFeatureService(t)
	makeHistory := func(id, query, localPath string) {
		sb := &Sandbox{ID: id, Name: id, Status: StatusStopped, Timezone: "Asia/Shanghai"}
		if err := svc.Store.CreateSandbox(sb); err != nil {
			t.Fatal(err)
		}
		dbFile := filepath.Join(browserProfileDir(svc.Paths, id), "Default", "History")
		if err := os.MkdirAll(filepath.Dir(dbFile), 0o755); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", dbFile)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		_, err = db.Exec(`CREATE TABLE urls(url TEXT,title TEXT,last_visit_time INTEGER,visit_count INTEGER,hidden INTEGER)`)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`INSERT INTO urls VALUES(?, ?, 13400000000000000,2,0)`, query, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`CREATE TABLE downloads(target_path TEXT,start_time INTEGER,received_bytes INTEGER)`)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`INSERT INTO downloads VALUES(?,13400000000000000,430)`, localPath)
		if err != nil {
			t.Fatal(err)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	makeHistory("sbx_hist_a", "https://example-a.invalid/private?secret=value", "/private/a-report.txt")
	makeHistory("sbx_hist_b", "https://example-b.invalid/other?token=xyz", "/private/b-report.txt")

	rows, err := svc.browserActivity(context.Background(), "sbx_hist_a", "history")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Name != "example-a.invalid" {
		t.Fatalf("unexpected history rows: %+v", rows)
	}
	blob := strings.ToLower(strings.Join([]string{rows[0].Name, rows[0].Info}, " "))
	if strings.Contains(blob, "secret") || strings.Contains(blob, "/private") || strings.Contains(blob, "query") {
		t.Fatalf("history summary leaked query/path: %+v", rows)
	}
	downloads, err := svc.browserActivity(context.Background(), "sbx_hist_a", "downloads")
	if err != nil {
		t.Fatal(err)
	}
	if len(downloads) != 1 || downloads[0].Name != "a-report.txt" {
		t.Fatalf("unexpected download rows: %+v", downloads)
	}
	if strings.Contains(downloads[0].Name, "/") || strings.Contains(downloads[0].Info, "/private") {
		t.Fatalf("download summary leaked local path: %+v", downloads[0])
	}

	bRows, err := svc.browserActivity(context.Background(), "sbx_hist_b", "history")
	if err != nil {
		t.Fatal(err)
	}
	if len(bRows) != 1 || bRows[0].Name != "example-b.invalid" {
		t.Fatalf("unexpected B history rows: %+v", bRows)
	}
	aBlob := strings.ToLower(strings.Join([]string{rows[0].Name, rows[0].Info}, " "))
	if strings.Contains(aBlob, "example-b") || strings.Contains(aBlob, "b-report") {
		t.Fatalf("sandbox A summary mixed sandbox B data: %+v", rows)
	}
}
