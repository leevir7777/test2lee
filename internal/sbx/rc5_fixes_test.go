package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResidueCleanupOnlyTouchesDeletedSandbox(t *testing.T) {
	svc := newFeatureService(t)
	a := &Sandbox{ID: "sbx_aaa", Name: "A", Status: StatusStopped, FingerprintSeed: "111", Timezone: "Asia/Shanghai"}
	b := &Sandbox{ID: "sbx_bbb", Name: "B", Status: StatusStopped, FingerprintSeed: "222", Timezone: "Asia/Shanghai"}
	for _, sb := range []*Sandbox{a, b} {
		if err := svc.Store.CreateSandbox(sb); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{
			guestProxyCredentialSettingPrefix + sb.ID,
			"session-index:" + sb.ID,
			"session-view:" + sb.ID,
			lineModeKey(sb.ID),
			directoryGrantsSettingKey(sb.ID),
			mountObservedSettingKey(sb.ID),
			portObservedSettingKey(sb.ID),
			portEffectiveSettingKey(sb.ID),
			kernelEffectiveSettingKey(sb.ID),
			kernelLastGoodSettingKey(sb.ID),
			engineKey(sb.ID),
			sessionMetaKey(sb.ID),
			mountsKey + sb.ID,
			portMapKey + sb.ID,
			sshSyncKey + sb.ID,
			sandboxMetaKey(sb.ID),
		} {
			if err := svc.Store.SetSetting(key, "v-"+sb.ID); err != nil {
				t.Fatal(err)
			}
		}
		if err := svc.Store.SetSetting("session_cache:"+sb.ID+":s1", "cache"); err != nil {
			t.Fatal(err)
		}
		dir := svc.Paths.BrowserDir(sb.ID)
		if err := os.MkdirAll(filepath.Join(dir, "Default"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "Default", "Preferences"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	svc.cleanupSandboxResidue(a.ID, true, nil)

	for _, key := range []string{
		guestProxyCredentialSettingPrefix + a.ID,
		"session-index:" + a.ID,
		"session-view:" + a.ID,
		lineModeKey(a.ID),
		directoryGrantsSettingKey(a.ID),
		mountObservedSettingKey(a.ID),
		portObservedSettingKey(a.ID),
		portEffectiveSettingKey(a.ID),
		kernelEffectiveSettingKey(a.ID),
		kernelLastGoodSettingKey(a.ID),
		engineKey(a.ID),
		sessionMetaKey(a.ID),
		mountsKey + a.ID,
		portMapKey + a.ID,
		sshSyncKey + a.ID,
		sandboxMetaKey(a.ID),
		"session_cache:" + a.ID + ":s1",
	} {
		if v, _ := svc.Store.Setting(key); v != "" {
			t.Errorf("deleted sandbox residue remains: %s=%q", key, v)
		}
	}
	if _, err := os.Stat(svc.Paths.BrowserDir(a.ID)); !os.IsNotExist(err) {
		t.Errorf("deleted sandbox browser dir still exists: %v", err)
	}
	// The other sandbox's keys and browser data must be untouched.
	for _, key := range []string{
		guestProxyCredentialSettingPrefix + b.ID,
		"session-index:" + b.ID,
		"session-view:" + b.ID,
		lineModeKey(b.ID),
		directoryGrantsSettingKey(b.ID),
		mountObservedSettingKey(b.ID),
		portObservedSettingKey(b.ID),
		portEffectiveSettingKey(b.ID),
		kernelEffectiveSettingKey(b.ID),
		kernelLastGoodSettingKey(b.ID),
		engineKey(b.ID),
		sessionMetaKey(b.ID),
		mountsKey + b.ID,
		portMapKey + b.ID,
		sshSyncKey + b.ID,
		sandboxMetaKey(b.ID),
		"session_cache:" + b.ID + ":s1",
	} {
		if v, _ := svc.Store.Setting(key); v != "v-"+b.ID && v != "cache" {
			t.Errorf("other sandbox key was removed or changed: %s=%q", key, v)
		}
	}
	if _, err := os.Stat(filepath.Join(svc.Paths.BrowserDir(b.ID), "Default", "Preferences")); err != nil {
		t.Errorf("other sandbox browser data was touched: %v", err)
	}
}

func TestFingerprintSeedUniqueAndBackfilled(t *testing.T) {
	svc := newFeatureService(t)
	a := &Sandbox{ID: "sbx_seed_a", Name: "A", Status: StatusStopped, FingerprintSeed: "111"}
	b := &Sandbox{ID: "sbx_seed_b", Name: "B", Status: StatusStopped, FingerprintSeed: "222"}
	for _, sb := range []*Sandbox{a, b} {
		if err := svc.Store.CreateSandbox(sb); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{"111": true, "222": true}
	for i := 0; i < 40; i++ {
		seed := svc.uniqueFingerprintSeed("")
		if seed == "" || seed == "0" || seen[seed] {
			t.Fatalf("duplicate/empty seed generated: %q", seed)
		}
		seen[seed] = true
	}
	// Empty legacy seed is repaired and persisted.
	old := &Sandbox{ID: "sbx_seed_old", Name: "Old", Status: StatusStopped, FingerprintSeed: ""}
	if err := svc.Store.CreateSandbox(old); err != nil {
		t.Fatal(err)
	}
	svc.ensureFingerprintSeed(old)
	if old.FingerprintSeed == "" {
		t.Fatal("seed was not backfilled")
	}
	got, err := svc.Store.GetSandbox(old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.FingerprintSeed != old.FingerprintSeed {
		t.Errorf("backfilled seed not persisted: got %q want %q", got.FingerprintSeed, old.FingerprintSeed)
	}
}

func TestFingerprintDeviceDerivedAndStable(t *testing.T) {
	d1 := fingerprintDeviceForSeed("123456")
	d2 := fingerprintDeviceForSeed("123456")
	if d1 != d2 {
		t.Error("same seed must derive the same device")
	}
	diff := false
	for _, seed := range []string{"1", "2", "3", "4", "5", "99999", "2147483647"} {
		d := fingerprintDeviceForSeed(seed)
		if d.HardwareConcurrency <= 0 || d.DeviceMemoryGB < 4 || d.ScreenWidth < 1920 || d.DeviceScaleFactor < 1 {
			t.Errorf("seed %s produced invalid device: %+v", seed, d)
		}
		if d != d1 {
			diff = true
		}
		if d.OuterWidth > d.ScreenWidth || d.ViewportWidth >= d.OuterWidth || d.AvailHeight < d.OuterHeight {
			t.Errorf("seed %s produced inconsistent window/screen: %+v", seed, d)
		}
	}
	if !diff {
		t.Error("different seeds must be able to produce different devices")
	}
}

func TestEnsureBrowserDownloadPreferences(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "fingerprint-profile")
	downloads := filepath.Join(dir, "Downloads")
	def := filepath.Join(profile, "Default")
	if err := os.MkdirAll(def, 0o755); err != nil {
		t.Fatal(err)
	}
	// Preserve existing preferences written by Chromium/other Lee features.
	initial := `{"profile":{"name":"Lee"},"download":{"extensions_to_open":"pdf"}}`
	if err := os.WriteFile(filepath.Join(def, "Preferences"), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := ensureBrowserDownloadPreferences(profile, downloads); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(def, "Preferences"))
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	dl := root["download"].(map[string]any)
	if dl["default_directory"] != downloads {
		t.Errorf("default_directory = %v, want %s", dl["default_directory"], downloads)
	}
	if dl["prompt_for_download"] != false {
		t.Errorf("prompt_for_download = %v, want false (R7: 下载必须强制落在沙箱目录，不允许另存为到宿主)", dl["prompt_for_download"])
	}
	if dl["extensions_to_open"] != "pdf" {
		t.Errorf("existing preference lost: %v", dl["extensions_to_open"])
	}
	if prof := root["profile"].(map[string]any); prof["name"] != "Lee" {
		t.Errorf("existing profile preference lost: %v", prof)
	}
	if strings.Contains(string(data), ".lee-tmp") {
		t.Errorf("temp filename leaked into Preferences")
	}
}

func TestBrowserTabFingerprintContractAndRotateRefresh(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("web", "detail.js"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, want := range []string{
		"const profile = b.profile || b;",
		"const data = await getJSON(`/api/sandboxes/${encodeURIComponent(detail.sb.id)}/settings`);",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("detail.js lost browser fingerprint contract guard: %q", want)
		}
	}
}

func TestRotateBrowserFingerprintResetsProfileAndSeed(t *testing.T) {
	svc := newFeatureService(t)
	sb := &Sandbox{ID: "sbx_rot", Name: "Rotate", Status: StatusStopped, FingerprintSeed: "111", Timezone: "Asia/Shanghai"}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	other := &Sandbox{ID: "sbx_rot_other", Name: "Other", Status: StatusStopped, FingerprintSeed: "222", Timezone: "Asia/Shanghai"}
	if err := svc.Store.CreateSandbox(other); err != nil {
		t.Fatal(err)
	}
	dir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(filepath.Join(dir, "fingerprint-profile", "Default"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fingerprint-profile", "Default", "Cookies"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := svc.RotateBrowserFingerprint(sb.ID, false)
	if err != nil {
		t.Fatalf("rotate failed: %v", err)
	}
	if res.OldSeed != "111" || res.NewSeed == "" || res.NewSeed == res.OldSeed || res.NewSeed == "222" {
		t.Errorf("unexpected rotation seeds: %+v", res)
	}
	got, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.FingerprintSeed != res.NewSeed {
		t.Errorf("rotated seed not persisted: got %q want %q", got.FingerprintSeed, res.NewSeed)
	}
	if _, err := os.Stat(filepath.Join(dir, "fingerprint-profile", "Default", "Cookies")); !os.IsNotExist(err) {
		t.Errorf("old profile cookies survived rotation: %v", err)
	}
	otherGot, err := svc.Store.GetSandbox(other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if otherGot.FingerprintSeed != "222" {
		t.Errorf("other sandbox seed changed: %q", otherGot.FingerprintSeed)
	}
}
