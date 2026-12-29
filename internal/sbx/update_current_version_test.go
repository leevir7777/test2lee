package sbx

import (
	"strings"
	"testing"
)

func TestLoadUpdateInfoUsesRunningBuildVersion(t *testing.T) {
	old := BuildVersion
	BuildVersion = "0.2.32-test"
	t.Cleanup(func() { BuildVersion = old })

	s := newV030Service(t)
	if err := s.Store.SetSetting(updateInfoKey, `{"current_version":"0.2.30","state":"committed","apply_op_id":"op-old"}`); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetSetting(updateReleaseCacheKey, `{"current_version":"0.2.30","latest_version":"0.2.32","available":true}`); err != nil {
		t.Fatal(err)
	}
	info := s.LoadUpdateInfo()
	if info.CurrentVersion != BuildVersion {
		t.Fatalf("LoadUpdateInfo CurrentVersion = %q, want running build %q", info.CurrentVersion, BuildVersion)
	}
	if err := s.saveUpdateInfo(info); err != nil {
		t.Fatal(err)
	}
	raw, err := s.Store.Setting(updateInfoKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"current_version":"`+BuildVersion+`"`) {
		t.Fatalf("persisted job journal kept stale current_version: %s", raw)
	}
}
