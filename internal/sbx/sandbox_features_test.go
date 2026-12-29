package sbx

import (
	"slices"
	"testing"
)

func TestSandboxFeaturesLifecycle(t *testing.T) {
	svc := newV030Service(t)
	ctx := t.Context()
	server := &Server{backend: svc}
	for _, bad := range [][]string{{}, {"terminal", "terminal"}, {"power"}, {"desktop", " "}} {
		if _, err := normalizeFeatures(bad); err == nil {
			t.Fatalf("accepted invalid selection %q", bad)
		}
	}
	sb, old, clone := NewSandbox("terminal"), NewSandbox("legacy"), NewSandbox("clone")
	if err := svc.createSandboxRecord(withCreationFeatures(ctx, []string{"terminal"}), sb); err != nil {
		t.Fatal(err)
	}
	if err := svc.createSandboxRecord(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := svc.createSandboxRecordFrom(ctx, clone, sb.ID); err != nil {
		t.Fatal(err)
	}
	check := func(box *Sandbox, want ...string) {
		t.Helper()
		fs, err := svc.sandboxFeatures(box.ID)
		if err != nil || !slices.Equal(fs, want) {
			t.Fatalf("%q got %v / %v, want %v", box.Name, fs, err, want)
		}
		auto, err := server.browserOnStart(box.ID)
		if err != nil || auto != slices.Contains(want, "browser") {
			t.Fatalf("browser launch %v: %v", auto, err)
		}
	}
	check(old, "terminal", "browser", "desktop")
	check(sb, "terminal")
	for _, key := range []string{"desktop", "desktop"} {
		if _, err := svc.addSandboxFeatures(sb.ID, []string{key}); err != nil {
			t.Fatal(err)
		}
		check(sb, "terminal", "desktop")
	}
	if _, err := svc.addSandboxFeatures(sb.ID, []string{"browser"}); err != nil {
		t.Fatal(err)
	}
	check(sb, "terminal", "browser", "desktop")
	check(clone, "terminal")
	if err := svc.Store.DeleteSandbox(sb.ID); err != nil {
		t.Fatal(err)
	}
	if raw, err := svc.Store.Setting(sandboxFeaturesPrefix + sb.ID); raw != "" || err != nil {
		t.Fatal("orphaned choices", err)
	}
}
