package sbx

import (
	"errors"
	"slices"
	"testing"
)

func TestLimaDesktopAvailabilityScopes(t *testing.T) {
	desktop := []string{"desktop"}
	for _, tc := range []struct {
		label              string
		next, old          []string
		allow, deny, probe bool
	}{
		{"new selection while blocked", desktop, nil, false, true, true},
		{"adding to terminal", desktop, []string{"terminal"}, false, true, true},
		{"unrelated addition", []string{"browser"}, desktop, false, false, false},
		{"keep existing", []string{"desktop", "browser"}, desktop, false, false, false},
		{"legacy unchanged", nil, nil, false, false, false},
		{"available", desktop, nil, true, false, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			called := false
			e := checkNewDesktopSelection(tc.next, tc.old, func() bool { called = true; return tc.allow })
			if (e != nil) != tc.deny || (e != nil && !errors.Is(e, ErrInvalid)) || called != tc.probe {
				t.Fatal("wrong availability or probe", e, called)
			}
		})
	}
}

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
	if usesLima && !macDesktopIsolationAvailable() {
		if _, err := svc.addSandboxFeatures(sb.ID, []string{"desktop"}); !errors.Is(err, ErrInvalid) {
			t.Fatal("blocked option was accepted", err)
		}
		check(sb, "terminal")
		if _, err := svc.addSandboxFeatures(sb.ID, []string{"browser"}); err != nil {
			t.Fatal(err)
		}
		check(sb, "terminal", "browser")
		check(clone, "terminal")
		check(old, "terminal", "browser", "desktop")
	} else {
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
	}
	if err := svc.Store.DeleteSandbox(sb.ID); err != nil {
		t.Fatal(err)
	}
	if raw, err := svc.Store.Setting(sandboxFeaturesPrefix + sb.ID); raw != "" || err != nil {
		t.Fatal("orphaned choices", err)
	}
}
