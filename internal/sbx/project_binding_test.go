package sbx

import "testing"

func TestCwdWithinProjectBoundary(t *testing.T) {
	root := "/workspace/repos/demo"
	cases := []struct {
		cwd  string
		want bool
	}{
		{root, true},
		{root + "/src", true},
		{root + "/src/deep", true},
		{"/workspace/repos/demo-evil", false}, // 同名前缀但非目录边界
		{"/workspace/other", false},
		{"", false},
	}
	for _, c := range cases {
		if got := cwdWithinProject(c.cwd, root); got != c.want {
			t.Fatalf("cwdWithinProject(%q)=%v want %v", c.cwd, got, c.want)
		}
	}
}

func TestResolveTaskProjectOwnership(t *testing.T) {
	svc := newFeatureService(t)
	newFeatureSandbox(t, svc, "egr_1")
	other := "sbx_other"
	_ = other
	proj := Project{ID: "prj_1", Name: "demo", GuestPath: "/workspace/repos/demo", SandboxID: "sbx_test0001"}
	if err := svc.saveProjects([]Project{proj}); err != nil {
		t.Fatal(err)
	}
	p, err := svc.resolveTaskProject("sbx_test0001", "prj_1")
	if err != nil || p.ID != "prj_1" {
		t.Fatalf("same-sandbox project should resolve: %+v err=%v", p, err)
	}
	// Wrong sandbox.
	if _, err := svc.resolveTaskProject("sbx_other", "prj_1"); err == nil {
		t.Fatal("project from another sandbox must be rejected")
	}
	// Missing.
	if _, err := svc.resolveTaskProject("sbx_test0001", "prj_missing"); err == nil {
		t.Fatal("missing project must error")
	}
	// Empty id is allowed (no binding).
	if p, err := svc.resolveTaskProject("sbx_test0001", ""); err != nil || p.ID != "" {
		t.Fatalf("empty project id should be no-op: %+v %v", p, err)
	}
}

func TestProjectDeleteImpactCountsTasks(t *testing.T) {
	svc := newFeatureService(t)
	newFeatureSandbox(t, svc, "egr_1")
	proj := Project{ID: "prj_del", Name: "demo", GuestPath: "/workspace/repos/demo", SandboxID: "sbx_test0001"}
	if err := svc.saveProjects([]Project{proj}); err != nil {
		t.Fatal(err)
	}
	tasks := []AITask{
		{ID: "t1", SandboxID: "sbx_test0001", ProjectID: "prj_del", Status: "running"},
		{ID: "t2", SandboxID: "sbx_test0001", ProjectID: "prj_del", Status: "done"},
		{ID: "t3", SandboxID: "sbx_test0001", ProjectID: "", Status: "done"},
	}
	if err := svc.saveTasksLocked(tasks); err != nil {
		t.Fatal(err)
	}
	impact := svc.ProjectDeleteImpact("prj_del")
	if impact.Tasks != 2 || impact.RunningTasks != 1 {
		t.Fatalf("impact counts wrong: %+v", impact)
	}
}
