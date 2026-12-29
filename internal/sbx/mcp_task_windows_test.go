//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mcpTaskFixture(t *testing.T) DirMount {
	t.Helper()
	real, id, e := checkedMountDirectory(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return DirMount{HostPath: real, GuestPath: "/workspace/fixture", GrantID: "fixture", RealSource: real, SourceID: id}
}

func TestMCPTaskGuards(t *testing.T) {
	m := mcpTaskFixture(t)
	ro := m
	ro.ReadOnly = true
	for _, set := range [][]DirMount{{ro}, {m, ro}, {m, m}, {m, {ReadOnly: true, GuestPath: "/workspace/other", HostPath: filepath.Join(m.HostPath, "protected")}}} {
		if _, e := mcpTaskResolve(set, m.GuestPath); e == nil {
			t.Fatal("accepted ambiguous or read-only root")
		}
	}
	m.SourceID = "changed"
	if _, e := mcpTaskResolve([]DirMount{m}, m.GuestPath); e == nil {
		t.Fatal("accepted stale source identity")
	}
	for _, b := range []string{
		`{"root":"x","task":"go_build","args":["example"]}`,
		`{"root":"x","task":"go_build","task":"go_version"}`,
		`{"root":"x","Task":"go_test"}`, `{"root":"x","task":null}`, `{"root":"x","task":"go_test"}{}`,
	} {
		if _, e := mcpTaskArgs("host_run", json.RawMessage(b)); e == nil {
			t.Errorf("accepted malformed input %s", b)
		}
	}
	for _, x := range []string{"go", "go run .", "go_test -v", "npm.cmd", "go_build\n", ""} {
		if _, e := mcpGoArgs(x); e == nil {
			t.Errorf("accepted task %q", x)
		}
	}
	var p mcpTaskProcess
	b := []byte(strings.Repeat("X", mcpTaskOutputLimit+256))
	if n, e := p.Write(b); e != nil || n != len(b) || len(p.data) != mcpTaskOutputLimit || !p.truncated {
		t.Fatal("output bound failed")
	}
	var s mcpTaskSession
	defer s.close()
	sample := map[string]string{"root": m.GuestPath, "task": "go_version", "process_id": "1", "path": "rows.json", "key": "result"}
	for _, spec := range mcpTaskSpecs {
		params := map[string]string{}
		for _, key := range spec.fields {
			params[key] = sample[key]
		}
		raw, _ := json.Marshal(params)
		if _, e := s.call(t.Context(), []DirMount{ro}, spec.name, raw); e == nil || mcpTaskStandardUser() && !errors.Is(e, errTaskRoot) {
			t.Errorf("accepted read-only task %s", spec.name)
		}
	}
}

func TestMCPTaskQuery(t *testing.T) {
	m := mcpTaskFixture(t)
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(m.HostPath, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("rows.json", `{"result":[1,2,3],"other":false}`)
	put("credentials.json", `{"result":"private"}`)
	root, e := mcpTaskResolve([]DirMount{m}, m.GuestPath)
	if e != nil {
		t.Fatal(e)
	}
	if v, e := mcpTaskQuery(root, "rows.json", "result"); e != nil || v != "[1,2,3]" {
		t.Fatalf("result %q %v", v, e)
	}
	for _, p := range []string{"../rows.json", "rows.json::$DATA", "credentials.json", "C:/rows.json", "./rows.json", "rows.json."} {
		if _, e := mcpTaskQuery(root, p, "result"); e == nil {
			t.Errorf("accepted %q", p)
		}
	}
}

func TestMCPTaskOfflineProject(t *testing.T) {
	if testing.Short() {
		t.Skip("executes isolated local Go fixtures")
	}
	if !mcpTaskStandardUser() {
		t.Skip("elevated test runner must not start project tasks")
	}
	m := mcpTaskFixture(t)
	roots := []DirMount{m}
	if _, err := mcpSystemGo(roots); err != nil {
		t.Skip("no machine installation of Go")
	}
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(m.HostPath, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("go.mod", "module example.invalid/fixture\n\ngo 1.20\n")
	put("value.go", "package fixture\nfunc inc(n int) int {return n+1}\n")
	put("value_test.go", `package fixture
import ("testing";"os")
func TestValue(t *testing.T){
    if inc(1)!=2 || os.Getenv("GOPROXY")!="off" || os.Getenv("GOTOOLCHAIN")!="local" ||
        os.Getenv("LEE_TASK_PRIVATE")!="" || os.Getenv("GOFLAGS")!="" { t.Fatal("unexpected environment") }
}
func BenchmarkValue(b *testing.B){for i:=0;i<b.N;i++ { _=inc(i) }}
`)
	t.Setenv("LEE_TASK_PRIVATE", "not-for-session")
	t.Setenv("GOFLAGS", "-invalid-fixture-option")
	var s, other mcpTaskSession
	defer s.close()
	defer other.close()
	ctx := t.Context()
	args := func(k, v string) json.RawMessage {
		obj := map[string]string{"root": m.GuestPath}
		if k != "" {
			obj[k] = v
		}
		b, _ := json.Marshal(obj)
		return b
	}
	call := func(name, k, v string) map[string]any {
		t.Helper()
		result, e := s.call(ctx, roots, name, args(k, v))
		if e != nil {
			t.Fatal(name, e)
		}
		var out map[string]any
		if json.Unmarshal([]byte(result), &out) != nil {
			t.Fatal("invalid response")
		}
		return out
	}
	for _, kind := range []string{"go_version", "go_build", "go_test", "go_benchmark"} {
		var response map[string]any
		if kind == "go_benchmark" {
			response = call("host_benchmark", "", "")
		} else {
			response = call("host_run", "task", kind)
		}
		if response["state"] != "succeeded" || response["exit_code"] != float64(0) {
			t.Fatalf("%s: %v", kind, response)
		}
		if kind == "go_benchmark" && !strings.Contains(response["output"].(string), "BenchmarkValue") {
			t.Fatal("benchmark was not executed")
		}
		t.Log(kind, response["state"])
	}
	put("slow_test.go", `package fixture
import ("testing";"time")
func TestSlow(t *testing.T){time.Sleep(30*time.Second)}
`)
	receipt := call("host_spawn", "task", "go_test")
	id := receipt["process_id"].(string)
	if _, e := other.call(ctx, roots, "host_process_stop", args("process_id", id)); e == nil {
		t.Fatal("task accessible across sessions")
	}
	replaced := m
	replaced.GrantID = "new-grant"
	if _, e := s.call(ctx, []DirMount{replaced}, "host_process_status", args("process_id", id)); e == nil {
		t.Fatal("old process accessible via replaced grant")
	}
	if _, e := s.call(ctx, roots, "host_process_stop", args("process_id", "1")); e == nil {
		t.Fatal("accepted OS process ID")
	}
	if call("host_process_status", "process_id", id)["state"] != "running" {
		t.Fatal("task not running")
	}
	if stop := call("host_process_stop", "process_id", id); stop["state"] != "cancelled" {
		t.Fatal(stop)
	}
	if data := call("host_process_output", "process_id", id); data["state"] != "cancelled" || data["output"] == nil {
		t.Fatal(data)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := s.call(cancelled, roots, "host_spawn", args("task", "go_test")); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	call("host_spawn", "task", "go_test")
	started := time.Now()
	s.close()
	if time.Since(started) > 10*time.Second {
		t.Fatal("session cancellation too slow")
	}
	if _, e := s.call(ctx, roots, "host_run", args("task", "go_version")); e == nil {
		t.Fatal("closed session accepted task")
	}
}
