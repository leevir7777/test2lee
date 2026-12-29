package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resourceFixture24(t *testing.T, status Status) (*Service, *Sandbox) {
	t.Helper()
	s := newV030Service(t)
	sb := NewSandbox("resource-test")
	sb.Status = status
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	s.runtime = &Runtime{Paths: s.Paths}
	s.runtime.runningFn = func(string) (bool, error) { return true, nil }
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		t.Fatal("unexpected guest command")
		return "", errors.New("unexpected guest command")
	}
	return s, sb
}

func TestWSLResources24Regression(t *testing.T) {
	t.Run("localized-free-without-memory-row", func(t *testing.T) {
		s, sb := resourceFixture24(t, StatusRunning)
		s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
			// nproc and df succeeded but free printed a localized row label.
			return "8\n512000 12420 499580\n", nil
		}
		res, err := s.Resources(context.Background(), sb.ID)
		if err != nil || res.ActualAvailable || res.MemoryMB != 0 {
			t.Fatal("disk size was accepted as guest RAM after the memory row was omitted")
		}
	})
	t.Run("lima-defaults", func(t *testing.T) {
		s, sb := resourceFixture24(t, StatusStopped)
		s.runtime.runningFn = func(string) (bool, error) { return false, nil }
		res, err := s.Resources(context.Background(), sb.ID)
		if err != nil || strings.Contains(res.Configured, "cpus") || strings.Contains(res.Configured, "memory_gib") {
			t.Fatal("WSL resources advertised Lima defaults")
		}
	})
	t.Run("access-error", func(t *testing.T) {
		s, sb := resourceFixture24(t, StatusRunning)
		s.runtime.runningFn = func(string) (bool, error) { return false, errors.New("private-fixture") }
		res, err := s.Resources(context.Background(), sb.ID)
		if err != nil || res.ActualAvailable || strings.Contains(res.Note, "未运行") || strings.Contains(res.Note, "private-fixture") {
			t.Fatal("an access error was treated as a stopped guest or disclosed diagnostics")
		}
	})
}

const validResources24 = "LEE_RESOURCES cpu 12 mem_kib 8388608 0 disk_kib 16777216 123904 0"

func TestWSLResources24Samples(t *testing.T) {
	for _, tc := range []struct {
		name, record string
	}{
		{"empty", ""},
		{"partial", "LEE_RESOURCES cpu 12 mem_kib 8388608 5"},
		{"duplicate", validResources24 + "\n" + validResources24},
		{"no-cpu", strings.Replace(validResources24, "cpu 12", "cpu 0", 1)},
		{"overflow", strings.Replace(validResources24, "cpu 12", "cpu 18446744073709551616", 1)},
		{"extra-field", validResources24 + " 1"},
		{"negative", strings.Replace(validResources24, "123904", "-2", 1)},
		{"impossible-memory", strings.Replace(validResources24, "8388608 0", "16384 16385", 1)},
		{"impossible-disk", strings.Replace(validResources24, "123904 0", "123904 16777216", 1)},
		{"wrong-label", strings.Replace(validResources24, "disk_kib", "mem_kib", 1)},
		{"bad-token", strings.Replace(validResources24, "8388608", "8388608kB", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var res SandboxResources
			if res.acceptProbe(tc.record) || res != (SandboxResources{}) {
				t.Fatal("invalid input leaked partial resource totals")
			}
		})
	}
}

func TestWSLResources24Recovery(t *testing.T) {
	s, sb := resourceFixture24(t, StatusStopped)
	wantNote := "WSL2"
	if usesLima {
		wantNote = "虚拟机"
	}
	probe := func(ctx context.Context, want string) SandboxResources {
		t.Helper()
		res, err := s.Resources(ctx, sb.ID)
		if err != nil || res.ProbeStatus != want || res.ActualAvailable != (want == "available") ||
			strings.Contains(res.Note, "private-fixture") || !strings.Contains(res.ConfiguredNote, wantNote) {
			t.Fatalf("resource status %q, want %q", res.ProbeStatus, want)
		}
		return res
	}
	ctx := context.Background()
	s.runtime.runningFn = func(string) (bool, error) { return false, errors.New("private-fixture") }
	probe(ctx, "unknown")
	s.runtime.runningFn = func(string) (bool, error) { return false, nil }
	probe(ctx, "stopped")
	s.runtime.runningFn = func(string) (bool, error) { return true, nil }
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	probe(cancelled, "unknown")
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		return validResources24, errors.New("private-fixture")
	}
	probe(ctx, "failed")
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { return "12\n", nil }
	probe(ctx, "incomplete")
	s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		if !strings.Contains(script, "/proc/meminfo") || !strings.Contains(script, "-- /workspace") {
			t.Fatal("resource probe lost its stable memory or workspace source")
		}
		return "WSL: fixture diagnostic\r\n" + validResources24 + "\r\n", nil
	}
	res := probe(ctx, "available")
	if res.CPUs != 12 || res.MemoryMB != 8192 || res.DiskTotalMB != 16384 || res.DiskUsedMB != 121 {
		t.Fatal("wrong resource units or fields")
	}
	b, err := json.Marshal(res)
	if err != nil || !strings.Contains(string(b), `"memory_available_mb":0`) || !strings.Contains(string(b), `"disk_free_mb":0`) {
		t.Fatal("zero values omitted from measured resource response")
	}
	stored, err := s.Store.GetSandbox(sb.ID)
	if err != nil || stored.Status != StatusStopped || stored.LimaResourcesJSON != sb.LimaResourcesJSON {
		t.Fatal("read-only resource refresh modified the stored lifecycle or Lima settings")
	}
}

func TestLimaGuestResourceScope(t *testing.T) {
	s, sb := resourceFixture24(t, StatusRunning)
	scope, platform := "wsl_shared", "WSL"
	if usesLima {
		scope, platform = "lima_vm", "虚拟机"
	}
	// Use different values for each counter, independent of the VM template.
	s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		switch script {
		case wrapGuestLocaleScript(sb, guestStatsScript):
			return "cpu_first=cpu 1 0 0 99\ncpu_second=cpu 26 0 0 174\n" +
				"MemTotal=3686400kB\nMemAvailable=1572864kB\n" +
				"disk_total_kb=31457280\ndisk_used_kb=6291456\n", nil
		case wrapGuestLocaleScript(sb, wslResourceProbe):
			return "LEE_RESOURCES cpu 3 mem_kib 3686400 1572864 disk_kib 31457280 6291456 24000000", nil
		default:
			t.Fatal("unexpected guest command")
			return "", nil
		}
	}
	st, err := s.Stats(sb.ID)
	if err != nil || !st.Running || st.ResourceScope != scope || st.CPU != 25 ||
		st.MemTotalMB != 3600 || st.MemUsedMB != 2064 || st.DiskTotalMB != 30720 || st.DiskUsedMB != 6144 {
		t.Fatalf("overview counters: %+v, %v", st, err)
	}
	res, err := s.Resources(t.Context(), sb.ID)
	if err != nil || !res.ActualAvailable || res.ResourceScope != scope || res.CPUs != 3 ||
		res.MemoryMB != 3600 || res.MemoryAvailable != 1536 || res.DiskTotalMB != 30720 || res.DiskUsedMB != 6144 ||
		res.Configured != "{}" || res.HostTotalMB != 0 || !strings.Contains(res.Note, platform) {
		t.Fatalf("settings counters: %+v, %v", res, err)
	}
	res.Admission = ResourceAdmission{MinCPUs: 4, MinMemoryMB: 1537}
	res.evaluateAdmission()
	if res.AdmissionStatus != "blocked" || !strings.Contains(res.AdmissionNote, platform) {
		t.Fatalf("expected CPU and free-memory rejection: %s", res.AdmissionNote)
	}
	s.runtime.runningFn = func(string) (bool, error) { return false, errors.New("private-fixture") }
	unknown, err := s.Resources(t.Context(), sb.ID)
	if err != nil || unknown.ActualAvailable || unknown.ProbeStatus != "unknown" || !strings.Contains(unknown.Note, platform) {
		t.Fatalf("unknown state: %+v, %v", unknown, err)
	}
	if usesLima && strings.Contains(res.Note+res.AdmissionNote+unknown.Note+errResourceOwner.Error(), "WSL") {
		t.Fatal("WSL diagnostics leaked into a Lima VM")
	}
}

func TestLimaBrowserOnlySkipsGuestResources(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("browser-resources")
	sb.Mode, sb.Status = ModeWebOnly, StatusRunning
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	s.runtime = &Runtime{
		runningFn:      func(string) (bool, error) { t.Fatal("checked guest state"); return false, nil },
		guestStatsHook: func(*Sandbox) (Stats, error) { t.Fatal("queried guest"); return Stats{}, nil },
	}
	if _, err := s.Stats(sb.ID); !errors.Is(err, errFullSandboxRequired) {
		t.Fatalf("overview: %v", err)
	}
	if _, err := s.Resources(t.Context(), sb.ID); !errors.Is(err, errFullSandboxRequired) {
		t.Fatalf("settings: %v", err)
	}
	if usesLima {
		if _, err := s.SaveResourceAdmission(t.Context(), sb.ID, ResourceAdmission{MinCPUs: 1}); !errors.Is(err, errFullSandboxRequired) {
			t.Fatalf("saved VM boot conditions for a browser-only sandbox: %v", err)
		}
	}
}

func TestWSLResources24Interface(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for resource summary rendering")
	}
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			contents, err := workspaceAsset("admin.js", lang)
			if err != nil {
				t.Fatal(err)
			}
			src := string(contents)
			start, end := strings.Index(src, "function resourceSummary("), strings.Index(src, "function renderLifecycle(")
			if start < 0 || end <= start || !strings.Contains(src, "const res = resourceSummary(resR.resources)") {
				t.Fatal("resource summary not wired into lifecycle page")
			}
			program := src[start:end] + `
const assert = require('node:assert/strict');
const live = {probe_status:'available',actual_available:true,cpus:8,memory_mb:8192,memory_available_mb:0,disk_total_mb:16384,disk_used_mb:0,disk_free_mb:0};
const summary = resourceSummary(live);
assert.ok(summary.memory.includes('0 MiB') && summary.disk.includes('16.0 GiB') && summary.disk.includes('0 MiB'));
assert.ok(summary.note.includes('/workspace'));
const results = ['stopped','unknown','incomplete','failed'].map(probe_status => resourceSummary({...live,probe_status}));
assert.equal(new Set(results.map(x=>x.note)).size,4);
for(const v of [...results, resourceSummary(null)]){
  assert.equal(v.cpu,'—');assert.equal(v.memory,'—');assert.equal(v.disk,'—');assert.ok(v.note.length>0);
}
const text = JSON.stringify([summary,...results]);
assert.doesNotMatch(text,/NaN|undefined|Loading|读取中/);
assert.equal(/[\u4e00-\u9fff]/.test(text),process.argv[2]==='zh-CN');
`
			dir := t.TempDir()
			js, check := filepath.Join(dir, "admin.js"), filepath.Join(dir, "resource-check.cjs")
			if os.WriteFile(js, contents, 0600) != nil || os.WriteFile(check, []byte(program), 0600) != nil {
				t.Fatal("could not save temporary resource test")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for _, args := range [][]string{{"--check", js}, {check, lang}} {
				cmd := exec.CommandContext(ctx, node, args...)
				cmd.Dir = dir
				if out, e := cmd.CombinedOutput(); e != nil {
					t.Fatalf("resource UI check failed: %s", out)
				}
			}
		})
	}
}
