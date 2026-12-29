package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

const measured42 = "LEE_RESOURCES cpu 4 mem_kib 8388608 1048576 disk_kib 16777216 123904 524288"

func TestAdmission42API(t *testing.T) {
	s, sb := resourceFixture24(t, StatusStopped)
	s.runtime.runningFn = func(string) (bool, error) { return false, nil }
	h := NewServer(s)
	h.SetToken("local-test")
	h.port = 41234
	handler := h.buildHandler()
	do := func(method, body string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/sandboxes/"+sb.ID+"/resources", strings.NewReader(body))
		req.Host = "127.0.0.1:41234"
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set(apiTokenHeader, "local-test")
		if body != "" {
			req.Header.Set("Content-Type", "application/json; charset=utf-8")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("expected %d, got %d %s", code, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	read := func() SandboxResources {
		t.Helper()
		var out struct{ Resources SandboxResources }
		if err := json.Unmarshal([]byte(do(http.MethodGet, "", 200)), &out); err != nil {
			t.Fatal(err)
		}
		return out.Resources
	}
	if r := read(); r.AdmissionStatus != "disabled" || r.Admission.Revision != 0 || r.HostDiskFreeMB != nil {
		t.Fatal("fresh policy or unknown disk misrepresented")
	}
	p := ResourceAdmission{MinCPUs: 4, MinMemoryMB: 1024, MinWorkspaceMB: 512}
	valid := jsonText(p)
	do(http.MethodPut, "", 415)
	for _, body := range []string{
		"null", "{}", valid + "{}", valid + " junk", valid + strings.Repeat(" ", 2048),
		`{"extra":1,` + valid[1:], `{"min_cpus":4,` + valid[1:],
		strings.Replace(valid, `"revision":0,`, "", 1),
		strings.Replace(valid, `"min_cpus":4`, `"min_cpus":null`, 1),
		strings.Replace(valid, `"min_cpus":4`, `"min_cpus":2.5`, 1),
		jsonText(ResourceAdmission{MinCPUs: 1025}), jsonText(ResourceAdmission{MinMemoryMB: -1}),
		jsonText(ResourceAdmission{MinWorkspaceMB: 1 << 31}), jsonText(ResourceAdmission{MinHostDiskMB: -1}),
		jsonText(ResourceAdmission{Revision: 1 << 53}),
	} {
		do(http.MethodPut, body, 400)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "start", "")
	r34must(t, err)
	do(http.MethodPut, valid, 409)
	r34must(t, unlock())
	if !strings.Contains(do(http.MethodPut, valid, 200), `"revision":1`) {
		t.Fatal("save did not return the new revision")
	}
	do(http.MethodPut, valid, 409)
	p.Revision = 1
	if r := read(); r.Admission != p || r.AdmissionStatus != "pending" || r.ActualAvailable {
		t.Fatal("saved policy was lost or a stopped guest was probed")
	}
	s.runtime.runningFn = func(string) (bool, error) { return true, nil }
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { return measured42, nil }
	if r := read(); r.AdmissionStatus != "ready" || !r.ActualAvailable {
		t.Fatal("exact minimum should be admitted")
	}
	do(http.MethodPut, jsonText(ResourceAdmission{Revision: 1}), 200)
	do(http.MethodPut, valid, 409)
	if r := read(); r.Admission.Revision != 2 || r.AdmissionStatus != "disabled" {
		t.Fatal("stale request undid policy reset")
	}
}

func TestAdmission42ConcurrentSave(t *testing.T) {
	s, sb := resourceFixture24(t, StatusRunning)
	other := NewSandbox("separate")
	r34must(t, s.Store.CreateSandbox(other))
	s.runtime.runningFn = func(string) (bool, error) { t.Fatal("saving must not touch WSL"); return false, nil }
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, cpu := range []int64{2, 4} {
		go func() {
			<-start
			_, err := s.SaveResourceAdmission(t.Context(), sb.ID, ResourceAdmission{MinCPUs: cpu})
			results <- err
		}()
	}
	close(start)
	var wins int
	for range 2 {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, ErrSandboxOpBusy) && !errors.Is(err, errResourceRevision) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("got %d winners", wins)
	}
	p, _, err := s.Store.resourceAdmission(sb.ID)
	r34must(t, err)
	if p.Revision != 1 || p.MinCPUs != 2 && p.MinCPUs != 4 {
		t.Fatal("missing winning revision")
	}
	p, _, err = s.Store.resourceAdmission(other.ID)
	r34must(t, err)
	if p != (ResourceAdmission{}) {
		t.Fatal("other sandbox affected")
	}
	r34must(t, s.Store.DeleteSandbox(sb.ID))
	if _, _, err := s.Store.resourceAdmission(sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveResourceAdmission(t.Context(), sb.ID, ResourceAdmission{}); !errors.Is(err, ErrNotFound) {
		t.Fatal("saved policy for absent sandbox or retained old revision")
	}
}

func TestAdmission42BootGate(t *testing.T) {
	for _, tc := range []struct {
		name           string
		policy         ResourceAdmission
		response, want string
	}{
		{"CPU", ResourceAdmission{MinCPUs: 5}, measured42, "逻辑处理器"},
		{"available-memory", ResourceAdmission{MinMemoryMB: 1025}, measured42, "1024 MiB"},
		{"workspace", ResourceAdmission{MinWorkspaceMB: 513}, measured42, "512 MiB"},
		{"incomplete", ResourceAdmission{MinMemoryMB: 1}, "incomplete", "资源数据不完整"},
		{"probe-error", ResourceAdmission{MinWorkspaceMB: 1}, "", "无法读取沙箱资源"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, sb := resourceFixture24(t, StatusStopped)
			ports := Ports{SSH: 24567, VMSocks: 24568, BrowserSocks: 24569, ClashAPI: 24570, Debug: 24571}
			r34must(t, s.Paths.savePorts(sb.ID, ports))
			s.acquireSandboxLeases(sb.ID, "resource-gate", ports)
			var boot, stopped, probes int
			s.runtime.installedDistroFn = func(string) (bool, error) { return true, nil }
			s.runtime.runningFn = func(string) (bool, error) { return false, nil }
			s.runtime.startFn = func(context.Context, *Sandbox, io.Writer) error { boot++; return nil }
			s.runtime.stopFn = func(*Sandbox) error { stopped++; return nil }
			s.runtime.scriptFn = func(*Sandbox, string) (string, error) {
				probes++
				if boot != 1 {
					t.Fatal("a cold guest was probed before boot")
				}
				if tc.response == "" {
					return measured42, errors.New("private-guest-output")
				}
				return tc.response, nil
			}
			_, err := s.SaveResourceAdmission(t.Context(), sb.ID, tc.policy)
			r34must(t, err)
			err = s.Start(t.Context(), sb.ID, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-guest-output") ||
				boot != 1 || stopped != 1 || probes != 1 {
				t.Fatalf("incorrect gate or cleanup boot=%d stops=%d probes=%d err=%v", boot, stopped, probes, err)
			}
		})
	}
}

func TestAdmission42ProtectRunning(t *testing.T) {
	s, sb := resourceFixture24(t, StatusRunning)
	s.runtime.stopFn = func(*Sandbox) error { t.Fatal("stopped existing guest"); return nil }
	s.runtime.runningFn = func(string) (bool, error) { t.Fatal("disabled policy triggered a WSL check"); return false, nil }
	if a, err := s.resourcePreflight(t.Context(), sb, false); err != nil || a.enabled() {
		t.Fatal("disabled policy disturbed start")
	}
	_, err := s.SaveResourceAdmission(t.Context(), sb.ID, ResourceAdmission{MinCPUs: 5})
	r34must(t, err)
	s.runtime.runningFn = func(string) (bool, error) { return true, nil }
	if a, err := s.resourcePreflight(t.Context(), sb, false); err != nil || a.enabled() {
		t.Fatal("active session was subject to a cold-start gate")
	}
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { return measured42, nil }
	if err := s.Restart(t.Context(), sb.ID, nil); err == nil || !strings.Contains(err.Error(), "逻辑处理器") {
		t.Fatal("restart did not check before stopping")
	}
	s.runtime.installedDistroFn = func(string) (bool, error) {
		t.Fatal("began rebuild despite a known resource shortfall")
		return false, nil
	}
	if _, err := s.Rebuild(t.Context(), sb.ID, "", nil); err == nil || !strings.Contains(err.Error(), "逻辑处理器") {
		t.Fatal("rebuild did not check before replacing the guest")
	}
	s.runtime.runningFn = func(string) (bool, error) { return false, errors.New("private-wsl-output") }
	if err := s.Start(t.Context(), sb.ID, nil); err == nil || strings.Contains(err.Error(), "private-wsl-output") {
		t.Fatal("unknown state ignored or raw diagnostics leaked")
	}
	r34must(t, s.Store.SetSetting(resourceAdmissionPrefix+sb.ID, "{}"))
	if err := s.Start(t.Context(), sb.ID, nil); err == nil || !strings.Contains(err.Error(), "损坏") {
		t.Fatal("a corrupt policy disabled checks")
	}
	cur, err := s.Store.GetSandbox(sb.ID)
	r34must(t, err)
	if cur.Status != StatusRunning {
		t.Fatal("active sandbox state was overwritten")
	}
}

func TestAdmission42InstallVolume(t *testing.T) {
	s, sb := resourceFixture24(t, StatusStopped)
	r := s.runtime
	r.runningFn = func(string) (bool, error) { return false, nil }
	r.wslStore = s.Store
	root := filepath.Join(t.TempDir(), "not-yet-installed")
	dir := wslInstanceDir(root, sb.ID)
	r.wslRegistrationsFn = func() ([]wsl2.Distro, error) { return nil, nil }
	r34must(t, r.saveWSLPlacement(sb.ID, wslPlacement{Root: root}))
	_, err := s.SaveResourceAdmission(t.Context(), sb.ID, ResourceAdmission{MinHostDiskMB: 1<<31 - 1})
	r34must(t, err)
	res, err := s.Resources(t.Context(), sb.ID)
	r34must(t, err)
	if res.HostVolume != filepath.VolumeName(root) || res.HostDiskFreeMB == nil || res.AdmissionStatus != "blocked" {
		t.Fatalf("expected real installation volume measurement, got %s, %s", res.HostVolume, res.AdmissionStatus)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created an installation directory")
	}
	r.installedDistroFn = func(string) (bool, error) { t.Fatal("queried WSL after disk rejection"); return false, nil }
	if err := s.Start(t.Context(), sb.ID, nil); err == nil || !strings.Contains(err.Error(), "安装盘") {
		t.Fatalf("host disk preflight failed: %v", err)
	}
	r34must(t, os.MkdirAll(dir, 0700))
	dirID, err := wslDirIdentity(dir)
	r34must(t, err)
	r34must(t, r.saveWSLPlacement(sb.ID, wslPlacement{Root: root, DirectoryID: dirID, RegistrationID: "original"}))
	entry := wsl2.Distro{RegistrationID: "original", Version: 2, Name: sb.DistroName(), BasePath: dir}
	r.wslRegistrationsFn = func() ([]wsl2.Distro, error) { return []wsl2.Distro{entry}, nil }
	if _, free := r.resourceHostDisk(sb); free == nil {
		t.Fatal("verified disk unavailable")
	}
	entry.RegistrationID = "replaced"
	res, err = s.Resources(t.Context(), sb.ID)
	r34must(t, err)
	if res.HostDiskFreeMB != nil || res.AdmissionStatus != "unknown" {
		t.Fatal("used replacement instance's disk")
	}
}

func TestAdmission42Overview(t *testing.T) {
	const cpu = "cpu_first=cpu 1 2 3 4\ncpu_second=cpu 2 2 3 5\n"
	scope := "wsl_shared"
	if usesLima {
		scope = "lima_vm"
	}
	for _, memory := range []string{"MemTotal=8192kB", "MemTotal=8192kB\nMemAvailable=broken", "MemTotal=8192kB\nMemAvailable=9216kB"} {
		st, err := parseGuestStats(cpu + memory)
		if err != nil || st.ResourceScope != scope || st.MemTotalMB != 0 || st.MemUsedMB != 0 {
			t.Fatal("missing memory was displayed as 100% consumed")
		}
	}
}
