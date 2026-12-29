package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStatsPanel33CPUAndDisk(t *testing.T) {
	const cpu = "cpu_first=cpu 1 2 3 4 0 0 0 0 99 20\ncpu_second=cpu 3 2 3 12 0 0 0 0 109 25\n"
	st, err := parseGuestStats(cpu + "disk_total_kb=16384\ndisk_used_kb=4096\n")
	if err != nil || st.CPU != 20 || st.DiskUsedMB != 4 || st.DiskTotalMB != 16 {
		t.Fatalf("bad guest sample: %+v %v", st, err)
	}
	for _, bad := range []string{
		"", "cpu_first=cpu\n", "cpu_second=\n", "cpu_second=cpu 4 3 2 1",
		"cpu_second=cpu 3 2 3 broken", "cpu_second=cpu 18446744073709551615 0 0 5",
		"cpu_second=cpu 1 1 1 15", "cpu_second=cpu 99 2 3 3",
	} {
		sample := cpu + bad
		if bad == "" {
			sample = ""
		}
		if _, err := parseGuestStats(sample); err == nil {
			t.Fatalf("accepted invalid CPU sample %q", bad)
		}
	}
	for _, disk := range []string{"", "disk_total_kb=16384", "disk_total_kb=2048\ndisk_used_kb=3072", "disk_total_kb=4096\ndisk_used_kb=-1"} {
		st, err := parseGuestStats(cpu + disk)
		if err != nil || st.DiskTotalMB != 0 || st.DiskUsedMB != 0 || st.CPU != 20 {
			t.Fatalf("invalid disk reading %+v %v", st, err)
		}
	}
}

func TestStatsPanel33ReadOnlyGuest(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	sb.Status = StatusRunning
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	running := false
	calls := 0
	svc.runtime = &Runtime{
		runningFn: func(name string) (bool, error) { return running && name == sb.DistroName(), nil },
		guestContextFn: func(ctx context.Context, guest *Sandbox, user, script string) (string, error) {
			calls++
			if _, ok := ctx.Deadline(); !ok || user != "workspace" || guest.ID != sb.ID || !strings.Contains(script, "df -k --output=size,used -- /workspace ") {
				t.Fatal("unbounded or incorrectly scoped guest read")
			}
			return "cpu_first=cpu 1 2 3 4\ncpu_second=cpu 2 2 3 5\ndisk_total_kb=8192\ndisk_used_kb=2049\n", nil
		},
	}
	st, err := svc.Stats(sb.ID)
	if err != nil || st.Running || calls != 0 {
		t.Fatalf("stopped guest queried: %+v %v calls=%d", st, err, calls)
	}
	running = true
	st, err = svc.Stats(sb.ID)
	if err != nil || !st.Running || calls != 1 || st.DiskTotalMB != 8 || st.DiskUsedMB != 2 || st.ProxySampled || st.ActiveConnections != nil {
		t.Fatalf("unverified controller or wrong stats: %+v %v", st, err)
	}
	b, err := json.Marshal(st)
	if err != nil || !strings.Contains(string(b), "\"active_connections\":null") || !strings.Contains(string(b), "\"disk_total_mb\":8") {
		t.Fatalf("unexpected response %s %v", b, err)
	}
}

func TestStatsPanel33Connections(t *testing.T) {
	for _, tc := range []struct {
		list string
		want int
	}{
		{"[]", 0}, {"[{\"id\":\"x\"},{\"metadata\":{}}]", 2}, {"null", -1}, {"[null]", -1}, {"{}", -1}, {"[1]", -1}, {"", -1},
	} {
		var calls atomic.Int32
		local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.URL.Path != "/connections" || r.Header.Get("Authorization") != "Bearer test" {
				w.WriteHeader(403)
				return
			}
			suffix := ""
			if tc.list != "" {
				suffix = ",\"connections\":" + tc.list
			}
			fmt.Fprint(w, "{\"uploadTotal\":12,\"downloadTotal\":23"+suffix+"}")
		}))
		port := local.Listener.Addr().(*net.TCPAddr).Port
		up, down, count, ok := readClashSample(port, "test")
		if !ok || up != 12 || down != 23 || calls.Load() != 1 || (count == nil) != (tc.want < 0) || (count != nil && *count != tc.want) {
			t.Errorf("wrong sample for %q: %d/%d active=%v ok=%v", tc.list, up, down, count, ok)
		}
		svc := newFeatureService(t)
		svc.Paths.Roaming = svc.Paths.Local
		sb := newFeatureSandbox(t, svc, "")
		sb.Status = StatusRunning
		_, _, active, ok := svc.sampleProxyStats(sb, Ports{ClashAPI: port})
		if active != nil || ok || calls.Load() != 1 {
			t.Error("unowned endpoint must not receive requests or yield statistics")
		}
		local.Close()
	}
}

func TestTrafficPanel33Calendar(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "egr_first")
	at := time.Date(2026, 3, 9, 0, 30, 0, 0, time.UTC)
	sb.Timezone = "America/Los_Angeles"
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		day, egress string
		up          uint64
	}{
		{"2026-03-08", "egr_first", 8}, {"2026-03-08", "egr_second", 2},
		{"2026-03-07", "egr_first", 7}, {"2026-02-07", "egr_first", 3}, {"2026-02-06", "egr_first", 5},
	} {
		if err := svc.Store.addTraffic(sb.ID, row.egress, row.day, row.up, 2*row.up); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Store.addTraffic("sbx_other", "egr_first", "2026-03-08", 1000, 1000); err != nil {
		t.Fatal(err)
	}
	for days, start := range map[int]string{1: "2026-03-08", 7: "2026-03-02", 15: "2026-02-22", 30: "2026-02-07"} {
		r, err := svc.sandboxTrafficAt(sb.ID, days, at)
		if err != nil || len(r.Days) != days || r.DayBasis != "sandbox_local" || r.Days[0].Day != start || r.Days[days-1] != r.Today || r.Today.Day != "2026-03-08" || r.Today.UpBytes != 10 || r.Total.UpBytes != 25 || r.Total.DownBytes != 50 {
			t.Fatalf("incorrect %d-day report: %+v %v", days, r, err)
		}
		if days > 1 && (r.Days[days-2].UpBytes != 7 || r.Days[days-3].UpBytes != 0) {
			t.Fatal("incorrect fill for previous days")
		}
	}
	if _, err := svc.TrafficDays(sb.ID, 90); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unbounded window: %v", err)
	}
}

func TestTrafficPanel33API(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	server := Server{backend: svc}
	for query, n := range map[string]int{"": 7, "days=1": 1, "days=7": 7, "days=15": 15, "days=30": 30, "days=1&days=7": 0, "days=0": 0, "days=1,7": 0, "days=31": 0, "days=": 0, "days=-1": 0, "days=07": 0} {
		req := httptest.NewRequest("GET", "/traffic?"+query, nil)
		req.SetPathValue("id", sb.ID)
		w := httptest.NewRecorder()
		server.getSandboxTraffic(w, req)
		if n == 0 {
			if w.Code != 400 {
				t.Errorf("query %q status %d", query, w.Code)
			}
			continue
		}
		var body struct{ Traffic TrafficReport }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Traffic.Days) != n || body.Traffic.SandboxID != sb.ID {
			t.Errorf("query %q status %d response %s", query, w.Code, w.Body.String())
		}
	}
}
