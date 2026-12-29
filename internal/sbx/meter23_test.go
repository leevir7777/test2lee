package sbx

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func meter23Line(at, key string, n int) string {
	return fmt.Sprintf("{\"type\":\"assistant\",\"sessionId\":\"s\",\"timestamp\":%q,\"cwd\":\"/fixture\",\"message\":{\"id\":%q,\"model\":\"model-test\",\"usage\":{\"input_tokens\":%d}}}", at, key, n)
}

func TestMeter23UsageBounds(t *testing.T) {
	now := time.Now().UTC()
	lines := []string{
		meter23Line(now.AddDate(0, 0, -5).Format(time.RFC3339), "x", 30),
		meter23Line(now.Format(time.RFC3339), "x", 3),
		meter23Line(now.AddDate(0, 0, 1).Format(time.RFC3339), "y", 50),
		meter23Line("not-a-time", "z", 7),
	}
	sb := &Sandbox{Timezone: "UTC"}
	for _, r := range []UsageReport{aggregateUsage(sb, lines, 2), filterUsageLines(sb, strings.Join(lines, "\n"), 2, "fixture", "TEST")} {
		if r.Totals.TotalTokens != 3 || r.Totals.Messages != 1 || r.Daily[0].TotalTokens+r.Daily[1].TotalTokens != 3 {
			t.Errorf("outside records counted or visible duplicate dropped: %d tokens for %d messages", r.Totals.TotalTokens, r.Totals.Messages)
		}
	}
}
func TestMeter23CounterReset(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "fixture")
	proc := trafficInstance{101, 2000}
	if err := s.recordProxyTraffic(sb, 100, 150, proc); err != nil {
		t.Fatal(err)
	}
	if err := s.recordProxyTraffic(sb, 0, 0, proc); err == nil {
		t.Error("single lower sample treated as a valid delta")
	}
	if err := s.recordProxyTraffic(sb, 2, 3, proc); err != nil {
		t.Fatalf("sampler did not recover after confirmed restart of counters: %v", err)
	}
	r, err := s.Traffic(sb.ID)
	if err != nil || r.Total.UpBytes != 102 || r.Total.DownBytes != 153 {
		t.Fatal("reset delta lost")
	}
}
func TestMeter23AmbiguousPID(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "fixture")
	if err := s.recordProxyTraffic(sb, 10, 12, trafficInstance{11, 100}); err != nil {
		t.Fatal(err)
	}
	if err := s.recordProxyTraffic(sb, 10, 12, trafficInstance{12, 100}); err == nil {
		t.Fatal("accepted unrelated PID with identical start time")
	}
}

func meter23At(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMeter23CalendarWindows(t *testing.T) {
	for _, tc := range []struct{ name, zone, from, first, second, at, day string }{
		{"leap_day", "Asia/Tokyo", "2024-02-28T14:59:59Z", "2024-02-28T15:00:00Z", "2024-02-29T14:59:59Z", "2024-02-29T15:00:00Z", "2024-02-29"},
		{"spring_23h", "America/New_York", "2025-03-09T04:59:59Z", "2025-03-09T05:00:00Z", "2025-03-10T03:59:59Z", "2025-03-10T04:00:00Z", "2025-03-09"},
		{"fall_25h", "America/New_York", "2025-11-02T03:59:59Z", "2025-11-02T05:30:00Z", "2025-11-02T06:30:00Z", "2025-11-03T05:00:00Z", "2025-11-02"},
		{"year_rollover", "America/Los_Angeles", "2025-12-31T07:59:59Z", "2025-12-31T08:00:00Z", "2026-01-01T07:59:59Z", "2026-01-01T08:00:00Z", "2025-12-31"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFeatureService(t)
			sb := newFeatureSandbox(t, s, "fixture")
			sb.Timezone = tc.zone
			if err := s.Store.SaveSandbox(sb); err != nil {
				t.Fatal(err)
			}
			at := meter23At(t, tc.at)
			lines := []string{
				meter23Line(tc.from, "one", 100), meter23Line(tc.first, "one", 1), meter23Line(tc.second, "two", 2),
				meter23Line(tc.at, "three", 4), meter23Line(tc.at, "three", 4),
				meter23Line(at.Add(time.Nanosecond).Format(time.RFC3339Nano), "future", 90),
				strings.Replace(meter23Line(tc.at, "other", 60), "assistant", "user", 1),
			}
			r := aggregateUsageAt(sb, lines, 2, "fixture", "TEST", at, mustLocation(t, tc.zone))
			if r.Daily[0].Day != tc.day || r.Daily[0].TotalTokens != 3 || r.Daily[1].TotalTokens != 4 || r.Totals.TotalTokens != 7 || r.Totals.Messages != 3 || len(r.Models) != 1 || len(r.Projects) != 1 || r.Models[0].TotalTokens != 7 || r.Projects[0].TotalTokens != 7 {
				t.Fatal("date boundary, repeated hour or filtered token totals incorrect")
			}
			for j, ts := range []string{tc.first, tc.second, tc.at} {
				sampled := meter23At(t, ts)
				if err := s.recordProxyTrafficAt(sb, uint64(j+1)*8, uint64(j+1)*12, trafficInstance{13, 1000}, sampled.Add(-time.Millisecond), sampled); err != nil {
					t.Fatal(err)
				}
			}
			buckets, err := s.Store.trafficBuckets("sandbox_id=?", sb.ID)
			if err != nil || len(buckets) != 2 || buckets[0].Day != tc.day || buckets[0].UpBytes != 16 || buckets[1].UpBytes != 8 || buckets[1].Day != r.Daily[1].Day {
				t.Fatal("traffic drift across local midnight")
			}
		})
	}
}

func TestMeter23MixedZoneSharedExitAndUsage(t *testing.T) {
	s := newFeatureService(t)
	eg := &Egress{ID: "shared", Name: "shared"}
	if err := s.Store.CreateEgress(eg); err != nil {
		t.Fatal(err)
	}
	at := meter23At(t, "2026-01-01T00:30:00Z")
	for n, tz := range []string{"America/Los_Angeles", "Asia/Tokyo"} {
		sb := &Sandbox{ID: fmt.Sprintf("box-%d", n), Name: fmt.Sprintf("box-%d", n), Timezone: tz, Status: StatusRunning, CustomEgressID: eg.ID}
		if err := s.Store.CreateSandbox(sb); err != nil {
			t.Fatal(err)
		}
		for j, x := range []time.Time{at.AddDate(0, 0, -1), at} {
			if err := s.Store.addTraffic(sb.ID, eg.ID, trafficDayAt(sb, x), uint64(1+j), uint64(10+j)); err != nil {
				t.Fatal(err)
			}
		}
		r, err := s.egressTrafficAt(eg.ID, at)
		if err != nil || r.Today.UpBytes != uint64(n+1)*2 || r.Days[5].DownBytes != uint64(n+1)*10 || r.Total.UpBytes != uint64(n+1)*3 || r.Shared != (n == 1) || !r.Running {
			t.Fatalf("wrong local-day aggregate at %d contributors: %v", n+1, err)
		}
		if n == 0 && r.Today.Day != "2025-12-31" {
			t.Fatal("single exit local calendar lost")
		}
	}
	count := 0
	agg, err := s.aggregateUsageAt(1, "fixture", "TEST", at, func(_ *Sandbox, _ string) (string, error) {
		count++
		return strings.Join([]string{meter23Line("2025-12-31T23:59:59Z", "old", 11), meter23Line("2026-01-01T00:01:00Z", "new", 5)}, "\n"), nil
	})
	if err != nil || count != 2 || agg.Totals.TotalTokens != 10 || len(agg.Daily) != 1 || agg.Daily[0].Day != "2026-01-01" || agg.Daily[0].TotalTokens != 10 || agg.Collected != 2 {
		t.Fatal("cross-sandbox UTC daily and total diverged")
	}
}

func TestMeter23ResetOverlapAndOverflow(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "line")
	proc := trafficInstance{100, 1000}
	base := meter23At(t, "2025-11-02T05:30:00Z")
	put := func(a, b int, up, down uint64) error {
		return s.recordProxyTrafficAt(sb, up, down, proc, base.Add(time.Duration(a)*time.Millisecond), base.Add(time.Duration(b)*time.Millisecond))
	}
	if put(0, 1, 100, 200) != nil || !errors.Is(put(2, 3, 0, 0), errTrafficResetPending) || put(4, 5, 7, 10) != nil {
		t.Fatal("confirmed zero did not recover")
	}
	if !errors.Is(put(0, 6, 110, 220), errTrafficSampleOld) {
		t.Fatal("replayed delayed pre-reset totals")
	}
	if put(7, 8, 15, 25) != nil {
		t.Fatal("post-reset growth stopped")
	}
	proc.StartedMS++
	if put(9, 10, 1, 4) != nil {
		t.Fatal("new controller after PID reuse rejected")
	}
	r, err := s.Traffic(sb.ID)
	if err != nil || r.Total.UpBytes != 116 || r.Total.DownBytes != 229 {
		t.Fatal("bad reset/restart accounting")
	}
	if put(11, 12, math.MaxInt64, 12) == nil {
		t.Fatal("overflow committed")
	}
	if put(13, 14, 2, 5) != nil {
		t.Fatal("failed write advanced checkpoint")
	}
	r, err = s.Traffic(sb.ID)
	if err != nil || r.Total.UpBytes != 117 || r.Total.DownBytes != 230 {
		t.Fatal("bad rollback after overflow")
	}
}

func TestMeter23ConcurrentSampling(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "line")
	db, err := OpenStore(filepath.Join(s.Paths.Local, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stores := []*Service{s, {Paths: s.Paths, Store: db}}
	base := meter23At(t, "2026-04-30T15:59:58Z")
	proc := trafficInstance{70, 101}
	var wg sync.WaitGroup
	for n := 1; n <= 96; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc := stores[n%2]
			at := base.Add(time.Duration(n) * time.Millisecond)
			e := svc.recordProxyTrafficAt(sb, uint64(n), uint64(n*2), proc, at, at)
			if e != nil && !errors.Is(e, errTrafficSampleOld) {
				t.Errorf("unexpected sample error: %v", e)
			}
			a := UsageAggregate{Days: 7, Collected: 1, SampledAt: at.UTC().Format(time.RFC3339Nano), Totals: UsageTotals{TotalTokens: uint64(n)}}
			if err := svc.saveUsageSnapshot(a); err != nil {
				t.Errorf("snapshot: %v", err)
			}
		}()
	}
	wg.Wait()
	r, err := s.Traffic(sb.ID)
	a, ok := s.LastUsageSnapshot()
	if err != nil || r.Total.UpBytes != 96 || r.Total.DownBytes != 192 || !ok || a.Totals.TotalTokens != 96 {
		t.Fatal("concurrent deltas duplicated or older snapshot replaced the latest")
	}
	t.Log("96 out-of-order observations and 96 usage snapshots across two independent SQLite connections")
}
