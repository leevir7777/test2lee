package sbx

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestTraffic15NoDoubleChargeOnRestart(t *testing.T) {
	first := newFeatureService(t)
	sb := newFeatureSandbox(t, first, "route-a")
	proc := trafficInstance{11, 998}
	if err := first.recordProxyTraffic(sb, 120, 700, proc); err != nil {
		t.Fatal(err)
	}
	// A new CLI/GUI has its own in-memory sampler, but the same store.
	second := &Service{Paths: first.Paths, Store: first.Store}
	if e := second.recordProxyTraffic(sb, 120, 700, proc); e != nil {
		t.Fatal(e)
	}
	if e := second.recordProxyTraffic(sb, 0, 0, proc); e == nil {
		t.Error("unverified counter reset accepted")
	}
	if e := second.recordProxyTraffic(sb, 140, 710, proc); e != nil {
		t.Fatal(e)
	}
	r, err := first.Traffic(sb.ID)
	if err != nil || r.Today.UpBytes != 140 || r.Today.DownBytes != 710 {
		t.Fatalf("same controller after UI restart or missing sample: got %d/%d, want 140/710; err=%v", r.Today.UpBytes, r.Today.DownBytes, err)
	}
}

func TestTraffic15IncompleteCountersNotZero(t *testing.T) {
	for i, body := range []string{`{}`, `null`, `{"uploadTotal":44}`, `{"downloadTotal":null,"uploadTotal":0}`, `{"downloadTotal":22,"uploadTotal":34} {}`, `{"downloadTotal":4,"uploadTotal":-1}`, `{"downloadTotal":0,"uploadTotal":0}`} {
		svr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
		u, _ := url.Parse(svr.URL)
		port, _ := strconv.Atoi(u.Port())
		_, _, ok := readClashTotals(port, "")
		svr.Close()
		if ok != (i == 6) {
			t.Errorf("sample %d: accepted=%t", i, ok)
		}
	}
}

func TestTraffic15ConcurrentRestartRollbackSwitch(t *testing.T) {
	a := newFeatureService(t)
	sb := newFeatureSandbox(t, a, "old")
	db, e := OpenStore(filepath.Join(a.Paths.Local, "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	b := &Service{Paths: a.Paths, Store: db}
	proc := trafficInstance{12, 100}
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(s *Service) {
			defer wg.Done()
			if e := s.recordProxyTraffic(sb, 500, 700, proc); e != nil {
				t.Error(e)
			}
		}([]*Service{a, b}[i%2])
	}
	wg.Wait()
	verify := func(route string, up, down uint64) {
		t.Helper()
		buckets, e := db.trafficBuckets("sandbox_id = ? AND egress_id = ?", sb.ID, route)
		if e != nil || len(buckets) != 1 || buckets[0].UpBytes != up || buckets[0].DownBytes != down {
			t.Fatalf("route=%s want %d/%d, got %+v err=%v", route, up, down, buckets, e)
		}
	}
	verify("old", 500, 700)
	if _, e = db.db.Exec("CREATE TRIGGER prevent_cursor BEFORE UPDATE ON settings WHEN NEW.key LIKE 'traffic-checkpoint:%' BEGIN SELECT RAISE(FAIL,'rollback fixture'); END"); e != nil {
		t.Fatal(e)
	}
	if a.recordProxyTraffic(sb, 560, 750, proc) == nil {
		t.Fatal("write failure ignored")
	}
	verify("old", 500, 700)
	if _, e = db.db.Exec("DROP TRIGGER prevent_cursor"); e != nil {
		t.Fatal(e)
	}
	if e = b.recordProxyTraffic(sb, 560, 750, proc); e != nil {
		t.Fatal(e)
	}
	verify("old", 560, 750)
	old := *sb
	sb.CustomEgressID = "new"
	if e = a.Store.SaveSandbox(sb); e != nil {
		t.Fatal(e)
	}
	if e = b.recordProxyTraffic(&old, 900, 1200, proc); e == nil {
		t.Fatal("late old-line sample accepted")
	}
	if e = a.recordProxyTraffic(sb, 600, 820, proc); e != nil {
		t.Fatal(e)
	}
	if e = a.recordProxyTraffic(sb, 610, 823, proc); e != nil {
		t.Fatal(e)
	}
	verify("new", 10, 3)
	if e = b.recordProxyTraffic(sb, 17, 27, trafficInstance{12, 104}); e != nil {
		t.Fatal(e)
	}
	if e = a.recordProxyTraffic(sb, 730, 960, proc); e == nil {
		t.Fatal("late old PID accepted")
	}
	verify("new", 27, 30)
	verify("old", 560, 750)
	a.cleanupSandboxResidue(sb.ID, false, nil)
	if v, _ := db.Setting(trafficCheckpointKey(sb.ID)); v != "" {
		t.Fatal("cursor not cleared")
	}
	t.Log("24 concurrent samples over two stores counted once; write rollback, new route, PID reuse, stale sample and removal verified")
}

func TestTraffic15UpgradeNoHistoricalReplay(t *testing.T) {
	a := newFeatureService(t)
	sb := newFeatureSandbox(t, a, "old")
	if e := a.Store.addTraffic(sb.ID, sb.CustomEgressID, trafficDay(sb), 500, 700); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := a.recordProxyTraffic(sb, uint64(500+20*i), uint64(700+50*i), trafficInstance{3, 101}); e != nil {
			t.Fatal(e)
		}
	}
	r, e := a.Traffic(sb.ID)
	if e != nil || r.Today.UpBytes != 520 || r.Today.DownBytes != 750 {
		t.Fatal(fmt.Sprint(r.Today), e)
	}
}
