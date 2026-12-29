package sbx

import "testing"

func TestUsageAvailabilityClassifiesZeroVsUncollected(t *testing.T) {
	cases := []struct {
		collected, uncollected int
		hasData                bool
		want                   string
	}{
		{0, 2, false, "uncollected"}, // all stopped: not a real zero
		{2, 0, false, "empty"},       // read successfully, genuinely no tokens
		{1, 0, true, "data"},
		{1, 1, false, "empty"}, // at least one collected zero window
	}
	for _, c := range cases {
		if got := usageAvailability(c.collected, c.uncollected, c.hasData); got != c.want {
			t.Fatalf("availability(%d,%d,%v)=%q want %q", c.collected, c.uncollected, c.hasData, got, c.want)
		}
	}
}

func TestUsageSnapshotPersistAndRead(t *testing.T) {
	svc := newFeatureService(t)
	agg := UsageAggregate{Days: 30, Collected: 2, HasData: true, Totals: UsageTotals{Messages: 5, TotalTokens: 1234}}
	if err := svc.saveUsageSnapshot(agg); err != nil {
		t.Fatal(err)
	}
	got, ok := svc.LastUsageSnapshot()
	if !ok {
		t.Fatal("snapshot should exist")
	}
	if got.Stale != true || got.Totals.TotalTokens != 1234 || got.Collected != 2 {
		t.Fatalf("snapshot mismatch: %+v", got)
	}
}
