package sbx

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func faultInjectCreateEgress(t *testing.T, svc *Service, name, link, subID string) *Egress {
	t.Helper()
	e, err := NewEgress(name, link)
	if err != nil {
		t.Fatal(err)
	}
	e.Name, e.EgressLabel = name, name
	if err := svc.Store.CreateEgress(e); err != nil {
		t.Fatal(err)
	}
	if err := svc.saveEgressMeta(e.ID, EgressMeta{SubscriptionID: subID}); err != nil {
		t.Fatal(err)
	}
	return e
}

func faultInjectSaveSubscription(t *testing.T, svc *Service, sub Subscription) {
	t.Helper()
	b, err := json.Marshal(sub)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(subscriptionKey+sub.ID, string(b)); err != nil {
		t.Fatal(err)
	}
}

func TestFaultInject0227SubscriptionOversizedExplicitErrorAndNoMutation(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub_oversize"
	old := faultInjectCreateEgress(t, svc, "订阅旧节点", "trojan://old@example.com:443#old", subID)
	manual := faultInjectCreateEgress(t, svc, "手工节点", "trojan://manual@example.com:443#manual", "")
	faultInjectSaveSubscription(t, svc, Subscription{ID: subID, Name: "超限订阅", URL: "http://127.0.0.1/invalid", EgressIDs: []string{old.ID}})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, (8<<20)+1))
	}))
	defer server.Close()
	sub := Subscription{ID: subID, Name: "超限订阅", URL: server.URL, EgressIDs: []string{old.ID}}
	faultInjectSaveSubscription(t, svc, sub)

	_, err := fetchSubscriptionContent(server.URL)
	if err == nil || !strings.Contains(err.Error(), "8 MiB") {
		t.Fatalf("oversized subscription must fail explicitly, got %v", err)
	}
	diff, err := svc.RefreshSubscription(subID, false)
	if err == nil || !strings.Contains(err.Error(), "8 MiB") {
		t.Fatalf("refresh oversized must fail, got diff=%+v err=%v", diff, err)
	}
	if _, err := svc.Store.GetEgress(old.ID); err != nil {
		t.Fatalf("old subscription node removed: %v", err)
	}
	if _, err := svc.Store.GetEgress(manual.ID); err != nil {
		t.Fatalf("manual node removed: %v", err)
	}
	if got := svc.EgressMeta(old.ID).SubscriptionID; got != subID {
		t.Fatalf("old ownership changed to %q", got)
	}
}

func TestFaultInject0227SubscriptionInterruptAndBadContentKeepOwnAndManualNodes(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub_failed_refresh"
	old := faultInjectCreateEgress(t, svc, "订阅旧节点", "trojan://old@example.com:443#old", subID)
	manual := faultInjectCreateEgress(t, svc, "并发手工节点", "trojan://manual@example.com:443#manual", "")
	otherSub := faultInjectCreateEgress(t, svc, "其他订阅", "trojan://other@example.com:443#other", "sub_other")
	faultInjectSaveSubscription(t, svc, Subscription{ID: subID, Name: "失败订阅", URL: "http://127.0.0.1/invalid", EgressIDs: []string{old.ID}})

	interrupt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "trojan://partial@example.com:443#partial\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer interrupt.Close()

	_, err := svc.RefreshSubscription(subID, false)
	if err == nil {
		t.Fatal("interrupted download must fail")
	}
	for _, e := range []*Egress{old, manual, otherSub} {
		if _, gerr := svc.Store.GetEgress(e.ID); gerr != nil {
			t.Fatalf("node %s lost after interrupt: %v", e.ID, gerr)
		}
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "this is not a subscription node\n")
	}))
	defer bad.Close()
	sub, err := svc.GetSubscription(subID)
	if err != nil {
		t.Fatal(err)
	}
	sub.URL = bad.URL
	faultInjectSaveSubscription(t, svc, sub)

	diff, err := svc.RefreshSubscription(subID, false)
	if err == nil {
		t.Fatalf("bad content must fail, diff=%+v", diff)
	}
	if _, err := svc.Store.GetEgress(old.ID); err != nil {
		t.Fatalf("old subscription node lost after bad content: %v", err)
	}
	if _, err := svc.Store.GetEgress(manual.ID); err != nil {
		t.Fatalf("manual node lost after bad content: %v", err)
	}
	if svc.EgressMeta(old.ID).SubscriptionID != subID {
		t.Fatal("old subscription ownership changed")
	}
	if svc.EgressMeta(manual.ID).SubscriptionID != "" {
		t.Fatal("manual node was assigned to failed subscription")
	}
	if svc.EgressMeta(otherSub.ID).SubscriptionID != "sub_other" {
		t.Fatal("other subscription ownership changed")
	}
}

func TestFaultInject0227SubscriptionSnapshotRestoreOnlyOwnRows(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub_restore_scope"
	old := faultInjectCreateEgress(t, svc, "旧订阅", "trojan://old@example.com:443#old", subID)
	manual := faultInjectCreateEgress(t, svc, "手工新增", "trojan://manual@example.com:443#manual", "")

	snap, err := svc.snapshotSubscription(subID)
	if err != nil {
		t.Fatal(err)
	}
	// A failed transaction created a replacement row for this subscription.
	created := faultInjectCreateEgress(t, svc, "新订阅", "trojan://new@example.com:443#new", subID)
	// A concurrently added manual row must be outside the snapshot scope.
	concurrentManual := faultInjectCreateEgress(t, svc, "并发手工", "trojan://concurrent@example.com:443#concurrent", "")

	if err := svc.restoreSubscriptionSnapshot(subID, snap); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.GetEgress(created.ID); err == nil {
		t.Fatal("created subscription row was not removed by restore")
	}
	if _, err := svc.Store.GetEgress(old.ID); err != nil {
		t.Fatalf("old subscription row not restored: %v", err)
	}
	for _, e := range []*Egress{manual, concurrentManual} {
		if _, err := svc.Store.GetEgress(e.ID); err != nil {
			t.Fatalf("manual row %s deleted by subscription restore: %v", e.ID, err)
		}
		if svc.EgressMeta(e.ID).SubscriptionID != "" {
			t.Fatalf("manual row %s ownership changed", e.ID)
		}
	}
}
