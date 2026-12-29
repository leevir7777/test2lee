package sbx

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func selector34Content(names ...string) []byte {
	var links []string
	for i, name := range names {
		links = append(links, strings.Replace(import20Link(name, 0, ""), "fixture.example.invalid", fmt.Sprintf("selector-%d.example.invalid", i), 1))
	}
	return []byte(strings.Join(links, "\n"))
}

func TestSubscriptionSelector34StableRuntime(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sub := Subscription{ID: NewID(), Name: "fixture"}
	apply := func(preview bool, names ...string) {
		t.Helper()
		_, err := svc.applySubscriptionBody(&sub, selector34Content(names...), preview)
		if err != nil {
			t.Fatal(err)
		}
	}
	apply(false, "shared", "shared", "DIRECT")
	if len(sub.EgressIDs) != 3 {
		t.Fatal("distinct routes were merged")
	}
	ids := append([]string(nil), sub.EgressIDs...)
	sb := newFeatureSandbox(t, svc, ids[1])
	sb.Status = StatusRunning
	sb.EgressLabel = "shared"
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	for i, idx := range []int{0, 2} {
		if err := svc.Store.addLine(sb.ID, ids[idx], i+1); err != nil {
			t.Fatal(err)
		}
	}
	runtimeSnapshot := func(s *Service) []byte {
		t.Helper()
		pool, err := s.poolEgresses(sb)
		if err != nil {
			t.Fatal(err)
		}
		nodes, names, _, skipped := clashNodes(pool)
		if len(skipped) != 0 || len(nodes) != 3 {
			t.Fatal("missing nodes")
		}
		plan, err := planXrayRoutes(pool)
		if err != nil || len(plan) != 3 {
			t.Fatal("missing relay plan")
		}
		result := renderClashConfig(Ports{}, nodes, names, "fixture", "fixture", "fixture", nil, nil)
		for i, entry := range plan {
			if entry.name != names[i] {
				t.Fatal("selector / relay mismatch")
			}
			result = append(result, renderXrayConfig(12000+i, entry.outbound)...)
		}
		return result
	}
	before := runtimeSnapshot(svc)
	apply(true, "next", "DIRECT", "next")
	if !bytes.Equal(before, runtimeSnapshot(svc)) {
		t.Fatal("preview changed runtime")
	}
	apply(false, "next", "DIRECT", "next")
	if !reflect.DeepEqual(ids, sub.EgressIDs) {
		t.Fatal("renamed nodes received new IDs")
	}
	if !bytes.Equal(before, runtimeSnapshot(svc)) {
		t.Fatal("display-only subscription change invalidated the running configuration")
	}
	checkDisplay := func(s *Service, selectedLabel string, labels []string) {
		t.Helper()
		r, err := s.Nodes(sb.ID)
		if err != nil || len(r.Nodes) != 3 || r.Selected != labels[0] {
			t.Fatalf("wrong selected display label %q err=%v", r.Selected, err)
		}
		box, err := s.Store.GetSandbox(sb.ID)
		if err != nil || box.EgressLabel != selectedLabel {
			t.Fatal("stale sandbox label")
		}
		pool, err := s.poolEgresses(sb)
		if err != nil {
			t.Fatal(err)
		}
		for i, label := range labels {
			n := r.Nodes[i]
			if n.selectorName != []string{"shared", "shared (2)", "DIRECT (2)"}[i] {
				t.Fatalf("controller delay target changed for node %d", i)
			}
			if n.Name != label || n.Active != (i == 0) || n.EgressID != pool[i].ID || nodeChoiceID(pool, label, false) != pool[i].ID {
				t.Fatalf("invalid display selection at %d", i)
			}
		}
	}
	checkDisplay(svc, "DIRECT", []string{"DIRECT (2)", "next", "next (2)"})
	sb.Status = StatusStopped
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	apply(false, "shared", "new", "shared")
	checkDisplay(svc, "new", []string{"new", "shared", "shared (2)"})
	second, err := OpenStore(filepath.Join(svc.Paths.Local, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := second.db.Exec("PRAGMA query_only = ON"); err != nil {
		t.Fatal(err)
	}
	readOnly := &Service{Store: second, Paths: svc.Paths}
	checkDisplay(readOnly, "new", []string{"new", "shared", "shared (2)"})
	if !bytes.Equal(before, runtimeSnapshot(readOnly)) {
		t.Fatal("selector base lost after reopen")
	}
	t.Log("stable selector and relay plan across repeated rename, duplicates, reserved names, stop and query-only reopen")
}

func TestSubscriptionSelector34Atomic(t *testing.T) {
	svc := newFeatureService(t)
	sub := Subscription{ID: NewID(), Name: "fixture"}
	if _, err := svc.applySubscriptionBody(&sub, selector34Content("first"), false); err != nil {
		t.Fatal(err)
	}
	id := sub.EgressIDs[0]
	sb := newFeatureSandbox(t, svc, id)
	sb.EgressLabel = "first"
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	stale := sub
	if err := svc.Store.CommitSubscriptionRefresh(&sub, sub.Revision, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.applySubscriptionBody(&stale, selector34Content("failed"), false); !errors.Is(err, ErrSubscriptionRevisionConflict) {
		t.Fatalf("expected revision conflict, got %v", err)
	}
	box, err := svc.Store.GetSandbox(sb.ID)
	if err != nil || box.EgressLabel != "first" || svc.clashNameOf(box, id) != "first" {
		t.Fatal("failed rename escaped transaction")
	}
	eg, err := svc.Store.GetEgress(id)
	if err != nil || eg.Name != "first" || eg.selectorBase != "" {
		t.Fatal("failed rename updated display name")
	}
	if _, err := svc.applySubscriptionBody(&sub, selector34Content("final"), false); err != nil {
		t.Fatal(err)
	}
	if svc.clashNameOf(box, id) != "first" {
		t.Fatal("lost controller name")
	}
	eg, err = svc.Store.GetEgress(id)
	if err != nil || eg.selectorBase != "first" || eg.Name != "final" {
		t.Fatal("selector and display name not committed together")
	}
	stage := newFeatureService(t)
	if err := stage.Store.CreateEgress(eg); err != nil {
		t.Fatal(err)
	}
	copy, err := stage.Store.GetEgress(id)
	if err != nil || copy.selectorBase != eg.selectorBase {
		t.Fatal("manual edit staging copy lost its selector")
	}
	if err := stage.Store.DeleteEgress(id); err != nil {
		t.Fatal(err)
	}
	if value, err := stage.Store.Setting(selectorBasePrefix + id); err != nil || value != "" {
		t.Fatal("selector survived node deletion")
	}
}

func TestSubscriptionSelector34ConfigurationIdentity(t *testing.T) {
	s := newFeatureService(t)
	s.Paths.Roaming = s.Paths.Local
	sub := Subscription{ID: NewID(), Name: "fixture"}
	rename := func(label string) {
		t.Helper()
		content := []byte("proxies:\n  - {name: " + label + ", type: socks5, server: demo.example.invalid, port: 12345}\n")
		if _, err := s.applySubscriptionBody(&sub, content, false); err != nil || len(sub.EgressIDs) != 1 {
			t.Fatalf("bad synthetic subscription: %v", err)
		}
	}
	rename("initial")
	sb := newFeatureSandbox(t, s, sub.EgressIDs[0])
	sb.Status = StatusRunning
	if err := s.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	// No process or socket is opened. This exercises exactly the local
	// config check invoked after controller ownership has been established.
	p := Ports{BrowserSocks: 17001, ClashAPI: 17002}
	dir := s.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pool, err := s.poolEgresses(sb)
	if err != nil {
		t.Fatal(err)
	}
	nodes, names, _, _ := clashNodes(pool)
	if len(nodes) != 1 {
		t.Fatal("missing test node")
	}
	write := func() {
		buf := renderClashConfig(p, nodes, names, "fixture", "fixture", clashSecret(sb), nil, nil)
		path := filepath.Join(dir, "host-clash.yaml")
		if err := os.WriteFile(path, buf, 0600); err != nil {
			t.Fatal(err)
		}
		rec := &ProxyPIDRecord{PID: 12345, ConfigPath: path, ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256(buf))}
		if err := writeProxyPIDRecordAtomic(clashPIDPath(dir), rec); err != nil {
			t.Fatal(err)
		}
	}
	write()
	for _, name := range []string{"initial", "new-label", "another-label"} {
		if name != "initial" {
			rename(name)
		}
		got, err := s.confirmClashOutbound(sb, p)
		if err != nil || got != "initial" {
			t.Fatalf("controller proof rejected after display rename: %v", err)
		}
		eg, err := s.Store.GetEgress(sb.CustomEgressID)
		if err != nil || eg.Name != name || eg.ProxyConfigJSON != pool[0].ProxyConfigJSON {
			t.Fatal("display changed the stored outbound")
		}
		public, _ := json.Marshal(egressView(eg))
		if name != "initial" && bytes.Contains(public, []byte("initial")) {
			t.Fatal("internal selector leaked into node display")
		}
	}
	nodes[0]["server"] = "different.example.invalid"
	write()
	if _, err := s.confirmClashOutbound(sb, p); err == nil {
		t.Fatal("same selector incorrectly accepted a different outbound")
	}
}
