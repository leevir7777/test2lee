package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSubscriptionPreviewChangesAndStaleConfirm(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub_preview_changes"
	old := faultInjectCreateEgress(t, svc, "旧节点", "trojan://oldp@example.com:443#oldp", subID)
	srv := p106SubscriptionServer(t, "trojan://newp@example.com:443#newp\n")
	faultInjectSaveSubscription(t, svc, Subscription{
		ID: subID, Name: "预览变更", URL: srv.URL, EgressIDs: []string{old.ID}, Revision: 0,
	})

	diff, err := svc.RefreshSubscription(subID, true)
	if err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	if !diff.Preview {
		t.Fatal("preview flag not set")
	}
	if diff.PreviewRevision != 0 {
		t.Fatalf("preview revision must be the committed revision 0, got %d", diff.PreviewRevision)
	}
	if diff.Added != 1 || diff.Removed != 1 {
		t.Fatalf("unexpected counts: added=%d removed=%d changes=%+v", diff.Added, diff.Removed, diff.Changes)
	}
	kinds := map[string]int{}
	for _, c := range diff.Changes {
		kinds[c.Type]++
		if c.Name == "" && c.Type != "removed" {
			t.Fatalf("change missing name: %+v", c)
		}
	}
	if kinds["added"] != 1 || kinds["removed"] != 1 {
		t.Fatalf("expected one added and one removed row, got %+v", diff.Changes)
	}
	// Preview must not bump the revision or detach the old node.
	cur, err := svc.GetSubscription(subID)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Revision != 0 {
		t.Fatalf("preview mutated revision to %d", cur.Revision)
	}
	if got := svc.EgressMeta(old.ID).SubscriptionID; got != subID {
		t.Fatalf("preview detached old node, owner=%q", got)
	}

	// Confirming against a stale revision must be rejected before any commit.
	_, err = svc.ConfirmSubscriptionRefresh(subID, 99)
	if !errors.Is(err, ErrSubscriptionRevisionStale) {
		t.Fatalf("expected stale revision error, got %v", err)
	}

	// Confirming against the previewed revision applies the same plan.
	applied, err := svc.ConfirmSubscriptionRefresh(subID, 0)
	if err != nil {
		t.Fatalf("confirm with current revision failed: %v", err)
	}
	if applied.Added != 1 || applied.Removed != 1 {
		t.Fatalf("applied diff wrong: %+v", applied)
	}
	cur, _ = svc.GetSubscription(subID)
	if cur.Revision != 1 {
		t.Fatalf("confirm should bump revision, got %d", cur.Revision)
	}
}

func TestSubscriptionPreviewReportsCrossSubscriptionConflict(t *testing.T) {
	svc := newFeatureService(t)
	ownerSub := "sub_owner"
	otherSub := "sub_other"
	srv := p106SubscriptionServer(t, "trojan://shared@example.com:443#shared\n")
	faultInjectSaveSubscription(t, svc, Subscription{
		ID: ownerSub, Name: "归属订阅", URL: srv.URL, Revision: 0,
	})
	// Commit the shared node under the first subscription.
	if _, err := svc.RefreshSubscription(ownerSub, false); err != nil {
		t.Fatalf("owner refresh failed: %v", err)
	}
	faultInjectSaveSubscription(t, svc, Subscription{
		ID: otherSub, Name: "冲突订阅", URL: srv.URL, Revision: 0,
	})

	diff, err := svc.RefreshSubscription(otherSub, true)
	if err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	if diff.Conflicts != 1 {
		t.Fatalf("expected 1 conflict, got %d changes=%+v", diff.Conflicts, diff.Changes)
	}
	found := false
	for _, c := range diff.Changes {
		if c.Type == "conflict" && strings.Contains(c.Detail, ownerSub) {
			found = true
		}
	}
	if !found {
		t.Fatalf("conflict row should name owner subscription: %+v", diff.Changes)
	}
}

func TestValidatePackSelection(t *testing.T) {
	pack := SessionPack{Entries: []SessionPackEntry{
		{SessionID: "aaa"}, {SessionID: "bbb"},
	}}
	if _, err := validatePackSelection(pack, map[string]bool{}); err == nil {
		t.Fatal("empty selection must be rejected")
	}
	if _, err := validatePackSelection(pack, map[string]bool{"zzz": true}); err == nil {
		t.Fatal("unknown session id must be rejected")
	}
	if _, err := validatePackSelection(pack, map[string]bool{"bad id": true}); err == nil {
		t.Fatal("illegal session id must be rejected")
	}
	ids, err := validatePackSelection(pack, map[string]bool{"bbb": true, "aaa": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != "aaa" || ids[1] != "bbb" {
		t.Fatalf("sorted allowlist wrong: %v", ids)
	}
	if !safeSessionID("abc-1_2.3") {
		t.Fatal("expected safe session id to be accepted")
	}
	if safeSessionID("../etc") {
		t.Fatal("path traversal id must be rejected")
	}
}

func TestImportScriptHonorsSelectionAllowlist(t *testing.T) {
	script := importScript("/tmp/pack.tar.gz", "aaa bbb")
	if !strings.Contains(script, "ONLY_IDS=") {
		t.Fatal("script must carry ONLY_IDS")
	}
	if !strings.Contains(script, `case " $ONLY_IDS " in`) {
		t.Fatal("script must skip ids outside the allowlist")
	}
	// Empty selection must not inject a allowlist that blocks everything.
	all := importScript("/tmp/pack.tar.gz", "")
	if strings.Contains(all, "ONLY_IDS=") && !strings.Contains(all, `ONLY_IDS=""`) {
		t.Fatal("empty allowlist should be an empty quoted assignment")
	}
}

func TestGeneratedDownloadAllowsSessionPacks(t *testing.T) {
	svc := newFeatureService(t)
	packDir := filepath.Join(svc.Paths.Local, "session-packs")
	if err := os.MkdirAll(packDir, 0o700); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(packDir, "upload-x.tar.gz")
	if err := os.WriteFile(packPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	url, err := svc.GeneratedDownloadURL(packPath)
	if err != nil {
		t.Fatalf("pack download url: %v", err)
	}
	if !strings.HasPrefix(url, "/api/download/generated?file=packs/") {
		t.Fatalf("unexpected download url: %s", url)
	}
	raw := strings.TrimPrefix(url, "/api/download/generated?file=")
	resolved, err := svc.ResolveGeneratedDownload(raw)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if filepath.Clean(resolved) != filepath.Clean(packPath) {
		t.Fatalf("resolved path mismatch: %s", resolved)
	}

	// Traversal and non-archive/non-export extensions stay blocked.
	if _, err := svc.ResolveGeneratedDownload("packs/../update-control.db"); err == nil {
		t.Fatal("traversal must be rejected")
	}
	if _, err := svc.ResolveGeneratedDownload("packs/secret.db"); err == nil {
		t.Fatal(".db must not be downloadable")
	}
	if _, err := svc.ResolveGeneratedDownload("packs/../bookmarks/keep.json"); err == nil {
		t.Fatal("cross-root traversal must be rejected")
	}
}
