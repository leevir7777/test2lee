package sbx

import (
	"context"
	"encoding/json"
	"time"
)

// Only a literal empty URL is eligible. A missing or null CDP field must
// still fail the normal pinned target comparison, never enter the exception.
func (t *checkTab) UnmarshalJSON(data []byte) error {
	var info struct {
		Type, TargetID string
		URL            *string
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return err
	}
	*t = checkTab{Type: info.Type, TargetID: info.TargetID, URL: "<missing>"}
	if info.URL != nil {
		t.URL = *info.URL
	}
	return nil
}

// A transient blank is the only permitted discrepancy, and only on the first
// observation. Require the entire set of original page IDs, in any order.
func (w *browserDocumentWatch) commitTargets(list []checkTab, empty int) bool {
	var seen [5]bool
	for _, tab := range list {
		i := w.pinnedIndex(tab.TargetID)
		if tab.Type != "page" {
			if i >= 0 {
				return false
			}
			continue
		}
		if i < 0 || seen[i] {
			return false
		}
		want := w.targets[i]
		if i == empty {
			want = ""
		}
		if tab.URL != want {
			return false
		}
		seen[i] = true
	}
	for i := range w.targets {
		if !seen[i] {
			return false
		}
	}
	return true
}

func (w *browserDocumentWatch) awaitOriginalCommit(ctx context.Context, i int) bool {
	// The locale worker replies on a separate pipe. Keep the other original
	// replies for their normal inspection. Never infer a commit from the frame.
	for w.events[i].Code == 0 {
		select {
		case <-ctx.Done():
			return false
		case e, ok := <-w.reports:
			if !ok || e.Index < 0 || e.Index >= len(w.targets) || w.events[e.Index].Code != 0 || e.Code < pageCommitted || e.Code > pageObserver {
				return false
			}
			w.events[e.Index] = e
		}
	}
	e := w.events[i]
	return ctx.Err() == nil && e.Index == i && e.Code == pageCommitted && e.ElapsedMS > 0 && e.ElapsedMS <= 70000
}

// Chromium can publish the requested URL, then an empty string at document
// commit. Re-read the same temporary browser once. Never rewrite the observed
// URL, re-navigate, accept a blank document or use this as success evidence.
func (w *browserDocumentWatch) recheckEmptyCommit(parent context.Context, list []checkTab, cause error) ([]bool, error) {
	issue, ok := cause.(*browserDocumentIssue)
	if !ok || issue.reason != docTargetChanged || issue.page < 1 || issue.page > len(w.targets) ||
		!isBrowserCheckSet(w.targets) || w.session == nil || w.reports == nil || w.expired || w.commitRecheck ||
		w.retried != [5]bool{} || w.firstTimeout != [5]int64{} || parent.Err() != nil {
		return nil, cause
	}
	i := issue.page - 1
	if w.first[i] != nil || w.headers[i] != 0 || !w.commitTargets(list, i) {
		return nil, cause
	}
	w.commitRecheck = true
	ctx, cancel := context.WithTimeout(parent, 550*time.Millisecond)
	defer cancel()
	if !w.awaitOriginalCommit(ctx, i) || !w.attachTab(ctx, i) {
		return nil, cause
	}
	event := w.events[i]
	var tree struct {
		FrameTree struct {
			Frame struct{ URL, URLFragment, UnreachableURL, ParentID string }
		}
	}
	if !w.call(ctx, w.attached[i], "Page.getFrameTree", nil, &tree) {
		return nil, cause
	}
	frame := tree.FrameTree.Frame
	if frame.URL != w.targets[i] || frame.URLFragment != "" || frame.UnreachableURL != "" || frame.ParentID != "" {
		return nil, cause
	}
	var current struct{ TargetInfos []checkTab }
	if !w.call(ctx, "", "Target.getTargets", nil, &current) || ctx.Err() != nil {
		return nil, cause
	}
	w.collectEvents()
	if w.first[i] != nil || w.headers[i] != 0 || w.events[i] != event || !w.commitTargets(current.TargetInfos, -1) || ctx.Err() != nil {
		return nil, cause
	}
	return w.index(current.TargetInfos)
}
