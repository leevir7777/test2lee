package sbx

import (
	"context"
	"slices"
	"time"
)

const chromiumCheckErrorURL = "chrome-error://chromewebdata/"

func (w *browserDocumentWatch) failedFrame(ctx context.Context, i int) bool {
	var tree struct {
		FrameTree struct {
			Frame struct{ URL, UnreachableURL string }
		}
	}
	if !w.attachTab(ctx, i) || !w.call(ctx, w.attached[i], "Page.getFrameTree", nil, &tree) {
		return false
	}
	frame := tree.FrameTree.Frame
	return frame.UnreachableURL == w.targets[i] && (frame.URL == chromiumCheckErrorURL || frame.URL == w.targets[i])
}

// The target list and the worker's Page.navigate replies arrive on separate
// channels. Allow one observation tick for a racing reply, never infer a
// timeout from an error URL or from the absence of a reply.
func (w *browserDocumentWatch) timeoutEvidence(ctx context.Context, i int) bool {
	w.collectEvents()
	if w.events[i].Code == 0 && w.retried[i] && w.firstTimeout[i] > 0 {
		// The verified error frame can remain visible until the retry commits.
		return true
	}
	if w.events[i].Code == 0 {
		grace, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
		defer cancel()
		for w.events[i].Code == 0 {
			select {
			case <-grace.Done():
				return false
			case e, ok := <-w.reports:
				if !ok || e.Index < 0 || e.Index >= len(w.targets) || w.events[e.Index].Code != 0 {
					return false
				}
				w.events[e.Index] = e
			}
		}
	}
	e := w.events[i]
	return e.Index == i && e.Code == pageTimedOut && e.ElapsedMS > 0 && e.ElapsedMS <= 70000
}

// A Chromium error page can stand in for its pinned target for identity
// accounting only. It can neither establish a new pin nor supply a document.
func (w *browserDocumentWatch) indexReadableTabs(ctx context.Context, list []checkTab) ([]bool, error) {
	var failed [5]bool
	tabs := list
	for j, tab := range list {
		if tab.Type != "page" || tab.URL != chromiumCheckErrorURL || tab.TargetID == "" {
			continue
		}
		i := slices.Index(w.ids[:], tab.TargetID)
		if i < 0 {
			continue // Never match unpinned error pages by their order or URL.
		}
		if i >= len(w.targets) || !isBrowserCheckSet(w.targets) || w.reports == nil {
			return nil, w.documentIssue(i, docErrorPageUnverified)
		}
		if w.first[i] != nil || w.headers[i] != 0 {
			return nil, w.documentIssue(i, docNavigationConflict)
		}
		if !w.failedFrame(ctx, i) {
			return nil, w.documentIssue(i, docErrorPageUnverified)
		}
		for k, other := range list {
			if k != j && other.Type == "page" && (other.TargetID == tab.TargetID || other.URL == w.targets[i]) {
				return nil, w.documentIssue(i, docDuplicateTarget)
			}
		}
		if !w.timeoutEvidence(ctx, i) {
			return nil, w.errorPageIssue(i)
		}
		if failed == [5]bool{} {
			tabs = slices.Clone(list)
		}
		tabs[j].URL = w.targets[i]
		failed[i] = true
	}
	seen, err := w.index(tabs)
	if err != nil {
		if failed == [5]bool{} {
			return w.recheckEmptyCommit(ctx, list, err)
		}
		return nil, err
	}
	for i := range seen {
		seen[i] = seen[i] && !failed[i]
	}
	return seen, nil
}

// Revisit only a known Chromium timeout in an isolated diagnostic tab.
// No retry for a missing observer event, a TLS refusal, HTTP status,
// redirect, disappeared tab, changed route or the user's own browser.
func (w *browserDocumentWatch) timeoutCandidates() []int {
	if !isBrowserCheckSet(w.targets) || w.expired || w.reports == nil {
		return nil
	}
	var ids []int
	for i := range w.targets {
		e := w.events[i]
		if w.retried[i] || e.Code == 0 || e.Index != i {
			return nil
		}
		switch e.Code {
		case pageCommitted, pageHTTP:
		case pageTimedOut:
			if e.ElapsedMS > 0 && w.ids[i] != "" && w.first[i] == nil && w.headers[i] == 0 && !w.inspecting[i] {
				ids = append(ids, i)
			}
		default:
			return nil
		}
	}
	return ids
}

func (w *browserDocumentWatch) retryTimedOut(ctx context.Context, valid func() bool) error {
	w.collectEvents()
	candidates := w.timeoutCandidates()
	if len(candidates) == 0 || ctx.Err() != nil {
		return ctx.Err()
	}
	if !valid() {
		return errCheckDocumentChanged
	}
	// Keep the original session, targets and source documents pinned. A
	// Chromium error document is eligible only for the exact failed URL.
	var tabs struct{ TargetInfos []checkTab }
	if !w.call(ctx, "", "Target.getTargets", nil, &tabs) || tabs.TargetInfos == nil {
		return ctx.Err()
	}
	if _, err := w.indexReadableTabs(ctx, tabs.TargetInfos); err != nil {
		return err
	}
	replies := make(chan browserPageEvent, len(candidates))
	count := 0
	for _, i := range candidates {
		// Recheck on the same session immediately before the sole retry.
		if !w.failedFrame(ctx, i) {
			continue
		}
		if !valid() || ctx.Err() != nil {
			return errCheckDocumentChanged
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 4*time.Second {
			break
		}
		if err := w.session.observeCheckNavigation(i, w.attached[i], w.targets[i], replies); err != nil {
			return err
		}
		w.retried[i] = true
		w.firstTimeout[i] = w.events[i].ElapsedMS
		w.events[i] = browserPageEvent{}
		count++
	}
	if count == 0 {
		return ctx.Err()
	}
	w.reports = replies
	return w.wait(ctx)
}
