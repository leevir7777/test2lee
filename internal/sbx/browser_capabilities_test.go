package sbx

import "testing"

func TestBrowserCapabilitiesGating(t *testing.T) {
	cases := []struct {
		name                  string
		st                    BrowserStatus
		wantMutate            bool
		wantBookmarksReliable bool
		wantClose             bool
	}{
		{"closed", BrowserStatus{Closed: true, Phase: BrowserPhaseClosed}, true, true, false},
		{"open", BrowserStatus{Open: true, Ready: true}, false, false, true},
		{"unknown", BrowserStatus{Unknown: true}, false, false, true},
		{"pending close", BrowserStatus{Pending: true, Phase: BrowserPhasePending}, false, false, true},
		{"closing", BrowserStatus{Closing: true, Phase: BrowserPhaseClosing}, false, false, true},
		{"close failed", BrowserStatus{Phase: BrowserPhaseFailed, Pending: true}, false, false, true},
	}
	for _, c := range cases {
		got := browserCapabilities(c.st)
		if got.CanMutateProfile != c.wantMutate {
			t.Errorf("%s: CanMutateProfile=%v want %v (label=%s)", c.name, got.CanMutateProfile, c.wantMutate, got.StateLabel)
		}
		if got.BookmarksReliable != c.wantBookmarksReliable {
			t.Errorf("%s: BookmarksReliable=%v want %v", c.name, got.BookmarksReliable, c.wantBookmarksReliable)
		}
		if got.CanClose != c.wantClose {
			t.Errorf("%s: CanClose=%v want %v", c.name, got.CanClose, c.wantClose)
		}
		if got.StateLabel == "" || got.StateLabel == "未知" && c.name == "closed" {
			t.Errorf("%s: bad label %q", c.name, got.StateLabel)
		}
	}
}
