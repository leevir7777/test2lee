package sbx

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type sub23Fixture struct {
	s     *Service
	url   string
	body  atomic.Value
	calls atomic.Int32
}

func sub23New(t *testing.T) *sub23Fixture {
	t.Helper()
	f := &sub23Fixture{s: newFeatureService(t)}
	f.body.Store(guard20URI("old.test.invalid:443", "label"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		_, _ = w.Write([]byte(f.body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL + "/private-source-key?token=secret-fixture"
	return f
}
func (f *sub23Fixture) add(t *testing.T) Subscription {
	t.Helper()
	diff, err := f.s.AddSubscription("fixture", f.url)
	if err != nil {
		t.Fatalf("initial local subscription: %T", err)
	}
	return diff.Subscription
}
func (f *sub23Fixture) open(t *testing.T) *Service {
	t.Helper()
	store, err := OpenStore(filepath.Join(f.s.Paths.Local, "state.db"))
	if err != nil {
		t.Fatal("temporary store unavailable")
	}
	t.Cleanup(func() { _ = store.Close() })
	return &Service{Paths: f.s.Paths, Store: store}
}
func (f *sub23Fixture) checkSaved(t *testing.T, sub Subscription) {
	t.Helper()
	after, err := f.s.GetSubscription(sub.ID)
	if err != nil || after.Revision != sub.Revision || !slices.Equal(after.EgressIDs, sub.EgressIDs) || after.LastError != sub.LastError {
		t.Fatal("a rejected confirmation changed the saved subscription")
	}
	for _, id := range sub.EgressIDs {
		if f.s.EgressMeta(id).SubscriptionID != sub.ID {
			t.Fatal("unexpected ownership change")
		}
	}
}

func sub23Call(t *testing.T, s *Service, id string, preview bool, body string) (int, SubscriptionDiff) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.SetPathValue("id", id)
	r.Header.Set("Content-Type", "application/json")
	server := &Server{backend: s}
	if preview {
		server.refreshSubscription(w, r)
	} else {
		server.confirmSubscription(w, r)
	}
	var result struct {
		Diff  SubscriptionDiff
		Stale bool
	}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatal("bad response")
	}
	if w.Code == 409 && !result.Stale {
		t.Fatal("HTTP conflict missing stale indication")
	}
	for _, private := range []string{"synthetic-id", "private-source-key", "secret-fixture", "vless://"} {
		if bytes.Contains(w.Body.Bytes(), []byte(private)) {
			t.Fatal("private subscription data in API response")
		}
	}
	return w.Code, result.Diff
}

func TestSubscription23RevisionOnlyChangedBody(t *testing.T) {
	f := sub23New(t)
	sub := f.add(t)
	f.body.Store(guard20URI("preview.test.invalid:443", "same-name"))
	preview, p := sub23Call(t, f.s, sub.ID, true, "{\"preview\":true}")
	if preview != 200 || p.PreviewRevision != sub.Revision || p.PreviewDigest == "" {
		t.Fatal("loopback preview rejected")
	}
	payload, _ := json.Marshal(map[string]any{"revision": p.PreviewRevision})
	f.body.Store(guard20URI("changed.test.invalid:443", "same-name"))
	confirm, _ := sub23Call(t, f.s, sub.ID, false, string(payload))
	saved, err := f.s.GetSubscription(sub.ID)
	if err != nil {
		t.Fatal("failed to read fixture")
	}
	t.Logf("revision-only confirmation after provider changed transport: HTTP %d, saved revision %d -> %d", confirm, sub.Revision, saved.Revision)
	if confirm != 409 {
		t.Fatal("revision-only path silently applied unpreviewed transport")
	}
	f.checkSaved(t, sub)
}

func TestSubscription23RestartAndMissingPreview(t *testing.T) {
	f := sub23New(t)
	sub := f.add(t)
	a, err := f.s.RefreshSubscription(sub.ID, true)
	if err != nil {
		t.Fatal("preview failed")
	}
	other := f.open(t)
	before := f.calls.Load()
	_, err = other.ConfirmSubscriptionPreview(sub.ID, a.PreviewRevision, a.PreviewDigest)
	if !errors.Is(err, ErrSubscriptionRevisionStale) {
		t.Fatal("another service accepted the previous instance's preview")
	}
	_, err = other.ConfirmSubscriptionRefresh(sub.ID, a.PreviewRevision)
	if !errors.Is(err, ErrSubscriptionRevisionStale) || f.calls.Load() != before {
		t.Fatal("revision without this instance's preview was accepted or fetched")
	}
	f.checkSaved(t, sub)
	if err := f.s.Store.Close(); err != nil {
		t.Fatal("closing original store failed")
	}
	if err := other.Store.Close(); err != nil {
		t.Fatal("closing second store failed")
	}
	reopened := f.open(t)
	if sub23Confirm(t, reopened, sub.ID, a) != 409 {
		t.Fatal("old preview survived close and reopen")
	}
	newPreview := sub23Preview(t, reopened, sub.ID)
	if sub23Confirm(t, reopened, sub.ID, a) != 409 || sub23Confirm(t, reopened, sub.ID, newPreview) != 200 {
		t.Fatal("old and new tokens mixed across reopen")
	}
}

func sub23Preview(t *testing.T, s *Service, id string) SubscriptionDiff {
	t.Helper()
	status, diff := sub23Call(t, s, id, true, "{\"preview\":true}")
	if status != 200 || len(diff.PreviewDigest) != 64 {
		t.Fatalf("preview HTTP %d, token length %d", status, len(diff.PreviewDigest))
	}
	return diff
}

func sub23Confirm(t *testing.T, s *Service, id string, d SubscriptionDiff) int {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"revision": d.PreviewRevision, "preview_digest": d.PreviewDigest})
	status, _ := sub23Call(t, s, id, false, string(payload))
	return status
}

func TestSubscription23ProtocolAndDirectRefresh(t *testing.T) {
	f := sub23New(t)
	sub := Subscription{ID: NewID(), Name: "legacy", URL: f.url, EgressIDs: []string{}}
	faultInjectSaveSubscription(t, f.s, sub)
	p := sub23Preview(t, f.s, sub.ID)
	before := f.calls.Load()
	for _, bad := range []string{"{}", "{\"revision\":null}", "{\"revision\":-1}", "{\"revision\":0,\"preview_digest\":null}", "{\"revision\":0,\"preview_digest\":\"\"}", "{\"revision\":0,\"preview_digest\":false}"} {
		if status, _ := sub23Call(t, f.s, sub.ID, false, bad); status != 409 {
			t.Fatalf("malformed confirmation HTTP %d", status)
		}
	}
	for _, bad := range []string{"{}", "{\"preview\":null}"} {
		if status, _ := sub23Call(t, f.s, sub.ID, true, bad); status != 400 {
			t.Fatalf("implicit direct refresh HTTP %d", status)
		}
	}
	if f.calls.Load() != before {
		t.Fatal("malformed confirmation or refresh triggered a fetch")
	}
	if status, _ := sub23Call(t, f.s, sub.ID, false, "{\"revision\":0}"); status != 200 {
		t.Fatalf("legacy unchanged revision zero HTTP %d", status)
	}
	if sub23Confirm(t, f.s, sub.ID, p) != 409 {
		t.Fatal("old snapshot replayed after a successful commit")
	}
	f.body.Store(guard20URI("direct.test.invalid:443", "new"))
	if status, d := sub23Call(t, f.s, sub.ID, true, "{\"preview\":false}"); status != 200 || d.Subscription.Revision != 2 {
		t.Fatal("explicit direct refresh no longer works")
	}
	t.Log("unchanged legacy revision zero and explicit direct refresh succeeded; malformed bodies and replays rejected")
}

func TestSubscription23OverlappingPreviewsAndExpiry(t *testing.T) {
	f := sub23New(t)
	sub := f.add(t)
	f.body.Store(guard20URI("first.test.invalid:443", "same"))
	a := sub23Preview(t, f.s, sub.ID)
	if again := sub23Preview(t, f.s, sub.ID); again.PreviewDigest != a.PreviewDigest {
		t.Fatal("identical overlapping previews invalidated each other")
	}
	f.body.Store(guard20URI("second.test.invalid:443", "same"))
	b := sub23Preview(t, f.s, sub.ID)
	if a.PreviewDigest == b.PreviewDigest {
		t.Fatal("different plans got one confirmation token")
	}
	before := f.calls.Load()
	if _, err := f.s.ConfirmSubscriptionRefresh(sub.ID, sub.Revision); !errors.Is(err, ErrSubscriptionRevisionStale) {
		t.Fatal("ambiguous revision-only preview accepted")
	}
	if sub23Confirm(t, f.s, sub.ID, a) != 409 || f.calls.Load() != before {
		t.Fatal("superseded preview fetched or committed")
	}
	f.s.Store.subscriptionPreviews.expire(sub.ID, sub.Revision)
	if sub23Confirm(t, f.s, sub.ID, b) != 409 || f.calls.Load() != before {
		t.Fatal("expired preview fetched or committed")
	}
	f.checkSaved(t, sub)
	c := sub23Preview(t, f.s, sub.ID)
	if c.PreviewDigest == b.PreviewDigest || sub23Confirm(t, f.s, sub.ID, b) != 409 || sub23Confirm(t, f.s, sub.ID, c) != 200 {
		t.Fatal("fresh preview must recover without accepting an old receipt")
	}
	t.Log("ambiguous revision, superseded token and expired token rejected before fetch; explicit fresh preview applied")
}

func TestSubscription23FailedPreviewAndDamagedResponse(t *testing.T) {
	for _, invalid := range []string{"", "# empty", guard20URI("ok.test.invalid:443", "valid") + "\nvless://broken", "<html>failure</html>"} {
		f := sub23New(t)
		sub := f.add(t)
		p := sub23Preview(t, f.s, sub.ID)
		original := f.body.Load().(string)
		f.body.Store(invalid)
		if code := sub23Confirm(t, f.s, sub.ID, p); code != 409 && code != 502 {
			t.Fatalf("invalid upstream accepted HTTP %d", code)
		}
		if code, _ := sub23Call(t, f.s, sub.ID, true, "{\"preview\":true}"); code != 502 {
			t.Fatalf("invalid preview HTTP %d", code)
		}
		f.body.Store(original)
		if sub23Confirm(t, f.s, sub.ID, p) != 409 {
			t.Fatal("a failed preview retained the previous receipt")
		}
		f.checkSaved(t, sub)
	}
}

func TestSubscription23ScopeAndPlanChange(t *testing.T) {
	f := sub23New(t)
	a := f.add(t)
	sa := p106Sandbox(t, f.s, "sbx_test_23a", a.EgressIDs[0])
	f.body.Store(guard20URI("other.test.invalid:443", "other"))
	b := f.add(t)
	sb := p106Sandbox(t, f.s, "sbx_test_23b", b.EgressIDs[0])
	f.body.Store(guard20URI("planned.test.invalid:443", "new"))
	p := sub23Preview(t, f.s, a.ID)
	_ = sub23Preview(t, f.s, b.ID)
	if sub23Confirm(t, f.s, b.ID, p) != 409 {
		t.Fatal("another subscription accepted the same provider body and revision")
	}
	// A third subscription now owns the link. Identical upstream bytes
	// would yield a new conflict, which was not in the original preview.
	_ = f.add(t)
	if sub23Confirm(t, f.s, a.ID, p) != 409 {
		t.Fatal("unpreviewed new conflict accepted")
	}
	for _, sandbox := range []*Sandbox{sa, sb} {
		current, err := f.s.Store.GetSandbox(sandbox.ID)
		if err != nil || current.CustomEgressID != sandbox.CustomEgressID {
			t.Fatal("another sandbox's exit changed")
		}
	}
	f.checkSaved(t, a)
	f.checkSaved(t, b)
	t.Log("foreign receipt and changed local ownership refused; two sandbox selections unchanged")
}

func TestSubscription23ConcurrentConfirm(t *testing.T) {
	f := sub23New(t)
	sub := f.add(t)
	f.body.Store(guard20URI("race.test.invalid:443", "race"))
	other := f.open(t)
	a, b := sub23Preview(t, f.s, sub.ID), sub23Preview(t, other, sub.ID)
	if a.PreviewDigest == b.PreviewDigest {
		t.Fatal("two services shared a confirmation token")
	}
	entered, release := make(chan struct{}, 2), make(chan struct{})
	results := make(chan error, 2)
	run := func(s *Service, p SubscriptionDiff) {
		_, err := s.refreshSubscription(sub.ID, false, &subscriptionExpectation{p.PreviewRevision, p.PreviewDigest}, func(_ string) ([]byte, error) {
			entered <- struct{}{}
			select {
			case <-release:
			case <-t.Context().Done():
				return nil, t.Context().Err()
			}
			return []byte(f.body.Load().(string)), nil
		})
		results <- err
	}
	go run(f.s, a)
	go run(other, b)
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("concurrent confirmations did not reach fetch")
		}
	}
	close(release)
	left, right := <-results, <-results
	if (left == nil) == (right == nil) || !errors.Is(errors.Join(left, right), ErrSubscriptionRevisionStale) {
		t.Fatalf("expected one winner and one stale rejection, got %T and %T", left, right)
	}
	saved, err := other.GetSubscription(sub.ID)
	rows, listErr := other.Store.ListEgresses()
	if err != nil || listErr != nil || len(rows) != 2 || saved.Revision != sub.Revision+1 || len(saved.EgressIDs) != 1 || saved.LastError != "" {
		t.Fatal("replayed write, partial node or stale error marker survived")
	}
	t.Log("two independent connections raced after validation: exactly one revision committed and one stale rejection")
}

func TestSubscription23ChangesDuringConfirmation(t *testing.T) {
	for _, mode := range []string{"source", "deleted", "expired", "superseded"} {
		t.Run(mode, func(t *testing.T) {
			f := sub23New(t)
			sub := f.add(t)
			f.body.Store(guard20URI("planned.test.invalid:443", "new"))
			p := sub23Preview(t, f.s, sub.ID)
			other := f.open(t)
			_, err := f.s.refreshSubscription(sub.ID, false, &subscriptionExpectation{p.PreviewRevision, p.PreviewDigest}, func(_ string) ([]byte, error) {
				body := f.body.Load().(string)
				switch mode {
				case "source":
					change := sub
					change.URL = f.url + "-changed"
					faultInjectSaveSubscription(t, other, change)
				case "deleted":
					if err := other.DeleteSubscription(sub.ID); err != nil {
						t.Fatalf("concurrent subscription deletion: %T", err)
					}
				case "expired":
					f.s.Store.subscriptionPreviews.expire(sub.ID, sub.Revision)
				case "superseded":
					f.body.Store(guard20URI("other.test.invalid:443", "new"))
					_ = sub23Preview(t, &Service{Store: f.s.Store, Paths: f.s.Paths}, sub.ID)
				}
				return []byte(body), nil
			})
			if !errors.Is(err, ErrSubscriptionRevisionStale) {
				t.Fatalf("commit did not refuse a %s preview: %T", mode, err)
			}
			rows, err := other.Store.ListEgresses()
			if err != nil || len(rows) != 1 {
				t.Fatal("losing confirmation wrote a node")
			}
			if mode == "deleted" {
				if _, err := f.s.GetSubscription(sub.ID); !errors.Is(err, ErrNotFound) {
					t.Fatal("removed subscription resurrected")
				}
			} else {
				f.checkSaved(t, sub)
			}
		})
	}
}
