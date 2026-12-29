package sbx

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Synthetic nodes only. Neither a listener nor a client connection is needed.
func guard20URI(host, label string) string {
	u := &url.URL{
		Scheme: "vless", User: url.User("synthetic-id"), Host: host,
		RawQuery: "encryption=none&type=tcp", Fragment: label,
	}
	return u.String()
}

func TestSubscription20SelectorAndFragment(t *testing.T) {
	s := newFeatureService(t)
	label := "节点%2F+ 🇯🇵"
	good := guard20URI("ok.example.invalid:443", label)
	bad := []string{
		guard20URI("127.0.0.1:1080", "local"),
		guard20URI("8.8.8.8:8", "剩余流量：private-notice"),
		guard20URI("bad.example.invalid:443", strings.Repeat("a", 241)),
	}
	for _, link := range bad {
		if e, err := NewEgress("", link); e != nil || err == nil || strings.Contains(err.Error(), "private-notice") {
			t.Fatal("a filtered node was admitted or its input was exposed")
		}
	}
	if _, got, err := ParseVLESSLink(good); err != nil || got != label {
		t.Fatal("fragment must be decoded once, keeping literal percent escapes and plus signs")
	}
	wrapped := base64.RawURLEncoding.EncodeToString([]byte(strings.Join(append(bad, good), "\n")))
	single, err := NewEgress("", wrapped)
	if err != nil || single.NodeLink != good || single.Name != label {
		t.Fatal("single import failed to select the first usable original URI")
	}
	report, err := s.ImportEgresses("", wrapped, true)
	if err != nil || report.Saved != 1 || report.Invalid != len(bad) {
		t.Fatal("batch import did not preserve selector filtering")
	}
	if b, _ := json.Marshal(report); bytes.Contains(b, []byte("private-notice")) {
		t.Fatal("provider notice contents entered public output")
	}
}

func TestSubscription20PartialDamageKeepsMembership(t *testing.T) {
	s := newFeatureService(t)
	sub := Subscription{ID: NewID(), Name: "fixture"}
	a := guard20URI("a.example.invalid:443", "same")
	b := guard20URI("b.example.invalid:443", "same")
	if _, err := s.applySubscriptionBody(&sub, []byte(a+"\n"+b), false); err != nil || len(sub.EgressIDs) != 2 {
		t.Fatal("valid same-label routes should remain separate")
	}
	before := slices.Clone(sub.EgressIDs)
	rev := sub.Revision
	for _, damaged := range []string{a + "\nvless://bad", a + "\nbroken-entry", a + "\n" + guard20URI("127.0.0.1:1080", "bad")} {
		for _, preview := range []bool{true, false} {
			if _, err := s.applySubscriptionBody(&sub, []byte(damaged), preview); !errors.Is(err, ErrInvalid) {
				t.Fatal("mixed damaged refresh was accepted")
			}
			after, err := s.GetSubscription(sub.ID)
			if err != nil || after.Revision != rev || !slices.Equal(after.EgressIDs, before) || !slices.Equal(sub.EgressIDs, before) {
				t.Fatal("damaged refresh mutated the original membership or revision")
			}
			for _, id := range before {
				if s.EgressMeta(id).SubscriptionID != sub.ID {
					t.Fatal("valid old node was detached")
				}
			}
		}
	}
	notice := guard20URI("8.8.8.8:8", "套餐到期：fixture")
	diff, err := s.applySubscriptionBody(&sub, []byte(notice+"\n"+b), false)
	if err != nil || diff.Removed != 1 || !slices.Equal(sub.EgressIDs, before[1:]) {
		t.Fatal("a recognized provider notice blocked a valid refresh")
	}
}

func TestSubscription20ConfirmBoundToPreview(t *testing.T) {
	s := newFeatureService(t)
	sub := Subscription{ID: NewID(), Name: "fixture"}
	initial := guard20URI("a.example.invalid:443", "A")
	if _, err := s.applySubscriptionBody(&sub, []byte(initial), false); err != nil {
		t.Fatal("initial subscription save failed")
	}
	body := guard20URI("b.example.invalid:443", "B")
	fetches := 0
	fetch := func(string) ([]byte, error) { fetches++; return []byte(body), nil }
	p, err := s.refreshSubscription(sub.ID, true, nil, fetch)
	if err != nil || p.PreviewDigest == "" || p.PreviewRevision != sub.Revision {
		t.Fatal("preview did not bind the committed revision and content")
	}
	_, err = s.refreshSubscription(sub.ID, false, &subscriptionExpectation{revision: 0}, fetch)
	if !errors.Is(err, ErrSubscriptionRevisionStale) || fetches != 1 {
		t.Fatal("stale revision zero must be rejected before fetching")
	}
	exp := &subscriptionExpectation{p.PreviewRevision, p.PreviewDigest}
	previewed := body
	body = guard20URI("c.example.invalid:443", "B")
	_, err = s.refreshSubscription(sub.ID, false, exp, fetch)
	if !errors.Is(err, ErrSubscriptionRevisionStale) {
		t.Fatal("changed transport with unchanged label bypassed preview")
	}
	after, err := s.GetSubscription(sub.ID)
	if err != nil || after.Revision != sub.Revision || !slices.Equal(after.EgressIDs, sub.EgressIDs) || after.LastError != "" {
		t.Fatal("rejected confirmation mutated saved subscription")
	}
	body = previewed
	diff, err := s.refreshSubscription(sub.ID, false, exp, fetch)
	if err != nil || diff.Subscription.Revision != sub.Revision+1 || diff.Added != 1 || diff.Removed != 1 {
		t.Fatal("unaltered preview was not applied")
	}
	if _, err = s.refreshSubscription(sub.ID, false, exp, fetch); !errors.Is(err, ErrSubscriptionRevisionStale) || fetches != 3 {
		t.Fatal("replayed confirmation must not refetch or commit")
	}
}

func TestSubscription20ConcurrentWinnerRetainsState(t *testing.T) {
	s := newFeatureService(t)
	sub := Subscription{ID: NewID(), Name: "original"}
	a := guard20URI("a.example.invalid:443", "A")
	if _, err := s.applySubscriptionBody(&sub, []byte(a), false); err != nil {
		t.Fatal("initial subscription save failed")
	}
	body := []byte(guard20URI("b.example.invalid:443", "B"))
	fetch := func(string) ([]byte, error) { return body, nil }
	p, err := s.refreshSubscription(sub.ID, true, nil, fetch)
	if err != nil {
		t.Fatal("could not preview the competing refresh")
	}
	// Simulate a second writer committing between the network read and CAS.
	s.subscriptionCommitHook = func(_ *Subscription, expected int, _ bool, _ []subEgressWrite, _ []string) error {
		winner := sub
		winner.Name = "winner"
		winner.LastError = ""
		if err := s.Store.CommitSubscriptionRefresh(&winner, expected, false, nil, nil); err != nil {
			t.Fatal("could not install the concurrent snapshot")
		}
		return ErrSubscriptionRevisionConflict
	}
	_, err = s.refreshSubscription(sub.ID, false, &subscriptionExpectation{p.PreviewRevision, p.PreviewDigest}, fetch)
	if !errors.Is(err, ErrSubscriptionRevisionStale) {
		t.Fatal("the stale writer must request a new preview")
	}
	after, err := s.GetSubscription(sub.ID)
	if err != nil || after.Name != "winner" || after.Revision != sub.Revision+1 || !slices.Equal(after.EgressIDs, sub.EgressIDs) || after.LastError != "" {
		t.Fatal("losing commit overwrote its concurrent winner")
	}
}

type guard20Backend struct {
	*Service
	legacy, bound bool
}

func (b *guard20Backend) ConfirmSubscriptionRefresh(_ string, revision int) (SubscriptionDiff, error) {
	b.legacy = revision == 7
	return SubscriptionDiff{}, nil
}

func (b *guard20Backend) ConfirmSubscriptionPreview(_ string, revision int, digest string) (SubscriptionDiff, error) {
	b.bound = revision == 7 && digest == "stale-fixture"
	return SubscriptionDiff{}, ErrSubscriptionRevisionStale
}

func TestSubscription20HTTPCompatibility(t *testing.T) {
	backend := &guard20Backend{Service: newFeatureService(t)}
	server := NewServer(backend)
	call := func(handler http.HandlerFunc, payload any) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		r.SetPathValue("id", "fixture")
		handler(w, r)
		return w
	}
	large := "# " + strings.Repeat("x", maxBody+10) + "\n" + guard20URI("a.example.invalid:443", "A")
	w := call(server.importEgresses, map[string]any{"content": large, "save": false})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"valid":1`) || strings.Contains(w.Body.String(), "synthetic-id") {
		t.Fatal("the bulk HTTP route did not accept and redact a >64 KiB payload")
	}
	w = call(server.confirmSubscription, map[string]any{"revision": 7})
	if w.Code != http.StatusOK || !backend.legacy || backend.bound {
		t.Fatal("legacy revision-only confirmation broke")
	}
	backend.legacy = false
	w = call(server.confirmSubscription, map[string]any{"revision": 7, "preview_digest": "stale-fixture"})
	if w.Code != http.StatusConflict || !backend.bound || backend.legacy || !strings.Contains(w.Body.String(), `"stale":true`) {
		t.Fatal("stale preview was not returned to the UI as HTTP 409")
	}
}
