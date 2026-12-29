package sbx

import (
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"
)

// Preview is read-only. Keep a single short-lived receipt per subscription
// on the shared Store, never the provider URL, raw body, or credentials.
// Reopening the database requires a new preview, even for old revision 0.
const subscriptionPreviewLifetime = 10 * time.Minute

type subscriptionPreviewCache struct {
	mu   sync.Mutex
	byID map[string]subscriptionReceipt
}

type subscriptionReceipt struct {
	revision              int
	token                 string
	source, content, plan [sha256.Size]byte
	until                 time.Time
	ambiguous             bool
}

// Transient fetch timestamps and error markers do not change a preview.
// The source, ownership snapshot and name do, even at the same revision.
func subscriptionSource(sub *Subscription) [sha256.Size]byte {
	b, _ := json.Marshal([]any{sub.ID, sub.Revision, sub.URL, sub.Name, sub.EgressIDs})
	return sha256.Sum256(b)
}

func subscriptionPlan(diff SubscriptionDiff) [sha256.Size]byte {
	b, _ := json.Marshal([]any{diff.Added, diff.Updated, diff.Removed, diff.Conflicts, diff.TotalNodes, diff.Changes})
	return sha256.Sum256(b)
}

func (cache *subscriptionPreviewCache) issue(sub *Subscription, body []byte, diff SubscriptionDiff) string {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.byID == nil {
		cache.byID = make(map[string]subscriptionReceipt)
	}
	r := subscriptionReceipt{revision: sub.Revision, source: subscriptionSource(sub), content: sha256.Sum256(body), plan: subscriptionPlan(diff)}
	now := time.Now()
	if previous, ok := cache.byID[sub.ID]; ok && previous.revision == r.revision {
		changed := previous.source != r.source || previous.content != r.content || previous.plan != r.plan
		if !changed && now.Before(previous.until) {
			return previous.token
		}
		// A revision alone cannot identify which of two different previews
		// another window intends to confirm. Require a token in that case.
		r.ambiguous = previous.ambiguous || changed
	}
	r.until = now.Add(subscriptionPreviewLifetime)
	r.token = randomHex(sha256.Size)
	cache.byID[sub.ID] = r
	return r.token
}

func (cache *subscriptionPreviewCache) lookup(sub *Subscription, expect subscriptionExpectation) (subscriptionReceipt, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	r, ok := cache.byID[sub.ID]
	if !ok || sub.Revision != expect.revision || r.revision != expect.revision ||
		r.source != subscriptionSource(sub) || !time.Now().Before(r.until) {
		return subscriptionReceipt{}, false
	}
	if expect.digest == "" {
		return r, !r.ambiguous
	}
	return r, r.token == expect.digest
}

func (cache *subscriptionPreviewCache) expire(id string, revision int) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if r, ok := cache.byID[id]; ok && r.revision == revision {
		r.until = time.Time{}
		cache.byID[id] = r
	}
}

func (cache *subscriptionPreviewCache) current(id string, receipt subscriptionReceipt) bool {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.byID[id] == receipt && time.Now().Before(receipt.until)
}

func (cache *subscriptionPreviewCache) forget(id string, revision int) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if r, ok := cache.byID[id]; ok && (revision < 0 || r.revision <= revision) {
		delete(cache.byID, id)
	}
}
