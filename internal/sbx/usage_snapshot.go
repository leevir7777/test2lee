package sbx

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

const usageSnapshotKey = "usage_snapshot"

// saveUsageSnapshot persists the last successfully collected aggregate so the
// workbench can show historical usage offline (stopped sandboxes / no guest).
func usageKey(agg UsageAggregate) string {
	raw, _ := json.Marshal([]any{agg.Days, agg.Project, agg.Model})
	return fmt.Sprintf("%s:%x", usageSnapshotKey, sha256.Sum256(raw))
}
func (s *Service) saveUsageSnapshot(agg UsageAggregate) error {
	if agg.Collected == 0 || agg.Uncollected != 0 || agg.Stale {
		return nil
	}
	agg.Stale = false
	if agg.SampledAt == "" {
		agg.SampledAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	collected, err := time.Parse(time.RFC3339Nano, agg.SampledAt)
	if err != nil {
		return err
	}
	b, err := json.Marshal(agg)
	if err != nil {
		return err
	}
	// A slow collection can complete after a newer one from another window.
	// Reserve the writer first, then compare each key's actual sample instant
	// under that same transaction, including across service processes.
	if err := s.Store.beginStateWrite(); err != nil {
		return err
	}
	defer s.Store.endStateWrite()
	tx, err := s.Store.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, key := range []string{usageSnapshotKey, usageKey(agg)} {
		if _, err := tx.Exec("INSERT OR IGNORE INTO settings(key,value) VALUES (?, '')", key); err != nil {
			return err
		}
		var raw string
		if err := tx.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&raw); err != nil {
			return err
		}
		var prev struct {
			SampledAt string `json:"sampled_at"`
		}
		if json.Unmarshal([]byte(raw), &prev) == nil {
			if t, err := time.Parse(time.RFC3339Nano, prev.SampledAt); err == nil && t.After(collected) {
				continue
			}
		}
		if _, err := tx.Exec("UPDATE settings SET value=?, updated_at=? WHERE key=?", string(b), now(), key); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LastUsageSnapshot returns the most recent persisted aggregate.
func (s *Service) LastUsageSnapshot() (UsageAggregate, bool) {
	return s.usageSnapshot(usageSnapshotKey)
}
func (s *Service) usageSnapshot(key string) (UsageAggregate, bool) {
	if s == nil || s.Store == nil {
		return UsageAggregate{}, false
	}
	raw, err := s.Store.Setting(key)
	if err != nil || raw == "" {
		return UsageAggregate{}, false
	}
	var agg UsageAggregate
	if json.Unmarshal([]byte(raw), &agg) != nil {
		return UsageAggregate{}, false
	}
	agg.Stale = true
	return agg, true
}

// UsageOrSnapshot runs live aggregation; when nothing could be collected
// (all sandboxes stopped/unreachable) and a prior snapshot exists, it returns
// that snapshot marked stale instead of a misleading zero. Filtered queries
// are keyed by the exact filter pair and window length.
func (s *Service) UsageOrSnapshot(days int, projectFilter, modelFilter string) (UsageAggregate, error) {
	agg, err := s.AggregateUsage(days, projectFilter, modelFilter)
	if err != nil {
		return agg, err
	}
	if agg.Collected == 0 {
		snap, ok := s.usageSnapshot(usageKey(agg))
		if !ok {
			snap, ok = s.LastUsageSnapshot()
		}
		if ok && snap.Days == agg.Days && snap.Project == agg.Project && snap.Model == agg.Model && snap.Collected > 0 && snap.Uncollected == 0 {
			for i := range snap.Sandboxes {
				snap.Sandboxes[i].Running = false
			}
			snap.Collected = 0
			snap.Uncollected = agg.Uncollected
			snap.Availability = "stale"
			snap.Note = "当前没有可读取的运行中沙箱，以下为最近一次成功采集的离线快照；数值可能滞后。采集时间 " + snap.SampledAt
			return snap, nil
		}
	}
	return agg, nil
}
