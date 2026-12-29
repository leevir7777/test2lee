package sbx

import "strings"

// ensureGroupByName finds an existing session group by name (case-insensitive)
// or creates it. Repeated imports of the same pack must not create duplicate
// groups.
func (s *Service) ensureGroupByName(sandboxID, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil
	}
	groups, err := s.Store.listSessionGroups(sandboxID)
	if err != nil {
		return "", err
	}
	for _, g := range groups {
		if strings.EqualFold(g.Name, name) {
			return g.ID, nil
		}
	}
	ts := now()
	g := &SessionGroup{
		ID:        "sgrp_" + randomHex(8),
		Name:      name,
		Color:     "#6b7280",
		CreatedAt: ts,
		UpdatedAt: ts,
	}
	if err := s.Store.createSessionGroup(g, sandboxID); err != nil {
		// Concurrent/duplicate-name race: re-read and return the winner.
		if again, listErr := s.Store.listSessionGroups(sandboxID); listErr == nil {
			for _, existing := range again {
				if strings.EqualFold(existing.Name, name) {
					return existing.ID, nil
				}
			}
		}
		return "", err
	}
	return g.ID, nil
}

// RestorePackMetadata restores title/archived/group from a pack manifest.
// It is intentionally non-destructive and idempotent:
//   - a non-empty title only fills an empty title (never overwrites a user rename);
//   - archived=true is applied, but archived=false never un-archives a session;
//   - group assignment is an upsert and find-or-create avoids duplicate groups;
//   - when onlyNew is non-nil, entries that conflicted with an existing session
//     are skipped so an import never rewrites the original record's metadata.
func (s *Service) RestorePackMetadata(sandboxID string, entries []SessionPackEntry, onlyNew map[string]bool) error {
	meta := s.loadSessionMeta(sandboxID)
	changed := false
	for _, e := range entries {
		if e.SessionID == "" {
			continue
		}
		if onlyNew != nil && !onlyNew[e.SessionID] {
			continue
		}
		m := meta[e.SessionID]
		if e.Title != "" && strings.TrimSpace(m.Title) == "" {
			m.Title = e.Title
			changed = true
		}
		if e.Archived && !m.Archived {
			m.Archived = true
			changed = true
		}
		if m.Title != meta[e.SessionID].Title || m.Archived != meta[e.SessionID].Archived {
			meta[e.SessionID] = m
		}
		if strings.TrimSpace(e.Group) != "" {
			gid, err := s.ensureGroupByName(sandboxID, e.Group)
			if err != nil {
				return err
			}
			if gid != "" {
				if err := s.Store.assignSession(sandboxID, e.SessionID, gid); err != nil {
					return err
				}
			}
		}
	}
	if changed {
		return s.saveSessionMeta(sandboxID, meta)
	}
	return nil
}

// mergePackSessionMeta is a pure helper used by tests and any host-side
// staging path: it decides whether pack metadata may overwrite local edits.
// Existing non-empty title and explicit archive state win; pack values only
// fill blanks.
func mergePackSessionMeta(local sessionMeta, pack SessionPackEntry) sessionMeta {
	out := local
	if pack.Title != "" && strings.TrimSpace(out.Title) == "" {
		out.Title = pack.Title
	}
	if pack.Archived {
		out.Archived = true
	}
	return out
}
