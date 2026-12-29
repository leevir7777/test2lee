package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Keep one native bookmarks file per profile. Chromium owns subsequent edits,
// including a user's decision to remove all entries or hide the bar.
func prepareInitialBookmarks(defaultDir, downloadsDir, accept string, prefs map[string]any) error {
	entries, err := os.ReadDir(defaultDir)
	if err != nil {
		return err
	}
	hasBookmarks, otherBookmarks := false, false
	for _, entry := range entries {
		switch strings.ToLower(entry.Name()) {
		case "bookmarks":
			hasBookmarks = true
		case "bookmarks.bak", "accountbookmarks", "accountbookmarks.bak", "bookmarks.tmp":
			otherBookmarks = true
		}
	}

	// A previous Lee build set a profile-specific download directory. Don't
	// populate unfamiliar profiles, files kept for recovery or account stores.
	dl, _ := prefs["download"].(map[string]any)
	prev, _ := dl["default_directory"].(string)
	known := len(entries) == 0 || (prev != "" && sameBrowserProfilePath(prev, downloadsDir))
	bar, _ := prefs["bookmark_bar"].(map[string]any)
	_, explicit := bar["show_on_all_tabs"]
	if !explicit && (hasBookmarks || (known && !otherBookmarks)) {
		if !hasBookmarks {
			data, err := nativeBookmarkDefaults(accept)
			if err != nil {
				return err
			}
			if err := createInitialBookmarkFile(filepath.Join(defaultDir, "Bookmarks"), data); err != nil {
				return err
			}
		}
		if bar == nil {
			bar = map[string]any{}
			prefs["bookmark_bar"] = bar
		}
		bar["show_on_all_tabs"] = true
	}
	return nil
}

// Stage on the same volume as the isolated profile. Never follow a stale,
// predictable temporary path left by a different process.
func stageBrowserProfileFile(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".lee-initial-*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// Publish a fully written file without replacing even a concurrently created
// file. Existing Chromium data always wins.
func createInitialBookmarkFile(path string, data []byte) error {
	staged, err := stageBrowserProfileFile(path, data)
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	if err = os.Link(staged, path); errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

func nativeBookmarkDefaults(accept string) ([]byte, error) {
	names := []string{"IP.me · Exit IP", "IPCheck · Network", "Claude"}
	if strings.HasPrefix(strings.ToLower(accept), "zh") {
		names = []string{"IP.me · 出口 IP", "IPCheck · 网络检测", "Claude"}
	}
	roots := map[string]any{}
	ts := chromeTimestamp()
	for i, root := range []string{"bookmark_bar", "other", "synced"} {
		children := []any{}
		if root == "bookmark_bar" {
			for j, u := range []string{"https://ip.me/", "https://ipcheck.ing/", "https://claude.ai/"} {
				children = append(children, map[string]any{
					"type": "url", "name": names[j], "url": u,
					"date_added": ts, "date_last_used": "0",
					"id": strconv.Itoa(j + 4), "guid": randomBookmarkUUID(),
				})
			}
		}
		roots[root] = map[string]any{
			"type": "folder", "children": children,
			"name": []string{"Bookmarks bar", "Other bookmarks", "Mobile bookmarks"}[i],
			"id":   strconv.Itoa(i + 1), "guid": fmt.Sprintf("00000000-0000-4000-a000-%012x", i+2),
			"date_added": ts, "date_last_used": "0", "date_modified": ts,
		}
	}
	return json.MarshalIndent(map[string]any{"version": 1, "checksum": "", "roots": roots}, "", "   ")
}
