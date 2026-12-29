package sbx

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const guardToolbarMarker = ".lee-guard-toolbar-v1"

// Unpacked extensions with a manifest public key have a stable Chromium ID.
// Derive it from our embedded manifest so a renamed installation is harmless.
func guardToolbarID() (string, error) {
	raw, err := extensions.ReadFile("extensions/fingerprint-guard-extension/manifest.json")
	if err != nil {
		return "", err
	}
	var manifest struct{ Key string }
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return "", err
	}
	key, err := base64.StdEncoding.DecodeString(manifest.Key)
	if err != nil || len(key) == 0 {
		return "", errors.New("隔离状态扩展标识无效")
	}
	sum := sha256.Sum256(key)
	var id [32]byte
	for i, b := range sum[:16] {
		id[2*i] = 'a' + (b >> 4)
		id[2*i+1] = 'a' + (b & 15)
	}
	return string(id[:]), nil
}

// A missing preference may mean a user unpinned the last item. Only decide
// once, independently of the bookmarks marker introduced by test.40. The
// caller records even a no-op decision after successfully saving Preferences.
func prepareGuardToolbar(defaultDir, downloadsDir string, prefs map[string]any) (record bool, err error) {
	if _, err := os.Lstat(filepath.Join(defaultDir, guardToolbarMarker)); err == nil {
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	opts, present := prefs["extensions"]
	ext, _ := opts.(map[string]any)
	if present && ext == nil {
		return true, nil
	}
	for _, k := range []string{"pinned_extensions", "toolbar", "toolbar_size", "toolbar_order"} {
		if _, set := ext[k]; set {
			return true, nil
		}
	}
	dl, _ := prefs["download"].(map[string]any)
	prev, _ := dl["default_directory"].(string)
	if prev == "" || !sameBrowserProfilePath(prev, downloadsDir) {
		entries, err := os.ReadDir(defaultDir)
		if err != nil {
			return false, err
		}
		if len(entries) != 0 || len(prefs) != 0 {
			return true, nil
		}
	}
	id, err := guardToolbarID()
	if err != nil {
		return false, err
	}
	if !present {
		ext = make(map[string]any)
		prefs["extensions"] = ext
	}
	ext["pinned_extensions"] = []string{id}
	return true, nil
}
