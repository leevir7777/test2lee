package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	backupMetadataName = "metadata.json"
	backupMetadataDir  = "metadata"
	backupAppDirName   = "app"
	legacyMarkerName   = ".lee-version"
	legacyMetaDir      = "legacy"
)

// BackupMetadata is external to the copied release tree. It records the
// source version/commit and switch-time DB fingerprint without placing a
// version marker inside the application file set.
type BackupMetadata struct {
	Schema           int    `json:"schema"`
	BackupID         string `json:"backup_id,omitempty"`
	Version          string `json:"version"`
	GitCommit        string `json:"git_commit,omitempty"`
	CreatedAt        string `json:"created_at"`
	OperationID      string `json:"operation_id,omitempty"`
	SourceAppDir     string `json:"source_app_dir,omitempty"`
	DBFingerprint    string `json:"db_fingerprint,omitempty"`
	LegacyMarker     bool   `json:"legacy_marker_migrated,omitempty"`
	LegacyMarkerPath string `json:"legacy_marker_path,omitempty"`
}

func backupRoot(s *Service, version string) string {
	return filepath.Join(s.Paths.Roaming, "updates", "backups",
		normalizeVersion(version)+"-"+nowCompact()+"-"+randomHex(4))
}

// CreateApplicationBackup copies only the original application tree into
// <backup>/app and writes external metadata. It never creates a DB snapshot:
// the switch-time snapshot is created only after maintenance and immediately
// before the file switch.
func CreateApplicationBackup(s *Service, operationID, sourceAppDir, version, commit string) (string, error) {
	if strings.TrimSpace(sourceAppDir) == "" {
		return "", errors.New("source application directory is empty")
	}
	if _, err := os.Stat(sourceAppDir); err != nil {
		return "", err
	}
	root := backupRoot(s, version)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	appDir := filepath.Join(root, backupAppDirName)
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		return "", err
	}
	if err := copyTree(sourceAppDir, appDir); err != nil {
		_ = os.RemoveAll(root)
		return "", err
	}
	legacyMarkerPath := ""
	if _, err := os.Stat(filepath.Join(appDir, legacyMarkerName)); err == nil {
		legacyDir := filepath.Join(root, backupMetadataDir, legacyMetaDir)
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			_ = os.RemoveAll(root)
			return "", err
		}
		dest := filepath.Join(legacyDir, legacyMarkerName)
		if err := os.Rename(filepath.Join(appDir, legacyMarkerName), dest); err != nil {
			_ = os.RemoveAll(root)
			return "", fmt.Errorf("quarantine legacy version marker: %w", err)
		}
		legacyMarkerPath = dest
	}
	if _, err := os.Stat(filepath.Join(appDir, "build-info.json")); err != nil {
		_ = os.RemoveAll(root)
		return "", fmt.Errorf("backup is missing build-info.json: %w", err)
	}
	if _, err := os.Stat(filepath.Join(appDir, "LeeSandbox.exe")); err != nil {
		if _, err2 := os.Stat(filepath.Join(appDir, "sandbox.exe")); err2 != nil {
			_ = os.RemoveAll(root)
			return "", fmt.Errorf("backup is missing launcher: %w", err)
		}
	}
	if version == "" {
		if bi, err := readBuildInfo(appDir); err == nil {
			version, _ = bi["version"].(string)
		}
	}
	if commit == "" {
		if bi, err := readBuildInfo(appDir); err == nil {
			commit, _ = bi["git_commit"].(string)
		}
	}
	meta := BackupMetadata{
		Schema:           1,
		BackupID:         filepath.Base(root),
		Version:          strings.TrimSpace(version),
		GitCommit:        strings.TrimSpace(commit),
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		OperationID:      operationID,
		SourceAppDir:     sourceAppDir,
		LegacyMarker:     legacyMarkerPath != "",
		LegacyMarkerPath: legacyMarkerPath,
	}
	if err := writeJSONAtomic(filepath.Join(root, backupMetadataName), meta); err != nil {
		_ = os.RemoveAll(root)
		return "", err
	}
	return root, nil
}

// backupAppDir returns the original release tree for a backup. New backups
// use app/; a migrated legacy backup is also moved into app/.
func backupAppDir(root string) string {
	if st, err := os.Stat(filepath.Join(root, backupAppDirName)); err == nil && st.IsDir() {
		return filepath.Join(root, backupAppDirName)
	}
	return root
}

func readBackupMetadata(root string) (*BackupMetadata, error) {
	raw, err := os.ReadFile(filepath.Join(root, backupMetadataName))
	if err != nil {
		return nil, err
	}
	var meta BackupMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

func writeBackupMetadata(root string, meta *BackupMetadata) error {
	if meta == nil {
		return errors.New("backup metadata is nil")
	}
	meta.Schema = 1
	if meta.CreatedAt == "" {
		meta.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	return writeJSONAtomic(filepath.Join(root, backupMetadataName), meta)
}

// migrateBackupLayout recognizes the old .lee-version convention and isolates
// it outside the copied release tree. It also moves legacy root-level release
// files into app/. Arbitrary extra files are not deleted or accepted as
// manifest-listed: strict candidate validation still rejects unlisted files.
func migrateBackupLayout(root string) (*BackupMetadata, error) {
	meta, metaErr := readBackupMetadata(root)
	if metaErr != nil && !os.IsNotExist(metaErr) {
		return nil, fmt.Errorf("backup metadata invalid: %w", metaErr)
	}

	legacyMarker := filepath.Join(root, legacyMarkerName)
	legacyVersion := ""
	if raw, err := os.ReadFile(legacyMarker); err == nil {
		legacyVersion = strings.TrimSpace(string(raw))
		legacyDir := filepath.Join(root, backupMetadataDir, legacyMetaDir)
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			return nil, err
		}
		dest := filepath.Join(legacyDir, legacyMarkerName)
		if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err := os.Rename(legacyMarker, dest); err != nil {
			return nil, fmt.Errorf("isolate legacy version marker: %w", err)
		}
		if meta == nil {
			meta = &BackupMetadata{Version: normalizeVersion(legacyVersion)}
		}
		meta.LegacyMarker = true
		meta.LegacyMarkerPath = filepath.Join(backupMetadataDir, legacyMetaDir, legacyMarkerName)
	}

	appDir := filepath.Join(root, backupAppDirName)
	if _, err := os.Stat(appDir); os.IsNotExist(err) {
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Name()
			if name == backupAppDirName || name == backupMetadataName || name == backupMetadataDir || name == legacyMetaDir {
				continue
			}
			src := filepath.Join(root, name)
			dst := filepath.Join(appDir, name)
			if err := os.Rename(src, dst); err != nil {
				return nil, fmt.Errorf("move legacy backup entry %s: %w", name, err)
			}
		}
	}

	if meta == nil {
		meta = &BackupMetadata{}
	}
	if meta.Version == "" {
		if bi, err := readBuildInfo(appDir); err == nil {
			if v, ok := bi["version"].(string); ok {
				meta.Version = strings.TrimSpace(v)
			}
			if c, ok := bi["git_commit"].(string); ok {
				meta.GitCommit = strings.TrimSpace(c)
			}
		}
	}
	if meta.GitCommit == "" {
		if bi, err := readBuildInfo(appDir); err == nil {
			if c, ok := bi["git_commit"].(string); ok {
				meta.GitCommit = strings.TrimSpace(c)
			}
		}
	}
	// Earlier backup writers stripped the prerelease suffix. Only recover
	// the full spelling from a build of the very same commit and core.
	if bi, e := readBuildInfo(appDir); e == nil {
		v, _ := bi["version"].(string)
		c, _ := bi["git_commit"].(string)
		if _, ve := ParseStrictSemVer(v); ve == nil && meta.GitCommit != "" && strings.EqualFold(meta.GitCommit, c) && meta.Version == normalizeVersion(v) {
			meta.Version = strings.TrimSpace(v)
		}
	}
	if meta.CreatedAt == "" {
		if st, err := os.Stat(root); err == nil {
			meta.CreatedAt = st.ModTime().UTC().Format(time.RFC3339Nano)
		}
	}
	if err := writeBackupMetadata(root, meta); err != nil {
		return nil, err
	}
	return meta, nil
}

func backupVersionFromMetadata(root string) string {
	if meta, err := readBackupMetadata(root); err == nil && meta != nil && meta.Version != "" {
		return meta.Version
	}
	// Fallback only for a legacy backup that could not be migrated because it
	// is intentionally incomplete. List/Prepare still validates the app tree.
	raw, err := os.ReadFile(filepath.Join(root, legacyMarkerName))
	if err != nil {
		return ""
	}
	return normalizeVersion(strings.TrimSpace(string(raw)))
}

func backupCommitFromMetadata(root string) string {
	if meta, err := readBackupMetadata(root); err == nil && meta != nil {
		return strings.TrimSpace(meta.GitCommit)
	}
	if bi, err := readBuildInfo(backupAppDir(root)); err == nil {
		if c, ok := bi["git_commit"].(string); ok {
			return strings.TrimSpace(c)
		}
	}
	return ""
}

func sortedBackupDirs(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	dirs := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, filepath.Join(root, e.Name()))
		}
	}
	sort.Strings(dirs)
	return dirs
}
