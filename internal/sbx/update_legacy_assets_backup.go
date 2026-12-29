package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// legacyBackupIdentity is the operation/job binding found inside an update
// backup directory. Backups created by old 0.2.30 scripts may predate
// metadata.json, in which case all identity fields are empty.
type legacyBackupIdentity struct {
	OperationID string
	JobID       string
	Version     string
	CreatedAt   time.Time
}

// firstJSONString returns the first non-empty string value for one of the
// supplied keys in a decoded JSON object.
func firstJSONString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// readLegacyBackupIdentity inspects metadata.json and the other top-level
// JSON files in a backup directory for operation/job id fields. It never
// returns an error for a missing or malformed file: legacy backups are
// best-effort identity evidence, and callers decide whether an unknown
// identity is acceptable.
func readLegacyBackupIdentity(root string) legacyBackupIdentity {
	id := legacyBackupIdentity{}

	if meta, err := readBackupMetadata(root); err == nil && meta != nil {
		id.OperationID = strings.TrimSpace(meta.OperationID)
		id.Version = strings.TrimSpace(meta.Version)
		if t, perr := time.Parse(time.RFC3339Nano, meta.CreatedAt); perr == nil {
			id.CreatedAt = t
		}
	}

	// metadata.json may additionally carry a job_id not modeled by
	// BackupMetadata; scan it as a raw map first.
	if raw, err := os.ReadFile(filepath.Join(root, backupMetadataName)); err == nil {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			if id.OperationID == "" {
				id.OperationID = firstJSONString(m, "operation_id", "operationId", "op_id")
			}
			if id.JobID == "" {
				id.JobID = firstJSONString(m, "job_id", "jobId")
			}
			if id.Version == "" {
				id.Version = firstJSONString(m, "version", "source_version")
			}
		}
	}

	// Older layouts may store the job binding in a separate top-level JSON
	// file. Scan non-metadata JSON files without recursing into app/.
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if e.IsDir() || e.Name() == backupMetadataName ||
				!strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				continue
			}
			raw, rerr := os.ReadFile(filepath.Join(root, e.Name()))
			if rerr != nil {
				continue
			}
			var m map[string]any
			if json.Unmarshal(raw, &m) != nil {
				continue
			}
			if id.OperationID == "" {
				id.OperationID = firstJSONString(m, "operation_id", "operationId", "op_id")
			}
			if id.JobID == "" {
				id.JobID = firstJSONString(m, "job_id", "jobId")
			}
			if id.Version == "" {
				id.Version = firstJSONString(m, "version", "source_version")
			}
		}
	}
	return id
}

// legacyBackupHasUninstaller returns the directory that contains the
// installer-owned Uninstall.exe for either the current app/ layout or the
// legacy flat backup layout.
func legacyBackupHasUninstaller(root string) (string, bool) {
	app := backupAppDir(root)
	if st, err := os.Stat(filepath.Join(app, "Uninstall.exe")); err == nil && !st.IsDir() {
		return app, true
	}
	if st, err := os.Stat(filepath.Join(root, "Uninstall.exe")); err == nil && !st.IsDir() {
		return root, true
	}
	return "", false
}

type legacyBackupCandidate struct {
	root     string
	appDir   string
	identity legacyBackupIdentity
}

// selectLegacyNSISBackup binds the NSIS uninstaller restore to the current
// update job instead of choosing the lexicographically newest backup.
//
// Preference order:
//  1. a backup whose metadata/directory identifies jobID (newest first);
//  2. the durable job.BackupPath, when it contains the uninstaller;
//  3. the unique identity-less legacy backup whose source version matches
//     the job (or whose version is unknown).
//
// When several backups exist and none is bound to this job, or the only
// candidate explicitly belongs to a different operation, no backup is
// returned: restoring another job's uninstaller/install-id is refused.
func selectLegacyNSISBackup(backupsRoot, jobID, preferredPath, sourceVersion string) (string, string, error) {
	entries, err := os.ReadDir(backupsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "", nil
		}
		return "", "", err
	}

	var eligible []legacyBackupCandidate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		root := filepath.Join(backupsRoot, e.Name())
		appDir, ok := legacyBackupHasUninstaller(root)
		if !ok {
			continue
		}
		id := readLegacyBackupIdentity(root)
		if id.CreatedAt.IsZero() {
			if st, serr := os.Stat(root); serr == nil {
				id.CreatedAt = st.ModTime()
			}
		}
		eligible = append(eligible, legacyBackupCandidate{
			root: root, appDir: appDir, identity: id,
		})
	}
	if len(eligible) == 0 {
		return "", "", nil
	}

	jobID = strings.TrimSpace(jobID)
	matchesJob := func(c legacyBackupCandidate) bool {
		if jobID == "" {
			return false
		}
		if c.identity.OperationID == jobID || c.identity.JobID == jobID {
			return true
		}
		// Weak directory-name binding for backups that embed the job/op id.
		if strings.Contains(filepath.Base(c.root), jobID) {
			return true
		}
		return false
	}

	// 1) Explicit job binding, newest created first.
	var exact []legacyBackupCandidate
	for _, c := range eligible {
		if matchesJob(c) {
			exact = append(exact, c)
		}
	}
	if len(exact) > 0 {
		sort.SliceStable(exact, func(i, j int) bool {
			return exact[i].identity.CreatedAt.After(exact[j].identity.CreatedAt)
		})
		return exact[0].appDir, exact[0].root, nil
	}

	// 2) Durable backup path recorded on the job.
	if p := strings.TrimSpace(preferredPath); p != "" {
		if appDir, ok := legacyBackupHasUninstaller(p); ok {
			return appDir, p, nil
		}
		for _, c := range eligible {
			if sameFilePath(c.root, p) || sameFilePath(c.appDir, filepath.Join(p, backupAppDirName)) {
				return c.appDir, c.root, nil
			}
		}
	}

	// 3) Unique legacy fallback: exactly one eligible backup, with no foreign
	// job/op identity, and a source version that agrees or is unknown.
	if len(eligible) == 1 {
		c := eligible[0]
		foreign := c.identity.OperationID != "" || c.identity.JobID != ""
		versionAgrees := sourceVersion == "" || c.identity.Version == "" ||
			normalizeVersion(c.identity.Version) == normalizeVersion(sourceVersion)
		if !foreign && versionAgrees {
			return c.appDir, c.root, nil
		}
	}

	// Multiple unbound backups, or a unique backup explicitly owned by
	// another operation: do not guess.
	return "", "", nil
}
