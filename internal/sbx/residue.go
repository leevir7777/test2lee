package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// sandboxResidueSettingKeys lists every settings row whose key is exactly
// "<prefix><sandboxID>". The sandbox id is bound as a SQL parameter and the
// keys are compared exactly; prefix sweeps are separately bounded by the
// trailing ":" after the id so a similarly named sandbox cannot be deleted.
func sandboxResidueSettingKeys(id string) []string {
	return []string{
		guestProxyCredentialSettingPrefix + id,
		trafficCheckpointKey(id),
		desktopStartKey(id),
		desktopChangedKey(id),
		"session-index:" + id,
		"session-view:" + id,
		sessionMetaKey(id),
		lineModeKey(id),
		"line_rev:" + id,
		"line_mutation:" + id,
		directoryGrantsSettingKey(id),
		mountObservedSettingKey(id),
		portObservedSettingKey(id),
		portEffectiveSettingKey(id),
		kernelSettingKey(id),
		pendingKernelSettingKey(id),
		kernelDesiredSettingKey(id),
		kernelEffectiveSettingKey(id),
		kernelLastGoodSettingKey(id),
		claudeLaunchKey(id),
		engineKey(id),
		mountsKey + id,
		portMapKey + id,
		sshSyncKey + id,
		wslPlacementPrefix + id,
		sandboxMetaKey(id),
	}
}

// sandboxResidueSettingPrefixes lists settings prefixes that contain more
// than the exact sandbox id. The prefix always ends with ":" immediately
// after the id, so "session_cache:sbx-a:" does not match "session_cache:sbx-a-other:".
func sandboxResidueSettingPrefixes(id string) []string {
	return []string{
		"session_cache:" + id + ":",
	}
}

// sandboxResidueRelationTables lists relational rows keyed by sandbox_id.
// egress_traffic_buckets is per-sandbox accounting data; deleting the sandbox
// removes its unattributed buckets as well. Aggregate usage snapshots are
// global and are intentionally not listed here.
func sandboxResidueRelationTables() []struct {
	Name   string
	Column string
} {
	return []struct {
		Name   string
		Column string
	}{
		{Name: "sandbox_lines", Column: "sandbox_id"},
		{Name: "claude_session_groups", Column: "sandbox_id"},
		{Name: "claude_session_group_links", Column: "sandbox_id"},
		{Name: "egress_traffic_buckets", Column: "sandbox_id"},
	}
}

// cleanupSandboxResidue removes per-sandbox rows and files that are keyed by
// the sandbox id outside the main sandboxes table: stored credentials/grants,
// line/runtime kernel state, task and project records, task event journals,
// relational line/session/usage rows, and (unless persistent data was kept)
// the browser profile and its fingerprint backups/downloads.
//
// Database deletion errors are logged but do not abort file cleanup. After
// the delete attempt, verification queries report any remaining exact,
// prefix or relation rows so a failed DELETE cannot silently look complete.
func (s *Service) cleanupSandboxResidue(id string, removeBrowser bool, log func(string)) {
	if log == nil {
		log = func(string) {}
	}
	if s.Store != nil {
		for _, key := range sandboxResidueSettingKeys(id) {
			if err := s.Store.DeleteSetting(key); err != nil {
				log("删除沙箱残留设置失败（" + key + "）：" + err.Error())
			}
		}
		for _, prefix := range sandboxResidueSettingPrefixes(id) {
			if s.Store.db == nil {
				continue
			}
			// Delete in Go so SQLite LIKE '_' wildcards cannot broaden the
			// sandbox-id boundary. The prefix itself ends with ":".
			rows, qerr := s.Store.db.Query(`SELECT key FROM settings`)
			if qerr != nil {
				log("读取沙箱会话缓存失败：" + qerr.Error())
				continue
			}
			var keys []string
			for rows.Next() {
				var key string
				if scanErr := rows.Scan(&key); scanErr == nil && strings.HasPrefix(key, prefix) {
					keys = append(keys, key)
				}
			}
			_ = rows.Close()
			for _, key := range keys {
				if err := s.Store.DeleteSetting(key); err != nil {
					log("删除沙箱会话缓存失败（" + key + "）：" + err.Error())
				}
			}
		}
		s.deleteSandboxRelationRows(id, log)

		// Remove project records belonging to this sandbox.
		if projects := s.loadProjects(); len(projects) > 0 {
			kept := projects[:0]
			for _, p := range projects {
				if p.SandboxID != id {
					kept = append(kept, p)
				}
			}
			if len(kept) != len(projects) {
				if err := s.saveProjects(kept); err != nil {
					log("删除沙箱项目记录失败：" + err.Error())
				}
			}
		}
		// Remove task records and collect their event journals.
		var removedTaskIDs []string
		m := s.taskMgr()
		m.mu.Lock()
		if raw, err := s.Store.Setting(tasksKey); err == nil && strings.TrimSpace(raw) != "" {
			var tasks []AITask
			if json.Unmarshal([]byte(raw), &tasks) == nil {
				kept := make([]AITask, 0, len(tasks))
				for _, t := range tasks {
					if t.SandboxID == id {
						removedTaskIDs = append(removedTaskIDs, t.ID)
					} else {
						kept = append(kept, t)
					}
				}
				if len(kept) != len(tasks) {
					if data, merr := json.Marshal(kept); merr == nil {
						if serr := s.Store.SetSetting(tasksKey, string(data)); serr != nil {
							log("删除沙箱任务记录失败：" + serr.Error())
						}
					}
				}
			}
		}
		m.mu.Unlock()
		for _, taskID := range removedTaskIDs {
			if taskID == "" || strings.ContainsAny(taskID, `/\`) {
				continue
			}
			if err := os.Remove(s.taskEventsPath(taskID)); err != nil && !os.IsNotExist(err) {
				log("删除任务事件日志失败（" + taskID + "）：" + err.Error())
			}
		}

		for _, problem := range s.verifySandboxResidue(id) {
			log("沙箱删除后仍有残留：" + problem)
		}
	}
	if removeBrowser {
		if err := os.RemoveAll(s.Paths.BrowserDir(id)); err != nil {
			log("删除浏览器资料目录失败：" + err.Error())
		}
		// Rotation keeps a timestamped backup under browsers/backups/<id>.
		// It is removed only for a permanent/full delete, not when persistent
		// browser data is intentionally retained.
		backupRoot := filepath.Join(s.Paths.BrowsersDir(), "backups", id)
		if err := os.RemoveAll(backupRoot); err != nil {
			log("删除浏览器指纹备份目录失败：" + err.Error())
		}
	}
}

func (s *Service) deleteSandboxRelationRows(id string, log func(string)) {
	if s.Store == nil || s.Store.db == nil {
		return
	}
	for _, table := range sandboxResidueRelationTables() {
		// Table/column names come from the fixed registry above, never from id.
		query := "DELETE FROM " + table.Name + " WHERE " + table.Column + " = ?"
		res, err := s.Store.db.Exec(query, id)
		if err != nil {
			log("删除沙箱关联表失败（" + table.Name + "）：" + err.Error())
			continue
		}
		if n, nerr := res.RowsAffected(); nerr == nil && n > 0 {
			log("已删除 " + table.Name + " 中 " + strconv.FormatInt(n, 10) + " 行沙箱关联数据")
		}
	}
}

// verifySandboxResidue returns human-readable remaining-row problems. It
// uses exact settings keys and prefix filtering in Go so SQLite LIKE
// underscore wildcards cannot blur sandbox-id boundaries.
func (s *Service) verifySandboxResidue(id string) []string {
	if s.Store == nil || s.Store.db == nil {
		return nil
	}
	var problems []string
	for _, key := range sandboxResidueSettingKeys(id) {
		var n int
		if err := s.Store.db.QueryRow(`SELECT COUNT(*) FROM settings WHERE key = ?`, key).Scan(&n); err != nil {
			problems = append(problems, "settings "+key+" 校验失败: "+err.Error())
			continue
		}
		if n > 0 {
			problems = append(problems, "settings key "+key+" 仍有 "+strconv.FormatInt(int64(n), 10)+" 行")
		}
	}
	for _, prefix := range sandboxResidueSettingPrefixes(id) {
		rows, err := s.Store.db.Query(`SELECT key FROM settings`)
		if err != nil {
			problems = append(problems, "settings prefix "+prefix+" 校验失败: "+err.Error())
			continue
		}
		var remaining []string
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				remaining = append(remaining, "<scan-error>")
				continue
			}
			if strings.HasPrefix(key, prefix) {
				remaining = append(remaining, key)
			}
		}
		_ = rows.Close()
		if len(remaining) > 0 {
			problems = append(problems, "settings prefix "+prefix+" 仍有 "+strings.Join(remaining, ","))
		}
	}
	for _, table := range sandboxResidueRelationTables() {
		var n int
		query := "SELECT COUNT(*) FROM " + table.Name + " WHERE " + table.Column + " = ?"
		if err := s.Store.db.QueryRow(query, id).Scan(&n); err != nil {
			problems = append(problems, table.Name+" 校验失败: "+err.Error())
			continue
		}
		if n > 0 {
			problems = append(problems, table.Name+" 仍有 "+strconv.FormatInt(int64(n), 10)+" 行")
		}
	}
	return problems
}
