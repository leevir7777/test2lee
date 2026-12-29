package sbx

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/leevir7777/Lee-sandbox/internal/managedproxy"
)

// rollbackRequestGate serializes same-process HTTP rollback preparation.
// Cross-process safety and durable update ownership remain provided by the
// atomic update lock/lease and update operation journal; this mutex only
// closes the short HTTP request race before prepareRollback acquires that
// lock. It is intentionally not a durable job claim.
var rollbackRequestGate sync.Mutex

// AdminBackend is the optional product surface added in 0.2.19. Tests with a
// small fake backend simply do not implement it and get 501 for these routes.
type AdminBackend interface {
	// A: sandbox lifecycle & metadata
	ListWithMeta() ([]SandboxListItem, error)
	SandboxMeta(id string) SandboxMeta
	SetSandboxMeta(id string, tags []string, favorite *bool) (SandboxMeta, error)
	RenameSandbox(id, name string) (*Sandbox, error)
	Restart(ctx context.Context, id string, log func(string)) error
	Rebuild(ctx context.Context, id, backupID string, log func(string)) (*Sandbox, error)
	Backup(ctx context.Context, id string, log func(string)) (*BackupInfo, error)
	ListBackups(id string) ([]BackupInfo, error)
	ListAllBackups() []BackupInfo
	RestoreLibraryBackup(ctx context.Context, backupID, targetID, newName string, log func(string)) (*Sandbox, error)
	DeleteLibraryBackup(backupID string) error
	RestoreBackup(ctx context.Context, id, backupID string, log func(string)) error
	DeleteBackup(id, backupID string) error
	DeletePreview(id string) (DeletePreview, error)
	DeleteWithOptions(ctx context.Context, id string, opts DeleteOptions, log func(string)) error
	CloneSandbox(ctx context.Context, id, name string, copyWorkspace bool, log func(string)) (*Sandbox, error)
	BatchAction(ctx context.Context, ids []string, action string) []BatchResult
	UninstallRuntime(ctx context.Context, id string) error
	// B: egress admin, bulk import, health
	ListEgressViews() ([]EgressView2, error)
	UpdateEgress(id, name, nodeLink, expiresAt string) (*Egress, error)
	SetEgressDisabled(id string, disabled bool) error
	SetEgressMeta(id string, tags []string, expiresAt string, disabled *bool) (EgressView2, error)
	EgressReferences(id string) ([]EgressReference, error)
	DeleteEgressSafe(id string, force bool) error
	ImportEgresses(namePrefix, content string, save bool) (ImportReport, error)
	AddSubscription(name, rawURL string) (SubscriptionDiff, error)
	ListSubscriptions() ([]Subscription, error)
	RefreshSubscription(id string, preview bool) (SubscriptionDiff, error)
	ConfirmSubscriptionRefresh(id string, expectedRevision int) (SubscriptionDiff, error)
	DeleteSubscription(id string) error
	CheckLineHealth(ctx context.Context, egressID string) LineHealth
	SandboxLinesHealth(id string) (SandboxLineHealth, error)
	ProbeSandboxLines(ctx context.Context, id string) (SandboxLineHealth, error)
	// C: AI components, projects, sessions, tasks
	AIComponentStatus(ctx context.Context, id string) (AIComponentStatus, error)
	InstallOrUpgradeAICLI(ctx context.Context, id, action string) (AIComponentStatus, error)
	UninstallAICLI(ctx context.Context, id string) (AIComponentStatus, error)
	RollbackAICLI(ctx context.Context, id, backupName string) (AIComponentStatus, error)
	ListProjects(sandboxID string) []Project
	CreateProject(ctx context.Context, sandboxID, name, guestPath, description string) (Project, error)
	UpdateProject(id, name, description string, pinned *bool) (Project, error)
	DiagnosticFiles() []string
	DeleteProject(ctx context.Context, id string, deleteDir bool) error
	ProjectDeleteImpact(id string) TaskProjectImpact
	OpenProject(ctx context.Context, id string) (Project, error)
	StartTask(ctx context.Context, sandboxID string, req StartTaskRequest) (AITask, error)
	ListTasks(sandboxID string, activeOnly bool) []AITask
	GetTask(id string) (AITask, error)
	TaskEvents(id string) ([]TaskEvent, error)
	CancelTask(ctx context.Context, id string) error
	ViewSession(ctx context.Context, id, sessionID, query string) (SessionTranscript, error)
	SearchSessions(id, query string, includeArchived bool) (SessionsReport, error)
	ContinueSession(ctx context.Context, id, sessionID, prompt, title string) (AITask, error)
	RenameSession(id, sessionID, title string) error
	ArchiveSession(id, sessionID string, archived bool) error
	DeleteSession(ctx context.Context, id, sessionID string) (string, error)
	PreviewSessionPack(id, packRef string) (SessionPack, error)
	UploadSessionPack(ctx context.Context, id, filename string, data []byte, apply bool) (SessionPack, error)
	ImportSessionPackSelected(id, packRef string, selected []string, revision ...string) (SessionPack, error)
	DeleteSessionPack(ref string) error
	AggregateUsage(days int, projectFilter, modelFilter string) (UsageAggregate, error)
	UsageOrSnapshot(days int, projectFilter, modelFilter string) (UsageAggregate, error)
	GenerateUsageExport(days int, projectFilter, modelFilter, sandboxID string) (string, error)
	GeneratedDownloadURL(absPath string) (string, error)
	ResolveGeneratedDownload(rel string) (string, error)
	ListGuestFiles(ctx context.Context, id, dir string) ([]GuestFile, error)
	ReadGuestFile(ctx context.Context, id, path string) (string, error)
	OpenTerminal(ctx context.Context, id, cwd string) error
	OpenHostEditor(ctx context.Context, id, guestPath string) (string, error)
	HostPathFor(ctx context.Context, id, guestPath string) (string, error)
	// D: browser
	BrowserStatusFor(id string) (BrowserStatus, error)
	CloseBrowser(ctx context.Context, id string) error
	RestartBrowser(ctx context.Context, id string, log func(string)) (Ports, error)
	ClearBrowserData(id, mode string, keepBookmarks bool) (ClearBrowserDataResult, error)
	RotateBrowserFingerprint(id string, keepBookmarks bool) (BrowserFingerprintRotationResult, error)
	GetBookmarks(id string) (BookmarksReport, error)
	ExportBookmarks(ctx context.Context, id string) (string, string, error)
	ImportBookmarks(ctx context.Context, id, content string) (BookmarksReport, error)
	DeleteEngine(id, provider, version string) error
	// E: maintenance, updates, preferences
	Diagnostics(ctx context.Context) DiagnosticsReport
	RepairDiagnostics(ctx context.Context, action string) ([]BatchResult, error)
	ExportDiagnostics(ctx context.Context) (string, DiagnosticsReport, error)
	DiagnosticsFile(name string) (string, error)
	PrefsWithInfo() PrefsView
	UpdatePrefs(p Prefs) (PrefsView, error)
	LoadUpdateInfo() UpdateInfo
	UpdateCapabilities() UpdateCapabilities
	UpdateCapabilitiesForBackup(selectedBackupID string) UpdateCapabilities
	UpdateJobStatus(jobID string) (*UpdateJobStatus, error)
	ListUpdateJobs(activeOnly bool, limit int) ([]*UpdateJobRecord, error)
	CheckUpdate(ctx context.Context) (UpdateInfo, error)
	DownloadUpdate(ctx context.Context) (UpdateInfo, error)
	ApplyUpdate(ctx context.Context, dryRun bool) (UpdateActionResult, error)
	ApplyUpdateWithOptions(ctx context.Context, opts UpdateApplyOptions) (UpdateActionResult, error)
	LaunchUpdateScript() error
	ListUpdateBackups() []string
	PrepareRollback() (UpdateActionResult, error)
	PrepareRollbackWithOptions(opts UpdateRollbackOptions) (UpdateActionResult, error)
	RollbackNow() (UpdateActionResult, error)
	RollbackNowWithOptions(opts UpdateRollbackOptions) (UpdateActionResult, error)
	EnvAssets() EnvAssetsReport
	DeleteEnvAsset(id string) error
	ClearEnvCache(id string) (int64, error)
	ListTemplates() []Template
	CreateTemplate(sandboxID, name, description string) (Template, error)
	UpdateTemplate(id, name, description string) (Template, error)
	DeleteTemplate(id string) error
	CreateFromTemplate(ctx context.Context, templateID, name, egressID string, log func(string)) (*Sandbox, error)
	Resources(ctx context.Context, id string) (SandboxResources, error)
	SaveResourceAdmission(ctx context.Context, id string, a ResourceAdmission) (ResourceAdmission, error)
	Operations() []Operation
	ClearOperations() []Operation
	Notices(limit int) []Notice
	UnreadNoticeCount() int
	MarkNoticeRead(id string)
	ClearNotices()
}

var _ AdminBackend = (*Service)(nil)

func (s *Server) admin(w http.ResponseWriter) (AdminBackend, bool) {
	a, ok := s.backend.(AdminBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持这个接口")
	}
	return a, ok
}

func (s *Server) registerAdminRoutes(mux *http.ServeMux) {
	// A
	mux.HandleFunc("POST /api/sandboxes/batch", s.adminBatch)
	mux.HandleFunc("GET /api/sandboxes/{id}/meta", s.getSandboxMeta)
	mux.HandleFunc("POST /api/sandboxes/{id}/meta", s.setSandboxMeta)
	mux.HandleFunc("POST /api/sandboxes/{id}/rename", s.renameSandbox)
	mux.HandleFunc("POST /api/sandboxes/{id}/restart", s.restartSandbox)
	mux.HandleFunc("POST /api/sandboxes/{id}/rebuild", s.rebuildSandbox)
	mux.HandleFunc("POST /api/sandboxes/{id}/clone", s.cloneSandbox)
	mux.HandleFunc("GET /api/sandboxes/{id}/delete-preview", s.deletePreview)
	mux.HandleFunc("POST /api/sandboxes/{id}/delete-options", s.deleteWithOptions)
	mux.HandleFunc("GET /api/sandboxes/{id}/backups", s.listBackups)
	mux.HandleFunc("POST /api/sandboxes/{id}/backups", s.createBackup)
	mux.HandleFunc("POST /api/sandboxes/{id}/backups/restore", s.restoreBackup)
	mux.HandleFunc("DELETE /api/sandboxes/{id}/backups/{backupID}", s.deleteBackup)
	mux.HandleFunc("GET /api/backups", s.listLibraryBackups)
	mux.HandleFunc("POST /api/backups/{backupID}/restore", s.restoreLibraryBackup)
	mux.HandleFunc("DELETE /api/backups/{backupID}", s.deleteLibraryBackup)
	mux.HandleFunc("POST /api/sandboxes/{id}/runtime/uninstall", s.uninstallRuntime)
	mux.HandleFunc("GET /api/sandboxes/{id}/resources", s.getResources)
	mux.HandleFunc("PUT /api/sandboxes/{id}/resources", s.putResourceAdmission)
	if usesLima {
		mux.HandleFunc("GET /api/sandboxes/{id}/vm-resources", s.vmResources)
		mux.HandleFunc("PUT /api/sandboxes/{id}/vm-resources", s.vmResources)
	}
	// B
	mux.HandleFunc("GET /api/egresses/{id}", s.getEgressAdmin)
	mux.HandleFunc("POST /api/egresses/{id}/update", s.updateEgressAdmin)
	mux.HandleFunc("POST /api/egresses/{id}/disable", s.disableEgressAdmin)
	mux.HandleFunc("DELETE /api/egresses/{id}", s.deleteEgressAdmin)
	mux.HandleFunc("POST /api/egresses/{id}/recover-delete", s.recoverEgressDeleteAdmin)
	mux.HandleFunc("GET /api/egresses/{id}/references", s.egressRefsAdmin)
	mux.HandleFunc("POST /api/egresses/import", s.importEgresses)
	mux.HandleFunc("POST /api/egresses/{id}/batch-assign", s.batchAssignLines)
	mux.HandleFunc("GET /api/batch-assign", s.listBatchAssignReports)
	mux.HandleFunc("GET /api/batch-assign/{id}", s.getBatchAssignReport)
	mux.HandleFunc("POST /api/batch-assign/{id}/rollback", s.rollbackBatchAssign)
	mux.HandleFunc("POST /api/batch-assign/{id}/resume", s.resumeBatchAssign)
	mux.HandleFunc("GET /api/subscriptions", s.listSubscriptions)
	mux.HandleFunc("POST /api/subscriptions", s.addSubscription)
	mux.HandleFunc("POST /api/subscriptions/{id}/refresh", s.refreshSubscription)
	mux.HandleFunc("POST /api/subscriptions/{id}/confirm", s.confirmSubscription)
	mux.HandleFunc("DELETE /api/subscriptions/{id}", s.deleteSubscription)
	mux.HandleFunc("GET /api/sandboxes/{id}/lines/health", s.getLinesHealth)
	mux.HandleFunc("POST /api/sandboxes/{id}/lines/probe", s.probeLines)
	// C
	mux.HandleFunc("GET /api/sandboxes/{id}/ai-components", s.getAIComponents)
	mux.HandleFunc("POST /api/sandboxes/{id}/ai-components", s.postAIComponent)
	mux.HandleFunc("GET /api/projects", s.listProjects)
	mux.HandleFunc("POST /api/projects", s.createProject)
	mux.HandleFunc("POST /api/projects/{id}/open", s.openProject)
	mux.HandleFunc("POST /api/projects/{id}/rebind", s.rebindProject)
	mux.HandleFunc("POST /api/projects/{id}/update", s.updateProject)
	mux.HandleFunc("GET /api/projects/{id}/impact", s.projectImpact)
	mux.HandleFunc("POST /api/projects/{id}/delete", s.deleteProject)
	mux.HandleFunc("GET /api/templates", s.listTemplates)
	mux.HandleFunc("POST /api/templates", s.createTemplate)
	mux.HandleFunc("POST /api/templates/{id}/update", s.updateTemplate)
	mux.HandleFunc("POST /api/templates/{id}/delete", s.deleteTemplate)
	mux.HandleFunc("POST /api/templates/{id}/create-sandbox", s.createFromTemplate)
	mux.HandleFunc("GET /api/sandboxes/{id}/tasks", s.listTasks)
	mux.HandleFunc("POST /api/sandboxes/{id}/tasks", s.startTask)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("GET /api/tasks/{id}/events", s.getTaskEvents)
	mux.HandleFunc("POST /api/tasks/{id}/cancel", s.cancelTask)
	mux.HandleFunc("GET /api/sandboxes/{id}/tasks/{tid}", s.getTask)
	mux.HandleFunc("GET /api/sandboxes/{id}/tasks/{tid}/events", s.getTaskEvents)
	mux.HandleFunc("POST /api/sandboxes/{id}/tasks/{tid}/cancel", s.cancelTask)
	mux.HandleFunc("GET /api/sandboxes/{id}/sessions/{sid}", s.getSessionTranscript)
	mux.HandleFunc("POST /api/sandboxes/{id}/sessions/{sid}/continue", s.continueSession)
	mux.HandleFunc("POST /api/sandboxes/{id}/sessions/{sid}/rename", s.renameSession)
	mux.HandleFunc("POST /api/sandboxes/{id}/sessions/{sid}/archive", s.archiveSession)
	mux.HandleFunc("DELETE /api/sandboxes/{id}/sessions/{sid}", s.deleteSession)
	mux.HandleFunc("GET /api/sandboxes/{id}/sessions-search", s.searchSessions)
	mux.HandleFunc("GET /api/sandboxes/{id}/session-packs/{ref}/preview", s.previewSessionPack)
	mux.HandleFunc("POST /api/sandboxes/{id}/session-packs/{ref}/import", s.importSessionPack)
	// Legacy flat routes require an explicit sandbox_id query/body field.
	mux.HandleFunc("GET /api/session-packs/{ref}/preview", s.previewSessionPack)
	mux.HandleFunc("POST /api/session-packs/upload", s.uploadSessionPack)
	mux.HandleFunc("POST /api/session-packs/{ref}/import", s.importSessionPack)
	mux.HandleFunc("POST /api/session-packs/delete", s.deleteSessionPack)
	mux.HandleFunc("GET /api/usage/aggregate", s.getUsageAggregate)
	mux.HandleFunc("POST /api/usage/export", s.exportUsage)
	mux.HandleFunc("GET /api/download/generated", s.downloadGenerated)
	mux.HandleFunc("GET /api/sandboxes/{id}/files", s.listGuestFiles)
	mux.HandleFunc("GET /api/sandboxes/{id}/file", s.readGuestFile)
	mux.HandleFunc("POST /api/sandboxes/{id}/terminal", s.openTerminal)
	mux.HandleFunc("GET /api/sandboxes/{id}/terminal/preferences", s.terminalPreferences)
	mux.HandleFunc("POST /api/sandboxes/{id}/terminal/preferences", s.terminalPreferences)
	mux.HandleFunc("POST /api/sandboxes/{id}/editor", s.openEditor)
	mux.HandleFunc("GET /api/sandboxes/{id}/host-path", s.hostPath)
	// D
	mux.HandleFunc("GET /api/sandboxes/{id}/browser", s.getBrowserStatus)
	mux.HandleFunc("POST /api/sandboxes/{id}/browser/check", s.checkBrowserPages)
	mux.HandleFunc("POST /api/sandboxes/{id}/browser/show", s.showBrowser)
	mux.HandleFunc("POST /api/sandboxes/{id}/browser/close", s.closeBrowser)
	mux.HandleFunc("POST /api/sandboxes/{id}/browser/restart", s.restartBrowser)
	mux.HandleFunc("POST /api/sandboxes/{id}/browser/clean", s.cleanBrowser)
	mux.HandleFunc("POST /api/sandboxes/{id}/browser/fingerprint/rotate", s.rotateBrowserFingerprint)
	mux.HandleFunc("GET /api/sandboxes/{id}/bookmarks", s.getBookmarks)
	mux.HandleFunc("POST /api/sandboxes/{id}/bookmarks/export", s.exportBookmarks)
	mux.HandleFunc("POST /api/sandboxes/{id}/bookmarks/import", s.importBookmarks)
	mux.HandleFunc("GET /api/engines", s.listAllEngines)
	mux.HandleFunc("POST /api/engines/delete", s.deleteEngineAdmin)
	// E
	mux.HandleFunc("GET /api/diagnostics", s.getDiagnostics)
	mux.HandleFunc("POST /api/diagnostics/repair", s.repairDiagnostics)
	mux.HandleFunc("POST /api/diagnostics/export", s.exportDiagnostics)
	mux.HandleFunc("GET /api/diagnostics/file/{name}", s.downloadDiagnostics)
	mux.HandleFunc("GET /api/prefs", s.getPrefs)
	mux.HandleFunc("POST /api/prefs", s.postPrefs)
	mux.HandleFunc("GET /api/i18n/{lang}", s.getI18n)
	mux.HandleFunc("GET /api/update", s.getUpdate)
	mux.HandleFunc("GET /api/update/capabilities", s.updateCapabilities)
	mux.HandleFunc("GET /api/update/jobs", s.listUpdateJobs)
	mux.HandleFunc("GET /api/update/jobs/{id}", s.getUpdateJob)
	mux.HandleFunc("POST /api/update/check", s.checkUpdate)
	mux.HandleFunc("POST /api/update/download", s.downloadUpdate)
	mux.HandleFunc("POST /api/update/apply", s.applyUpdate)
	mux.HandleFunc("POST /api/update/launch", s.launchUpdate)
	mux.HandleFunc("POST /api/update/rollback", s.rollbackUpdate)
	mux.HandleFunc("GET /api/env-assets", s.getEnvAssets)
	mux.HandleFunc("POST /api/env-assets/delete", s.deleteEnvAsset)
	mux.HandleFunc("POST /api/env-assets/clear-cache", s.clearEnvCache)
	mux.HandleFunc("GET /api/operations", s.getOperations)
	mux.HandleFunc("POST /api/operations/clear", s.clearOperations)
	mux.HandleFunc("GET /api/notices", s.getNotices)
	mux.HandleFunc("POST /api/notices/read", s.readNotices)
	mux.HandleFunc("POST /api/notices/clear", s.clearNotices)
}

func adminErr(w http.ResponseWriter, err error) {
	status, msg := classify(err)
	writeError(w, status, msg)
}

func decodeOptionalAdminJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Body == nil {
		return true
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeError(w, http.StatusBadRequest, "请求内容读取失败")
		return false
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return true
	}
	if err := json.Unmarshal(raw, v); err != nil {
		writeError(w, http.StatusBadRequest, "请求内容无效：需要一个小型的 JSON 对象")
		return false
	}
	return true
}

// ---------- A. sandbox lifecycle ----------

func (s *Server) adminBatch(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Action string   `json:"action"`
		IDs    []string `json:"ids"`
	}
	if !decode(w, r, &req) {
		return
	}
	if (req.Action == "delete" || req.Action == "stop") && !s.confirmSandboxes(w, r, req.IDs, req.Action, DeleteOptions{}) {
		return
	}
	ctx := r.Context()
	if req.Action == "stop" {
		ctx = s.stopContext(ctx)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": a.BatchAction(ctx, req.IDs, req.Action)})
}

func (s *Server) getSandboxMeta(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if _, err := s.find(r.PathValue("id")); err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"meta": a.SandboxMeta(r.PathValue("id"))})
}

func (s *Server) setSandboxMeta(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Tags     []string `json:"tags"`
		Favorite *bool    `json:"favorite"`
	}
	if !decode(w, r, &req) {
		return
	}
	meta, err := a.SetSandboxMeta(r.PathValue("id"), req.Tags, req.Favorite)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"meta": meta, "message": "已保存标签/收藏"})
}

func (s *Server) renameSandbox(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	sb, err := a.RenameSandbox(r.PathValue("id"), req.Name)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sandbox": sandboxView(sb), "message": "已改名为 " + sb.Name})
}

func (s *Server) restartSandbox(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := s.find(id); err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		return nil, a.Restart(ctx, id, log)
	})
}

func (s *Server) rebuildSandbox(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		BackupID string `json:"backup_id"`
		Confirm  bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "请确认重建：将先自动备份当前工作区，再创建新运行环境并校验，失败保留原沙箱")
		return
	}
	id := r.PathValue("id")
	if _, err := s.find(id); err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		sb, err := a.Rebuild(ctx, id, strings.TrimSpace(req.BackupID), log)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sandbox": sandboxView(sb), "message": "重建完成，新实例 " + sb.ID}, nil
	})
}

func (s *Server) cloneSandbox(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Name          string `json:"name"`
		CopyWorkspace bool   `json:"copy_workspace"`
		WSLRoot       string `json:"wsl_root"`
	}
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if _, err := s.find(id); err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		sb, err := a.CloneSandbox(WithWSLRoot(ctx, req.WSLRoot), id, req.Name, req.CopyWorkspace, log)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sandbox": sandboxView(sb), "message": "克隆完成：" + sb.Name}, nil
	})
}

func (s *Server) deletePreview(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	p, err := a.DeletePreview(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preview": p})
}

func (s *Server) deleteWithOptions(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		BackupFirst    bool `json:"backup_first"`
		KeepPersistent bool `json:"keep_persistent"`
		Permanent      bool `json:"permanent"`
		Confirm        bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "删除前需要确认")
		return
	}
	id := r.PathValue("id")
	if _, err := s.find(id); err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	opts := DeleteOptions{BackupFirst: req.BackupFirst, KeepPersistent: req.KeepPersistent, Permanent: req.Permanent}
	if !s.confirmSandboxes(w, r, []string{id}, "delete", opts) {
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		return nil, a.DeleteWithOptions(ctx, id, opts, log)
	})
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	list, err := a.ListBackups(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": list})
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := s.find(id); err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		info, err := a.Backup(ctx, id, log)
		if err != nil {
			return nil, err
		}
		return map[string]any{"backup": info, "message": "工作区已备份：" + info.ID}, nil
	})
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		BackupID string `json:"backup_id"`
		Confirm  bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "恢复备份会覆盖当前工作区，请确认")
		return
	}
	id := r.PathValue("id")
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		return map[string]any{"message": "备份已恢复"}, a.RestoreBackup(ctx, id, req.BackupID, log)
	})
}

func (s *Server) deleteBackup(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if err := a.DeleteBackup(r.PathValue("id"), r.PathValue("backupID")); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "备份已删除"})
}

func (s *Server) listLibraryBackups(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": a.ListAllBackups()})
}

func (s *Server) restoreLibraryBackup(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		SandboxID string `json:"sandbox_id"`
		NewName   string `json:"new_name"`
		WSLRoot   string `json:"wsl_root"`
		Confirm   bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "恢复备份会覆盖目标工作区，请确认")
		return
	}
	if req.SandboxID != "" {
		if req.WSLRoot != "" {
			writeError(w, 400, "恢复到已有沙箱不能改变 WSL 位置")
			return
		}
		if _, err := s.find(req.SandboxID); err != nil {
			adminErr(w, ErrNotFound)
			return
		}
	}
	bk := r.PathValue("backupID")
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		sb, err := a.RestoreLibraryBackup(WithWSLRoot(ctx, req.WSLRoot), bk, req.SandboxID, req.NewName, log)
		if err != nil {
			return nil, err
		}
		msg := "备份已恢复到现有沙箱：" + sb.Name
		if req.SandboxID == "" {
			msg = "已从备份创建新沙箱：" + sb.Name
		}
		return map[string]any{"sandbox": sandboxView(sb), "message": msg}, nil
	})
}

func (s *Server) deleteLibraryBackup(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if err := a.DeleteLibraryBackup(r.PathValue("backupID")); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "备份已删除"})
}

func (s *Server) uninstallRuntime(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "卸载运行环境需要确认（保留状态记录与数据，下次启动自动重建并恢复最近备份）")
		return
	}
	id := r.PathValue("id")
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		return map[string]any{"message": "运行环境已卸载"}, a.UninstallRuntime(ctx, id)
	})
}

func (s *Server) getResources(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	res, err := a.Resources(r.Context(), r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resources": res})
}

// ---------- B. egress admin ----------

func (s *Server) getEgressAdmin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	views, err := a.ListEgressViews()
	if err != nil {
		adminErr(w, err)
		return
	}
	for _, v := range views {
		if v.ID == r.PathValue("id") {
			refs, _ := a.EgressReferences(v.ID)
			writeJSON(w, http.StatusOK, map[string]any{"egress": v, "references": refs})
			return
		}
	}
	adminErr(w, ErrNotFound)
}

func (s *Server) updateEgressAdmin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Name      string   `json:"name"`
		NodeLink  string   `json:"node_link"`
		ExpiresAt string   `json:"expires_at"`
		Tags      []string `json:"tags"`
		Disabled  *bool    `json:"disabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	editor, ok := a.(interface {
		UpdateEgressWithMeta(id, name, nodeLink, expiresAt string, tags []string, disabled *bool) (EgressView2, error)
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持一次性保存出口与属性，请升级服务后重试")
		return
	}
	v, err := editor.UpdateEgressWithMeta(r.PathValue("id"), req.Name, req.NodeLink, req.ExpiresAt, req.Tags, req.Disabled)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"egress": v, "message": "出口已更新"})
}

func (s *Server) disableEgressAdmin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := a.SetEgressDisabled(r.PathValue("id"), req.Disabled); err != nil {
		adminErr(w, err)
		return
	}
	msg := "出口已禁用（不会用于新建或新选线）"
	if !req.Disabled {
		msg = "出口已启用"
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": msg})
}

func (s *Server) deleteEgressAdmin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	id := r.PathValue("id")
	refs, err := a.EgressReferences(id)
	if err != nil {
		adminErr(w, err)
		return
	}
	if len(refs) > 0 && !force {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("出口仍被 %d 个沙箱引用，不能静默删除；请改用替换或确认强制删除", len(refs)), "references": refs, "need_force": true})
		return
	}
	if err := a.DeleteEgressSafe(id, force); err != nil {
		var comp *EgressDeleteCompensationError
		if errors.As(err, &comp) && comp.Report != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":          redactCredentials(err.Error()),
				"degraded":       true,
				"recovery":       comp.Report,
				"retry_endpoint": fmt.Sprintf("/api/egresses/%s/recover-delete", id),
			})
			return
		}
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "出口已删除", "released_references": len(refs)})
}

// egressDeleteRecoveryBackend is the optional retry entry for a degraded
// strong-delete compensation. Implemented by *Service; other admin
// backends keep the old behavior.
type egressDeleteRecoveryBackend interface {
	RetryEgressDeleteRecovery(ctx context.Context, egressID string, sandboxIDs []string) (*EgressDeleteRecoveryReport, error)
}

func (s *Server) recoverEgressDeleteAdmin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	rb, ok := a.(egressDeleteRecoveryBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持删除补偿重试")
		return
	}
	id := r.PathValue("id")
	var req struct {
		SandboxIDs []string `json:"sandbox_ids"`
	}
	// Body is optional; an empty body means "all affected instances".
	if r.ContentLength > 0 {
		if !decode(w, r, &req) {
			return
		}
	}
	rep, err := rb.RetryEgressDeleteRecovery(r.Context(), id, req.SandboxIDs)
	if err != nil {
		var comp *EgressDeleteCompensationError
		if errors.As(err, &comp) && comp.Report != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":    redactCredentials(err.Error()),
				"degraded": true,
				"recovery": comp.Report,
			})
			return
		}
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "删除补偿重试完成", "recovery": rep})
}

func (s *Server) egressRefsAdmin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	refs, err := a.EgressReferences(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"references": refs})
}

func (s *Server) importEgresses(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		NamePrefix string `json:"name_prefix"`
		Content    string `json:"content"`
		Save       bool   `json:"save"`
	}
	// Bulk input can contain many Base64-wrapped URIs. Allow JSON escaping
	// overhead here, while parseCandidates caps decoded text at 8 MiB.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*managedproxy.MaxImport+maxBody))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(&struct{}{}) != io.EOF || len(req.NamePrefix) > maxBody {
		writeError(w, http.StatusBadRequest, "导入请求格式无效或内容过长，请检查 JSON 和节点内容大小")
		return
	}
	report, err := a.ImportEgresses(strings.TrimSpace(req.NamePrefix), req.Content, req.Save)
	if err != nil {
		adminErr(w, err)
		return
	}
	msg := fmt.Sprintf("预览：共 %d 条，有效 %d，重复 %d，无效 %d", report.Total, report.Valid, report.Duplicate, report.Invalid)
	if req.Save {
		msg = fmt.Sprintf("已导入 %d 条；重复 %d，无效 %d", report.Saved, report.Duplicate, report.Invalid)
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": report, "message": msg})
}

func (s *Server) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	list, err := a.ListSubscriptions()
	if err != nil {
		adminErr(w, err)
		return
	}
	for i := range list {
		list[i] = publicSubscription(list[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscriptions": list})
}

func (s *Server) addSubscription(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if !decode(w, r, &req) {
		return
	}
	diff, err := a.AddSubscription(req.Name, req.URL)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"diff": diff, "message": fmt.Sprintf("订阅已添加：新增 %d，更新 %d，共 %d 个节点", diff.Added, diff.Updated, diff.TotalNodes)})
}

func (s *Server) refreshSubscription(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Preview *bool `json:"preview"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Preview == nil {
		writeError(w, http.StatusBadRequest, "请选择预览或直接应用最新订阅")
		return
	}
	diff, err := a.RefreshSubscription(r.PathValue("id"), *req.Preview)
	if err != nil {
		if diff.Subscription.ID != "" {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "刷新失败，已保留上次可用节点：" + redactCredentials(err.Error()), "diff": diff})
			return
		}
		adminErr(w, err)
		return
	}
	msg := fmt.Sprintf("刷新预览：新增 %d，改名 %d，移除 %d，共 %d 个节点", diff.Added, diff.Updated, diff.Removed, diff.TotalNodes)
	if !*req.Preview {
		msg = fmt.Sprintf("订阅已刷新：新增 %d，改名 %d，移除 %d", diff.Added, diff.Updated, diff.Removed)
	}
	writeJSON(w, http.StatusOK, map[string]any{"diff": diff, "message": msg})
}

func (s *Server) confirmSubscription(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Revision *int            `json:"revision"`
		Digest   json.RawMessage `json:"preview_digest,omitempty"`
	}
	if !decode(w, r, &req) {
		return
	}
	var diff SubscriptionDiff
	var err error
	var digest string
	if req.Revision == nil || *req.Revision < 0 {
		err = ErrSubscriptionRevisionStale
	} else if req.Digest == nil {
		// A missing field is the old protocol. Explicit null or empty
		// digests must never fall back to revision-only confirmation.
		diff, err = a.ConfirmSubscriptionRefresh(r.PathValue("id"), *req.Revision)
	} else if json.Unmarshal(req.Digest, &digest) != nil || digest == "" {
		err = ErrSubscriptionRevisionStale
	} else if confirmer, ok := a.(interface {
		ConfirmSubscriptionPreview(string, int, string) (SubscriptionDiff, error)
	}); ok {
		diff, err = confirmer.ConfirmSubscriptionPreview(r.PathValue("id"), *req.Revision, digest)
	} else {
		err = ErrSubscriptionRevisionStale
	}
	if err != nil {
		if errors.Is(err, ErrSubscriptionRevisionStale) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": redactCredentials(err.Error()), "diff": diff, "stale": true})
			return
		}
		if diff.Subscription.ID != "" {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "确认失败，已保留上次可用节点：" + redactCredentials(err.Error()), "diff": diff})
			return
		}
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"diff": diff, "message": fmt.Sprintf("订阅已确认应用：新增 %d，改名 %d，移除 %d，冲突 %d", diff.Added, diff.Updated, diff.Removed, diff.Conflicts)})
}

func (s *Server) deleteSubscription(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if err := a.DeleteSubscription(r.PathValue("id")); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "订阅记录已删除（已导入的节点保留）"})
}

func (s *Server) getLinesHealth(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	health, err := a.SandboxLinesHealth(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"health": health})
}

func (s *Server) probeLines(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	health, err := a.ProbeSandboxLines(r.Context(), r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"health": health, "message": "线路探测完成"})
}

// ---------- C. AI components / projects / tasks / sessions ----------

func (s *Server) getAIComponents(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var st AIComponentStatus
	var err error
	if r.URL.Query().Get("network") == "skip" {
		svc, ok := a.(*Service)
		if !ok {
			writeError(w, http.StatusNotImplemented, "当前服务不支持仅检查本地组件")
			return
		}
		st, err = svc.readAIComponent(r.Context(), r.PathValue("id"), true, nil, true)
	} else {
		st, err = a.AIComponentStatus(r.Context(), r.PathValue("id"))
	}
	if err != nil {
		adminErr(w, err)
		return
	}
	resp := map[string]any{"component": st}
	if la, ok := a.(interface {
		ClaudeLaunchStatus(string) *ClaudeLaunchRecord
	}); ok {
		resp["launch"] = la.ClaudeLaunchStatus(r.PathValue("id"))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) postAIComponent(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Action     string `json:"action"`
		BackupName string `json:"backup_name"`
	}
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	switch req.Action {
	case "install", "upgrade":
		st, err := a.InstallOrUpgradeAICLI(r.Context(), id, req.Action)
		if err != nil {
			adminErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"component": st, "message": "Claude Code CLI 已" + map[string]string{"install": "安装", "upgrade": "升级"}[req.Action] + "到 " + st.Version})
	case "uninstall":
		st, err := a.UninstallAICLI(r.Context(), id)
		if err != nil {
			adminErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"component": st, "message": "Claude Code CLI 已卸载"})
	case "rollback":
		st, err := a.RollbackAICLI(r.Context(), id, req.BackupName)
		if err != nil {
			adminErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"component": st, "message": "已回滚到 " + st.Version})
	default:
		writeError(w, http.StatusBadRequest, "请求无效：未知的 AI 组件操作（"+req.Action+"）")
	}
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": a.ListProjects(r.URL.Query().Get("sandbox_id"))})
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		SandboxID   string `json:"sandbox_id"`
		Name        string `json:"name"`
		GuestPath   string `json:"guest_path"`
		Description string `json:"description"`
	}
	if !decode(w, r, &req) {
		return
	}
	p, err := a.CreateProject(r.Context(), req.SandboxID, req.Name, req.GuestPath, req.Description)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "message": "项目已创建：" + p.GuestPath})
}

func (s *Server) openProject(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	p, err := a.OpenProject(r.Context(), r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "cwd": p.GuestPath, "message": "已打开项目 " + p.Name})
}

func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	// Omitted fields preserve the stored value: partial edits (rename only,
	// pin only) never wipe description or un-pin the project.
	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Pinned      *bool   `json:"pinned"`
	}
	if !decode(w, r, &req) {
		return
	}
	if editor, ok := a.(interface {
		patchProject(context.Context, string, *string, *string, *bool) (Project, error)
	}); ok {
		p, err := editor.patchProject(r.Context(), r.PathValue("id"), req.Name, req.Description, req.Pinned)
		if err != nil {
			adminErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"project": p, "message": "项目已更新"})
		return
	}
	var pj Project
	for _, item := range a.ListProjects("") {
		if item.ID == r.PathValue("id") {
			pj = item
			break
		}
	}
	name, desc := pj.Name, pj.Description
	if req.Name != nil {
		name = *req.Name
	}
	if req.Description != nil {
		desc = *req.Description
	}
	p, err := a.UpdateProject(r.PathValue("id"), name, desc, req.Pinned)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "message": "项目已更新"})
}

func (s *Server) rebindProject(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	editor, ok := a.(interface {
		RebindProject(context.Context, string, string, string) (Project, error)
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持重新绑定项目目录")
		return
	}
	var req struct {
		ExpectedPath string `json:"expected_path"`
		GuestPath    string `json:"guest_path"`
	}
	if !decode(w, r, &req) {
		return
	}
	p, err := editor.RebindProject(r.Context(), r.PathValue("id"), req.ExpectedPath, req.GuestPath)
	if errors.Is(err, ErrProjectChanged) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "message": "项目目录已重新绑定"})
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		DeleteDir bool `json:"delete_dir"`
		Confirm   bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.DeleteDir && !req.Confirm {
		writeError(w, http.StatusBadRequest, "删除项目目录需要确认；不勾选则只移除项目记录")
		return
	}
	impact := a.ProjectDeleteImpact(r.PathValue("id"))
	if err := a.DeleteProject(r.Context(), r.PathValue("id"), req.DeleteDir); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "项目已删除", "impact": impact})
}

func (s *Server) projectImpact(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"impact": a.ProjectDeleteImpact(r.PathValue("id"))})
}

func (s *Server) downloadGenerated(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	path, err := a.ResolveGeneratedDownload(r.URL.Query().Get("file"))
	if err != nil {
		adminErr(w, err)
		return
	}
	ext := strings.ToLower(filepath.Ext(path))
	ct := "application/octet-stream"
	switch ext {
	case ".csv":
		ct = "text/csv; charset=utf-8"
	case ".html", ".htm":
		ct = "text/html; charset=utf-8"
	case ".json":
		ct = "application/json; charset=utf-8"
	case ".zip":
		ct = "application/zip"
	case ".gz", ".tgz":
		ct = "application/gzip"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	f, err := os.Open(path)
	if err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	defer f.Close()
	_, _ = io.Copy(w, f)
}

func (s *Server) listTemplates(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": a.ListTemplates()})
}

func (s *Server) createTemplate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		SandboxID   string `json:"sandbox_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !decode(w, r, &req) {
		return
	}
	t, err := a.CreateTemplate(req.SandboxID, req.Name, req.Description)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"template": t, "message": "模板已创建（仅保存非秘密配置）"})
}

func (s *Server) updateTemplate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !decode(w, r, &req) {
		return
	}
	t, err := a.UpdateTemplate(r.PathValue("id"), req.Name, req.Description)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"template": t, "message": fmt.Sprintf("模板已更新到 v%d", t.Version)})
}

func (s *Server) deleteTemplate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if err := a.DeleteTemplate(r.PathValue("id")); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "模板已删除"})
}

func (s *Server) createFromTemplate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		WSLRoot  string `json:"wsl_root"`
		Name     string `json:"name"`
		EgressID string `json:"egress_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid := r.PathValue("id")
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		sb, err := a.CreateFromTemplate(WithWSLRoot(ctx, req.WSLRoot), tid, req.Name, strings.TrimSpace(req.EgressID), log)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sandbox": sandboxView(sb), "message": "已从模板创建沙箱：" + sb.Name}, nil
	})
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	active := r.URL.Query().Get("active") == "1"
	tasks := a.ListTasks(r.PathValue("id"), active)
	for i := range tasks {
		tasks[i] = tasks[i].Public()
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks, "unread": a.UnreadNoticeCount()})
}

func (s *Server) startTask(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		ProjectID string `json:"project_id"`
		Kind      string `json:"kind"`
		Prompt    string `json:"prompt"`
		Cwd       string `json:"cwd"`
		SessionID string `json:"session_id"`
		Command   string `json:"command"`
		Title     string `json:"title"`
	}
	if !decode(w, r, &req) {
		return
	}
	task, err := a.StartTask(r.Context(), r.PathValue("id"), StartTaskRequest{ProjectID: req.ProjectID, Kind: req.Kind, Prompt: req.Prompt, Cwd: req.Cwd, SessionID: req.SessionID, Command: req.Command, Title: req.Title})
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task": task.Public(), "message": "任务已启动"})
}

func taskRouteScope(r *http.Request) (taskID, sandboxID string) {
	if tid := r.PathValue("tid"); tid != "" {
		return tid, r.PathValue("id")
	}
	return r.PathValue("id"), strings.TrimSpace(r.URL.Query().Get("sandbox_id"))
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	taskID, sandboxID := taskRouteScope(r)
	t, err := a.GetTask(taskID)
	if err != nil {
		adminErr(w, err)
		return
	}
	if sandboxID != "" && t.SandboxID != sandboxID {
		adminErr(w, ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task": t.Public()})
}

func (s *Server) getTaskEvents(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	taskID, sandboxID := taskRouteScope(r)
	if sandboxID != "" {
		t, err := a.GetTask(taskID)
		if err != nil {
			adminErr(w, err)
			return
		}
		if t.SandboxID != sandboxID {
			adminErr(w, ErrNotFound)
			return
		}
	}
	events, err := a.TaskEvents(taskID)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) cancelTask(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	taskID, sandboxID := taskRouteScope(r)
	if sandboxID != "" {
		t, err := a.GetTask(taskID)
		if err != nil {
			adminErr(w, err)
			return
		}
		if t.SandboxID != sandboxID {
			adminErr(w, ErrNotFound)
			return
		}
	}
	if err := a.CancelTask(r.Context(), taskID); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "已发送取消并停止目标任务"})
}

func (s *Server) getSessionTranscript(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	tr, err := a.ViewSession(r.Context(), r.PathValue("id"), r.PathValue("sid"), r.URL.Query().Get("q"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transcript": tr})
}

func (s *Server) continueSession(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Prompt string `json:"prompt"`
		Title  string `json:"title"`
	}
	if !decode(w, r, &req) {
		return
	}
	task, err := a.ContinueSession(r.Context(), r.PathValue("id"), r.PathValue("sid"), req.Prompt, req.Title)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task": task.Public(), "message": "已在原项目目录继续该会话"})
}

func (s *Server) renameSession(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Title string `json:"title"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := a.RenameSession(r.PathValue("id"), r.PathValue("sid"), req.Title); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "会话已改名"})
}

func (s *Server) archiveSession(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Archived bool `json:"archived"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := a.ArchiveSession(r.PathValue("id"), r.PathValue("sid"), req.Archived); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "会话归档状态已更新"})
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "删除会话前会先备份到本地备份目录，请确认")
		return
	}
	backup, err := a.DeleteSession(r.Context(), r.PathValue("id"), r.PathValue("sid"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backup": backup, "message": "会话已备份并删除"})
}

func (s *Server) searchSessions(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	report, err := a.SearchSessions(r.PathValue("id"), r.URL.Query().Get("q"), queryBool(r, "include_archived"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": report})
}

func packSandboxID(r *http.Request) string {
	if id := strings.TrimSpace(r.PathValue("id")); id != "" {
		return id
	}
	return strings.TrimSpace(r.URL.Query().Get("sandbox_id"))
}

func (s *Server) previewSessionPack(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	pack, err := a.PreviewSessionPack(packSandboxID(r), r.PathValue("ref"))
	if err != nil {
		adminErr(w, err)
		return
	}
	msg := fmt.Sprintf("预览：%d 个会话，%d 个与现有会话冲突（导入时保留冲突副本）", pack.Sessions, pack.Conflicted)
	writeJSON(w, http.StatusOK, map[string]any{"pack": pack, "message": msg})
}

func (s *Server) uploadSessionPack(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		SandboxID string `json:"sandbox_id"`
		Filename  string `json:"filename"`
		DataB64   string `json:"data_b64"`
		Apply     bool   `json:"apply"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 300<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "上传内容无效：需要 JSON（filename + data_b64），大小上限约 200MB")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "会话包内容不是有效的 base64")
		return
	}
	pack, err := a.UploadSessionPack(r.Context(), req.SandboxID, req.Filename, data, req.Apply)
	if err != nil {
		adminErr(w, err)
		return
	}
	msg := fmt.Sprintf("会话包已校验：%d 个会话，其中 %d 个会冲突", pack.Sessions, pack.Conflicted)
	if req.Apply {
		msg = fmt.Sprintf("会话包已导入：%d 个会话（冲突副本 %d）", pack.Imported, pack.Conflicted)
	}
	writeJSON(w, http.StatusOK, map[string]any{"pack": pack, "message": msg})
}

func (s *Server) importSessionPack(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		SandboxID       string   `json:"sandbox_id"`
		Selected        []string `json:"selected"`
		PreviewRevision string   `json:"preview_revision"`
	}
	if !decode(w, r, &req) {
		return
	}
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if sandboxID == "" {
		sandboxID = strings.TrimSpace(req.SandboxID)
	}
	if sandboxID == "" {
		sandboxID = strings.TrimSpace(r.URL.Query().Get("sandbox_id"))
	}
	pack, err := a.ImportSessionPackSelected(sandboxID, r.PathValue("ref"), req.Selected, req.PreviewRevision)
	if err != nil {
		adminErr(w, err)
		return
	}
	msg := fmt.Sprintf("已导入勾选的 %d 个会话（冲突副本 %d，失败 %d）", pack.Imported, pack.Conflicted, pack.Failed)
	writeJSON(w, http.StatusOK, map[string]any{"pack": pack, "message": msg})
}

func (s *Server) deleteSessionPack(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Ref     string `json:"ref"`
		Confirm bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "删除会话包需要确认")
		return
	}
	if err := a.DeleteSessionPack(req.Ref); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "会话包已删除"})
}

func (s *Server) getUsageAggregate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	agg, err := a.UsageOrSnapshot(days, r.URL.Query().Get("project"), r.URL.Query().Get("model"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"usage": agg})
}

func (s *Server) exportUsage(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Days      int    `json:"days"`
		Project   string `json:"project"`
		Model     string `json:"model"`
		SandboxID string `json:"sandbox_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	path, err := a.GenerateUsageExport(req.Days, req.Project, req.Model, req.SandboxID)
	if err != nil {
		adminErr(w, err)
		return
	}
	dl, _ := a.GeneratedDownloadURL(path)
	writeJSON(w, http.StatusOK, map[string]any{"path": path, "download_url": dl, "message": "用量 CSV 已生成，可点击下载：" + filepath.Base(path)})
}

func (s *Server) listGuestFiles(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	files, err := a.ListGuestFiles(r.Context(), r.PathValue("id"), r.URL.Query().Get("dir"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files, "dir": r.URL.Query().Get("dir")})
}

func (s *Server) readGuestFile(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	content, err := a.ReadGuestFile(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"content": content})
}

func (s *Server) openTerminal(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Cwd string `json:"cwd"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := a.OpenTerminal(r.Context(), r.PathValue("id"), req.Cwd); err != nil {
		adminErr(w, err)
		return
	}
	result := map[string]any{"message": "已在宿主机打开终端"}
	if svc, ok := a.(*Service); ok {
		mode, _ := svc.terminalHost(r.PathValue("id"))
		result["suggest_terminal"] = mode == "auto" && windowsTerminalPath() == ""
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) openEditor(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if !decode(w, r, &req) {
		return
	}
	path, err := a.OpenHostEditor(r.Context(), r.PathValue("id"), req.Path)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": redactCredentials(err.Error()), "host_path": path})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "已请求 VS Code 打开。首次访问时，请在编辑器中核对 wsl.localhost 的访问提示。", "host_path": path})
}

func (s *Server) hostPath(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	path, err := a.HostPathFor(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host_path": path})
}

// ---------- D. browser ----------

func (s *Server) getBrowserStatus(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	processOnly := r.URL.Query().Get("view") == "process"
	quick, supported := a.(interface {
		browserProcessStatusFor(context.Context, string) (BrowserStatus, error)
	})
	var st BrowserStatus
	var err error
	if processOnly && supported {
		st, err = quick.browserProcessStatusFor(r.Context(), id)
	} else {
		st, err = a.BrowserStatusFor(id)
	}
	if err != nil {
		adminErr(w, err)
		return
	}
	if processOnly {
		// Shadow the two full-view counters. Their absence means unmeasured,
		// while zero remains a valid measurement on the original endpoint.
		view := struct {
			BrowserStatus
			ProfileBytes *int64 `json:"profile_bytes,omitempty"`
			CacheBytes   *int64 `json:"cache_bytes,omitempty"`
		}{BrowserStatus: st}
		writeJSON(w, http.StatusOK, map[string]any{"browser": view})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"browser": st})
}

func (s *Server) showBrowser(w http.ResponseWriter, r *http.Request) {
	backend, ok := s.backend.(interface {
		ShowBrowser(context.Context, string) error
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前版本不支持显示已有浏览器窗口")
		return
	}
	var body map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256))
	if decoder.Decode(&body) != nil || body == nil || len(body) != 0 || decoder.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "显示浏览器无需额外参数")
		return
	}
	id := r.PathValue("id")
	sb, err := s.find(id)
	if err != nil {
		adminErr(w, err)
		return
	}
	if id != sb.ID {
		adminErr(w, ErrNotFound)
		return
	}
	if err := backend.ShowBrowser(r.Context(), id); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"shown": true})
}

func (s *Server) closeBrowser(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if err := a.CloseBrowser(r.Context(), r.PathValue("id")); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "浏览器已关闭"})
}

func (s *Server) restartBrowser(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := s.find(id); err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		_, err := a.RestartBrowser(ctx, id, log)
		if err != nil {
			return nil, err
		}
		return map[string]any{"browser_opened": true, "message": "浏览器已重启"}, nil
	})
}

func (s *Server) cleanBrowser(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Mode          string `json:"mode"`
		KeepBookmarks bool   `json:"keep_bookmarks"`
		Confirm       bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Mode == "reset" && !req.Confirm {
		writeError(w, http.StatusBadRequest, "重置浏览器资料会清空登录状态与站点数据，请确认")
		return
	}
	res, err := a.ClearBrowserData(r.PathValue("id"), req.Mode, req.KeepBookmarks)
	if err != nil {
		adminErr(w, err)
		return
	}
	msg := fmt.Sprintf("已清理浏览器缓存，释放 %d 字节", res.RemovedBytes)
	if res.Mode == "reset" {
		msg = fmt.Sprintf("浏览器资料已重置，释放 %d 字节", res.RemovedBytes)
		if res.KeptBookmarks {
			msg += "，书签已保留"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "message": msg})
}

func (s *Server) rotateBrowserFingerprint(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		KeepBookmarks bool `json:"keep_bookmarks"`
		Confirm       bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "轮换指纹会清空当前浏览器登录状态与站点数据并生成新的随机设备指纹，请确认")
		return
	}
	res, err := a.RotateBrowserFingerprint(r.PathValue("id"), req.KeepBookmarks)
	if err != nil {
		if errors.Is(err, errBrowserFingerprintConflict) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		adminErr(w, err)
		return
	}
	msg := fmt.Sprintf("已轮换浏览器指纹（新种子 %s），浏览器资料已重置", res.NewSeed)
	if res.KeptBookmarks {
		msg += "，书签已保留"
	}
	if !res.Written {
		msg += "；下次打开浏览器时写入新配置"
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "message": msg})
}

func (s *Server) getBookmarks(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	rep, err := a.GetBookmarks(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bookmarks": rep})
}

func (s *Server) exportBookmarks(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	content, path, err := a.ExportBookmarks(r.Context(), r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	dl, _ := a.GeneratedDownloadURL(path)
	writeJSON(w, http.StatusOK, map[string]any{"content": content, "path": path, "download_url": dl, "message": "书签 HTML 已生成，可点击下载：" + filepath.Base(path)})
}

func (s *Server) importBookmarks(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Content string `json:"content"`
	}
	if !decode(w, r, &req) {
		return
	}
	rep, err := a.ImportBookmarks(r.Context(), r.PathValue("id"), req.Content)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bookmarks": rep, "message": rep.Message})
}

func (s *Server) listAllEngines(w http.ResponseWriter, r *http.Request) {
	p := s.backend.SetupPaths()
	engines, err := ListEngines(p)
	if err != nil {
		engines = []EngineChoice{}
	}
	kernels := runtimeKernels(p)
	var first *ProxyKernel
	if len(kernels) > 0 {
		first = &kernels[0]
	}
	writeJSON(w, http.StatusOK, map[string]any{"engines": engines, "proxy_kernels": kernels, "proxy_kernel": first})
}

func (s *Server) deleteEngineAdmin(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		ID      string `json:"id"`
		Confirm bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "删除浏览器内核前需要确认")
		return
	}
	if err := a.DeleteEnvAsset(req.ID); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "浏览器内核已删除"})
}

// ---------- E. maintenance ----------

func (s *Server) getDiagnostics(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	diag := a.Diagnostics(r.Context())
	files := a.DiagnosticFiles()
	writeJSON(w, http.StatusOK, map[string]any{"diagnostics": diag, "files": files})
}

func (s *Server) repairDiagnostics(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if !decode(w, r, &req) {
		return
	}
	results, err := a.RepairDiagnostics(r.Context(), req.Action)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "message": fmt.Sprintf("修复完成，处理 %d 个对象", len(results))})
}

func (s *Server) exportDiagnostics(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	path, rep, err := a.ExportDiagnostics(r.Context())
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": path, "file": filepath.Base(path), "diagnostics": rep, "message": diagnosticExportMessage})
}

func (s *Server) downloadDiagnostics(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	path, err := a.DiagnosticsFile(r.PathValue("name"))
	if err != nil {
		adminErr(w, err)
		return
	}
	f, err := verifiedDiagnosticDownload(path)
	if err != nil {
		adminErr(w, ErrNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	_, _ = io.Copy(w, f)
}

func (s *Server) getPrefs(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"prefs": a.PrefsWithInfo()})
}

// getI18n serves the real language resource bundle. Unknown languages fall
// back to zh-CN rather than returning an empty dictionary.
func (s *Server) getI18n(w http.ResponseWriter, r *http.Request) {
	lang := r.PathValue("lang")
	writeJSON(w, http.StatusOK, i18nResourceFor(lang))
}

func (s *Server) postPrefs(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		CloseBehavior        *string `json:"close_behavior"`
		LaunchAtLogin        *bool   `json:"launch_at_login"`
		Language             *string `json:"language"`
		Theme                *string `json:"theme"`
		DefaultTimezone      *string `json:"default_timezone"`
		DefaultLocale        *string `json:"default_locale"`
		DefaultEngineVersion *string `json:"default_engine_version"`
		ConfirmDestructive   *bool   `json:"confirm_destructive"`
	}
	if !decode(w, r, &req) {
		return
	}
	// Merge onto current preferences so a partial update (for example only
	// theme) never resets launch-at-login / confirm-destructive / language.
	p := a.PrefsWithInfo().Prefs
	if req.CloseBehavior != nil {
		p.CloseBehavior = *req.CloseBehavior
	}
	if req.LaunchAtLogin != nil {
		p.LaunchAtLogin = *req.LaunchAtLogin
		p.syncLaunchAtLogin = true
	}
	if req.Language != nil {
		p.Language = *req.Language
	}
	if req.Theme != nil {
		p.Theme = *req.Theme
	}
	if req.DefaultTimezone != nil {
		p.DefaultTimezone = *req.DefaultTimezone
	}
	if req.DefaultLocale != nil {
		p.DefaultLocale = *req.DefaultLocale
	}
	if req.DefaultEngineVersion != nil {
		p.DefaultEngineVersion = *req.DefaultEngineVersion
	}
	if req.ConfirmDestructive != nil {
		p.ConfirmDestructive = *req.ConfirmDestructive
	}
	out, err := a.UpdatePrefs(p)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"prefs": out, "message": "全局偏好已保存"})
}

func (s *Server) getUpdate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"update": a.LoadUpdateInfo(), "backups": a.ListUpdateBackups()})
}

func (s *Server) updateCapabilities(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	selectedBackupID := strings.TrimSpace(r.URL.Query().Get("backup_id"))
	caps := a.UpdateCapabilities()
	if selectedBackupID != "" {
		caps = a.UpdateCapabilitiesForBackup(selectedBackupID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"capabilities": caps})
}

func (s *Server) listUpdateJobs(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	active := r.URL.Query().Get("active") == "1" || r.URL.Query().Get("active") == "true"
	jobs, err := a.ListUpdateJobs(active, 50)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *Server) getUpdateJob(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	st, err := a.UpdateJobStatus(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": st})
}

func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	info, err := a.CheckUpdate(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": redactCredentials(err.Error()), "update": info})
		return
	}
	msg := "当前已是最新版本"
	if info.Available {
		msg = "发现新版本 " + info.LatestVersion
	}
	writeJSON(w, http.StatusOK, map[string]any{"update": info, "message": msg})
}

func (s *Server) downloadUpdate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	info, err := a.DownloadUpdate(r.Context())
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"update": info, "message": "更新包已下载并通过 SHA-256 校验，当前版本已备份"})
}

func (s *Server) applyUpdate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req UpdateApplyOptions
	if !decodeOptionalAdminJSON(w, r, &req) {
		return
	}
	res, err := a.ApplyUpdateWithOptions(r.Context(), req)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "message": res.Message})
}

func (s *Server) launchUpdate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if err := a.LaunchUpdateScript(); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "更新脚本已启动：请现在退出应用，更新会自动完成并重启"})
}

func (s *Server) rollbackUpdate(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	if !rollbackRequestGate.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "已有回滚准备请求正在处理，请等待当前请求完成或查看更新作业状态",
		})
		return
	}
	defer rollbackRequestGate.Unlock()

	var req UpdateRollbackOptions
	if !decodeOptionalAdminJSON(w, r, &req) {
		return
	}
	res, err := a.RollbackNowWithOptions(req)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "message": res.Message})
}

func (s *Server) getEnvAssets(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": a.EnvAssets()})
}

func (s *Server) deleteEnvAsset(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		ID      string `json:"id"`
		Confirm bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "删除环境组件前需要确认")
		return
	}
	if err := a.DeleteEnvAsset(req.ID); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "组件已删除"})
}

func (s *Server) clearEnvCache(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	freed, err := a.ClearEnvCache(req.ID)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"freed": freed, "message": fmt.Sprintf("缓存已清理，释放 %d 字节", freed)})
}

func (s *Server) getOperations(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"operations": a.Operations(), "notices": a.Notices(50), "unread": a.UnreadNoticeCount()})
}

func (s *Server) clearOperations(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"operations": a.ClearOperations(), "message": "已清理已完成的操作记录"})
}

func (s *Server) getNotices(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"notices": a.Notices(100), "unread": a.UnreadNoticeCount()})
}

func (s *Server) readNotices(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	a.MarkNoticeRead(req.ID)
	writeJSON(w, http.StatusOK, map[string]any{"notices": a.Notices(100), "unread": a.UnreadNoticeCount()})
}

func (s *Server) clearNotices(w http.ResponseWriter, r *http.Request) {
	a, ok := s.admin(w)
	if !ok {
		return
	}
	a.ClearNotices()
	writeJSON(w, http.StatusOK, map[string]any{"message": "通知已清空"})
}

var _ = errors.Is
