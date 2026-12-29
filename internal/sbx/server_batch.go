package sbx

import (
	"context"
	"net/http"
)

type batchAssignBackend interface {
	BatchAssignLines(ctx context.Context, egressID string, sandboxIDs []string, preview bool, log func(string)) (BatchAssignReport, error)
	GetBatchAssignReport(id string) (BatchAssignReport, error)
	ListBatchAssignReports() []BatchAssignReport
	RollbackBatchAssign(ctx context.Context, reportID string, log func(string)) (BatchAssignReport, error)
}

// batchAssignBoundBackend is the optional preview-version-bound execution
// path. Implementations without it keep the legacy execute behavior.
type batchAssignBoundBackend interface {
	BatchAssignLinesBound(ctx context.Context, egressID string, sandboxIDs []string, previewID string, log func(string)) (BatchAssignReport, error)
	BatchAssignLinesBoundWithRequest(ctx context.Context, egressID string, sandboxIDs []string, req BatchExecuteRequest, log func(string)) (BatchAssignReport, error)
}

// batchResumeBackend retries an interrupted forward execution using the
// durable intent/phase receipt.
type batchResumeBackend interface {
	ResumeBatchAssign(ctx context.Context, reportID string, log func(string)) (BatchAssignReport, error)
}

func (s *Server) batchAssignLines(w http.ResponseWriter, r *http.Request) {
	b, ok := s.backend.(batchAssignBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持批量线路分配")
		return
	}
	var req struct {
		SandboxIDs        []string          `json:"sandbox_ids"`
		Preview           bool              `json:"preview"`
		PreviewID         string            `json:"preview_id"`
		ParamsHash        string            `json:"params_hash"`
		ExpectedRevisions map[string]string `json:"expected_revisions"`
	}
	if !decode(w, r, &req) {
		return
	}
	egressID := r.PathValue("id")
	var rep BatchAssignReport
	var err error
	if !req.Preview && req.PreviewID != "" {
		if bb, ok := s.backend.(batchAssignBoundBackend); ok {
			rep, err = bb.BatchAssignLinesBoundWithRequest(r.Context(), egressID, req.SandboxIDs, BatchExecuteRequest{
				PreviewID:         req.PreviewID,
				ParamsHash:        req.ParamsHash,
				ExpectedRevisions: req.ExpectedRevisions,
			}, func(string) {})
		} else {
			rep, err = b.BatchAssignLines(r.Context(), egressID, req.SandboxIDs, false, func(string) {})
		}
	} else {
		rep, err = b.BatchAssignLines(r.Context(), egressID, req.SandboxIDs, req.Preview, func(string) {})
	}
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep})
}

func (s *Server) listBatchAssignReports(w http.ResponseWriter, r *http.Request) {
	b, ok := s.backend.(batchAssignBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持批量线路分配")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": b.ListBatchAssignReports()})
}

func (s *Server) getBatchAssignReport(w http.ResponseWriter, r *http.Request) {
	b, ok := s.backend.(batchAssignBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持批量线路分配")
		return
	}
	rep, err := b.GetBatchAssignReport(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep})
}

func (s *Server) rollbackBatchAssign(w http.ResponseWriter, r *http.Request) {
	b, ok := s.backend.(batchAssignBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持批量线路分配")
		return
	}
	rep, err := b.RollbackBatchAssign(r.Context(), r.PathValue("id"), func(string) {})
	if err != nil {
		adminErr(w, err)
		return
	}
	msg := "批量线路分配已全部回滚"
	switch rep.Status {
	case "partially_rolled_back":
		msg = "已部分回滚，仍有项目失败或冲突，可稍后重试"
	case "rollback_conflict":
		msg = "检测到后续线路修改，旧回执未覆盖任何冲突项"
	case "rollback_failed":
		msg = "回滚未成功，请查看逐项错误后重试"
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep, "message": msg})
}

func (s *Server) resumeBatchAssign(w http.ResponseWriter, r *http.Request) {
	rb, ok := s.backend.(batchResumeBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持批量分配恢复")
		return
	}
	rep, err := rb.ResumeBatchAssign(r.Context(), r.PathValue("id"), func(string) {})
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep, "message": "已按真实线路状态与版本恢复执行"})
}
