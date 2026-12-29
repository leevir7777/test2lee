package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) exitMonitorService() (*Service, bool) {
	svc, ok := s.backend.(*Service)
	return svc, ok
}

func (s *Server) getExitMonitor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	svc, ok := s.exitMonitorService()
	if !ok {
		writeError(w, http.StatusNotImplemented, "exit monitor requires the local service")
		return
	}
	report := svc.GetExitMonitorReport()
	if id := strings.TrimSpace(r.URL.Query().Get("sandbox")); id != "" {
		sb, err := svc.get(id)
		if err != nil {
			writeError(w, http.StatusNotFound, "沙箱不存在")
			return
		}
		one, exists := report.BySandbox[id]
		if !exists {
			one = ExitSandboxReport{
				SandboxID:   sb.ID,
				Name:        sb.Name,
				Status:      rc7StatusNotVerified,
				OK:          false,
				Surfaces:    map[string]ExitSurfaceStatus{},
				CheckedAt:   report.CheckedAt,
				NextCheckAt: report.NextCheckAt,
			}
		}
		report.BySandbox = map[string]ExitSandboxReport{id: one}
		report.Surfaces = one.Surfaces
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) checkExitMonitor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	svc, ok := s.exitMonitorService()
	if !ok {
		writeError(w, http.StatusNotImplemented, "exit monitor requires the local service")
		return
	}

	id := strings.TrimSpace(r.URL.Query().Get("sandbox"))
	if id == "" && r.Body != nil {
		var body struct {
			Sandbox string `json:"sandbox"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
		if err := dec.Decode(&body); err == nil {
			id = strings.TrimSpace(body.Sandbox)
		}
	}

	var report *ExitMonitorReport
	var err error
	if id != "" {
		report, err = svc.checkOneExit(r.Context(), id, r.URL.Query().Get("region") == "1")
	} else {
		report, err = svc.CheckAllExitNow(r.Context())
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrNotFound) {
			status = http.StatusNotFound
		}
		if id == "" && report != nil {
			// Keep the failure status for callers that do not understand
			// partial checks. The snapshot may contain prior observations.
			writeJSON(w, status, map[string]any{"partial": true, "report": report, "error": "incomplete exit check"})
			return
		}
		writeError(w, status, err.Error())
		return
	}
	if id != "" {
		if one, ok := report.BySandbox[id]; ok {
			report.Surfaces = one.Surfaces
		}
	}
	writeJSON(w, http.StatusOK, report)
}

// setExitMonitorConfig 允许界面/API 配置周期检查间隔（秒，60–3600）。
// 下一次 monitor tick 会读取新值并重排定时器，无需重启应用。
func (s *Server) setExitMonitorConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	svc, ok := s.exitMonitorService()
	if !ok {
		writeError(w, http.StatusNotImplemented, "exit monitor requires the local service")
		return
	}
	var body struct {
		IntervalSec int `json:"interval_sec"`
		Minutes     int `json:"minutes"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "请求内容无效：需要 {\"interval_sec\": 180} 或 {\"minutes\": 3}")
		return
	}
	sec := body.IntervalSec
	if sec == 0 && body.Minutes > 0 {
		sec = body.Minutes * 60
	}
	if sec < minExitCheckIntervalSec || sec > maxExitCheckIntervalSec {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("检查间隔必须在 %d–%d 秒之间（默认 180 秒）", minExitCheckIntervalSec, maxExitCheckIntervalSec))
		return
	}
	if err := svc.Store.SetSetting(exitCheckIntervalKey, strconv.Itoa(sec)); err != nil {
		writeError(w, http.StatusInternalServerError, "保存检查间隔失败："+err.Error())
		return
	}
	if h, ok := rc7MonitorStarts.Load(svc); ok {
		if handle, ok := h.(*rc7ExitMonitorHandle); ok && handle != nil {
			select {
			case handle.reset <- struct{}{}:
			default:
			}
		}
	}
	report := svc.GetExitMonitorReport()
	report.IntervalSec = sec
	writeJSON(w, http.StatusOK, report)
}
