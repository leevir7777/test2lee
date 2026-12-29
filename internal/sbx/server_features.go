package sbx

// server_features.go 提供 Code Sandbox 0.4.22 新增分页的接口：流量统计、用量、
// 会话与会话组、线路池、内核。这些接口都走 FeatureBackend，后端没有实现时
// 答 501，而不是让工作台整页失败。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// features 取出支持新增分页的后端。
func (s *Server) features(w http.ResponseWriter) (FeatureBackend, bool) {
	f, ok := s.backend.(FeatureBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持这个接口")
	}
	return f, ok
}

// getSandboxTraffic defaults to the historical seven-day response.
func (s *Server) getSandboxTraffic(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	days := 7
	if values, present := r.URL.Query()["days"]; present {
		value, err := strconv.Atoi(values[0])
		if len(values) != 1 || err != nil || !validTrafficDays(value) || strconv.Itoa(value) != values[0] {
			writeError(w, http.StatusBadRequest, "请求无效：days 只能是 1、7、15 或 30")
			return
		}
		days = value
	}
	var report TrafficReport
	var err error
	if days == 7 {
		report, err = f.Traffic(r.PathValue("id"))
	} else if ranged, ok := f.(interface {
		TrafficDays(string, int) (TrafficReport, error)
	}); ok {
		report, err = ranged.TrafficDays(r.PathValue("id"), days)
	} else {
		writeError(w, http.StatusNotImplemented, "当前服务只支持最近七天的流量统计")
		return
	}
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"traffic": report})
}

// getEgressTraffic is the same view for one egress: its sandboxes share the line.
func (s *Server) getEgressTraffic(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.EgressTraffic(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"traffic": report})
}

// getSandboxUsage serves 用量: Claude Code token usage in the last days.
func (s *Server) getSandboxUsage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	days := 0
	if raw := r.URL.Query().Get("days"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 90 {
			writeError(w, http.StatusBadRequest, "请求无效：days 只能是 1 到 90 之间的整数")
			return
		}
		days = parsed
	}
	report, err := f.Usage(r.PathValue("id"), days)
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"usage": report})
}

// getSandboxSessions serves 会话: the sessions in the sandbox and their groups.
func (s *Server) getSandboxSessions(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.Sessions(r.PathValue("id"), queryBool(r, "include_archived"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": report})
}

// sessionActionRequest is the body of every 会话 action: one action per call.
type sessionActionRequest struct {
	Action       string   `json:"action"`
	SessionID    string   `json:"session_id,omitempty"`
	SessionIDs   []string `json:"session_ids,omitempty"`
	GroupID      string   `json:"group_id,omitempty"`
	ExpectedName *string  `json:"expected_name,omitempty"`
	Name         string   `json:"name,omitempty"`
	Color        string   `json:"color,omitempty"`
	PackPath     string   `json:"pack_path,omitempty"`
}

// Clients that send the name they saw must never fall back to an unconditional
// edit. Backends without this capability can still serve older clients.
type sessionGroupEditor interface {
	RenameSessionGroupIfName(id, groupID, name, color, expectedName string) (*SessionGroup, error)
	DeleteSessionGroupIfName(id, groupID, expectedName string) error
}

// sessionAction handles 会话组的增删改、会话归类、会话包导出与导入.
func (s *Server) sessionAction(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req sessionActionRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	var editor sessionGroupEditor
	if req.ExpectedName != nil {
		if (req.Action != "group_rename" && req.Action != "group_delete") || strings.TrimSpace(*req.ExpectedName) == "" {
			writeError(w, http.StatusBadRequest, "请提供修改前的会话组名称")
			return
		}
		editor, ok = f.(sessionGroupEditor)
		if !ok {
			writeError(w, http.StatusNotImplemented, "当前服务不支持会话组冲突检查")
			return
		}
	}
	groupError := func(err error) {
		if errors.Is(err, ErrSessionGroupChanged) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "session_group_changed"})
			return
		}
		status, msg := classify(err)
		writeError(w, status, msg)
	}
	switch req.Action {
	case "group_create":
		group, err := f.CreateSessionGroup(id, req.Name, req.Color)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"group": group, "message": "会话组已创建"})
	case "group_rename":
		var group *SessionGroup
		var err error
		if editor != nil {
			group, err = editor.RenameSessionGroupIfName(id, req.GroupID, req.Name, req.Color, *req.ExpectedName)
		} else {
			group, err = f.RenameSessionGroup(id, req.GroupID, req.Name, req.Color)
		}
		if err != nil {
			groupError(err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"group": group, "message": "会话组已改名"})
	case "group_delete":
		var err error
		if editor != nil {
			err = editor.DeleteSessionGroupIfName(id, req.GroupID, *req.ExpectedName)
		} else {
			err = f.DeleteSessionGroup(id, req.GroupID)
		}
		if err != nil {
			groupError(err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"message": "会话组已删除：组里的会话本身不动，只是不再归类"})
	case "assign":
		if err := f.AssignSession(id, req.SessionID, req.GroupID); err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		message := "会话已移出会话组"
		if req.GroupID != "" {
			message = "会话已归类"
		}
		writeJSON(w, http.StatusOK, map[string]any{"message": message})
	case "export":
		pack, err := f.ExportSessions(id, req.SessionIDs)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"pack": pack, "message": fmt.Sprintf("会话包已导出：%d 个会话", pack.Sessions)})
	case "import":
		pack, err := f.ImportSessions(id, req.PackPath)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		message := fmt.Sprintf("会话包已导入：%d 个会话", pack.Imported)
		if pack.Conflicted > 0 {
			message += fmt.Sprintf("，其中 %d 个已有同名会话，冲突副本都留了下来", pack.Conflicted)
		}
		writeJSON(w, http.StatusOK, map[string]any{"pack": pack, "message": message})
	default:
		writeError(w, http.StatusBadRequest, "请求无效：未知的会话操作（"+req.Action+"）")
	}
}

// getSandboxLines serves 线路: the line pool and the line in effect.
func (s *Server) getSandboxLines(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.Lines(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": report})
}

// lineActionRequest is the body of every 线路 action.
type lineActionRequest struct {
	Action   string `json:"action"`
	EgressID string `json:"egress_id,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

// A duplicate action or a second object must never turn a selection into a
// component restart. This endpoint accepts exactly one flat string object.
func decodeLineAction(w http.ResponseWriter, r *http.Request, req *lineActionRequest) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return false
	}
	fields := map[string]*string{"action": &req.Action, "egress_id": &req.EgressID, "mode": &req.Mode}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return false
		}
		name, ok := k.(string)
		if !ok || fields[name] == nil {
			return false
		}
		v, err := d.Token()
		value, ok := v.(string)
		if err != nil || !ok {
			return false
		}
		*fields[name] = value
		delete(fields, name)
	}
	if t, err = d.Token(); err != nil || t != json.Delim('}') {
		return false
	}
	_, err = d.Token()
	return err == io.EOF
}

// lineAction handles 线路池的加、删、切换与选择方式.
func (s *Server) lineAction(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req lineActionRequest
	if !decodeLineAction(w, r, &req) {
		writeError(w, http.StatusBadRequest, "请求内容无效：需要一个小型的 JSON 对象")
		return
	}
	id := r.PathValue("id")
	var (
		report  LinesReport
		err     error
		message string
	)
	switch req.Action {
	case "add":
		report, err = f.AddLine(id, req.EgressID)
		message = "线路已加入线路池"
	case "remove":
		report, err = f.RemoveLine(id, req.EgressID)
		message = "线路已移出线路池"
	case "select":
		report, err = f.SelectLine(r.Context(), id, req.EgressID, nil)
		message = "线路已切换"
	case "restart-network":
		if strings.TrimSpace(req.EgressID) == "" || req.Mode != "" {
			writeError(w, http.StatusBadRequest, "请先选择要恢复的当前线路")
			return
		}
		network, supported := f.(interface {
			RestartSandboxNetwork(context.Context, string, string) (LinesReport, error)
		})
		if !supported {
			writeError(w, http.StatusNotImplemented, "当前服务不支持这个接口")
			return
		}
		report, err = network.RestartSandboxNetwork(r.Context(), id, req.EgressID)
		message = "网络组件已重启，当前线路已核实"
	case "mode":
		report, err = f.SetLineMode(id, req.Mode)
		if req.Mode == LineModeAuto {
			message = "线路池改为自动选择：按顺序试线路，第一条连得上的生效"
		} else {
			message = "线路池改为手动选择"
		}
	default:
		writeError(w, http.StatusBadRequest, "请求无效：未知的线路操作（"+req.Action+"）")
		return
	}
	if err != nil {
		status, msg := classify(err)
		if errors.Is(err, ErrLineRevisionConflict) || errors.Is(err, ErrSandboxOpBusy) {
			status = http.StatusConflict
		}
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": report, "message": message})
}

// getSandboxNodes serves 节点: the line pool as Clash sees it, plus the proxy kernel.
func (s *Server) getSandboxNodes(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.Nodes(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": report})
}

// nodeAction switches or probes nodes. With the mihomo kernel neither touches
// the running proxy: it is the same process, only the selector changes.
func (s *Server) nodeAction(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
		Name   string `json:"name,omitempty"`
	}
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	var (
		report  NodesReport
		err     error
		message string
	)
	switch req.Action {
	case "select":
		report, err = f.SelectNode(r.Context(), id, req.Name, nil)
		message = "节点已切换"
	case "test":
		report, err = f.TestNodes(r.Context(), id, nil)
		message = report.Message
	default:
		writeError(w, http.StatusBadRequest, "请求无效：未知的节点操作（"+req.Action+"）")
		return
	}
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": report, "message": message})
}

// getSandboxKernel reports which host proxy kernel the sandbox runs.
func (s *Server) getSandboxKernel(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	kernel, err := f.Kernel(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kernel": kernel})
}

// setSandboxKernel moves the sandbox between sing-box and mihomo. A running
// sandbox is restarted onto the new kernel in place.
func (s *Server) setSandboxKernel(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req struct {
		Kernel string `json:"kernel"`
	}
	if !decode(w, r, &req) {
		return
	}
	report, err := f.SetKernel(r.Context(), r.PathValue("id"), req.Kernel, nil)
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": report, "message": "代理内核已切换"})
}

// getSandboxEngines serves 内核: the installed browsers and the proxy kernel.
func (s *Server) getSandboxEngines(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.Engines(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kernel": report})
}

// selectSandboxEngine switches the browser engine a sandbox opens with.
func (s *Server) selectSandboxEngine(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req struct {
		Provider string `json:"provider"`
		Version  string `json:"version,omitempty"`
	}
	if !decode(w, r, &req) {
		return
	}
	report, err := f.SelectEngine(r.PathValue("id"), req.Provider, req.Version)
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kernel": report, "message": "内核已切换：下次打开浏览器时生效"})
}

// listSessionPacks lists the session packs on this machine (导入时挑一个).
func (s *Server) listSessionPacks(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	packs, err := f.ListSessionPacks()
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"packs": packs})
}
