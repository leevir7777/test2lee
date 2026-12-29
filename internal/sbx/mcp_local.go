package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const isolatedMCP = "isolated"
const seamlessMCP = "seamless"

func isolatedClaudeCommand() string {
	return claudeLoginExec + shQuote(ClaudeBinary) + " --strict-mcp-config"
}

var mcpConfigPath = regexp.MustCompile("^/tmp/lee-mcp-[0-9a-f]{40}/config[.]json$")

func managedClaudeCommand(script string) bool {
	if script == claudeLoginExec+shQuote(ClaudeBinary) || script == isolatedClaudeCommand() {
		return true
	}
	tail, ok := strings.CutPrefix(script, isolatedClaudeCommand()+" --mcp-config ")
	return ok && mcpConfigPath.MatchString(tail)
}

type mcpRegistry struct {
	desk atomic.Pointer[Server]
	live sync.Map
}
type mcpLocalSession struct {
	id      string
	sandbox Sandbox
	allowed []DirMount
	service *Service
	desk    *Server
	ctx     context.Context
	cancel  context.CancelFunc
	busy    atomic.Bool
	tasks   mcpTaskSession
}

func (b *mcpLocalSession) stop() { b.cancel() }
func (s *Service) closeMCP(id string) {
	s.mcpSessions.live.Range(func(_, value any) bool {
		b := value.(*mcpLocalSession)
		if id == "" || b.id == id {
			b.stop()
		}
		return true
	})
}

func mcpPreference(sb *Sandbox) string { return "lee-claude-access-v1:" + sb.ID + ":" + sb.CreatedAt }
func (s *Service) mcpMode(sb *Sandbox) string {
	if s == nil || s.Store == nil || s.launchDisabled || sb == nil || sb.ID == "" || sb.CreatedAt == "" {
		return isolatedMCP
	}
	v, e := s.Store.Setting(mcpPreference(sb))
	if e == nil && v == seamlessMCP {
		return v
	}
	return isolatedMCP
}

func (s *Server) mcpModeAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	desktop, ok := s.backend.(*Service)
	if !ok || s.desktop == nil || s.token == "" || desktop.launchDisabled || desktop.Store == nil || desktop.mcpSessions.desk.Load() != s {
		writeError(w, 403, "需要当前桌面工作台")
		return
	}
	id := r.PathValue("id")
	sb, e := desktop.Store.GetSandbox(id)
	if e != nil || sb.ID != id || sb.CreatedAt == "" {
		writeError(w, 404, "沙箱不可用")
		return
	}
	if r.Method == http.MethodPost {
		if s.URL() == "" || r.Header.Get("Origin") != s.URL() || r.URL.RawQuery != "" || desktop.Store.writeBlocked.Load() {
			writeError(w, 403, "请从当前工作台设置")
			return
		}
		var req struct {
			Mode string `json:"mode"`
		}
		data, e := io.ReadAll(io.LimitReader(r.Body, 129))
		if e != nil || len(data) > 128 || !mcpExactObject(data, "mode") || json.Unmarshal(data, &req) != nil || (req.Mode != isolatedMCP && req.Mode != seamlessMCP) {
			writeError(w, 400, "请选择访问模式")
			return
		}
		if req.Mode == seamlessMCP && desktop.mcpMode(sb) != seamlessMCP {
			if isElevated() {
				writeError(w, 403, "请以普通用户运行工作台后再启用无感模式")
				return
			}
			en := s.dialogEnglish()
			d := Dialog{Kind: "confirm", Title: "允许此沙箱使用宿主工具？", Action: "开启无感模式", Text: dialogLabel(sb.Name) + " 新开的 Claude Code 会话可以读取已映射的项目文件。写入或运行项目任务时将单独确认。请只映射可信项目。"}
			if en {
				d = Dialog{Kind: "confirm", English: true, Title: "Allow local project tools?", Action: "Enable", Text: "New Claude Code sessions in " + dialogLabel(sb.Name) + " can read shared projects. Changes and local tasks require separate approval."}
			}
			a, e := s.askDialog(r.Context(), d)
			if e != nil || !a.Accepted {
				writeError(w, 409, "未启用无感模式")
				return
			}
		}
		release, e := desktop.acquireSandboxOpLock(id, "mcp-mode", "")
		if e != nil {
			adminErr(w, e)
			return
		}
		defer release()
		cur, e := desktop.Store.GetSandbox(id)
		if e != nil || cur.CreatedAt != sb.CreatedAt || r.Context().Err() != nil || desktop.Store.writeBlocked.Load() {
			writeError(w, 409, "沙箱已变化，请重试")
			return
		}
		if e := desktop.Store.SetSetting(mcpPreference(cur), req.Mode); e != nil {
			adminErr(w, e)
			return
		}
		if req.Mode == isolatedMCP {
			desktop.closeMCP(id)
		}
	}
	writeJSON(w, 200, map[string]any{"mode": desktop.mcpMode(sb), "tools": len(mcpProjectTools()) + len(mcpTaskTools()), "mapped": len(desktop.loadMounts(sb.ID))})
}

var errMCPNotGranted = errors.New("当前沙箱未授权该项目，或目录映射已变化")

func (b *mcpLocalSession) projectRoots(ctx context.Context) ([]DirMount, error) {
	s := b.service
	if ctx.Err() != nil || b.ctx.Err() != nil || s == nil || s.Store == nil || s.launchDisabled || s.Store.writeBlocked.Load() || isElevated() || b.desk == nil || s.mcpSessions.desk.Load() != b.desk {
		return nil, errMCPNotGranted
	}
	current, e := s.Store.GetSandbox(b.id)
	if e != nil || current.CreatedAt != b.sandbox.CreatedAt || current.Status != StatusRunning || s.mcpMode(current) != seamlessMCP {
		return nil, errMCPNotGranted
	}
	if ok, e := s.runtime.preflightRunning(ctx, current); !ok || e != nil {
		return nil, errMCPNotGranted
	}
	// Accept a subset of the original grants only. Revocation, replacement
	// or a broader grant requires a new CLI session.
	var out []DirMount
	for _, m := range s.loadMounts(b.id) {
		if m.GrantID == "" {
			continue
		}
		for _, g := range b.allowed {
			if g.SourceID == "" || g.SourceID != m.SourceID || g.GrantID != m.GrantID || g.RealSource != m.RealSource || g.GuestPath != m.GuestPath || g.HostPath != m.HostPath || g.ReadOnly != m.ReadOnly {
				continue
			}
			real, e := s.verifiedMountSource(b.id, m)
			if e != nil || ctx.Err() != nil || b.ctx.Err() != nil {
				continue
			}
			ok, e := s.mountState(current, m)
			if !ok || e != nil {
				continue
			}
			m.HostPath = real
			out = append(out, m)
			break
		}
	}
	return out, nil
}

func mcpRequiresConsent(name string) bool {
	return mcpProjectMutation(name) || name == "host_run" || name == "host_spawn" || name == "host_benchmark" || name == "host_process_stop"
}

func (b *mcpLocalSession) approve(ctx context.Context, name string, args json.RawMessage, mounts []DirMount) bool {
	var req struct {
		Root, Path, Destination, Task string
		ProcessID                     string `json:"process_id"`
	}
	if json.Unmarshal(args, &req) != nil || req.Root == "" {
		return false
	}
	var dir string
	for _, m := range mounts {
		if m.GuestPath == req.Root && !m.ReadOnly {
			dir = m.HostPath
			break
		}
	}
	if dir == "" {
		return false
	}
	server := b.service.mcpSessions.desk.Load()
	if server == nil {
		return false
	}
	// Refuse misleading names rather than displaying truncated paths.
	en := server.dialogEnglish()
	title, action := "允许本次宿主操作？", "允许一次"
	if en {
		title, action = "Allow this host operation?", "Allow once"
	}
	info := []string{b.sandbox.Name, name, dir, req.Path, req.Destination, req.Task, req.ProcessID}
	var parts []string
	for _, v := range info {
		if v == "" {
			continue
		}
		if dialogLabel(v) != v || len([]rune(v)) > 145 {
			return false
		}
		parts = append(parts, v)
	}
	text := strings.Join(parts, "\n")
	if len([]rune(text)) > 340 {
		return false
	}
	if name == "host_run" || name == "host_spawn" || name == "host_benchmark" {
		if en {
			text += "\nProject code can access your Windows files and network as your user."
		} else {
			text += "\n项目代码将以当前 Windows 用户身份运行，可访问本机文件和网络。"
		}
	}
	ac, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	answer, e := server.askDialog(ac, Dialog{Kind: "confirm", Title: title, Text: text, Action: action, English: en})
	return e == nil && answer.Accepted && ctx.Err() == nil && b.ctx.Err() == nil
}

func (b *mcpLocalSession) invoke(ctx context.Context, task bool, name string, args json.RawMessage) (string, error) {
	if !b.busy.CompareAndSwap(false, true) {
		return "", errors.New("另一个宿主操作正在执行")
	}
	defer b.busy.Store(false)
	if len(args) > 256<<10 {
		return "", errors.New("请求过大")
	}
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	roots, e := b.projectRoots(ctx)
	if e != nil {
		return "", e
	}
	if mcpRequiresConsent(name) {
		if !b.approve(ctx, name, args, roots) {
			return "", errors.New("宿主操作未获批准")
		}
		roots, e = b.projectRoots(ctx)
		if e != nil {
			return "", e
		}
	}
	if b.ctx.Err() != nil || ctx.Err() != nil {
		return "", errMCPNotGranted
	}
	if task {
		return b.tasks.call(b.ctx, roots, name, args)
	}
	return mcpProjectCall(ctx, roots, name, args)
}

func (b *mcpLocalSession) server() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "Lee Sandbox", Version: BuildVersion}, &mcp.ServerOptions{Instructions: "Only use explicitly shared project roots. Changes and local tasks require desktop approval."})
	for group, list := range [][]map[string]any{mcpProjectTools(), mcpTaskTools()} {
		for _, def := range list {
			name := def["name"].(string)
			srv.AddTool(&mcp.Tool{Name: name, Description: fmt.Sprint(def["description"]), InputSchema: def["inputSchema"]}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				result, e := b.invoke(ctx, group == 1, name, req.Params.Arguments)
				if e != nil {
					result = dialogLabel(e.Error())
				}
				if len(result) > 512<<10 {
					result = "Response too large"
					e = errMCPNotGranted
				}
				return &mcp.CallToolResult{IsError: e != nil, Content: []mcp.Content{&mcp.TextContent{Text: result}}}, nil
			})
		}
	}
	return srv
}
