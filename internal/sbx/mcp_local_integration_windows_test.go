package sbx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Only the WSL observations and the native dialog are doubles. The SDK
// handshake, command dispatch, database, grants, and file reads are real.
// No sockets, WSL child, task process or native prompt are created.
func localMCPFixture(t *testing.T) (*Service, *Sandbox, *Server) {
	t.Helper()
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "")
	s.runtime = &Runtime{
		runningFn: func(string) (bool, error) { return true, nil },
		guestContextFn: func(_ context.Context, _ *Sandbox, _ string, script string) (string, error) {
			if !strings.Contains(script, "- 'check' ") {
				t.Errorf("unexpected mapping write")
				return "", errMCPNotGranted
			}
			return "mounted", nil
		},
	}
	server := NewServer(s)
	server.desktop = &desktopGate{}
	server.port = 49120 // Origin comparison only. No listener.
	server.SetDialogHandler(func(context.Context, Dialog) (DialogResult, error) { return DialogResult{}, nil })
	t.Cleanup(func() { server.SetDialogHandler(nil) })
	return s, sb, server
}

func localMCPSession(t *testing.T, s *Service, sb *Sandbox) *mcpLocalSession {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	b := &mcpLocalSession{id: sb.ID, sandbox: Sandbox{ID: sb.ID, Name: sb.Name, CreatedAt: sb.CreatedAt}, service: s, desk: s.mcpSessions.desk.Load(), allowed: s.loadMounts(sb.ID), ctx: ctx, cancel: cancel}
	s.mcpSessions.live.Store(b, b)
	t.Cleanup(func() { s.mcpSessions.live.Delete(b); b.stop(); b.tasks.close() })
	return b
}

func TestLocalMCPModeBoundaries(t *testing.T) {
	s, sb, server := localMCPFixture(t)
	if s.mcpMode(sb) != isolatedMCP {
		t.Fatal("default must remain isolated")
	}
	base := isolatedClaudeCommand()
	if !strings.HasSuffix(base, " --strict-mcp-config") || !managedClaudeCommand(base) {
		t.Fatal("isolated launch is not strict")
	}
	cfg := base + " --mcp-config /tmp/lee-mcp-" + strings.Repeat("a", 40) + "/config.json"
	if !managedClaudeCommand(cfg) {
		t.Fatal("session command not recognized")
	}
	for _, bad := range []string{cfg + " --other", cfg + "\n", base + " --mcp-config /tmp/config.json"} {
		if managedClaudeCommand(bad) {
			t.Fatal("unmanaged launch accepted")
		}
	}
	var allow bool
	var prompts int
	server.SetDialogHandler(func(ctx context.Context, d Dialog) (DialogResult, error) {
		prompts++
		if d.Kind != "confirm" || !strings.Contains(d.Text, sb.Name) {
			t.Error("consent must identify sandbox")
		}
		return DialogResult{Accepted: allow}, nil
	})
	post := func(origin, mode string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, server.URL()+"/api/sandboxes/"+sb.ID+"/mcp-mode", strings.NewReader(`{"mode":"`+mode+`"}`))
		req.SetPathValue("id", sb.ID)
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		server.mcpModeAPI(w, req)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s", mode, w.Code, w.Body.String())
		}
	}
	post("https://unrelated.invalid", seamlessMCP, http.StatusForbidden)
	post(server.URL(), "unexpected", http.StatusBadRequest)
	if prompts != 0 {
		t.Fatal("invalid request triggered consent")
	}
	if isElevated() {
		post(server.URL(), seamlessMCP, http.StatusForbidden)
		return
	}
	post(server.URL(), seamlessMCP, http.StatusConflict)
	if s.mcpMode(sb) != isolatedMCP || prompts != 1 {
		t.Fatal("denial did not stick")
	}
	allow = true
	post(server.URL(), seamlessMCP, http.StatusOK)
	if s.mcpMode(sb) != seamlessMCP || prompts != 2 {
		t.Fatal("approval failed")
	}
	other := &Sandbox{ID: "sbx_another", CreatedAt: sb.CreatedAt}
	recreated := &Sandbox{ID: sb.ID, CreatedAt: "different incarnation"}
	if s.mcpMode(other) != isolatedMCP || s.mcpMode(recreated) != isolatedMCP {
		t.Fatal("shared preference across lifetimes")
	}
	current := localMCPSession(t, s, sb)
	foreign := localMCPSession(t, s, other)
	post(server.URL(), isolatedMCP, http.StatusOK)
	if current.ctx.Err() == nil || foreign.ctx.Err() != nil || s.mcpMode(sb) != isolatedMCP {
		t.Fatal("session revoke scope")
	}
	server.SetDialogHandler(nil)
	if foreign.ctx.Err() == nil {
		t.Fatal("lost desktop retained task session")
	}
	post(server.URL(), seamlessMCP, http.StatusForbidden)
}

func TestLocalMCPSDKInMemory(t *testing.T) {
	s, sb, server := localMCPFixture(t)
	root, ro := filepath.Join(t.TempDir(), "demo"), t.TempDir()
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, ro} {
		if err := os.WriteFile(filepath.Join(dir, "rows.json"), []byte(`{"rows":[7]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const rwPath = "/workspace/demo"
	const roPath = "/workspace/readonly"
	maps, err := s.SetDirMounts(sb.ID, []DirMount{{HostPath: root, GuestPath: rwPath}, {HostPath: ro, GuestPath: roPath, ReadOnly: true}})
	if err != nil || len(maps) != 2 {
		t.Fatal("setup grants", err)
	}
	sb.Status = StatusRunning
	if err := s.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetSetting(mcpPreference(sb), seamlessMCP); err != nil {
		t.Fatal(err)
	}
	var prompts atomic.Int32
	server.SetDialogHandler(func(ctx context.Context, d Dialog) (DialogResult, error) {
		prompts.Add(1)
		return DialogResult{Accepted: false}, nil
	})
	b := localMCPSession(t, s, sb)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := b.server().Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Fields("host_get_context host_project_context host_translate_path host_stat host_list_directory host_glob host_grep host_read_file host_read_files host_write_file host_edit_file host_mkdir host_copy host_move host_delete host_apply_patch host_notebook_edit host_run host_spawn host_benchmark host_process_status host_process_output host_process_stop host_query_data")
	var names []string
	for _, tool := range list.Tools {
		b, e := json.Marshal(tool.InputSchema)
		if e != nil || tool.Description == "" || !strings.Contains(string(b), `"additionalProperties":false`) {
			t.Fatalf("%s lacks constrained schema", tool.Name)
		}
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	slices.Sort(want)
	if len(names) != 24 || !slices.Equal(names, want) || list.NextCursor != "" {
		t.Fatalf("unexpected SDK catalog: %v", names)
	}
	call := func(name string, args map[string]any, denied bool) string {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(name, err)
		}
		if len(res.Content) != 1 {
			t.Fatalf("unexpected tool content for %s", name)
		}
		text, ok := res.Content[0].(*mcp.TextContent)
		if !ok || text.Text == "" {
			t.Fatalf("no tool message for %s", name)
		}
		if res.IsError != denied {
			t.Fatalf("%s denied=%v want=%v: %s", name, res.IsError, denied, text.Text)
		}
		return text.Text
	}
	read := map[string]any{"root": rwPath, "path": "rows.json"}
	if isElevated() {
		call("host_read_file", read, true)
		return
	}
	// Every registered route must reject a request outside the session.
	// These invalid requests must never ask to start a task or prompt.
	for _, name := range names {
		call(name, map[string]any{"root": "/workspace/missing"}, true)
	}
	visible := call("host_get_context", map[string]any{}, false)
	if !strings.Contains(visible, rwPath) || !strings.Contains(visible, roPath) || strings.Contains(visible, root) {
		t.Fatalf("invalid roots %q", visible)
	}
	if call("host_read_file", read, false) != `{"rows":[7]}` || call("host_query_data", map[string]any{"root": rwPath, "path": "rows.json", "key": "rows"}, false) != "[7]" {
		t.Fatal("wrong tool dispatched")
	}
	call("host_read_file", map[string]any{"root": "/workspace/unknown", "path": "rows.json"}, true)
	call("host_read_file", map[string]any{"root": rwPath, "path": "../rows.json"}, true)
	call("host_delete", map[string]any{"root": roPath, "path": "rows.json"}, true)
	if prompts.Load() != 0 {
		t.Fatal("read or blocked read-only mutation prompted")
	}
	call("host_delete", read, true)
	if prompts.Load() != 1 {
		t.Fatal("write approval missing")
	}
	if call("host_read_file", read, false) != `{"rows":[7]}` {
		t.Fatal("denied change applied")
	}
	// Recheck access after an approval dialog, even if the dialog said yes.
	server.SetDialogHandler(func(context.Context, Dialog) (DialogResult, error) {
		return DialogResult{Accepted: true}, s.saveMounts(sb.ID, maps[1:])
	})
	call("host_delete", read, true)
	if err := s.saveMounts(sb.ID, maps); err != nil {
		t.Fatal(err)
	}
	if call("host_read_file", read, false) != `{"rows":[7]}` {
		t.Fatal("revoked access used after approval")
	}
	server.SetDialogHandler(func(_ context.Context, d Dialog) (DialogResult, error) {
		return DialogResult{Accepted: strings.Contains(d.Text, "host_write_file") && strings.Contains(d.Text, "approved.txt")}, nil
	})
	call("host_write_file", map[string]any{"root": rwPath, "path": "approved.txt", "content": "verified"}, false)
	if buf, err := os.ReadFile(filepath.Join(root, "approved.txt")); err != nil || string(buf) != "verified" {
		t.Fatal("approved fixture change failed", err)
	}
	// Neither a new desktop nor a replacement directory with an otherwise
	// identical grant may inherit a pre-existing tool session.
	s.mcpSessions.desk.Store(NewServer(s))
	call("host_read_file", read, true)
	s.mcpSessions.desk.Store(server)
	changed := slices.Clone(maps)
	changed[0].ReadOnly = true
	if err := s.saveMounts(sb.ID, changed); err != nil {
		t.Fatal(err)
	}
	call("host_read_file", read, true)
	if err := os.Rename(root, root+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "rows.json"), []byte("new project"), 0600); err != nil {
		t.Fatal(err)
	}
	changed[0] = maps[0]
	changed[0].SourceID, err = mountDirectoryID(maps[0].RealSource)
	if err != nil || changed[0].SourceID == maps[0].SourceID {
		t.Fatal("test fixture lacked distinct file IDs", err)
	}
	if err := s.saveMounts(sb.ID, changed); err != nil {
		t.Fatal(err)
	}
	call("host_read_file", read, true)
	if err := s.saveMounts(sb.ID, maps[1:]); err != nil {
		t.Fatal(err)
	}
	call("host_read_file", read, true)
	if err := s.Store.SetSetting(mcpPreference(sb), isolatedMCP); err != nil {
		t.Fatal(err)
	}
	call("host_get_context", map[string]any{}, true)
	b.stop()
	call("host_get_context", map[string]any{}, true)
}
