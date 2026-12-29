//go:build windows || darwin

package sbx

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The broker obtains interactive approval for each call, including the
// exact root and task, before dispatching here. Go tests execute project
// code with the user's permissions. An offline Go tool is NOT a sandbox.
var mcpTaskSpecs = []struct {
	name, description string
	fields            []string
}{
	{"host_run", "Run a fixed Go task in a trusted writable host project. Tests run as the current user.", []string{"root", "task"}},
	{"host_spawn", "Start an approved Go task until completion, timeout or session close. Returns a session process_id.", []string{"root", "task"}},
	{"host_benchmark", "Run Go benchmarks in a trusted host project as the current user.", []string{"root"}},
	{"host_process_status", "Check one task started in this session.", []string{"root", "process_id"}},
	{"host_process_output", "Read bounded combined stdout and stderr for one task in this session.", []string{"root", "process_id"}},
	{"host_process_stop", "Stop one task and its child processes in this session.", []string{"root", "process_id"}},
	{"host_query_data", "Read one top-level JSON field from a project-relative .json file. No query language or expressions.", []string{"root", "path", "key"}},
}

func mcpTaskTools() []map[string]any {
	tools := make([]map[string]any, 0, len(mcpTaskSpecs))
	for _, spec := range mcpTaskSpecs {
		props := map[string]any{}
		for _, key := range spec.fields {
			field := map[string]any{"type": "string", "minLength": 1, "maxLength": 1024}
			if key == "task" {
				field["enum"] = []string{"go_version", "go_build", "go_test", "go_benchmark"}
			}
			if key == "root" {
				field["description"] = "Exact guest_path of an approved writable directory mapping."
			}
			props[key] = field
		}
		tools = append(tools, map[string]any{"name": spec.name, "description": spec.description,
			"inputSchema": map[string]any{"type": "object", "properties": props, "required": spec.fields, "additionalProperties": false}})
	}
	return tools
}

var errTaskRequest = errors.New("无效的项目任务或参数")
var errTaskRoot = errors.New("需要已授权且可写的本机项目目录")

// Do not silently accept case variants, duplicate fields, extra arguments,
// or two JSON objects that could disagree with what the user approved.
func mcpTaskArgs(name string, raw json.RawMessage) (map[string]string, error) {
	var keys []string
	for _, spec := range mcpTaskSpecs {
		if spec.name == name {
			keys = spec.fields
			break
		}
	}
	if keys == nil || len(raw) > 8192 {
		return nil, errTaskRequest
	}
	var m map[string]string
	if !mcpExactObject(raw, strings.Join(keys, " ")) || json.Unmarshal(raw, &m) != nil {
		return nil, errTaskRequest
	}
	for _, v := range m {
		if v == "" || len(v) > 1024 || strings.ContainsAny(v, "\x00\r\n") {
			return nil, errTaskRequest
		}
	}
	return m, nil
}

type mcpTaskRoot struct{ guest, host, grant, identity string }

func mcpTaskResolve(mounts []DirMount, root string) (mcpTaskRoot, error) {
	var out mcpTaskRoot
	if clean, e := normalizeGuestMountPath(root); e != nil || clean != root {
		return out, errTaskRoot
	}
	for _, m := range mounts {
		if m.GuestPath != root {
			continue
		}
		if out.host != "" || m.ReadOnly || m.GrantID == "" || !mcpMountValid(m) || !mcpTaskLocalPath(m.HostPath) {
			return mcpTaskRoot{}, errTaskRoot
		}
		real, id, e := checkedMountDirectory(m.HostPath)
		if e != nil || id == "" || !strings.EqualFold(m.RealSource, real) || m.SourceID != "" && m.SourceID != id {
			return mcpTaskRoot{}, errTaskRoot
		}
		out = mcpTaskRoot{root, real, m.GrantID, id}
	}
	if out.host == "" {
		return out, errTaskRoot
	}
	for _, m := range mounts {
		if m.ReadOnly && (pathWithin(m.HostPath, out.host) || pathWithin(out.host, m.HostPath)) {
			return mcpTaskRoot{}, errTaskRoot
		}
	}
	return out, nil
}

func mcpTaskLocalPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n") && mcpRootVolume(p)
}

const mcpTaskOutputLimit = 24576

func mcpTaskQuery(project mcpTaskRoot, name, key string) (string, error) {
	if !mcpRelative(name) || !mcpRelative(key) || !strings.EqualFold(filepath.Ext(name), ".json") {
		return "", errTaskRequest
	}
	p, err := mcpOpenProject(DirMount{HostPath: project.host})
	if err != nil {
		return "", errTaskRoot
	}
	defer p.root.Close()
	if id, e := mountDirectoryID(project.host); e != nil || id != project.identity {
		return "", errTaskRoot
	}
	b, _, err := p.read(name)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(b, &fields) != nil {
		return "", errTaskRequest
	}
	data, ok := fields[key]
	if !ok || len(data) > mcpTaskOutputLimit {
		return "", errors.New("字段不存在或内容过大")
	}
	return string(data), nil
}

type mcpTaskSession struct {
	mu     sync.Mutex
	closed bool
	tasks  []*mcpTaskProcess
}

type mcpTaskProcess struct {
	root      mcpTaskRoot
	id, task  string
	cancel    context.CancelFunc
	done      chan struct{}
	mu        sync.Mutex
	data      []byte
	truncated bool
	state     string
	exitCode  *int
}

func (p *mcpTaskProcess) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := min(len(b), mcpTaskOutputLimit-len(p.data))
	p.data = append(p.data, b[:keep]...)
	if keep < len(b) {
		p.truncated = true
	}
	return len(b), nil
}

func (p *mcpTaskProcess) result(output bool) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := map[string]any{"process_id": p.id, "task": p.task, "state": p.state, "exit_code": p.exitCode}
	if output {
		if !mcpTextOK(p.data) {
			m["output_withheld"] = true
		} else {
			m["output"] = string(p.data)
		}
		m["truncated"] = p.truncated
	}
	b, err := json.Marshal(m)
	return string(b), err
}

func (s *mcpTaskSession) close() {
	s.mu.Lock()
	s.closed = true
	tasks := s.tasks
	s.mu.Unlock()
	for _, p := range tasks {
		p.cancel()
	}
	for _, p := range tasks {
		<-p.done
	}
}

func (s *mcpTaskSession) call(ctx context.Context, mounts []DirMount, name string, args json.RawMessage) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !mcpTaskStandardUser() {
		return "", errors.New("仅支持以普通用户运行项目任务")
	}
	a, err := mcpTaskArgs(name, args)
	if err != nil {
		return "", err
	}
	root, err := mcpTaskResolve(mounts, a["root"])
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", errors.New("项目任务会话已关闭")
	}
	if name == "host_query_data" {
		s.mu.Unlock()
		return mcpTaskQuery(root, a["path"], a["key"])
	}
	if id := a["process_id"]; id != "" {
		var p *mcpTaskProcess
		for _, item := range s.tasks {
			if item.id == id && item.root == root {
				p = item
				break
			}
		}
		s.mu.Unlock()
		if p == nil {
			return "", errors.New("本会话中没有此项目任务")
		}
		if name == "host_process_stop" {
			p.cancel()
			<-p.done
		}
		return p.result(name == "host_process_output")
	}
	task := a["task"]
	if name == "host_benchmark" {
		task = "go_benchmark"
	}
	p, err := s.launch(ctx, root, task, mounts)
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	if name == "host_spawn" {
		return p.result(false)
	}
	<-p.done
	return p.result(true)
}

// Called under the session lock. Keep at most two live process trees and
// sixteen recent receipts. A stopped task may never address an OS PID.
func (s *mcpTaskSession) launch(ctx context.Context, root mcpTaskRoot, task string, mounts []DirMount) (*mcpTaskProcess, error) {
	active, oldest := 0, -1
	for i, p := range s.tasks {
		select {
		case <-p.done:
			if oldest < 0 {
				oldest = i
			}
		default:
			active++
		}
	}
	if active >= 2 {
		return nil, errors.New("请等待现有项目任务结束")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	p := &mcpTaskProcess{id: rand.Text(), root: root, task: task, state: "running", done: make(chan struct{}), cancel: cancel}
	if err := p.start(ctx, mounts); err != nil {
		cancel()
		return nil, err
	}
	if len(s.tasks) >= 16 {
		s.tasks = append(s.tasks[:oldest], s.tasks[oldest+1:]...)
	}
	s.tasks = append(s.tasks, p)
	return p, nil
}

func mcpGoArgs(task string) ([]string, error) {
	switch task {
	case "go_version":
		return []string{"version"}, nil
	case "go_build":
		// Verify executable and library builds without replacing any local artifacts.
		return []string{"build", "-mod=readonly", "-buildvcs=false", "-p=2", "-o", os.DevNull, "./..."}, nil
	case "go_test":
		return []string{"test", "-mod=readonly", "-buildvcs=false", "-p=2", "-timeout=2m", "./..."}, nil
	case "go_benchmark":
		return []string{"test", "-mod=readonly", "-buildvcs=false", "-p=2", "-timeout=2m", "-run=^$", "-bench=.", "-benchtime=500ms", "./..."}, nil
	default:
		return nil, errTaskRequest
	}
}
