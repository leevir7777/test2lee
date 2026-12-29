package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strings"
)

// Project is a user workspace directory inside a sandbox, bound to one
// sandbox at a time so AI sessions never start in the wrong directory.
type Project struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	GuestPath    string `json:"guest_path"`
	SandboxID    string `json:"sandbox_id"`
	SandboxName  string `json:"sandbox_name,omitempty"`
	Description  string `json:"description,omitempty"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
	LastOpenedAt string `json:"last_opened_at,omitempty"`
	Pinned       bool   `json:"pinned"`
}

const projectsKey = "projects"

func (s *Service) loadProjects() []Project {
	out, _ := s.projectRecords()
	return out
}

func (s *Service) saveProjects(list []Project) error {
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(projectsKey, string(b))
}

// ListProjects returns projects, optionally filtered by sandbox, pinned first
// then most recently opened.
func (s *Service) ListProjects(sandboxID string) []Project {
	all := s.loadProjects()
	out := make([]Project, 0, len(all))
	for _, p := range all {
		if sandboxID != "" && p.SandboxID != sandboxID {
			continue
		}
		if sb, err := s.Store.GetSandbox(p.SandboxID); err == nil {
			p.SandboxName = sb.Name
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Pinned != out[j].Pinned {
			return out[i].Pinned
		}
		return firstNonEmpty(out[i].LastOpenedAt, out[i].UpdatedAt) > firstNonEmpty(out[j].LastOpenedAt, out[j].UpdatedAt)
	})
	return out
}

// CreateProject records a project directory and creates the directory inside
// the running sandbox if it does not exist yet.
func (s *Service) CreateProject(ctx context.Context, sandboxID, name, guestPath, description string) (Project, error) {
	sb, err := s.get(sandboxID)
	if err != nil {
		return Project{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Project{}, fmt.Errorf("%w: 项目名称不能为空", ErrInvalid)
	}
	if len([]rune(name)) > 64 {
		return Project{}, fmt.Errorf("%w: 项目名称过长（最多 64 字）", ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return Project{}, err
	}
	if guestPath == "" {
		slug := slugify(name)
		if slug == "" {
			slug = "project"
		}
		guestPath = "/workspace/projects/" + slug
	}
	guestPath, err = cleanProjectPath(guestPath)
	if err != nil {
		return Project{}, err
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "create-project", "")
	if err != nil {
		return Project{}, err
	}
	defer unlock()
	sb, err = s.Store.GetSandbox(sb.ID)
	if err != nil {
		return Project{}, err
	}
	all, err := s.projectRecords()
	if err != nil {
		return Project{}, err
	}
	if err := uniqueProjectPath(all, sb.ID, guestPath, ""); err != nil {
		return Project{}, err
	}
	if sb.Status == StatusRunning {
		if err := s.projectDirectory(ctx, sb, guestPath, true); err != nil {
			return Project{}, err
		}
	}
	p := Project{ID: "proj_" + randomHex(6), Name: name, GuestPath: guestPath, SandboxID: sb.ID, SandboxName: sb.Name, Description: strings.TrimSpace(description), CreatedAt: now(), UpdatedAt: now()}
	if err := s.editProjectRecords(ctx, func(current []Project) ([]Project, error) {
		if err := uniqueProjectPath(current, sb.ID, guestPath, ""); err != nil {
			return nil, err
		}
		return append(current, p), nil
	}); err != nil {
		return Project{}, err
	}
	op := s.BeginOp("project-create", sb.ID, "创建项目 "+name)
	s.FinishOp(op, nil, guestPath)
	return p, nil
}

// UpdateProject edits display metadata. Path changes require RebindProject.
func (s *Service) UpdateProject(id, name, description string, pinned *bool) (Project, error) {
	return s.patchProject(context.Background(), id, &name, &description, pinned)
}

func (s *Service) patchProject(ctx context.Context, id string, name, description *string, pinned *bool) (Project, error) {
	var updated Project
	err := s.editProjectRecords(ctx, func(all []Project) ([]Project, error) {
		for i := range all {
			if all[i].ID != id {
				continue
			}
			if name != nil {
				if n := strings.TrimSpace(*name); n != "" {
					if len([]rune(n)) > 64 {
						return nil, fmt.Errorf("%w: 项目名称过长", ErrInvalid)
					}
					all[i].Name = n
				}
			}
			if description != nil {
				all[i].Description = strings.TrimSpace(*description)
			}
			if pinned != nil {
				all[i].Pinned = *pinned
			}
			all[i].UpdatedAt = now()
			updated = all[i]
			return all, nil
		}
		return nil, ErrNotFound
	})
	if err != nil {
		return Project{}, err
	}
	return updated, nil
}

// DeleteProject removes a project record. Removing the directory is explicit
// and refuses /workspace itself.
func (s *Service) DeleteProject(ctx context.Context, id string, deleteDir bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, e := s.currentProject(id)
	if e != nil {
		return e
	}
	unlock, e := s.acquireSandboxOpLock(p.SandboxID, "delete-project", "")
	if e != nil {
		return e
	}
	defer unlock()
	all, e := s.projectRecords()
	if e != nil {
		return e
	}
	if _, e = projectIndex(all, p); e != nil {
		return e
	}
	if err := s.checkWorkspaceIdle(p.SandboxID, p.ID, p.GuestPath); err != nil {
		return err
	}
	if deleteDir {
		dir := path.Clean(p.GuestPath)
		if dir != p.GuestPath || !strings.HasPrefix(dir, "/workspace/projects/") || strings.ContainsAny(dir, "\n\r\x00") {
			return fmt.Errorf("%w: 只允许移除托管项目的独立子目录", ErrInvalid)
		}
		for _, q := range all {
			if q.ID != id && q.SandboxID == p.SandboxID && (cwdWithinProject(q.GuestPath, dir) || cwdWithinProject(dir, q.GuestPath)) {
				return fmt.Errorf("%w: 与其他项目目录重叠", ErrInvalid)
			}
		}
		sb, err := s.Store.GetSandbox(p.SandboxID)
		if err != nil {
			return err
		}
		if sb.Status != StatusRunning {
			return fmt.Errorf("%w: 沙箱未运行，未删除目录或项目记录", ErrInvalid)
		}
		mounts, e := s.DirMounts(sb.ID)
		if e != nil {
			return e
		}
		for _, m := range mounts {
			if cwdWithinProject(dir, m.GuestPath) || cwdWithinProject(m.GuestPath, dir) {
				return fmt.Errorf("%w: 请先解除项目目录映射", ErrInvalid)
			}
		}
		// Run as the workspace user; never recursively remove a host mount.
		script := `set -e
dir=` + shQuote(dir) + `
[ -d "$dir" ] && [ "$(realpath -e -- "$dir")" = "$dir" ] || exit 1
` + workspaceMountCheck + `
rm -rf --one-file-system -- "$dir"
[ ! -e "$dir" ]`
		if err := s.requireProjectRunning(ctx, sb); err != nil {
			return err
		}
		if _, err := s.runtime.ScriptContext(ctx, sb, script); err != nil {
			return fmt.Errorf("删除项目目录失败，保留项目记录：%w", err)
		}
	}
	if deleteDir {
		ctx = context.WithoutCancel(ctx)
	}
	return s.editProjectRecords(ctx, func(latest []Project) ([]Project, error) {
		idx, err := projectIndex(latest, p)
		if err != nil {
			return nil, err
		}
		return append(latest[:idx], latest[idx+1:]...), nil
	})
}

// OpenProject marks a project as recently opened, checks its directory exists
// in a running sandbox, and returns the explicit cwd to use for AI sessions.
func (s *Service) OpenProject(ctx context.Context, id string) (Project, error) {
	if err := ctx.Err(); err != nil {
		return Project{}, err
	}
	p, err := s.currentProject(id)
	if err != nil {
		return Project{}, err
	}
	unlock, err := s.acquireSandboxOpLock(p.SandboxID, "open-project", "")
	if err != nil {
		return Project{}, err
	}
	defer unlock()
	p, err = s.currentProject(id)
	if err != nil {
		return Project{}, err
	}
	sb, err := s.Store.GetSandbox(p.SandboxID)
	if err != nil {
		return Project{}, fmt.Errorf("%w: 项目绑定的沙箱已不存在", ErrNotFound)
	}
	dir, err := cleanProjectPath(p.GuestPath)
	if err != nil {
		return Project{}, err
	}
	if err := s.projectDirectory(ctx, sb, dir, false); err != nil {
		return Project{}, err
	}
	if err := s.launchProjectFolder(ctx, sb, dir); err != nil {
		return p, fmt.Errorf("打开项目目录失败：%w", err)
	}
	err = s.editProjectRecords(ctx, func(all []Project) ([]Project, error) {
		i, err := projectIndex(all, p)
		if err != nil {
			return nil, err
		}
		all[i].LastOpenedAt = now()
		p = all[i]
		return all, nil
	})
	if err != nil {
		return Project{}, err
	}
	p.SandboxName = sb.Name
	return p, nil
}

func slugify(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_' || r == '.':
			b.WriteRune('-')
		case r >= 0x4e00 && r <= 0x9fff:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if len([]rune(out)) > 40 {
		out = string([]rune(out)[:40])
	}
	return out
}

// launchProjectFolder opens the project in VS Code when available, otherwise
// in Windows Explorer on the WSL UNC path.
func (s *Service) launchProjectFolder(ctx context.Context, sb *Sandbox, guestPath string) error {
	winPath, err := s.OpenHostEditor(ctx, sb.ID, guestPath)
	if err == nil {
		return nil
	}
	if runtime.GOOS != "windows" || winPath == "" || !errors.Is(err, ErrNotFound) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.requireProjectRunning(ctx, sb); err != nil {
		return err
	}
	cmd := exec.Command("explorer.exe", winPath)
	if serr := cmd.Start(); serr != nil {
		return fmt.Errorf("%v；Explorer 也未能打开：%v", err, serr)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// Check the actual mount namespace before switching or removing a tree.
const workspaceMountCheck = `awk '$5 == "/workspace" || index($5,"/workspace/")==1 {found=1} END {if (NR==0 || found) exit 1}' /proc/self/mountinfo || { echo '请先解除工作区挂载'; exit 1; }`

func (s *Service) checkWorkspaceIdle(box, project, dir string) error {
	raw, err := s.Store.Setting(tasksKey)
	if err != nil {
		return err
	}
	var tasks []AITask
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &tasks); err != nil {
			return fmt.Errorf("无法核实任务状态: %w", err)
		}
	}
	for _, t := range tasks {
		if t.SandboxID == box && (taskIsActive(t.Status) || t.Status == "interrupted") && (project == "" || t.ProjectID == project || cwdWithinProject(t.Cwd, dir)) {
			return fmt.Errorf("%w: 工作区有活动或待核实的任务 %s", ErrInvalid, t.ID)
		}
	}
	return nil
}
