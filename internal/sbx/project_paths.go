package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
)

var ErrProjectChanged = errors.New("项目路径已由其他窗口更改，请刷新后重试")

func decodeProjects(raw string) ([]Project, error) {
	list := []Project{}
	if raw == "" {
		return list, nil
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil || list == nil {
		return nil, fmt.Errorf("%w: 项目列表无法读取，已保留原记录", ErrInvalid)
	}
	return list, nil
}

func (s *Service) projectRecords() ([]Project, error) {
	raw, err := s.Store.Setting(projectsKey)
	if err != nil {
		return nil, err
	}
	return decodeProjects(raw)
}

// Only hold SQLite's write reservation around the read/modify/write step.
// Guest checks and external application launches must not hold a database
// write lock. Different projects, sandboxes and CLI windows share one row.
func (s *Service) editProjectRecords(ctx context.Context, edit func([]Project) ([]Project, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.Store.beginStateWrite(); err != nil {
		return err
	}
	defer s.Store.endStateWrite()
	tx, err := s.Store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO settings(key,value,updated_at) VALUES(?, '[]', ?) ON CONFLICT(key) DO NOTHING", projectsKey, now()); err != nil {
		return err
	}
	var raw string
	if err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", projectsKey).Scan(&raw); err != nil {
		return err
	}
	list, err := decodeProjects(raw)
	if err != nil {
		return err
	}
	next, err := edit(list)
	if err != nil {
		return err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE settings SET value=?,updated_at=? WHERE key=?", string(b), now(), projectsKey); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) currentProject(id string) (Project, error) {
	list, err := s.projectRecords()
	if err != nil {
		return Project{}, err
	}
	for _, p := range list {
		if p.ID == id {
			return p, nil
		}
	}
	return Project{}, ErrNotFound
}

func projectIndex(all []Project, p Project) (int, error) {
	for i, q := range all {
		if q.ID != p.ID {
			continue
		}
		if q.SandboxID != p.SandboxID || q.GuestPath != p.GuestPath {
			return -1, ErrProjectChanged
		}
		return i, nil
	}
	return -1, ErrNotFound
}

func cleanProjectPath(input string) (string, error) {
	if err := validateGuestCwd(input); err != nil {
		return "", err
	}
	dir := path.Clean(input)
	if dir == "/workspace" {
		return "", fmt.Errorf("%w: 不能直接把 /workspace 根目录登记为项目，请选择子目录", ErrInvalid)
	}
	if err := validateEditorPath(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func uniqueProjectPath(list []Project, sandboxID, dir, exceptID string) error {
	for _, p := range list {
		if p.SandboxID == sandboxID && p.ID != exceptID && path.Clean(p.GuestPath) == dir {
			return fmt.Errorf("%w: 该目录已登记为项目「%s」", ErrInvalid, p.Name)
		}
	}
	return nil
}

// An active distribution name alone cannot authorize access to a workspace.
// Pin the registration and the physical installation directory, including
// legacy installations without a placement record. Registry reads never
// start a distribution.
func (s *Service) workspacePlacement(ctx context.Context, sb *Sandbox) (wslPlacement, error) {
	if err := ctx.Err(); err != nil {
		return wslPlacement{}, err
	}
	if !s.runtime.hasResourceOwner() {
		return wslPlacement{}, nil
	}
	p, err := s.runtime.registeredPlacement(sb)
	if err != nil {
		return wslPlacement{}, fmt.Errorf("%w: 无法核实工作区的 WSL 注册身份或安装目录，请核对沙箱后重试", ErrInvalid)
	}
	return p, ctx.Err()
}

func (s *Service) confirmWorkspace(ctx context.Context, sb *Sandbox, expected wslPlacement) error {
	p, err := s.workspacePlacement(ctx, sb)
	if err != nil {
		return err
	}
	if p != expected {
		return fmt.Errorf("%w: 工作区所属的 WSL 实例已更改，请刷新后重试", ErrInvalid)
	}
	return nil
}

func (s *Service) runningWorkspace(ctx context.Context, sb *Sandbox) (wslPlacement, error) {
	if err := ctx.Err(); err != nil {
		return wslPlacement{}, err
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return wslPlacement{}, fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	if !up {
		return wslPlacement{}, fmt.Errorf("%w: 请先启动沙箱再访问工作区", ErrInvalid)
	}
	return s.workspacePlacement(ctx, sb)
}

func (s *Service) requireProjectRunning(ctx context.Context, sb *Sandbox) error {
	_, err := s.runningWorkspace(ctx, sb)
	return err
}

// Recheck after a potentially long operation, before another guest command
// can accidentally restart WSL or enter a replacement distribution.
func (s *Service) confirmRunningWorkspace(ctx context.Context, sb *Sandbox, expected wslPlacement) error {
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	if !up {
		return fmt.Errorf("%w: 沙箱已停止，无法继续访问工作区", ErrInvalid)
	}
	return s.confirmWorkspace(ctx, sb, expected)
}

// A project binds to one physical directory. Never silently follow a
// replacement link or modify permissions on an existing folder.
func (s *Service) projectDirectory(ctx context.Context, sb *Sandbox, dir string, create bool) error {
	owner, err := s.runningWorkspace(ctx, sb)
	if err != nil {
		return err
	}
	script := "set -eu\ndir=" + shQuote(dir) + "\n"
	if create {
		script += `[ "$(realpath -m -- "$dir")" = "$dir" ] || exit 1
mkdir -p -- "$dir"
`
	}
	script += `builtin cd -P -e -- "$dir" || exit 1
[ "$PWD" = "$dir" ]`
	check, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	if _, err := s.runtime.ScriptContext(check, sb, script); err != nil {
		if create {
			return fmt.Errorf("%w: 无法创建或访问项目目录，请检查路径和权限：%w", ErrInvalid, err)
		}
		return fmt.Errorf("%w: 项目目录不存在、不可访问或已指向其他位置。如已移动，请重新绑定目录：%w", ErrInvalid, err)
	}
	return s.confirmWorkspace(ctx, sb, owner)
}

// RebindProject changes only the mapping. It never creates, moves, renames
// or removes either directory. The client's old path is required to avoid
// clobbering a newer selection in another window.
func (s *Service) RebindProject(ctx context.Context, id, expectedPath, guestPath string) (Project, error) {
	if strings.TrimSpace(expectedPath) == "" {
		return Project{}, fmt.Errorf("%w: 缺少原项目路径", ErrInvalid)
	}
	dir, err := cleanProjectPath(guestPath)
	if err != nil {
		return Project{}, err
	}
	p, err := s.currentProject(id)
	if err != nil {
		return Project{}, err
	}
	if p.GuestPath != expectedPath {
		return Project{}, ErrProjectChanged
	}
	unlock, err := s.acquireSandboxOpLock(p.SandboxID, "rebind-project", "")
	if err != nil {
		return Project{}, err
	}
	defer unlock()
	sb, err := s.Store.GetSandbox(p.SandboxID)
	if err != nil {
		return Project{}, err
	}
	if err := s.checkWorkspaceIdle(p.SandboxID, p.ID, p.GuestPath); err != nil {
		return Project{}, err
	}
	if err := s.projectDirectory(ctx, sb, dir, false); err != nil {
		return Project{}, err
	}
	if err := s.checkWorkspaceIdle(p.SandboxID, p.ID, p.GuestPath); err != nil {
		return Project{}, err
	}
	err = s.editProjectRecords(ctx, func(all []Project) ([]Project, error) {
		i, err := projectIndex(all, p)
		if err != nil {
			return nil, err
		}
		if err := uniqueProjectPath(all, p.SandboxID, dir, id); err != nil {
			return nil, err
		}
		all[i].GuestPath = dir
		all[i].UpdatedAt = now()
		p = all[i]
		return all, nil
	})
	if err != nil {
		return Project{}, err
	}
	p.SandboxName = sb.Name
	return p, nil
}
