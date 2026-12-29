package sbx

import "strings"

// TaskProjectImpact summarizes what a project deletion would affect, so the
// UI can warn before removing a directory/record. Historical tasks without a
// project_id remain compatible and are not counted.
type TaskProjectImpact struct {
	ProjectID    string `json:"project_id"`
	Tasks        int    `json:"tasks"`
	RunningTasks int    `json:"running_tasks"`
	HasSessions  bool   `json:"has_sessions"`
	SessionCount int    `json:"session_count"`
}

// resolveTaskProject verifies a project exists and is bound to the same
// sandbox as the task.
func (s *Service) resolveTaskProject(sandboxID, projectID string) (Project, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return Project{}, nil
	}
	for _, p := range s.loadProjects() {
		if p.ID == projectID {
			if p.SandboxID != sandboxID {
				return Project{}, ErrInvalid // 项目不属于该沙箱
			}
			return p, nil
		}
	}
	return Project{}, ErrNotFound
}

// cwdWithinProject reports whether cwd is the project root or a descendant
// (path-boundary aware). Empty cwd is handled by the caller.
func cwdWithinProject(cwd, projectPath string) bool {
	cwd = strings.TrimRight(strings.TrimSpace(cwd), "/")
	root := strings.TrimRight(strings.TrimSpace(projectPath), "/")
	if root == "" {
		return false
	}
	if cwd == root {
		return true
	}
	return strings.HasPrefix(cwd, root+"/")
}

// ProjectDeleteImpact counts tasks bound to a project and, when the sandbox is
// reachable, sessions under its guest path. It never mutates data.
func (s *Service) ProjectDeleteImpact(projectID string) TaskProjectImpact {
	impact := TaskProjectImpact{ProjectID: projectID}
	var proj Project
	for _, p := range s.loadProjects() {
		if p.ID == projectID {
			proj = p
			break
		}
	}
	for _, t := range s.ListTasks("", false) {
		if t.ProjectID == projectID {
			impact.Tasks++
			if t.Status == "running" {
				impact.RunningTasks++
			}
		}
	}
	// Session project is derived from its guest directory; count matching
	// records only when the sandbox index is available (offline => 0).
	if proj.ID != "" {
		if rep, err := s.Sessions(proj.SandboxID, true); err == nil {
			for _, sess := range rep.Sessions {
				if sess.Project == proj.GuestPath || cwdWithinProject(sess.Path, proj.GuestPath) {
					impact.SessionCount++
				}
			}
			impact.HasSessions = impact.SessionCount > 0
		}
	}
	return impact
}
