package sbx

// server_network.go 是「目录与密钥」「出口代理」两页里跟网络打通的接口：
// 目录映射（宿主目录进沙箱）和端口映射（沙箱端口出到宿主）。都走 FeatureBackend，
// 后端没实现时答 501。

import (
	"net/http"
)

// getSandboxMounts serves 目录映射: the table plus whether each row is mounted.
func (s *Server) getSandboxMounts(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	mounts, err := f.DirMounts(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mounts": mounts})
}

type mountsRequest struct {
	Action string     `json:"action"`
	Mounts []DirMount `json:"mounts"`
}

// mountAction 是目录映射唯一的写入口：save 覆盖整表，apply 重新挂一遍。
func (s *Server) mountAction(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req mountsRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	switch req.Action {
	case "pick":
		s.pickMountDirectory(w, r, id)
	case "save", "":
		var mounts []DirMount
		var err error
		if svc, ok := f.(*Service); usesLima && ok {
			mounts, err = svc.setDirMounts(id, req.Mounts, s.confirmMacMounts(r.Context()))
		} else {
			mounts, err = f.SetDirMounts(id, req.Mounts)
		}
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"mounts": mounts})
	case "apply":
		mounts, err := f.ApplyDirMounts(id)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"mounts": mounts})
	default:
		writeError(w, http.StatusBadRequest, "不认识的动作："+req.Action)
	}
}

// getSandboxPorts serves 端口映射 with the state of every listener.
func (s *Server) getSandboxPorts(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	ports, err := f.PortMaps(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ports": ports})
}

type portsRequest struct {
	Action string    `json:"action"`
	Ports  []PortMap `json:"ports"`
}

// portAction 是端口映射的写入口：save 覆盖整表并重开监听，apply 只重开监听，
// refresh 回报沙箱里正在监听的端口给前端当候选。
func (s *Server) portAction(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req portsRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	switch req.Action {
	case "save", "":
		ports, err := f.SetPortMaps(id, req.Ports)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ports": ports})
	case "apply":
		ports, err := f.ReapplyPortMaps(id)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ports": ports})
	case "refresh":
		guest, err := f.GuestListeningPorts(id)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		ports, err := f.PortMaps(id)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ports": ports, "guest_ports": guest})
	default:
		writeError(w, http.StatusBadRequest, "不认识的动作："+req.Action)
	}
}

// getSandboxVerify serves 代理自检: every check is measured live.
func (s *Server) getSandboxVerify(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.Verify(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verify": report})
}

// getSandboxKeys 返回宿主 ~/.ssh 公钥、SSH config 与 Git 身份（「目录与密钥」页）。
func (s *Server) getSandboxKeys(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.SSHKeys(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": report})
}

type keysRequest struct {
	Action    string   `json:"action"`
	Keys      []string `json:"keys"`
	Config    bool     `json:"config"`
	UserName  string   `json:"user_name"`
	UserEmail string   `json:"user_email"`
}

// keyAction：sync 保存公钥/config 同步勾选并写进沙箱，git 保存 Git 全局身份。
func (s *Server) keyAction(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	var req keysRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	switch req.Action {
	case "sync", "":
		report, err := f.SetSSHSync(id, req.Keys, req.Config)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": report})
	case "git":
		report, err := f.SetGitIdentity(id, req.UserName, req.UserEmail)
		if err != nil {
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": report})
	default:
		writeError(w, http.StatusBadRequest, "不认识的动作："+req.Action)
	}
}
