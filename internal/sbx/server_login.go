package sbx

import (
	"crypto/subtle"
	"fmt"
	"golang.org/x/crypto/ssh"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func loginInfo(s *Service, sb *Sandbox, user string) map[string]any {
	opt := accessOf(sb)
	enabled := opt.Enabled && (user == "workspace" || opt.RootLogin)
	a, _ := s.Paths.SSHAccess(sb)
	fn := accountFile(s.Paths, sb, user)
	fp := ""
	if b, e := os.ReadFile(fn + ".pub"); e == nil {
		if k, _, _, _, e := ssh.ParseAuthorizedKey(b); e == nil {
			fp = ssh.FingerprintSHA256(k)
		}
	}
	alias := loginAlias(sb, user)
	cmd := ""
	if a.Config != "" && enabled {
		cmd = fmt.Sprintf("ssh -F \"%s\" %s", filepath.ToSlash(a.Config), alias)
	}
	return map[string]any{"id": sb.ID, "host": "127.0.0.1", "user": user, "enabled": enabled, "password": opt.PasswordAuthentication, "root_login": opt.RootLogin, "port": a.Port, "alias": alias, "short": opt.ShortName, "command": cmd, "linked": s.Paths.aliasLinked(), "config": a.Config, "fingerprint": fp, "running": sb.Status == StatusRunning}
}
func (srv *Server) loginAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if srv.token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Lee-Token")), []byte(srv.token)) != 1 {
		writeError(w, 403, "需要桌面会话授权")
		return
	}
	s, ok := srv.backend.(*Service)
	if !ok {
		writeError(w, 503, "当前服务不支持此功能")
		return
	}
	var req struct {
		Op       string `json:"op"`
		User     string `json:"user"`
		Short    string `json:"short"`
		Password *bool  `json:"password"`
		Root     *bool  `json:"root_login"`
		Link     *bool  `json:"link"`
	}
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if (req.User != "workspace" && req.User != "root") || !loginIdentifier.MatchString(id) {
		writeError(w, 400, "无效的沙箱或 SSH 账号")
		return
	}
	sb, e := s.Store.GetSandbox(id)
	if e != nil || sb.ID != id {
		writeError(w, 404, "找不到沙箱")
		return
	}
	opt := accessOf(sb)
	switch req.Op {
	case "view":
	case "reveal":
		if !opt.Enabled || !opt.PasswordAuthentication || (req.User == "root" && !opt.RootLogin) {
			writeError(w, 403, "此账号未启用密码登录")
			return
		}
		secret := sb.WorkspacePassword
		if req.User == "root" {
			secret = sb.RootPassword
		}
		if secret == "" {
			writeError(w, 409, "该账号未配置密码")
			return
		}
		writeJSON(w, 200, map[string]string{"value": secret, "user": req.User, "id": id})
		return
	case "save":
		if req.Password == nil || req.Root == nil {
			writeError(w, 400, "缺少登录策略")
			return
		}
		opt.RootLogin = *req.Root
		opt.PasswordAuthentication = *req.Password
		opt.ShortName = strings.TrimSpace(req.Short)
		e = s.updateLogin(sb, opt)
	case "link":
		if req.Link == nil {
			writeError(w, 400, "请选择是否启用别名")
			return
		}
		e = s.Paths.linkAliases(*req.Link)
	case "terminal":
		_, e = s.OpenLoginTerminal(id, req.User)
	default:
		writeError(w, 400, "未知 SSH 操作")
		return
	}
	if e != nil {
		writeError(w, 400, e.Error())
		return
	}
	writeJSON(w, 200, loginInfo(s, sb, req.User))
}
