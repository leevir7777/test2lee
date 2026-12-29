package sbx

import (
	"fmt"
	"net/http"
)

func (s *Service) terminalHost(id string) (string, error) {
	v, err := s.Store.Setting("terminal_host:" + id)
	if err != nil {
		return "", err
	}
	switch v {
	case "powershell", "cmd":
		return v, nil
	default:
		return "auto", nil
	}
}

func (s *Service) setTerminalHost(id, mode string) error {
	switch mode {
	case "auto", "powershell", "cmd":
		return s.Store.SetSetting("terminal_host:"+id, mode)
	}
	return fmt.Errorf("%w: 请选择终端", ErrInvalid)
}

func (s *Server) terminalPreferences(w http.ResponseWriter, r *http.Request) {
	svc, ok := s.backend.(*Service)
	if !ok {
		writeError(w, http.StatusNotImplemented, "当前服务不支持这个接口")
		return
	}
	sb, err := svc.get(r.PathValue("id"))
	if err != nil {
		adminErr(w, err)
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			Mode    string `json:"mode"`
			Install bool   `json:"install"`
		}
		if !decode(w, r, &req) {
			return
		}
		if req.Install && req.Mode == "" {
			err = openTerminalStore()
		} else {
			err = svc.setTerminalHost(sb.ID, req.Mode)
		}
		if err != nil {
			adminErr(w, err)
			return
		}
	}
	mode, err := svc.terminalHost(sb.ID)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mode": mode, "windows_terminal": windowsTerminalPath() != ""})
}
